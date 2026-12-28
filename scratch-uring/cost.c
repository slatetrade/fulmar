// What one core of a server spends, with plain system calls and with io_uring.
//
//   cost micro <core>
//   cost idle <clients> <core>
//   cost fan   <send|uring|files|vector> <clients> <bytes> <messages> <core> <client cores>
//   cost ask   <epoll|espin|uring|batch|spin>  <clients> <request> <answer> <seconds> <core> <client cores>
//   cost proxy <epoll|espin|uring|batch|spin>  <clients> <bytes> <seconds> <core> <client cores>
//
// fan:   one message goes to every client. The time from the first send to the end of
//        the last one, divided by the clients.
// ask:   each client sends a request, waits for the whole answer, and sends the next.
// proxy: each client sends a message through the server to an echo behind it.
//
// vector: four pieces with one entry. batch: a turn waits for 16 things, but no longer than
// 50 us. spin and espin: the server never sleeps.
//
// The server has a core of its own. "busy" is what /proc/stat says about this core, so
// it holds the kernel's work that is done there for nobody in particular (softirq).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <liburing.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { BATCH = 256, SLOT = 4096, SLOTS = 1024, MOST = 65536, EVENTS = 512 };

static void fail(const char *what, int error) {
  fprintf(stderr, "%s: %s\n", what, strerror(error));
  exit(1);
}

static uint64_t now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static void pin(int core) {
  cpu_set_t set;
  CPU_ZERO(&set);
  CPU_SET(core, &set);
  int error = pthread_setaffinity_np(pthread_self(), sizeof set, &set);
  if (error) fail("the core", error);
}

// ---------------------------------------------------------------- what was spent

struct spent {
  uint64_t wall, user, sys;            // ns, of this thread
  uint64_t busy, softirq, steal, all;  // ticks, of its core
  uint64_t calls;
};

static uint64_t calls;

static struct spent spent(int core) {
  struct spent s = {.wall = now(), .calls = calls};
  struct rusage r;
  getrusage(RUSAGE_THREAD, &r);
  s.user = (uint64_t)r.ru_utime.tv_sec * 1000000000u + (uint64_t)r.ru_utime.tv_usec * 1000u;
  s.sys = (uint64_t)r.ru_stime.tv_sec * 1000000000u + (uint64_t)r.ru_stime.tv_usec * 1000u;
  FILE *stat = fopen("/proc/stat", "r");
  if (!stat) fail("/proc/stat", errno);
  char line[512], name[16];
  snprintf(name, sizeof name, "cpu%d ", core);
  while (fgets(line, sizeof line, stat)) {
    if (strncmp(line, name, strlen(name))) continue;
    unsigned long long user, nice, system, idle, iowait, irq, softirq, steal;
    if (sscanf(line + strlen(name), "%llu %llu %llu %llu %llu %llu %llu %llu", &user, &nice,
               &system, &idle, &iowait, &irq, &softirq, &steal) != 8) {
      fail("/proc/stat", EINVAL);
    }
    s.busy = user + nice + system + irq + softirq;
    s.softirq = irq + softirq;
    s.steal = steal;
    s.all = s.busy + idle + iowait + steal;
  }
  fclose(stat);
  return s;
}

static void report(const char *what, struct spent a, struct spent b, uint64_t count) {
  double per = 1.0 / (double)count, tick = 1e9 / (double)sysconf(_SC_CLK_TCK);
  printf("%s count=%llu wall=%.1f busy=%.1f user=%.1f sys=%.1f softirq=%.1f steal=%.1f "
         "calls=%.3f\n",
         what, (unsigned long long)count, (double)(b.wall - a.wall) * per,
         (double)(b.busy - a.busy) * tick * per, (double)(b.user - a.user) * per,
         (double)(b.sys - a.sys) * per, (double)(b.softirq - a.softirq) * tick * per,
         (double)(b.steal - a.steal) * tick * per, (double)(b.calls - a.calls) * per);
}

// ---------------------------------------------------------------- sockets

static int listen_on(int *port) {
  int on = 1, fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
  struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (bind(fd, (struct sockaddr *)&address, sizeof address)) fail("bind", errno);
  if (listen(fd, 4096)) fail("listen", errno);
  socklen_t len = sizeof address;
  getsockname(fd, (struct sockaddr *)&address, &len);
  *port = ntohs(address.sin_port);
  return fd;
}

static int connect_to(int port) {
  int on = 1, fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) fail("socket", errno);
  struct sockaddr_in address = {.sin_family = AF_INET,
                                .sin_port = htons((uint16_t)port),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  if (connect(fd, (struct sockaddr *)&address, sizeof address)) fail("connect", errno);
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
  return fd;
}

// A socket for epoll does not block. One for io_uring does, or the ring gives EAGAIN back.
static int accept_one(int listener, int blocks) {
  int on = 1, fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | (blocks ? 0 : SOCK_NONBLOCK));
  if (fd < 0) fail("accept", errno);
  if (fd >= MOST) fail("a descriptor", EMFILE);
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
  return fd;
}

static int poll_set(const int *fds, int count) {
  int set = epoll_create1(EPOLL_CLOEXEC);
  for (int i = 0; i < count; i++) {
    struct epoll_event event = {.events = EPOLLIN, .data.fd = fds[i]};
    if (epoll_ctl(set, EPOLL_CTL_ADD, fds[i], &event)) fail("epoll_ctl", errno);
  }
  return set;
}

static void send_all(int fd, const char *from, int len) {
  if (send(fd, from, (size_t)len, MSG_NOSIGNAL) != len) fail("send", errno ? errno : EPIPE);
}

// ---------------------------------------------------------------- the ring

static struct io_uring ring;
static struct io_uring_buf_ring *lent;
static char *memory;

static void open_ring(unsigned completions) {
  struct io_uring_params params = {
      .flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SUBMIT_ALL |
               IORING_SETUP_CQSIZE | IORING_SETUP_TASKRUN_FLAG,
      .cq_entries = completions,
  };
  int error = io_uring_queue_init_params(BATCH, &ring, &params);
  if (error) fail("the ring", -error);
}

static void lend(int slot) {
  io_uring_buf_ring_add(lent, memory + (size_t)slot * SLOT, SLOT, (unsigned short)slot,
                        io_uring_buf_ring_mask(SLOTS), 0);
  io_uring_buf_ring_advance(lent, 1);
}

static void open_buffers(void) {
  int error;
  memory = mmap(NULL, (size_t)SLOTS * SLOT, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
  if (memory == MAP_FAILED) fail("the buffers", errno);
  lent = io_uring_setup_buf_ring(&ring, SLOTS, 0, 0, &error);
  if (!lent) fail("the ring of buffers", -error);
  for (int slot = 0; slot < SLOTS; slot++) lend(slot);
}

static struct io_uring_sqe *entry(void) {
  struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
  if (!sqe) {
    calls++;
    int taken = io_uring_submit(&ring);
    if (taken < 0) fail("submit", -taken);
    sqe = io_uring_get_sqe(&ring);
    if (!sqe) fail("an entry", EBUSY);
  }
  return sqe;
}

static void receive(int fd) {
  struct io_uring_sqe *sqe = entry();
  io_uring_prep_recv_multishot(sqe, fd, NULL, 0, 0);
  sqe->ioprio |= IORING_RECVSEND_POLL_FIRST;
  sqe->flags |= IOSQE_BUFFER_SELECT;
  sqe->buf_group = 0;
  sqe->user_data = (uint64_t)fd << 8;
}

// ---------------------------------------------------------------- fan

struct readers {
  int port, count, core;
  pthread_t thread;
};

static _Atomic uint64_t arrived;
static _Atomic int stop, ready;

static void *reader(void *argument) {
  struct readers *self = argument;
  pin(self->core);
  int *fds = calloc((size_t)self->count, sizeof *fds);
  for (int i = 0; i < self->count; i++) fds[i] = connect_to(self->port);
  int set = poll_set(fds, self->count);
  atomic_fetch_add(&ready, 1);
  static _Thread_local char sink[65536];
  struct epoll_event events[EVENTS];
  while (!atomic_load(&stop)) {
    int count = epoll_wait(set, events, EVENTS, 100);
    uint64_t bytes = 0;
    for (int i = 0; i < count; i++) {
      ssize_t got = recv(events[i].data.fd, sink, sizeof sink, MSG_DONTWAIT);
      if (got > 0) bytes += (uint64_t)got;
    }
    if (bytes) atomic_fetch_add(&arrived, bytes);
  }
  return NULL;
}

static int cores_of(const char *list, int *cores) {
  int count = 0;
  char *copy = strdup(list);
  for (char *word = strtok(copy, ","); word && count < 64; word = strtok(NULL, ",")) {
    cores[count++] = atoi(word);
  }
  free(copy);
  return count;
}

static int fan(char **arg) {
  const char *how = arg[0];
  int clients = atoi(arg[1]), bytes = atoi(arg[2]), messages = atoi(arg[3]), core = atoi(arg[4]);
  int cores[64], threads = cores_of(arg[5], cores), port;
  int uses_ring = strcmp(how, "send") != 0, files = !strcmp(how, "files");
  int vector = !strcmp(how, "vector");
  int listener = listen_on(&port), *fds = calloc((size_t)clients, sizeof *fds);
  struct readers readers[64];
  for (int i = 0; i < threads; i++) {
    readers[i] = (struct readers){
        .port = port, .core = cores[i], .count = clients / threads + (i < clients % threads)};
    if (pthread_create(&readers[i].thread, NULL, reader, &readers[i])) fail("a thread", errno);
  }
  for (int i = 0; i < clients; i++) fds[i] = accept_one(listener, uses_ring);
  while (atomic_load(&ready) < threads) usleep(1000);
  pin(core);
  if (uses_ring) open_ring(32768);
  if (files) {
    int error = io_uring_register_files(&ring, fds, (unsigned)clients);
    if (error) fail("the files", -error);
  }
  char *message = malloc((size_t)bytes);
  memset(message, 'm', (size_t)bytes);
  struct iovec pieces[4];
  for (int i = 0; i < 4; i++) {
    pieces[i] = (struct iovec){message + i * (bytes / 4), (size_t)(bytes / 4)};
  }
  struct msghdr four = {.msg_iov = pieces, .msg_iovlen = 4};

  const int warm = messages / 5 + 2;
  struct spent sum = {0}, zero = {0};
  uint64_t expected = 0;
  for (int turn = 0; turn < messages + warm; turn++) {
    struct spent before = spent(core);
    before.wall = now();
    if (!uses_ring) {
      for (int i = 0; i < clients; i++) {
        calls++;
        send_all(fds[i], message, bytes);
      }
    } else {
      for (int i = 0; i < clients; i++) {
        struct io_uring_sqe *sqe = entry();
        if (vector) {
          io_uring_prep_sendmsg(sqe, fds[i], &four, MSG_NOSIGNAL);
        } else {
          io_uring_prep_send(sqe, files ? i : fds[i], message, (size_t)bytes, MSG_NOSIGNAL);
        }
        if (files) sqe->flags |= IOSQE_FIXED_FILE;
        sqe->user_data = (uint64_t)i;
      }
      for (unsigned left = (unsigned)clients; left;) {
        calls++;
        int result = io_uring_submit_and_wait(&ring, 1);
        if (result < 0 && result != -EINTR) fail("a turn", -result);
        struct io_uring_cqe *cqe;
        unsigned head, count = 0;
        io_uring_for_each_cqe(&ring, head, cqe) {
          if (cqe->res != bytes) fail("a send", cqe->res < 0 ? -cqe->res : EIO);
          count++;
        }
        io_uring_cq_advance(&ring, count);
        left -= count;
      }
    }
    uint64_t end = now();
    struct spent after = spent(core);
    after.wall = end;
    if (turn >= warm) {
      sum.wall += after.wall - before.wall;
      sum.user += after.user - before.user;
      sum.sys += after.sys - before.sys;
      sum.busy += after.busy - before.busy;
      sum.softirq += after.softirq - before.softirq;
      sum.steal += after.steal - before.steal;
      sum.calls += after.calls - before.calls;
    }
    expected += (uint64_t)clients * (uint64_t)bytes;
    uint64_t since = now();
    while (atomic_load(&arrived) < expected) {
      usleep(100);
      if (now() - since > 20000000000u) fail("the clients", ETIMEDOUT);
    }
  }
  atomic_store(&stop, 1);
  report("fan", zero, sum, (uint64_t)clients * (uint64_t)messages);
  return 0;
}

// ---------------------------------------------------------------- ask and proxy

struct askers {
  int port, count, core, request, answer;
  pthread_t thread;
};

static _Atomic int go;
static char pattern[SLOT];

static void *asker(void *argument) {
  struct askers *self = argument;
  pin(self->core);
  int *fds = calloc((size_t)self->count, sizeof *fds);
  int *have = calloc(MOST, sizeof *have);
  for (int i = 0; i < self->count; i++) fds[i] = connect_to(self->port);
  int set = poll_set(fds, self->count);
  atomic_fetch_add(&ready, 1);
  while (!atomic_load(&go)) usleep(1000);
  for (int i = 0; i < self->count; i++) send_all(fds[i], pattern, self->request);
  static _Thread_local char sink[65536];
  struct epoll_event events[EVENTS];
  while (!atomic_load(&stop)) {
    int count = epoll_wait(set, events, EVENTS, 100);
    for (int i = 0; i < count; i++) {
      int fd = events[i].data.fd;
      ssize_t got = recv(fd, sink, sizeof sink, MSG_DONTWAIT);
      if (got <= 0) continue;
      if ((have[fd] += (int)got) < self->answer) continue;
      have[fd] = 0;
      if (send(fd, pattern, (size_t)self->request, MSG_NOSIGNAL) < 0) return NULL;
    }
  }
  return NULL;
}

struct echo {
  int port, listener, count, core;
  pthread_t thread;
};

static void *echo(void *argument) {
  struct echo *self = argument;
  pin(self->core);
  int *fds = calloc((size_t)self->count, sizeof *fds);
  for (int i = 0; i < self->count; i++) fds[i] = accept_one(self->listener, 0);
  int set = poll_set(fds, self->count);
  atomic_fetch_add(&ready, 1);
  static _Thread_local char sink[65536];
  struct epoll_event events[EVENTS];
  while (!atomic_load(&stop)) {
    int count = epoll_wait(set, events, EVENTS, 100);
    for (int i = 0; i < count; i++) {
      ssize_t got = recv(events[i].data.fd, sink, sizeof sink, MSG_DONTWAIT);
      if (got > 0 && send(events[i].data.fd, sink, (size_t)got, MSG_NOSIGNAL) < 0) return NULL;
    }
  }
  return NULL;
}

// Where what comes on a descriptor goes. An answer goes back on the same one.
static int to[MOST];

struct work {
  int answer;  // 0 for a proxy, which hands on what it got
  int core;
  uint64_t warm, seconds;
  int spins, batch;
};

static void serve_epoll(struct work work, const int *fds, int count) {
  int set = poll_set(fds, count);
  struct epoll_event events[EVENTS];
  static char buffer[SLOT];
  uint64_t done = 0, begun = 0;
  struct spent first = {0};
  uint64_t start = now();
  for (;;) {
    calls++;
    int found = epoll_wait(set, events, EVENTS, work.spins ? 0 : 100);
    for (int i = 0; i < found; i++) {
      int fd = events[i].data.fd;
      calls++;
      ssize_t got = recv(fd, buffer, sizeof buffer, 0);
      if (got <= 0) {
        if (got < 0 && errno == EAGAIN) continue;
        fail("a client", got ? errno : EPIPE);
      }
      calls++;
      if (work.answer) {
        send_all(to[fd], pattern, work.answer);
      } else {
        send_all(to[fd], buffer, (int)got);
      }
      done++;
    }
    uint64_t at = now() - start;
    if (!first.wall && at > work.warm) first = spent(work.core), begun = done;
    if (first.wall && at > work.warm + work.seconds) break;
  }
  report(work.answer ? "ask" : "proxy", first, spent(work.core), done - begun);
}

static void serve_uring(struct work work, const int *fds, int count) {
  open_ring(8192);
  open_buffers();
  for (int i = 0; i < count; i++) receive(fds[i]);
  uint64_t done = 0, begun = 0;
  struct spent first = {0};
  uint64_t start = now();
  for (;;) {
    struct __kernel_timespec limit = {.tv_nsec = work.batch ? 50000 : 100000000};
    struct io_uring_cqe *cqe;
    int result = 0;
    if (!work.spins) {
      calls++;
      result = io_uring_submit_and_wait_timeout(&ring, &cqe, work.batch ? 16 : 1, &limit, NULL);
    } else if (io_uring_sq_ready(&ring)) {
      calls++;
      result = io_uring_submit_and_get_events(&ring);
    } else if (IO_URING_READ_ONCE(*ring.sq.kflags) & IORING_SQ_TASKRUN) {
      calls++;
      result = io_uring_get_events(&ring);
    }
    if (result < 0 && result != -EINTR && result != -ETIME) fail("a turn", -result);
    unsigned head, seen = 0;
    io_uring_for_each_cqe(&ring, head, cqe) {
      seen++;
      if (cqe->user_data & 1) {  // a send is over
        if (cqe->res <= 0) fail("a send", -cqe->res);
        if (!work.answer) lend((int)(cqe->user_data >> 8));
        continue;
      }
      int fd = (int)(cqe->user_data >> 8);
      if (cqe->res <= 0 && cqe->res != -ENOBUFS) fail("a client", cqe->res ? -cqe->res : EPIPE);
      if (cqe->flags & IORING_CQE_F_BUFFER) {
        int slot = (int)(cqe->flags >> IORING_CQE_BUFFER_SHIFT);
        struct io_uring_sqe *sqe = entry();
        if (work.answer) {
          io_uring_prep_send(sqe, to[fd], pattern, (size_t)work.answer, MSG_NOSIGNAL);
          sqe->user_data = 1;
          lend(slot);
        } else {
          io_uring_prep_send(sqe, to[fd], memory + (size_t)slot * SLOT, (size_t)cqe->res,
                             MSG_NOSIGNAL);
          sqe->user_data = (uint64_t)slot << 8 | 1;
        }
        done++;
      }
      if (!(cqe->flags & IORING_CQE_F_MORE)) receive(fd);
    }
    io_uring_cq_advance(&ring, seen);
    uint64_t at = now() - start;
    if (!first.wall && at > work.warm) first = spent(work.core), begun = done;
    if (first.wall && at > work.warm + work.seconds) break;
  }
  report(work.answer ? "ask" : "proxy", first, spent(work.core), done - begun);
}

static int serve(char **arg, int is_proxy) {
  const char *how = arg[0];
  int clients = atoi(arg[1]), request = atoi(arg[2]);
  int answer = is_proxy ? request : atoi(arg[3]);
  arg += is_proxy ? 3 : 4;
  double seconds = atof(arg[0]);
  int core = atoi(arg[1]), cores[64], threads = cores_of(arg[2], cores), port, blocks;
  blocks = strcmp(how, "epoll") && strcmp(how, "espin");
  if (threads > clients) threads = clients;
  int listener = listen_on(&port), *fds = calloc((size_t)clients * 2, sizeof *fds);
  struct echo behind = {.count = clients, .core = cores[0]};
  int count = clients, waiting = threads;
  if (is_proxy) {
    behind.listener = listen_on(&behind.port);
    if (pthread_create(&behind.thread, NULL, echo, &behind)) fail("a thread", errno);
    waiting++;
  }
  struct askers askers[64];
  for (int i = 0; i < threads; i++) {
    askers[i] = (struct askers){.port = port,
                                .core = cores[i],
                                .request = request,
                                .answer = answer,
                                .count = clients / threads + (i < clients % threads)};
    if (pthread_create(&askers[i].thread, NULL, asker, &askers[i])) fail("a thread", errno);
  }
  for (int i = 0; i < clients; i++) {
    fds[i] = accept_one(listener, blocks);
    to[fds[i]] = fds[i];
  }
  for (int i = 0; is_proxy && i < clients; i++) {
    int fd = connect_to(behind.port);
    to[fds[i]] = fd;
    to[fd] = fds[i];
    fds[count++] = fd;
  }
  while (atomic_load(&ready) < waiting) usleep(1000);
  pin(core);
  atomic_store(&go, 1);
  struct work work = {.answer = is_proxy ? 0 : answer,
                      .core = core,
                      .warm = 500000000u,
                      .seconds = (uint64_t)(seconds * 1e9),
                      .spins = !strcmp(how, "spin") || !strcmp(how, "espin"),
                      .batch = !strcmp(how, "batch")};
  (blocks ? serve_uring : serve_epoll)(work, fds, count);
  fflush(stdout);
  _exit(0);
}

// ---------------------------------------------------------------- micro

static int micro(char **arg) {
  int core = atoi(arg[0]);
  enum { TIMES = 2000000 };
  pin(core);
  open_ring(8192);
  uint64_t start = now();
  for (int i = 0; i < TIMES; i++) syscall(SYS_getppid);
  uint64_t plain = now() - start;
  uint64_t entries[2];
  static const int batches[2] = {1, BATCH};
  for (int kind = 0; kind < 2; kind++) {
    int batch = batches[kind], times = kind ? TIMES : TIMES / 10;
    start = now();
    for (int done = 0; done < times; done += batch) {
      for (int i = 0; i < batch; i++) io_uring_prep_nop(io_uring_get_sqe(&ring));
      io_uring_submit_and_wait(&ring, (unsigned)batch);
      io_uring_cq_advance(&ring, (unsigned)batch);
    }
    entries[kind] = (now() - start) * 1000 / (uint64_t)times;
  }
  printf("micro getppid=%.1f nop_alone=%.1f nop_of_256=%.1f\n", (double)plain / TIMES,
         (double)entries[0] / 1000, (double)entries[1] / 1000);
  return 0;
}

// ---------------------------------------------------------------- idle

static long slab(void) {
  FILE *file = fopen("/proc/meminfo", "r");
  char line[128];
  long kilobytes = -1;
  if (!file) fail("/proc/meminfo", errno);
  while (fgets(line, sizeof line, file)) {
    if (sscanf(line, "Slab: %ld", &kilobytes) == 1) break;
  }
  fclose(file);
  return kilobytes;
}

// What the kernel keeps for a connection on which nothing happens: both ends, and then a
// receive that waits on one of them.
static int idle(char **arg) {
  int clients = atoi(arg[0]), port, listener = listen_on(&port);
  int *ours = calloc((size_t)clients, sizeof *ours);
  pin(atoi(arg[1]));
  long start = slab();
  for (int i = 0; i < clients; i++) {
    connect_to(port);
    ours[i] = accept_one(listener, 1);
  }
  sleep(2);
  long open = slab();
  open_ring(32768);
  open_buffers();
  long ring_too = slab();
  for (int i = 0; i < clients; i++) receive(ours[i]);
  io_uring_submit_and_get_events(&ring);
  sleep(1);
  long armed = slab();
  printf("idle clients=%d both_ends=%.0f bytes, a waiting receive=%.0f bytes\n", clients,
         (double)(open - start) * 1024 / clients, (double)(armed - ring_too) * 1024 / clients);
  return 0;
}

int main(int argc, char **argv) {
  memset(pattern, 'p', sizeof pattern);
  if (argc == 3 && !strcmp(argv[1], "micro")) return micro(argv + 2);
  if (argc == 4 && !strcmp(argv[1], "idle")) return idle(argv + 2);
  if (argc == 8 && !strcmp(argv[1], "fan")) return fan(argv + 2);
  if (argc == 9 && !strcmp(argv[1], "ask")) return serve(argv + 2, 0);
  if (argc == 8 && !strcmp(argv[1], "proxy")) return serve(argv + 2, 1);
  fprintf(stderr, "read the comment at the top of cost.c\n");
  return 2;
}
