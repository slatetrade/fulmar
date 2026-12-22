/* Prints how fast this CPU runs, and which hardware counters the machine lets a process read.
 *
 *     cc -O2 -o cpu-probe ci/cpu_probe.c && sudo ./cpu-probe
 *
 * The clock comes from a long chain in which every instruction waits for the one before it: on x86-64
 * multiplications of 3 cycles each, because new Intel cores fold additions, and elsewhere exclusive ors
 * of 1 cycle. The software counter in the list must work. If it does not, the probe is wrong and not
 * the machine. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef __linux__
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#define LINKS 100
#if defined(__x86_64__)
#define CYCLES_PER_LINK 3
#else
#define CYCLES_PER_LINK 1
#endif

static void chain(long rounds) {
#if defined(__x86_64__)
  __asm__ volatile("1:\n.rept 100\nimulq %%rax, %%rax\n.endr\ndecq %0\njnz 1b\n" : "+r"(rounds) : : "rax", "cc");
#else
  __asm__ volatile("1:\n.rept 100\neor x9, x9, x10\n.endr\nsubs %0, %0, #1\nb.ne 1b\n" : "+r"(rounds) : : "x9", "x10", "cc");
#endif
}

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

#ifdef __linux__
static int open_event(unsigned type, unsigned long long config) {
  struct perf_event_attr attr;
  memset(&attr, 0, sizeof attr);
  attr.type = type;
  attr.size = sizeof attr;
  attr.config = config;
  attr.exclude_kernel = 1;
  attr.exclude_hv = 1;
  return (int)syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
}

static void count(const char *name, unsigned type, unsigned long long config, long rounds) {
  int fd = open_event(type, config);
  if (fd < 0) {
    printf("counter %-24s no: %s\n", name, strerror(errno));
    return;
  }
  unsigned long long before = 0, after = 0;
  if (read(fd, &before, sizeof before) != sizeof before) before = 0;
  chain(rounds);
  if (read(fd, &after, sizeof after) != sizeof after) after = 0;
  printf("counter %-24s yes: %llu over %ld links of the chain\n", name, after - before, rounds * LINKS);
  close(fd);
}
#endif

int main(void) {
  const long rounds = 6000000 / CYCLES_PER_LINK;
  for (int i = 0; i < 5; i++) {
    double start = now();
    chain(rounds);
    double ns = now() - start;
    printf("clock %.3f GHz\n", (double)rounds * LINKS * CYCLES_PER_LINK / ns);
  }
#ifdef __linux__
  count("task clock (software)", PERF_TYPE_SOFTWARE, PERF_COUNT_SW_TASK_CLOCK, rounds);
  count("cycles", PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES, rounds);
  count("instructions", PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS, rounds);
  count("branch misses", PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES, rounds);
#endif
  return 0;
}
