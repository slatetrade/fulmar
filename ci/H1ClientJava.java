// HTTP/1.1 real-client interoperability suite using Java's java.net.http.HttpClient.
// Usage: java H1ClientJava <plain|tls> <main-url> <idle-url> [ca.pem]

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

public final class H1ClientJava {
  private static void check(boolean ok, String msg) {
    if (!ok) {
      System.err.println("java-httpclient FAIL: " + msg);
      System.exit(1);
    }
  }

  private static byte[] patternBytes(int n) {
    byte[] out = new byte[n];
    for (int i = 0; i < n; i++) {
      out[i] = (byte) (33 + (i % 93));
    }
    return out;
  }

  private static SSLContext buildSslContext(String caPath) throws Exception {
    if (caPath == null || caPath.isEmpty()) {
      return null;
    }
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    Certificate cert;
    try (FileInputStream fis = new FileInputStream(caPath)) {
      cert = cf.generateCertificate(fis);
    }
    KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
    ks.load(null, null);
    ks.setCertificateEntry("interop-ca", cert);
    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(ks);
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(null, tmf.getTrustManagers(), null);
    return ctx;
  }

  private static HttpClient makeClient(SSLContext sslCtx) {
    HttpClient.Builder b = HttpClient.newBuilder()
        .version(HttpClient.Version.HTTP_1_1)
        .connectTimeout(Duration.ofSeconds(10));
    if (sslCtx != null) {
      b.sslContext(sslCtx);
    }
    return b.build();
  }

  private static final class SlowChunkStream extends InputStream {
    private final byte[] chunk = patternBytes(16 * 1024);
    private int chunksLeft = 32;
    private int pos = chunk.length;

    @Override
    public int read() throws IOException {
      byte[] b = new byte[1];
      int n = read(b, 0, 1);
      return n == -1 ? -1 : (b[0] & 0xff);
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
      if (pos >= chunk.length) {
        if (chunksLeft <= 0) {
          return -1;
        }
        if (chunksLeft < 32) {
          try {
            Thread.sleep(10);
          } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return -1;
          }
        }
        chunksLeft--;
        pos = 0;
      }
      int take = Math.min(len, chunk.length - pos);
      System.arraycopy(chunk, pos, b, off, take);
      pos += take;
      return take;
    }
  }

  public static void main(String[] args) throws Exception {
    check(args.length >= 3, "usage: H1ClientJava <plain|tls> <main-url> <idle-url> [ca.pem]");
    String mode = args[0];
    String mainBase = args[1].replaceAll("/+$", "");
    String idleBase = args[2].replaceAll("/+$", "");
    String caPath = args.length >= 4 ? args[3] : null;

    System.out.printf("java-httpclient (%s): Java %s (%s)%n",
        mode, System.getProperty("java.version"), System.getProperty("java.vendor"));

    SSLContext sslCtx = buildSslContext(caPath);
    HttpClient client = makeClient(sslCtx);

    byte[] payload1M = patternBytes(1024 * 1024);
    byte[] payload64K = patternBytes(64 * 1024);

    // 1. GET fixed
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/fixed/4096")).GET().build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 200 && Arrays.equals(resp.body(), patternBytes(4096)),
          "GET /fixed/4096 status=" + resp.statusCode() + " len=" + resp.body().length);
    }

    // 2. GET stream (chunked)
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/stream/65536")).GET().build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 200 && Arrays.equals(resp.body(), patternBytes(65536)),
          "GET /stream/65536 status=" + resp.statusCode() + " len=" + resp.body().length);
      check("chunked".equalsIgnoreCase(resp.headers().firstValue("transfer-encoding").orElse("")),
          "GET /stream/65536 expected transfer-encoding: chunked");
    }

    // 3. HEAD
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/head"))
          .method("HEAD", HttpRequest.BodyPublishers.noBody()).build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 200 && resp.body().length == 0
          && "13".equals(resp.headers().firstValue("content-length").orElse(""))
          && "yes".equals(resp.headers().firstValue("x-head-check").orElse("")),
          "HEAD /head status=" + resp.statusCode() + " len=" + resp.body().length);
    }

    // 4. 204
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/204")).GET().build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 204 && resp.body().length == 0,
          "GET /204 status=" + resp.statusCode() + " len=" + resp.body().length);
    }

    // 5. 304
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/304")).GET().build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 304 && resp.body().length == 0
          && "\"v1\"".equals(resp.headers().firstValue("etag").orElse("")),
          "GET /304 status=" + resp.statusCode() + " etag=" + resp.headers().firstValue("etag"));
    }

    // 6. POST 1 MiB Content-Length
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/echo"))
          .POST(HttpRequest.BodyPublishers.ofByteArray(payload1M)).build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 200 && Arrays.equals(resp.body(), payload1M),
          "POST 1M CL status=" + resp.statusCode() + " len=" + resp.body().length);
    }

    // 7. POST 1 MiB chunked (unknown-length InputStream publisher)
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/echo"))
          .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(payload1M))).build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 200 && Arrays.equals(resp.body(), payload1M),
          "POST 1M chunked status=" + resp.statusCode() + " len=" + resp.body().length);
    }

    // 8. Expect: 100-continue taken
    {
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/echo"))
          .expectContinue(true)
          .POST(HttpRequest.BodyPublishers.ofByteArray(payload64K)).build();
      HttpResponse<byte[]> resp = client.send(req, HttpResponse.BodyHandlers.ofByteArray());
      check(resp.statusCode() == 200
          && "1".equals(resp.headers().firstValue("x-saw-expect").orElse(""))
          && Arrays.equals(resp.body(), payload64K),
          "expect-ok status=" + resp.statusCode() + " saw=" + resp.headers().firstValue("x-saw-expect"));
    }

    // 9. Expect: 100-continue refused
    {
      HttpClient cExp = makeClient(sslCtx);
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/expect-refuse"))
          .expectContinue(true)
          .POST(HttpRequest.BodyPublishers.ofByteArray(payload64K)).build();
      HttpResponse<String> resp = cExp.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
      check(resp.statusCode() == 417 && "expect refused\n".equals(resp.body()),
          "expect-refuse status=" + resp.statusCode() + " body=" + resp.body());
    }

    // 10. 100 requests on one connection, counted by server
    {
      String tag = "java-" + mode;
      HttpResponse<String> rr = client.send(
          HttpRequest.newBuilder(URI.create(mainBase + "/reset/" + tag))
              .POST(HttpRequest.BodyPublishers.noBody()).build(),
          HttpResponse.BodyHandlers.ofString());
      check(rr.statusCode() == 200, "reset status=" + rr.statusCode());

      HttpClient c100 = makeClient(sslCtx);
      for (int i = 1; i <= 100; i++) {
        HttpResponse<String> r = c100.send(
            HttpRequest.newBuilder(URI.create(mainBase + "/count/" + tag + "?i=" + i)).GET().build(),
            HttpResponse.BodyHandlers.ofString());
        check(r.statusCode() == 200 && String.valueOf(i).equals(r.body().trim()),
            "100-req #" + i + " status=" + r.statusCode() + " body=" + r.body());
      }
      HttpResponse<String> rs = client.send(
          HttpRequest.newBuilder(URI.create(mainBase + "/stats/" + tag)).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      check("1 100".equals(rs.body().trim()), "stats " + tag + " want '1 100', got " + rs.body().trim());
    }

    // 11. 60 and 70 header lines
    {
      HttpResponse<String> r0 = client.send(
          HttpRequest.newBuilder(URI.create(mainBase + "/headers")).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      check(r0.statusCode() == 200, "probe /headers status=" + r0.statusCode());
      int baseCount = Integer.parseInt(r0.body().trim());
      check(baseCount > 0 && baseCount < 60, "unexpected base header count " + baseCount);

      HttpRequest.Builder b60 = HttpRequest.newBuilder(URI.create(mainBase + "/headers")).GET();
      for (int i = 0; i < 60 - baseCount; i++) {
        b60.header(String.format("X-Hdr-%03d", i), "v");
      }
      HttpResponse<String> r60 = client.send(b60.build(), HttpResponse.BodyHandlers.ofString());
      check(r60.statusCode() == 200 && "60".equals(r60.body().trim()),
          "60 headers status=" + r60.statusCode() + " body=" + r60.body());

      HttpClient c70 = makeClient(sslCtx);
      HttpRequest.Builder b70 = HttpRequest.newBuilder(URI.create(mainBase + "/headers")).GET();
      for (int i = 0; i < 70 - baseCount; i++) {
        b70.header(String.format("X-Hdr-%03d", i), "v");
      }
      HttpResponse<String> r70 = c70.send(b70.build(), HttpResponse.BodyHandlers.ofString());
      check(r70.statusCode() == 431, "70 headers expected 431, got " + r70.statusCode());
    }

    // 12. Mid-upload refusal
    {
      HttpClient cMid = makeClient(sslCtx);
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/refuse-mid"))
          .POST(HttpRequest.BodyPublishers.ofInputStream(SlowChunkStream::new)).build();
      HttpResponse<String> resp = cMid.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
      check(resp.statusCode() == 413 && "refused mid-upload\n".equals(resp.body()),
          "refuse-mid status=" + resp.statusCode() + " body=" + resp.body());
    }

    // 13. Mid-download client abort
    {
      HttpClient cAbort = makeClient(sslCtx);
      HttpRequest req = HttpRequest.newBuilder(URI.create(mainBase + "/slow-download")).GET().build();
      HttpResponse<InputStream> resp = cAbort.send(req, HttpResponse.BodyHandlers.ofInputStream());
      check(resp.statusCode() == 200, "slow-download status=" + resp.statusCode());
      byte[] prefix = new byte[16 * 1024];
      try (InputStream is = resp.body()) {
        int off = 0;
        while (off < prefix.length) {
          int n = is.read(prefix, off, prefix.length - off);
          check(n > 0, "unexpected EOF on slow-download");
          off += n;
        }
      }
      check(Arrays.equals(prefix, patternBytes(16 * 1024)), "slow-download prefix mismatch");

      HttpResponse<byte[]> rOk = client.send(
          HttpRequest.newBuilder(URI.create(mainBase + "/fixed/16")).GET().build(),
          HttpResponse.BodyHandlers.ofByteArray());
      check(rOk.statusCode() == 200 && Arrays.equals(rOk.body(), patternBytes(16)),
          "after abort status=" + rOk.statusCode());
    }

    // 14. Idle connection closed by server, then next request succeeds
    {
      String idleTag = "java-idle-" + mode;
      HttpResponse<String> rr = client.send(
          HttpRequest.newBuilder(URI.create(idleBase + "/reset/" + idleTag))
              .POST(HttpRequest.BodyPublishers.noBody()).build(),
          HttpResponse.BodyHandlers.ofString());
      check(rr.statusCode() == 200, "idle reset status=" + rr.statusCode());

      HttpClient cIdle = makeClient(sslCtx);
      HttpResponse<String> r1 = cIdle.send(
          HttpRequest.newBuilder(URI.create(idleBase + "/count/" + idleTag + "?i=1")).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      check(r1.statusCode() == 200 && "1".equals(r1.body().trim()), "idle req 1: " + r1.statusCode());

      Thread.sleep(900);

      HttpResponse<String> r2 = cIdle.send(
          HttpRequest.newBuilder(URI.create(idleBase + "/count/" + idleTag + "?i=2")).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      check(r2.statusCode() == 200 && "2".equals(r2.body().trim()), "idle req 2: " + r2.statusCode());

      HttpResponse<String> rs = client.send(
          HttpRequest.newBuilder(URI.create(idleBase + "/stats/" + idleTag)).GET().build(),
          HttpResponse.BodyHandlers.ofString());
      check("2 2".equals(rs.body().trim()), "idle stats want '2 2', got " + rs.body().trim());
    }

    System.out.printf("java-httpclient (%s): PASS%n", mode);
  }
}
