// HTTP/1.1 real-client interoperability suite using Go's net/http.
// Usage: go run ci/h1_client_go.go <mode> <main-base-url> <idle-base-url> [ca-pem]
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func check(ok bool, format string, args ...any) {
	if !ok {
		fmt.Fprintf(os.Stderr, "go-net-http FAIL: "+format+"\n", args...)
		os.Exit(1)
	}
}

func patternBytes(n int) []byte {
	out := make([]byte, n)
	for i := range n {
		out[i] = byte(33 + (i % 93))
	}
	return out
}

func makeTransport(tlsCfg *tls.Config) *http.Transport {
	return &http.Transport{
		MaxIdleConns:          1,
		MaxIdleConnsPerHost:   1,
		MaxConnsPerHost:       1,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		TLSClientConfig:       tlsCfg,
	}
}

type countingReader struct {
	r     io.Reader
	reads atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.reads.Add(int64(n))
	return n, err
}

func main() {
	check(len(os.Args) >= 4, "usage: h1_client_go <mode> <main-url> <idle-url> [ca.pem]")
	mode := os.Args[1]
	mainBase := strings.TrimRight(os.Args[2], "/")
	idleBase := strings.TrimRight(os.Args[3], "/")

	var tlsCfg *tls.Config
	if len(os.Args) >= 5 && os.Args[4] != "" {
		pemBytes, err := os.ReadFile(os.Args[4])
		check(err == nil, "read CA: %v", err)
		pool := x509.NewCertPool()
		check(pool.AppendCertsFromPEM(pemBytes), "parse CA PEM")
		tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}

	fmt.Printf("go-net-http (%s): %s net/http\n", mode, runtime.Version())

	tr := makeTransport(tlsCfg)
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 30 * time.Second}

	// 1. GET fixed size
	{
		resp, err := client.Get(mainBase + "/fixed/4096")
		check(err == nil, "GET /fixed/4096: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 200 && resp.ProtoMajor == 1 && resp.ProtoMinor == 1, "GET /fixed/4096 status=%d proto=%s err=%v", resp.StatusCode, resp.Proto, err)
		check(bytes.Equal(body, patternBytes(4096)), "GET /fixed/4096 body mismatch len=%d", len(body))
	}

	// 2. GET stream without length (chunked)
	{
		resp, err := client.Get(mainBase + "/stream/65536")
		check(err == nil, "GET /stream/65536: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 200, "GET /stream/65536 status=%d err=%v", resp.StatusCode, err)
		check(resp.ContentLength == -1, "GET /stream/65536 expected chunked unknown length, got %d", resp.ContentLength)
		check(bytes.Equal(body, patternBytes(65536)), "GET /stream/65536 body mismatch len=%d", len(body))
	}

	// 3. HEAD
	{
		resp, err := client.Head(mainBase + "/head")
		check(err == nil, "HEAD /head: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 200 && len(body) == 0, "HEAD /head status=%d bodyLen=%d err=%v", resp.StatusCode, len(body), err)
		check(resp.Header.Get("Content-Length") == "13" && resp.Header.Get("X-Head-Check") == "yes", "HEAD headers cl=%q hc=%q", resp.Header.Get("Content-Length"), resp.Header.Get("X-Head-Check"))
	}

	// 4. 204 No Content
	{
		resp, err := client.Get(mainBase + "/204")
		check(err == nil, "GET /204: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 204 && len(body) == 0, "GET /204 status=%d bodyLen=%d err=%v", resp.StatusCode, len(body), err)
	}

	// 5. 304 Not Modified
	{
		resp, err := client.Get(mainBase + "/304")
		check(err == nil, "GET /304: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 304 && len(body) == 0 && resp.Header.Get("ETag") == `"v1"`, "GET /304 status=%d bodyLen=%d etag=%q err=%v", resp.StatusCode, len(body), resp.Header.Get("ETag"), err)
	}

	payload1M := patternBytes(1024 * 1024)
	payload64K := patternBytes(64 * 1024)

	// 6. POST 1 MiB with Content-Length
	{
		req, err := http.NewRequest("POST", mainBase+"/echo", bytes.NewReader(payload1M))
		check(err == nil, "new POST CL: %v", err)
		req.ContentLength = int64(len(payload1M))
		resp, err := client.Do(req)
		check(err == nil, "POST 1M CL: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 200 && bytes.Equal(body, payload1M), "POST 1M CL status=%d len=%d err=%v", resp.StatusCode, len(body), err)
	}

	// 7. POST 1 MiB chunked
	{
		req, err := http.NewRequest("POST", mainBase+"/echo", struct{ io.Reader }{bytes.NewReader(payload1M)})
		check(err == nil, "new POST chunked: %v", err)
		req.ContentLength = -1
		resp, err := client.Do(req)
		check(err == nil, "POST 1M chunked: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 200 && bytes.Equal(body, payload1M), "POST 1M chunked status=%d len=%d err=%v", resp.StatusCode, len(body), err)
	}

	// 8. Expect: 100-continue taken
	{
		req, err := http.NewRequest("POST", mainBase+"/echo", bytes.NewReader(payload64K))
		check(err == nil, "new expect-ok: %v", err)
		req.Header.Set("Expect", "100-continue")
		req.ContentLength = int64(len(payload64K))
		resp, err := client.Do(req)
		check(err == nil, "POST expect-ok: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 200 && resp.Header.Get("X-Saw-Expect") == "1" && bytes.Equal(body, payload64K),
			"expect-ok status=%d saw=%q len=%d err=%v", resp.StatusCode, resp.Header.Get("X-Saw-Expect"), len(body), err)
	}

	// 9. Expect: 100-continue refused
	{
		cr := &countingReader{r: bytes.NewReader(payload64K)}
		req, err := http.NewRequest("POST", mainBase+"/expect-refuse", cr)
		check(err == nil, "new expect-refuse: %v", err)
		req.Header.Set("Expect", "100-continue")
		req.ContentLength = int64(len(payload64K))
		resp, err := client.Do(req)
		check(err == nil, "POST expect-refuse: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 417 && string(body) == "expect refused\n",
			"expect-refuse status=%d body=%q err=%v", resp.StatusCode, string(body), err)
		check(cr.reads.Load() == 0, "expect-refuse should not have sent body, sent=%d", cr.reads.Load())
	}

	// 10. 100 requests on one connection, counted by the server
	{
		tag := "go-" + mode
		resp, err := client.Post(mainBase+"/reset/"+tag, "text/plain", nil)
		check(err == nil && resp.StatusCode == 200, "reset %s: %v", tag, err)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		tr100 := makeTransport(tlsCfg)
		defer tr100.CloseIdleConnections()
		c100 := &http.Client{Transport: tr100, Timeout: 30 * time.Second}
		for i := 1; i <= 100; i++ {
			r, err := c100.Get(fmt.Sprintf("%s/count/%s?i=%d", mainBase, tag, i))
			check(err == nil, "100-req #%d: %v", i, err)
			b, err := io.ReadAll(r.Body)
			r.Body.Close()
			check(err == nil && r.StatusCode == 200 && strings.TrimSpace(string(b)) == strconv.Itoa(i),
				"100-req #%d status=%d body=%q err=%v", i, r.StatusCode, string(b), err)
		}
		sr, err := client.Get(mainBase + "/stats/" + tag)
		check(err == nil, "stats %s: %v", tag, err)
		sb, err := io.ReadAll(sr.Body)
		sr.Body.Close()
		check(err == nil && strings.TrimSpace(string(sb)) == "1 100", "stats %s want '1 100', got %q", tag, strings.TrimSpace(string(sb)))
	}

	// 11. 60 header lines (accepted) and 70 header lines (refused 431)
	{
		r0, err := client.Get(mainBase + "/headers")
		check(err == nil && r0.StatusCode == 200, "probe /headers: %v", err)
		b0, err := io.ReadAll(r0.Body)
		r0.Body.Close()
		check(err == nil, "read probe /headers: %v", err)
		baseCount, err := strconv.Atoi(strings.TrimSpace(string(b0)))
		check(err == nil && baseCount > 0 && baseCount < 60, "base header count=%q", string(b0))

		req60, err := http.NewRequest("GET", mainBase+"/headers", nil)
		check(err == nil, "new req60: %v", err)
		for i := 0; i < 60-baseCount; i++ {
			req60.Header.Set(fmt.Sprintf("X-Hdr-%03d", i), "v")
		}
		r60, err := client.Do(req60)
		check(err == nil, "GET 60 headers: %v", err)
		b60, err := io.ReadAll(r60.Body)
		r60.Body.Close()
		check(err == nil && r60.StatusCode == 200 && strings.TrimSpace(string(b60)) == "60",
			"60 headers status=%d body=%q err=%v", r60.StatusCode, string(b60), err)

		tr70 := makeTransport(tlsCfg)
		defer tr70.CloseIdleConnections()
		c70 := &http.Client{Transport: tr70, Timeout: 30 * time.Second}
		req70, err := http.NewRequest("GET", mainBase+"/headers", nil)
		check(err == nil, "new req70: %v", err)
		for i := 0; i < 70-baseCount; i++ {
			req70.Header.Set(fmt.Sprintf("X-Hdr-%03d", i), "v")
		}
		r70, err := c70.Do(req70)
		check(err == nil, "GET 70 headers: %v", err)
		io.Copy(io.Discard, r70.Body)
		r70.Body.Close()
		check(r70.StatusCode == 431, "70 headers expected 431, got %d", r70.StatusCode)
	}

	// 12. Upload refused in its middle
	{
		pr, pw := io.Pipe()
		go func() {
			chunk := patternBytes(16 * 1024)
			for i := 0; i < 32; i++ {
				if _, err := pw.Write(chunk); err != nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			pw.Close()
		}()
		req, err := http.NewRequest("POST", mainBase+"/refuse-mid", pr)
		check(err == nil, "new refuse-mid: %v", err)
		req.ContentLength = -1
		resp, err := client.Do(req)
		pw.CloseWithError(errors.New("done"))
		check(err == nil, "POST /refuse-mid: %v", err)
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(err == nil && resp.StatusCode == 413 && string(body) == "refused mid-upload\n",
			"refuse-mid status=%d body=%q err=%v", resp.StatusCode, string(body), err)
	}

	// 13. Client leaves in the middle of a download
	{
		trAbort := makeTransport(tlsCfg)
		defer trAbort.CloseIdleConnections()
		cAbort := &http.Client{Transport: trAbort, Timeout: 30 * time.Second}
		resp, err := cAbort.Get(mainBase + "/slow-download")
		check(err == nil && resp.StatusCode == 200, "GET /slow-download: %v", err)
		buf := make([]byte, 16*1024)
		_, err = io.ReadFull(resp.Body, buf)
		check(err == nil && bytes.Equal(buf, patternBytes(16*1024)), "slow-download prefix err=%v", err)
		resp.Body.Close()
		trAbort.CloseIdleConnections()

		// Server stays healthy for subsequent requests.
		rOk, err := client.Get(mainBase + "/fixed/16")
		check(err == nil, "GET /fixed/16 after abort: %v", err)
		bOk, err := io.ReadAll(rOk.Body)
		rOk.Body.Close()
		check(err == nil && rOk.StatusCode == 200 && bytes.Equal(bOk, patternBytes(16)),
			"after abort status=%d err=%v", rOk.StatusCode, err)
	}

	// 14. Idle connection closed by server, then next request succeeds
	{
		tag := "go-idle-" + mode
		trReset := makeTransport(tlsCfg)
		defer trReset.CloseIdleConnections()
		cReset := &http.Client{Transport: trReset, Timeout: 30 * time.Second}
		rr, err := cReset.Post(idleBase+"/reset/"+tag, "text/plain", nil)
		check(err == nil && rr.StatusCode == 200, "idle reset: %v", err)
		io.Copy(io.Discard, rr.Body)
		rr.Body.Close()

		trIdle := makeTransport(tlsCfg)
		defer trIdle.CloseIdleConnections()
		cIdle := &http.Client{Transport: trIdle, Timeout: 30 * time.Second}

		r1, err := cIdle.Get(idleBase + "/count/" + tag + "?i=1")
		check(err == nil, "idle req 1: %v", err)
		b1, err := io.ReadAll(r1.Body)
		r1.Body.Close()
		check(err == nil && r1.StatusCode == 200 && strings.TrimSpace(string(b1)) == "1", "idle req 1 status=%d body=%q", r1.StatusCode, string(b1))

		time.Sleep(900 * time.Millisecond)

		r2, err := cIdle.Get(idleBase + "/count/" + tag + "?i=2")
		check(err == nil, "idle req 2: %v", err)
		b2, err := io.ReadAll(r2.Body)
		r2.Body.Close()
		check(err == nil && r2.StatusCode == 200 && strings.TrimSpace(string(b2)) == "2", "idle req 2 status=%d body=%q", r2.StatusCode, string(b2))

		sr, err := cReset.Get(idleBase + "/stats/" + tag)
		check(err == nil, "idle stats: %v", err)
		sb, err := io.ReadAll(sr.Body)
		sr.Body.Close()
		check(err == nil && strings.TrimSpace(string(sb)) == "2 2", "idle stats want '2 2', got %q", strings.TrimSpace(string(sb)))
	}

	fmt.Printf("go-net-http (%s): PASS\n", mode)
}
