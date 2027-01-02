// WebSocket interoperability client using github.com/coder/websocket.
// Usage: go run ./cmd/client <ws-base-url> <http-base-url>
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/coder/websocket"
)

func check(ok bool, format string, args ...any) {
	if !ok {
		fmt.Fprintf(os.Stderr, "go-coder-websocket client FAIL: "+format+"\n", args...)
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

func moduleVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range bi.Deps {
			if dep.Path == "github.com/coder/websocket" {
				return dep.Version
			}
		}
	}
	return "unknown"
}

func httpGetText(url string) string {
	resp, err := http.Get(url)
	check(err == nil, "GET %s: %v", url, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	check(err == nil && resp.StatusCode == 200, "GET %s status=%d err=%v", url, resp.StatusCode, err)
	return strings.TrimSpace(string(b))
}

func writeFragmented(ctx context.Context, c *websocket.Conn, typ websocket.MessageType, data []byte) {
	w, err := c.Writer(ctx, typ)
	check(err == nil, "open Writer: %v", err)
	const step = 16 * 1024
	for off := 0; off < len(data); off += step {
		end := min(off+step, len(data))
		_, err = w.Write(data[off:end])
		check(err == nil, "write fragment off=%d: %v", off, err)
	}
	check(w.Close() == nil, "close Writer")
}

func main() {
	check(len(os.Args) >= 3, "usage: client <ws-base-url> <http-base-url>")
	wsBase := strings.TrimRight(os.Args[1], "/")
	httpBase := strings.TrimRight(os.Args[2], "/")

	fmt.Printf("go-coder-websocket client: %s github.com/coder/websocket %s\n", runtime.Version(), moduleVersion())

	bin4k := patternBytes(4096)
	bin1m := patternBytes(1024 * 1024)

	// 1. Compression ON: text, binary, 1 MiB fragmented binary & text, client & server ping/pong, client close 4000
	{
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		tag := "go-ws-deflate"
		c, resp, err := websocket.Dial(ctx, wsBase+"/echo/"+tag, &websocket.DialOptions{
			CompressionMode:      websocket.CompressionContextTakeover,
			CompressionThreshold: 1,
		})
		check(err == nil, "dial deflate: %v", err)
		defer c.CloseNow()
		c.SetReadLimit(4 * 1024 * 1024)
		ext := resp.Header.Get("Sec-WebSocket-Extensions")
		check(strings.Contains(ext, "permessage-deflate"), "expected deflate extension, got %q", ext)

		// Text
		sampleText := "hello coder websocket — π ✓"
		check(c.Write(ctx, websocket.MessageText, []byte(sampleText)) == nil, "write text")
		typ, got, err := c.Read(ctx)
		check(err == nil && typ == websocket.MessageText && string(got) == sampleText, "read text: err=%v", err)

		// Binary
		check(c.Write(ctx, websocket.MessageBinary, bin4k) == nil, "write bin4k")
		typ, got, err = c.Read(ctx)
		check(err == nil && typ == websocket.MessageBinary && bytes.Equal(got, bin4k), "read bin4k: err=%v len=%d", err, len(got))

		// 1 MiB in fragments (binary)
		writeFragmented(ctx, c, websocket.MessageBinary, bin1m)
		typ, got, err = c.Read(ctx)
		check(err == nil && typ == websocket.MessageBinary && bytes.Equal(got, bin1m), "read 1m frag bin: err=%v len=%d", err, len(got))

		// 1 MiB in fragments (text)
		writeFragmented(ctx, c, websocket.MessageText, bin1m)
		typ, got, err = c.Read(ctx)
		check(err == nil && typ == websocket.MessageText && bytes.Equal(got, bin1m), "read 1m frag text: err=%v len=%d", err, len(got))

		// Client-initiated Ping -> Pong (coder/websocket requires a concurrent Read while Ping waits)
		readDone := make(chan error, 1)
		go func() {
			typ, got, err := c.Read(ctx)
			if err != nil {
				readDone <- err
				return
			}
			if typ != websocket.MessageText || string(got) != "ping-sync" {
				readDone <- fmt.Errorf("unexpected %v %q", typ, string(got))
				return
			}
			readDone <- nil
		}()
		check(c.Ping(ctx) == nil, "client Ping failed")
		check(c.Write(ctx, websocket.MessageText, []byte("ping-sync")) == nil, "write ping-sync")
		check(<-readDone == nil, "read ping-sync failed")

		// Server-initiated Ping -> automatic Pong -> check-pong
		check(c.Write(ctx, websocket.MessageText, []byte("cmd:server-ping")) == nil, "write server-ping")
		time.Sleep(100 * time.Millisecond)
		check(c.Write(ctx, websocket.MessageText, []byte("cmd:check-pong")) == nil, "write check-pong")
		typ, got, err = c.Read(ctx)
		check(err == nil && typ == websocket.MessageText && string(got) == "pong-ok", "server-ping got %q err=%v", string(got), err)

		// Client-initiated close with code 4000
		check(c.Close(websocket.StatusCode(4000), "client-bye") == nil, "client close 4000")
		srvClose := httpGetText(httpBase + "/last-close/" + tag)
		check(srvClose == "4000 clean", "server close want '4000 clean', got %q", srvClose)
	}

	// 2. Compression OFF
	{
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		tag := "go-ws-nodeflate"
		c, resp, err := websocket.Dial(ctx, wsBase+"/no-deflate/"+tag, &websocket.DialOptions{
			CompressionMode: websocket.CompressionDisabled,
		})
		check(err == nil, "dial no-deflate: %v", err)
		defer c.CloseNow()
		c.SetReadLimit(4 * 1024 * 1024)
		check(resp.Header.Get("Sec-WebSocket-Extensions") == "", "unexpected extension %q", resp.Header.Get("Sec-WebSocket-Extensions"))

		check(c.Write(ctx, websocket.MessageText, []byte("plain-go")) == nil, "write plain")
		typ, got, err := c.Read(ctx)
		check(err == nil && typ == websocket.MessageText && string(got) == "plain-go", "read plain: %v", err)

		writeFragmented(ctx, c, websocket.MessageBinary, bin1m)
		typ, got, err = c.Read(ctx)
		check(err == nil && typ == websocket.MessageBinary && bytes.Equal(got, bin1m), "read plain 1m: err=%v len=%d", err, len(got))

		check(c.Close(websocket.StatusNormalClosure, "done") == nil, "close 1000")
		srvClose := httpGetText(httpBase + "/last-close/" + tag)
		check(srvClose == "1000 clean", "server close want '1000 clean', got %q", srvClose)
	}

	// 3. Server-initiated close with code 4001
	{
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, _, err := websocket.Dial(ctx, wsBase+"/echo", &websocket.DialOptions{
			CompressionMode: websocket.CompressionDisabled,
		})
		check(err == nil, "dial server-close: %v", err)
		defer c.CloseNow()
		check(c.Write(ctx, websocket.MessageText, []byte("cmd:close:4001:server-bye")) == nil, "write close cmd")
		_, _, err = c.Read(ctx)
		check(err != nil, "expected close error")
		check(websocket.CloseStatus(err) == websocket.StatusCode(4001), "expected close 4001, got %v (err=%v)", websocket.CloseStatus(err), err)
	}

	// 4. Message above server's 64 KiB limit
	{
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		tag := "go-ws-limit"
		c, _, err := websocket.Dial(ctx, wsBase+"/limit/"+tag, &websocket.DialOptions{
			CompressionMode: websocket.CompressionDisabled,
		})
		check(err == nil, "dial limit: %v", err)
		defer c.CloseNow()
		_ = c.Write(ctx, websocket.MessageBinary, patternBytes(96*1024))
		_, _, err = c.Read(ctx)
		check(err != nil, "expected error after oversize message")
		srvLimit := httpGetText(httpBase + "/last-limit/" + tag)
		check(srvLimit == "protocol:1009" || srvLimit == "assemble", "unexpected server limit outcome: %q", srvLimit)
	}

	fmt.Println("go-coder-websocket client: PASS")
}
