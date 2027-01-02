// WebSocket interoperability server using github.com/coder/websocket for testing `fulmar-reactor`'s client.
// Usage: go run ./cmd/server <port>
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
)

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

var (
	bin1m    = patternBytes(1024 * 1024)
	oversize = patternBytes(96 * 1024)
)

func writeFragmented(ctx context.Context, c *websocket.Conn, typ websocket.MessageType, data []byte) error {
	w, err := c.Writer(ctx, typ)
	if err != nil {
		return err
	}
	const step = 16 * 1024
	for off := 0; off < len(data); off += step {
		end := min(off+step, len(data))
		if _, err := w.Write(data[off:end]); err != nil {
			_ = w.Close()
			return err
		}
	}
	return w.Close()
}

func serveConn(w http.ResponseWriter, r *http.Request, opts *websocket.AcceptOptions, readLimit int64) {
	c, err := websocket.Accept(w, r, opts)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(readLimit)
	ctx := r.Context()

	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		if typ == websocket.MessageText {
			text := string(data)
			if text == "cmd:send-frag-1m-bin" {
				if err := writeFragmented(ctx, c, websocket.MessageBinary, bin1m); err != nil {
					return
				}
				continue
			}
			if text == "cmd:send-frag-1m-text" {
				if err := writeFragmented(ctx, c, websocket.MessageText, bin1m); err != nil {
					return
				}
				continue
			}
			if text == "cmd:server-ping" {
				// coder/websocket requires concurrent Read while Ping waits for Pong.
				go func() {
					pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					if err := c.Ping(pctx); err == nil {
						_ = c.Write(pctx, websocket.MessageText, []byte("pong-ok"))
					} else {
						_ = c.Write(pctx, websocket.MessageText, []byte("pong-err:"+err.Error()))
					}
				}()
				continue
			}
			if text == "cmd:send-oversize" {
				_ = c.Write(ctx, websocket.MessageBinary, oversize)
				continue
			}
			if strings.HasPrefix(text, "cmd:close:") {
				rest := strings.TrimPrefix(text, "cmd:close:")
				parts := strings.SplitN(rest, ":", 2)
				code, _ := strconv.Atoi(parts[0])
				reason := ""
				if len(parts) == 2 {
					reason = parts[1]
				}
				_ = c.Close(websocket.StatusCode(code), reason)
				return
			}
		}
		if typ == websocket.MessageText && len(data) > 1 {
			data = data[1:]
		}
		if err := c.Write(ctx, typ, data); err != nil {
			return
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: server <port>")
		os.Exit(2)
	}
	addr := "127.0.0.1:" + os.Args[1]
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		serveConn(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify:   true,
			CompressionMode:      websocket.CompressionContextTakeover,
			CompressionThreshold: 1,
		}, 4*1024*1024)
	})
	mux.HandleFunc("/no-deflate", func(w http.ResponseWriter, r *http.Request) {
		serveConn(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
			CompressionMode:    websocket.CompressionDisabled,
		}, 4*1024*1024)
	})
	mux.HandleFunc("/limit", func(w http.ResponseWriter, r *http.Request) {
		serveConn(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
			CompressionMode:    websocket.CompressionDisabled,
		}, 64*1024)
	})
	mux.HandleFunc("/limit-small", func(w http.ResponseWriter, r *http.Request) {
		serveConn(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true,
			CompressionMode:    websocket.CompressionDisabled,
		}, 2048)
	})
	fmt.Fprintf(os.Stderr, "go-coder-websocket server (%s github.com/coder/websocket %s) listening on %s\n",
		runtime.Version(), moduleVersion(), addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
