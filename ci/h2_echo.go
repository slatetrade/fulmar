// An HTTP/2 server without TLS, for the interoperability job.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/small", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "x-count")
		n, _ := io.Copy(w, r.Body)
		w.Header().Set("x-count", fmt.Sprint(n))
	})
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	server := &http.Server{Addr: os.Args[1], Handler: mux, Protocols: &p}
	panic(server.ListenAndServe())
}
