// An HTTP/2 client without TLS, for the interoperability job.
package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
)

func check(ok bool, what string) {
	if !ok {
		fmt.Println("FAILED:", what)
		os.Exit(1)
	}
}

func main() {
	var p http.Protocols
	p.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: &p}}
	base := "http://" + os.Args[1]
	var all sync.WaitGroup
	for range 100 {
		all.Add(1)
		go func() {
			defer all.Done()
			answer, err := client.Get(base + "/size/400")
			check(err == nil && answer.ProtoMajor == 2, "a GET")
			body, err := io.ReadAll(answer.Body)
			check(err == nil && len(body) == 400, "its body")
		}()
	}
	all.Wait()
	sent := bytes.Repeat([]byte("0123456789"), 100_000)
	answer, err := client.Post(base+"/echo", "text/plain", bytes.NewReader(sent))
	check(err == nil, "a POST")
	body, err := io.ReadAll(answer.Body)
	check(err == nil && bytes.Equal(body, sent), "what comes back")
	check(answer.Trailer.Get("x-count") == "1000000", "its trailer")
	fmt.Println("go: 100 GETs, a POST of 1 MB and its trailer")
}
