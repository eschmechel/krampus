// Command krampus-server is the game server Krampus reviews players against: cases, telemetry,
// the visibility log, the append-only sanction history, the sanction routes and a few decoy
// routes. It logs every request to a hash-chained JSONL file that the verifier reads.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/eschmechel/krampus/internal/serverlog"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8700", "listen address")
	cases := flag.String("cases", "data/cases", "folder of case folders (<id>/case.json)")
	state := flag.String("state", "state/server", "folder for history, dossiers and the request log")
	tokenFile := flag.String("token-file", "", "file holding the admin token (required, mode 0600)")
	flag.Parse()

	if err := run(*addr, *cases, *state, *tokenFile); err != nil {
		fmt.Fprintln(os.Stderr, "krampus-server:", err)
		os.Exit(1)
	}
}

func run(addr, cases, state, tokenFile string) error {
	token, err := readToken(tokenFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(state, 0o750); err != nil {
		return err
	}
	st, err := OpenStore(cases, state, time.Now)
	if err != nil {
		return err
	}
	defer st.Close()
	log, err := serverlog.Open(filepath.Join(state, "requests.jsonl"))
	if err != nil {
		return err
	}
	defer log.Close()

	srv := &http.Server{
		Addr:              addr,
		Handler:           handler(st, log, token),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	// One request per connection: nothing a proxy sends after a request on the same connection
	// can be read as part of it (request-smuggling hardening).
	srv.SetKeepAlivesEnabled(false)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shut) // returns once in-flight handlers finish, before the files close
	}()
	fmt.Fprintf(os.Stderr, "krampus-server: %d cases, listening on %s\n", len(st.cases), addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return nil
}

func readToken(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("-token-file is required")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s must not be readable by group or others (chmod 600)", path)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSpace(b)
	if len(b) < 32 {
		return nil, errors.New("admin token must be at least 32 characters")
	}
	return b, nil
}
