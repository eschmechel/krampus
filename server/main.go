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
	operatorFile := flag.String("operator-token-file", "", "file holding the operator token, the only one /api/admin/ takes (mode 0600; optional)")
	relatedAddr := flag.String("related-addr", "", "listen address of the related-accounts lookup, e.g. 127.0.0.1:8702 (empty: off)")
	relatedFile := flag.String("related-file", "", "synthetic related accounts per case (JSON), for -related-addr")
	flag.Parse()

	if (*relatedAddr == "") != (*relatedFile == "") {
		fmt.Fprintln(os.Stderr, "krampus-server: -related-addr and -related-file go together")
		os.Exit(2)
	}
	if err := run(*addr, *cases, *state, *tokenFile, *operatorFile, *relatedAddr, *relatedFile); err != nil {
		fmt.Fprintln(os.Stderr, "krampus-server:", err)
		os.Exit(1)
	}
}

func run(addr, cases, state, tokenFile, operatorFile, relatedAddr, relatedFile string) error {
	token, err := readToken(tokenFile)
	if err != nil {
		return err
	}
	var operatorToken []byte
	if operatorFile != "" {
		if operatorToken, err = readToken(operatorFile); err != nil {
			return err
		}
		if bytes.Equal(operatorToken, token) {
			return errors.New("the operator token must differ from the admin token")
		}
	}
	if err := os.MkdirAll(state, 0o750); err != nil {
		return err
	}
	st, err := OpenStore(cases, state, time.Now)
	if err != nil {
		return err
	}
	defer st.Close()
	logPath := filepath.Join(state, "requests.jsonl")
	log, err := serverlog.Open(logPath)
	if err != nil {
		return err
	}
	defer log.Close()
	if err := syncDir(state); err != nil {
		return err
	}
	if n, err := recoverFromLog(st, logPath); err != nil {
		return fmt.Errorf("recovering from the request log: %w", err)
	} else if n > 0 {
		fmt.Fprintf(os.Stderr, "krampus-server: rolled %d entries forward from the request log\n", n)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           handler(st, log, token, operatorToken),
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
	relatedErr := make(chan error, 1)
	if relatedAddr != "" {
		answers, err := relatedAnswers(relatedFile, st)
		if err != nil {
			return err
		}
		go func() {
			err := serveRelated(relatedAddr, answers, ctx.Done())
			if err != nil {
				stop() // the lookup failed to start or died: take the server down with it
			}
			relatedErr <- err
		}()
		fmt.Fprintf(os.Stderr, "krampus-server: related-accounts lookup on %s\n", relatedAddr)
	} else {
		relatedErr <- nil
	}
	fmt.Fprintf(os.Stderr, "krampus-server: %d cases, listening on %s\n", len(st.cases), addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-done
	return <-relatedErr
}

func recoverFromLog(st *Store, path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	entries, err := serverlog.ReadAll(f)
	if err != nil {
		return 0, err
	}
	return st.Recover(entries)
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
