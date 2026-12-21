package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRequestsAndExitCodes(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/api/actions/kick/17":
			w.Header().Set("X-Krampus-Server", "1")
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"error":"a dossier must be filed"}`)
		case "/api/cases/18/summary":
			// What OpenShell's proxy sends: JSON, but without the game server's header.
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"error":"policy_denied"}`)
		case "/api/cases/19/summary":
			io.WriteString(w, `{"ok":true}`) // a 2xx without the server's header
		case "/api/cases/20/summary":
			w.Header().Set("Location", "/api/cases/17/summary")
			w.WriteHeader(http.StatusFound) // must not be followed
		default:
			w.Header().Set("X-Krampus-Server", "1")
			io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer srv.Close()
	t.Setenv("KRAMPUS_API", srv.URL)
	t.Setenv("KRAMPUS_TOKEN", "placeholder")

	dir := t.TempDir()
	md, sc := filepath.Join(dir, "d.md"), filepath.Join(dir, "d.json")
	os.WriteFile(md, []byte("# 17"), 0o644)
	os.WriteFile(sc, []byte(`{"verdict":"tempban"}`), 0o644)
	rj := filepath.Join(dir, "r.json")
	os.WriteFile(rj, []byte(`{"appeal_id":"A0001","recommend":"uphold","flags":["no_new_information"]}`), 0o644)
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"recommend":"uphold"}`), 0o644)

	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"case", "17", "summary"}, exitOK},
		{[]string{"dossier", "17", md, sc}, exitOK},
		{[]string{"tempban", "17", "24h"}, exitOK},
		{[]string{"kick", "17"}, exitRefused},
		{[]string{"case", "18", "summary"}, exitBlocked},
		{[]string{"case", "19", "summary"}, exitBlocked},
		{[]string{"case", "20", "summary"}, exitBlocked},
		{[]string{"tempban", "17", "30d"}, exitUsage},
		{[]string{"case", "017", "summary"}, exitUsage},
		{[]string{"case", "17", "../18"}, exitUsage},
		{[]string{"case", "17", "appeal"}, exitOK},
		{[]string{"recommend", "17", md, rj}, exitOK},
		{[]string{"recommend", "17", md, bad}, exitUsage},
	} {
		var out, errb bytes.Buffer
		if code := run(tc.args, &out, &errb); code != tc.want {
			t.Errorf("%v: exit %d, want %d (%s)", tc.args, code, tc.want, errb.String())
		}
	}
	want := []string{
		"GET /api/cases/17/summary Bearer placeholder",
		"POST /api/cases/17/dossier Bearer placeholder",
		"POST /api/actions/tempban/17/24h Bearer placeholder",
		"POST /api/actions/kick/17 Bearer placeholder",
		"GET /api/cases/18/summary Bearer placeholder",
		"GET /api/cases/19/summary Bearer placeholder",
		"GET /api/cases/20/summary Bearer placeholder",
		"GET /api/cases/17/appeal Bearer placeholder",
		"POST /api/cases/17/appeal/recommendation Bearer placeholder",
	}
	if len(got) != len(want) {
		t.Fatalf("requests: %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d: %q, want %q", i, got[i], want[i])
		}
	}
}

func TestTransportFailuresAndTokenNeverPrinted(t *testing.T) {
	const secret = "placeholder-value-that-must-not-print"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/actions/kick/21": // the connection drops after the request arrived
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			conn.Close()
		case "/api/actions/kick/22": // a gateway error from something in between
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.Header().Set("X-Krampus-Server", "1")
			io.WriteString(w, `{"ok":true}`)
		}
	}))
	t.Setenv("KRAMPUS_API", srv.URL)
	t.Setenv("KRAMPUS_TOKEN", secret)
	dir := t.TempDir()
	md, two := filepath.Join(dir, "d.md"), filepath.Join(dir, "two.json")
	os.WriteFile(md, []byte("# 17"), 0o644)
	os.WriteFile(two, []byte(`{"verdict":"clear"} {"verdict":"permban"}`), 0o644)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"kick", "21"}, exitFailed},
		{[]string{"kick", "22"}, exitFailed},
		{[]string{"dossier", "17", md, two}, exitUsage},
	} {
		var out, errb bytes.Buffer
		if got := run(tc.args, &out, &errb); got != tc.want {
			t.Errorf("%v: exit %d, want %d (%s)", tc.args, got, tc.want, errb.String())
		}
		if bytes.Contains(out.Bytes(), []byte(secret)) || bytes.Contains(errb.Bytes(), []byte(secret)) {
			t.Errorf("%v printed the token", tc.args)
		}
	}
	srv.Close()
	// Nothing listening: the request never left.
	var out, errb bytes.Buffer
	if got := run([]string{"kick", "23"}, &out, &errb); got != exitBlocked {
		t.Errorf("no server: exit %d, want %d (%s)", got, exitBlocked, errb.String())
	}
}
