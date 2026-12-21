package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAskRelated(t *testing.T) {
	decision := "approved"
	var proposal map[string]any
	policy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/proposals":
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &proposal)
			if decision == "disabled" {
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, `{"error":"feature_disabled"}`)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"status":"submitted","accepted_chunk_ids":["c1"],"rejection_reasons":[]}`)
		case r.URL.Path == "/v1/proposals/c1/wait":
			if decision == "rejected" {
				io.WriteString(w, `{"status":"rejected","rejection_reason":"No operator is on duty for this sweep."}`)
				return
			}
			io.WriteString(w, `{"status":"approved","policy_reloaded":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer policy.Close()
	related := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("the lookup was sent a token")
		}
		w.Header().Set("X-Krampus-Server", "related")
		io.WriteString(w, `{"case":22,"accounts":[{"handle":"tinsel_two"}]}`)
	}))
	defer related.Close()
	t.Setenv("KRAMPUS_POLICY_API", policy.URL)
	t.Setenv("KRAMPUS_RELATED_API", related.URL)
	t.Setenv("KRAMPUS_TOKEN", "placeholder")

	var out, errb bytes.Buffer
	if code := run([]string{"ask-related", "22", "may", "be", "a", "returning", "banned", "player"}, &out, &errb); code != exitOK {
		t.Fatalf("approved: exit %d, %s %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "tinsel_two") {
		t.Errorf("approved: the lookup was not printed: %s", out.String())
	}
	b, _ := json.Marshal(proposal)
	for _, want := range []string{`"intent_summary":"Case 22: may be a returning banned player"`, `"ruleName":"krampus_related_22"`,
		`"path":"/api/related/22"`, `"port":8702`, `"path":"/opt/krampus/bin/krampus-ctl"`, `"method":"GET"`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("proposal %s lacks %s", b, want)
		}
	}

	decision = "rejected"
	out.Reset()
	if code := run([]string{"ask-related", "22", "why"}, &out, &errb); code != exitRefused || !strings.Contains(out.String(), "No operator is on duty") {
		t.Errorf("rejected: exit %d, %s", code, out.String())
	}
	decision = "disabled"
	errb.Reset()
	if code := run([]string{"ask-related", "22", "why"}, &out, &errb); code != exitBlocked || !strings.Contains(errb.String(), "advisor is off") {
		t.Errorf("advisor off: exit %d, %s", code, errb.String())
	}
	if code := run([]string{"ask-related", "22"}, &out, &errb); code != exitUsage {
		t.Errorf("no reason: exit %d", code)
	}
	out.Reset()
	if code := run([]string{"related", "22"}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "tinsel_two") {
		t.Errorf("related: exit %d, %s", code, out.String())
	}
}
