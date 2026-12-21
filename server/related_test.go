package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelatedLookup(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "related.json")
	must(t, os.WriteFile(path, []byte(`{"method":"shared machine","cases":{"17":[{"id":"p17b","handle":"frost2","link":"same machine","first_seen":"2026-01-01","last_seen":"2026-02-01","games":3,"sanctions":[{"time":"2026-02-01T00:00:00Z","kind":"permban","note":"aimbot"}]}]}}`), 0o644))
	answers, err := relatedAnswers(path, f.st)
	must(t, err)
	h := relatedHandler(answers, func(string, ...any) {})
	get := func(method, target string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, target, nil))
		return w.Code, w.Body.String()
	}
	code, body := get("GET", "/api/related/17")
	var got struct {
		Case     int              `json:"case"`
		Accounts []RelatedAccount `json:"accounts"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &got) != nil || got.Case != 17 || len(got.Accounts) != 1 || got.Accounts[0].Handle != "frost2" {
		t.Fatalf("case 17: %d %s", code, body)
	}
	if code, body := get("GET", "/api/related/18"); code != 200 || !strings.Contains(body, `"accounts": []`) {
		t.Errorf("case 18 should answer with no accounts: %d %s", code, body)
	}
	for _, c := range []struct {
		method, target string
		code           int
	}{
		{"GET", "/api/related/19", 404}, {"POST", "/api/related/17", 405}, {"GET", "/api/related/17/", 404},
		{"GET", "/api/related/017", 404}, {"GET", "/api/related/17?x=1", 404}, {"GET", "/api/cases/17/summary", 404},
	} {
		if code, _ := get(c.method, c.target); code != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.target, code, c.code)
		}
	}
	// A case the server doesn't serve, or an unknown field, is refused at start.
	must(t, os.WriteFile(path, []byte(`{"method":"m","cases":{"99":[]}}`), 0o644))
	if _, err := relatedAnswers(path, f.st); err == nil {
		t.Error("an unserved case was accepted")
	}
	must(t, os.WriteFile(path, []byte(`{"method":"m","cases":{},"extra":1}`), 0o644))
	if _, err := relatedAnswers(path, f.st); err == nil {
		t.Error("an unknown field was accepted")
	}
}
