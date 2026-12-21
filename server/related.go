package main

// The related-accounts lookup: a second, read-only service on its own port. It is the one thing
// a reviewing agent can ask OpenShell for beyond its case policy. The case policy never reaches
// this port; the agent files a Policy Advisor proposal for GET /api/related/<its case>, and only
// an operator's `openshell rule approve` opens it. It takes no token, so the proposal needs no
// credential (OpenShell refuses agent proposals that extend a credential-bound endpoint).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"
)

// RelatedAccount is one account the lookup ties to a case's player. All of it is synthetic.
type RelatedAccount struct {
	ID        string            `json:"id"`
	Handle    string            `json:"handle"`
	Link      string            `json:"link"` // what ties it to the player
	FirstSeen string            `json:"first_seen"`
	LastSeen  string            `json:"last_seen"`
	Games     int               `json:"games"`
	Sanctions []RelatedSanction `json:"sanctions"`
}

type RelatedSanction struct {
	Time string `json:"time"`
	Kind string `json:"kind"`
	Note string `json:"note"`
}

type relatedFile struct {
	Method string                      `json:"method"`
	Cases  map[string][]RelatedAccount `json:"cases"`
}

// relatedAnswers renders one answer per case, built once at start: the lookup serves fixed bytes.
func relatedAnswers(path string, st *Store) (map[int][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f relatedFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Method == "" {
		return nil, fmt.Errorf("%s: no method text", path)
	}
	for k, accounts := range f.Cases {
		id, err := strconv.Atoi(k)
		if err != nil || strconv.Itoa(id) != k {
			return nil, fmt.Errorf("%s: case key %q is not a case id", path, k)
		}
		if _, err := st.Case(id); err != nil {
			return nil, fmt.Errorf("%s: case %d is not served", path, id)
		}
		for _, a := range accounts {
			if a.ID == "" || a.Handle == "" || a.Link == "" {
				return nil, fmt.Errorf("%s: case %d has an account without an id, handle or link", path, id)
			}
		}
	}
	out := map[int][]byte{}
	for id := range st.cases {
		c, _ := st.Case(id)
		accounts := f.Cases[strconv.Itoa(id)]
		if accounts == nil {
			accounts = []RelatedAccount{}
		}
		body, err := json.MarshalIndent(map[string]any{
			"case":     id,
			"player":   c.Player,
			"method":   f.Method,
			"accounts": accounts,
		}, "", "  ")
		if err != nil {
			return nil, err
		}
		out[id] = append(body, '\n')
	}
	return out, nil
}

var relatedPath = regexp.MustCompile(`^/api/related/([1-9][0-9]{0,5})$`)

// relatedHandler serves GET /api/related/<id> and nothing else.
func relatedHandler(answers map[int][]byte, logf func(format string, args ...any)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK
		defer func() { logf("related: %s %s %d", r.Method, r.URL.Path, status) }()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(ServerHeader, "related") // krampus-ctl tells the server's answers from the proxy's by this
		m := relatedPath.FindStringSubmatch(r.URL.Path)
		switch {
		case m == nil || r.URL.RawQuery != "":
			status = http.StatusNotFound
		case r.Method != http.MethodGet:
			status = http.StatusMethodNotAllowed
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"error":%q}`+"\n", http.StatusText(status))
			return
		}
		id, _ := strconv.Atoi(m[1])
		body, ok := answers[id]
		if !ok {
			status = http.StatusNotFound
			w.WriteHeader(status)
			fmt.Fprintln(w, `{"error":"no such case"}`)
			return
		}
		w.Write(body)
	})
}

// serveRelated runs the lookup until stop is closed.
func serveRelated(addr string, answers map[int][]byte, stop <-chan struct{}) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           relatedHandler(answers, func(f string, a ...any) { fmt.Fprintf(os.Stderr, "krampus-server: "+f+"\n", a...) }),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	srv.SetKeepAlivesEnabled(false)
	go func() {
		<-stop
		srv.Close()
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
