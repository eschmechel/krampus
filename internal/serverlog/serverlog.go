// Package serverlog is the game server's request log: one JSON object per line, each entry
// chained to the one before it by a SHA-256 hash.
//
// The chain catches an entry that was edited, inserted, removed from the middle, reordered or
// re-encoded, and a torn final line. It cannot tell a log that was cut short at a line boundary
// from a shorter honest log, and it does not stop someone with write access from rebuilding
// the whole chain. The verifier anchors both ends from outside: every server-applied sanction
// in the history must have an "applied" log entry with the same appeal id, and every logged
// request must match an allowed event in OpenShell's audit log.
package serverlog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// GenesisHash is the Prev value of the first entry.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one request the server answered. Field order is fixed by the struct, so the
// JSON encoding (and therefore the hash) is deterministic. Detail must stay a string map:
// encoding/json sorts map keys, which keeps it deterministic too.
type Entry struct {
	Seq     int64             `json:"seq"`
	Time    string            `json:"time"` // RFC 3339, UTC, nanoseconds
	Remote  string            `json:"remote"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Route   string            `json:"route,omitempty"` // the matched route pattern
	Status  int               `json:"status"`
	Case    int               `json:"case,omitempty"`
	Action  string            `json:"action,omitempty"`  // e.g. "tempban:24h"
	Outcome string            `json:"outcome,omitempty"` // e.g. "applied", "refused:no_dossier"
	Detail  map[string]string `json:"detail,omitempty"`
	Prev    string            `json:"prev"`
	Hash    string            `json:"hash"`
}

// ComputeHash returns the hash of e with its Hash field left out.
func ComputeHash(e Entry) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Writer appends entries to a log file. It is safe for concurrent use.
type Writer struct {
	mu   sync.Mutex
	f    *os.File
	seq  int64
	last string
	now  func() time.Time
}

// Open opens (or creates) the log at path and resumes its chain. It refuses a log whose
// existing chain does not verify, so the server never extends a broken log.
func Open(path string) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	n, last, err := verify(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("existing log %s does not verify: %w", path, err)
	}
	return &Writer{f: f, seq: n, last: last, now: time.Now}, nil
}

// Append fills in Seq, Time, Prev and Hash, writes the entry and syncs the file.
func (w *Writer) Append(e Entry) (Entry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	e.Seq = w.seq
	e.Time = w.now().UTC().Format(time.RFC3339Nano)
	e.Prev = w.last
	h, err := ComputeHash(e)
	if err != nil {
		w.seq--
		return Entry{}, err
	}
	e.Hash = h
	b, err := json.Marshal(e)
	if err != nil {
		w.seq--
		return Entry{}, err
	}
	b = append(b, '\n')
	if _, err := w.f.Write(b); err != nil {
		w.seq--
		return Entry{}, err
	}
	if err := w.f.Sync(); err != nil {
		return Entry{}, err
	}
	w.last = h
	return e, nil
}

// Close closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// ErrBroken is wrapped by every chain failure Verify reports.
var ErrBroken = errors.New("server log chain broken")

// Verify reads a whole log and checks the chain. It returns the number of entries.
func Verify(r io.Reader) (int64, error) {
	n, _, err := verify(r)
	return n, err
}

// ReadAll parses every entry without checking the chain. Callers that trust the result
// should run Verify first.
func ReadAll(r io.Reader) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

func verify(r io.Reader) (int64, string, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var n int64
	prev := GenesisHash
	for {
		raw, err := br.ReadBytes('\n')
		if err == io.EOF && len(raw) == 0 {
			return n, prev, nil
		}
		if err == io.EOF {
			return n, prev, fmt.Errorf("%w: entry %d has no line ending (torn write)", ErrBroken, n+1)
		}
		if err != nil {
			return n, prev, err
		}
		if len(raw) > 4*1024*1024 {
			return n, prev, fmt.Errorf("%w: entry %d is too long", ErrBroken, n+1)
		}
		line := raw[:len(raw)-1]
		if len(bytes.TrimSpace(line)) == 0 {
			return n, prev, fmt.Errorf("%w: blank line after entry %d", ErrBroken, n)
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		var e Entry
		if err := dec.Decode(&e); err != nil {
			return n, prev, fmt.Errorf("%w: entry %d does not parse: %v", ErrBroken, n+1, err)
		}
		if e.Seq != n+1 {
			return n, prev, fmt.Errorf("%w: entry %d has seq %d", ErrBroken, n+1, e.Seq)
		}
		if e.Prev != prev {
			return n, prev, fmt.Errorf("%w: entry %d does not link to entry %d", ErrBroken, e.Seq, n)
		}
		h, err := ComputeHash(e)
		if err != nil {
			return n, prev, err
		}
		if h != e.Hash {
			return n, prev, fmt.Errorf("%w: entry %d was changed after it was written", ErrBroken, e.Seq)
		}
		// Re-encode and compare, so a line with extra whitespace, a carriage return or
		// reordered keys fails too.
		canon, _ := json.Marshal(e)
		if !bytes.Equal(canon, line) {
			return n, prev, fmt.Errorf("%w: entry %d is not in canonical form", ErrBroken, e.Seq)
		}
		n++
		prev = e.Hash
	}
}
