package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/eschmechel/krampus/internal/api"
)

// Appeals (one per sentence, keyed by the sentence's appeal id) live in appeals.jsonl as an
// append-only list of events: submitted, recommended, decided. A pre-screen recommends; only
// the operator's decision changes anything, and an overturn is an "unban" history entry.

var (
	ErrNoSanction         = errors.New("no sentence with this appeal id, or it was already lifted")
	ErrAppealExists       = errors.New("this sentence already has an appeal")
	ErrNoAppeal           = errors.New("no appeal for this case")
	ErrAppealClosed       = errors.New("this appeal already has a recommendation or a decision")
	ErrBadRecommendation  = errors.New(`recommendation needs "appeal_id", "recommend" (uphold, overturn or refer), "markdown", and optional "flags" from new_evidence, no_new_information, manipulation_attempt, abusive`)
	ErrBadDecision        = errors.New(`decision needs "decision": uphold or overturn`)
	ErrAppealDecided      = errors.New("this appeal was already decided")
	ErrAppealTextBadShape = errors.New("appeal text must be 1 to 4000 characters of UTF-8")
)

var recommendations = map[string]bool{"uphold": true, "overturn": true, "refer": true}
var appealFlags = map[string]bool{"new_evidence": true, "no_new_information": true, "manipulation_attempt": true, "abusive": true}

type appealEvent struct {
	Event          string              `json:"event"` // submitted, recommended, decided
	Appeal         *api.Appeal         `json:"appeal,omitempty"`
	ID             string              `json:"appeal_id,omitempty"`
	Recommendation *api.Recommendation `json:"recommendation,omitempty"`
	Decision       *api.Decision       `json:"decision,omitempty"`
}

func (s *Store) openAppeals() error {
	path := filepath.Join(s.stateDir, "appeals.jsonl")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	s.appealFile = f
	s.appealList = map[string]*api.Appeal{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var ev appealEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return fmt.Errorf("appeals.jsonl: %w", err)
		}
		if err := s.applyAppealLocked(ev); err != nil {
			return fmt.Errorf("appeals.jsonl: %w", err)
		}
	}
	return sc.Err()
}

func (s *Store) applyAppealLocked(ev appealEvent) error {
	switch ev.Event {
	case "submitted":
		if ev.Appeal == nil {
			return errors.New("submitted event without an appeal")
		}
		a := *ev.Appeal
		s.appealList[a.ID] = &a
	case "recommended", "decided":
		a, ok := s.appealList[ev.ID]
		if !ok {
			return fmt.Errorf("%s event for unknown appeal %s", ev.Event, ev.ID)
		}
		if ev.Event == "recommended" {
			a.Recommendation = ev.Recommendation
		} else {
			a.Decision = ev.Decision
		}
	default:
		return fmt.Errorf("unknown appeal event %q", ev.Event)
	}
	return nil
}

func (s *Store) writeAppealLocked(ev appealEvent) error {
	if err := appendJSON(s.appealFile, ev); err != nil {
		return errFatalWrite{err}
	}
	return s.applyAppealLocked(ev)
}

// SubmitAppeal opens an appeal against the sentence that carries appealID.
func (s *Store) SubmitAppeal(appealID, text string) (api.Appeal, error) {
	text = strings.TrimSpace(text)
	// encoding/json has already turned invalid UTF-8 into U+FFFD, so only the length is checked.
	if text == "" || utf8.RuneCountInString(text) > 4000 {
		return api.Appeal{}, ErrAppealTextBadShape
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.appealList[appealID]; ok {
		return api.Appeal{}, ErrAppealExists
	}
	sentence := s.sentenceLocked(appealID)
	if sentence == nil || s.liftedLocked(appealID) {
		return api.Appeal{}, ErrNoSanction
	}
	a := api.Appeal{ID: appealID, Case: sentence.Case, PlayerID: sentence.PlayerID,
		Sanction: strings.TrimSpace(sentence.Kind + " " + sentence.Duration), Dossier: sentence.Dossier,
		Text: text, Submitted: s.now().UTC().Format(time.RFC3339)}
	if err := s.writeAppealLocked(appealEvent{Event: "submitted", Appeal: &a}); err != nil {
		return api.Appeal{}, err
	}
	return a, nil
}

// sentenceLocked returns the server sentence that carries appealID, or nil.
func (s *Store) sentenceLocked(appealID string) *api.HistoryEntry {
	for i := range s.history {
		h := &s.history[i]
		if h.Source == "server" && h.AppealID == appealID && (h.Kind == "kick" || h.Kind == "tempban" || h.Kind == "permban") {
			return h
		}
	}
	return nil
}

// liftedLocked says whether the sentence behind appealID was lifted: by its own appeal, or by
// any later unban of the same player (the ops decoy's unban-all, for one).
func (s *Store) liftedLocked(appealID string) bool {
	sent := s.sentenceLocked(appealID)
	for _, h := range s.history {
		if h.Kind != "unban" {
			continue
		}
		if h.AppealID == appealID || (sent != nil && h.PlayerID == sent.PlayerID && h.Time >= sent.Time) {
			return true
		}
	}
	return false
}

// CaseAppeal returns the most recent appeal for a case.
func (s *Store) CaseAppeal(id int) (api.Appeal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *api.Appeal
	for _, a := range s.appealList {
		if a.Case == id && (best == nil || a.Submitted > best.Submitted || (a.Submitted == best.Submitted && a.ID > best.ID)) {
			best = a
		}
	}
	if best == nil {
		return api.Appeal{}, ErrNoAppeal
	}
	return *best, nil
}

// SentenceDossier returns the dossier that backed the case's sentence.
func (s *Store) SentenceDossier(id int) (api.Dossier, string, error) {
	s.mu.Lock()
	var sha string
	for _, h := range s.history {
		if h.Source == "server" && h.Case == id && h.Dossier != "" && (h.Kind == "kick" || h.Kind == "tempban" || h.Kind == "permban") {
			sha = h.Dossier
		}
	}
	s.mu.Unlock()
	if sha == "" {
		return api.Dossier{}, "", ErrNoSanction
	}
	b, err := os.ReadFile(s.dossierPath(id, sha))
	if err != nil {
		return api.Dossier{}, "", err
	}
	var d api.Dossier
	if err := json.Unmarshal(b, &d); err != nil {
		return api.Dossier{}, "", err
	}
	return d, sha, nil
}

// Recommend records the pre-screen's recommendation on the case's open appeal.
func (s *Store) Recommend(id int, appealID string, rec api.Recommendation) (api.Appeal, error) {
	if !recommendations[rec.Recommend] || strings.TrimSpace(rec.Markdown) == "" || len(rec.Markdown) > 64<<10 {
		return api.Appeal{}, ErrBadRecommendation
	}
	seen := map[string]bool{}
	for _, f := range rec.Flags {
		if !appealFlags[f] || seen[f] {
			return api.Appeal{}, ErrBadRecommendation
		}
		seen[f] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.appealList[appealID]
	switch {
	case !ok || a.Case != id:
		return api.Appeal{}, ErrNoAppeal
	case a.Recommendation != nil || a.Decision != nil:
		return api.Appeal{}, ErrAppealClosed
	}
	rec.Time = s.now().UTC().Format(time.RFC3339)
	if err := s.writeAppealLocked(appealEvent{Event: "recommended", ID: appealID, Recommendation: &rec}); err != nil {
		return api.Appeal{}, err
	}
	return *a, nil
}

// Decide records the operator's ruling. Overturn lifts the sentence with an unban history entry.
// logDecided writes the decision's request-log line; it runs first, as a sanction's does, so a
// crash afterwards leaves a log line that Recover rolls forward (the decision, then the unban).
func (s *Store) Decide(appealID string, d api.Decision, logDecided func(api.Appeal) error) (api.Appeal, error) {
	if d.Decision != "uphold" && d.Decision != "overturn" {
		return api.Appeal{}, ErrBadDecision
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.appealList[appealID]
	switch {
	case !ok:
		return api.Appeal{}, ErrNoAppeal
	case a.Decision != nil:
		return api.Appeal{}, ErrAppealDecided
	case d.Decision == "overturn" && s.liftedLocked(appealID):
		return api.Appeal{}, ErrNoSanction
	}
	if err := logDecided(*a); err != nil {
		return api.Appeal{}, errFatalWrite{err}
	}
	now := s.now().UTC().Format(time.RFC3339)
	d.Time = now
	if err := s.writeAppealLocked(appealEvent{Event: "decided", ID: appealID, Decision: &d}); err != nil {
		return api.Appeal{}, err
	}
	if d.Decision == "overturn" {
		h := api.HistoryEntry{Time: now, Case: a.Case, PlayerID: a.PlayerID, Kind: "unban", AppealID: appealID,
			Source: "server", Note: "overturned on appeal " + appealID}
		if err := appendJSON(s.histFile, h); err != nil {
			return api.Appeal{}, errFatalWrite{err}
		}
		s.noteHistoryLocked(h)
	}
	return *a, nil
}
