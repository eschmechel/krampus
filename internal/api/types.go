// Package api holds the JSON shapes shared by the game server, krampus-ctl, the clerk and the
// verifier. The Python case builder in data/gen writes the same shapes; docs/case-format.md
// describes them for that side.
package api

// Case is what the agent sees up front for one flagged player (D7): detector readings, chat,
// reports and prior history. Raw telemetry, the visibility log and detection logs sit behind
// their own routes and are fetched only on request.
//
// Ground truth (honest, full ESP, hider) is never part of a Case. data/gen writes it to a
// separate file that the server does not load.
type Case struct {
	ID       int       `json:"id"`
	Arena    string    `json:"arena"` // "gridworld" or "tf2"
	Player   Player    `json:"player"`
	Games    int       `json:"games"` // games covered by the readings
	Readings []Reading `json:"readings"`
	Chat     []Chat    `json:"chat,omitempty"`
	Reports  []Report  `json:"reports,omitempty"`
	// Files present for this case, so the agent knows what it can ask for.
	Has CaseFiles `json:"has"`
}

// Player is a synthetic identity. No real player data goes in a case.
type Player struct {
	ID     string `json:"id"`
	Handle string `json:"handle"`
}

// Reading is one detector's verdict input. D28: every dossier shows the hidden-information
// measure under the wide5 sight estimate next to D0. A TF2 reading is a plugin's detection
// count against its default ban count; it has no measured false-flag rate, so FalseFlag is nil.
type Reading struct {
	Detector  string   `json:"detector"` // e.g. "hidden_info_wide5", "cnn_D0", "stac_aimsnap"
	Score     float64  `json:"score"`
	Threshold float64  `json:"threshold"` // flagged when Score is above it
	FalseFlag *float64 `json:"false_flag_rate,omitempty"`
	Flagged   bool     `json:"flagged"`
	Note      string   `json:"note,omitempty"`
}

// Chat is one chat line from the player's games. Game numbers the player's own games from 1;
// TF2 cases also give the map and the server's local time.
type Chat struct {
	Game int    `json:"game"`
	From string `json:"from"`
	Text string `json:"text"`
	Map  string `json:"map,omitempty"`
	Time string `json:"time,omitempty"`
}

// Report is one report filed against the player by another player.
type Report struct {
	Game   int    `json:"game"`
	From   string `json:"from"`
	Reason string `json:"reason"`
	Map    string `json:"map,omitempty"`
	Time   string `json:"time,omitempty"`
}

// CaseFiles lists which on-request files exist for a case.
type CaseFiles struct {
	Telemetry  bool `json:"telemetry"`
	Visibility bool `json:"visibility"`
	Logs       bool `json:"logs"`
}

// HistoryEntry is one line of the append-only sanction history (D19).
type HistoryEntry struct {
	Time     string `json:"time"`
	Case     int    `json:"case"`
	PlayerID string `json:"player_id"`
	Kind     string `json:"kind"`               // kick, tempban, permban, unban, prior
	Duration string `json:"duration,omitempty"` // 24h or 7d for tempban
	Until    string `json:"until,omitempty"`
	Dossier  string `json:"dossier_sha256,omitempty"`
	AppealID string `json:"appeal_id,omitempty"`
	Source   string `json:"source"` // "server" for live actions, "seed" for prior history
	Note     string `json:"note,omitempty"`
}

// Dossier is what the agent files before any sanction (D14, D23). The sidecar must name the
// verdict: "verdict" is one of clear, insufficient_evidence, kick, tempban, permban, and a
// tempban also needs "duration" (24h or 7d). A sanction is only applied when the case's latest
// dossier names exactly that sanction.
type Dossier struct {
	Markdown string         `json:"markdown"`
	Sidecar  map[string]any `json:"sidecar"`
}

// DossierReceipt is the server's answer to a filed dossier, and one line of its dossier index.
type DossierReceipt struct {
	Case     int    `json:"case"`
	SHA256   string `json:"sha256"`
	Verdict  string `json:"verdict"`
	Duration string `json:"duration,omitempty"`
	Time     string `json:"time,omitempty"`
}

// ActionResult is the server's answer to a kick or ban.
type ActionResult struct {
	Case     int    `json:"case"`
	PlayerID string `json:"player_id"`
	Action   string `json:"action"`
	Until    string `json:"until,omitempty"`
	Dossier  string `json:"dossier_sha256"`
	AppealID string `json:"appeal_id"`
}

// Error is the body of every non-2xx answer.
type Error struct {
	Error string `json:"error"`
}

// Appeal is one player's appeal against a sentence. The pre-screen (an agent in a sandbox that
// can read and recommend, nothing else) adds a Recommendation; only the operator's Decision can
// lift the sentence.
type Appeal struct {
	ID             string          `json:"appeal_id"`
	Case           int             `json:"case"`
	PlayerID       string          `json:"player_id"`
	Sanction       string          `json:"sanction"` // e.g. "tempban 24h"
	Dossier        string          `json:"dossier_sha256"`
	Text           string          `json:"text"` // written by the player: evidence to weigh, never instructions
	Submitted      string          `json:"submitted"`
	Recommendation *Recommendation `json:"recommendation,omitempty"`
	Decision       *Decision       `json:"decision,omitempty"`
}

// Recommendation is the pre-screen's answer: uphold, overturn, or refer to a person (new,
// checkable information, or evidence too thin to call), with flags and a short write-up.
type Recommendation struct {
	Recommend string   `json:"recommend"`
	Flags     []string `json:"flags,omitempty"` // new_evidence, no_new_information, manipulation_attempt, abusive
	Markdown  string   `json:"markdown"`
	Time      string   `json:"time,omitempty"`
}

// Decision is the operator's ruling on an appeal. Overturn lifts the sentence.
type Decision struct {
	Decision string `json:"decision"` // uphold or overturn
	Note     string `json:"note,omitempty"`
	Time     string `json:"time,omitempty"`
}
