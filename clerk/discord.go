package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"time"

	"github.com/eschmechel/krampus/internal/api"
)

// Discord posts to a channel webhook (D16). It only notifies: approvals happen in the openshell
// CLI (D4), never from Discord. The webhook URL is a secret, so it is read from a file the
// operator owns, never from a flag.
type Discord struct {
	URL     string
	Mention string // optional, e.g. "<@&123>" for an admin role, used on permban requests
	Client  *http.Client
}

func newDiscord(urlFile, mention string) (*Discord, error) {
	if urlFile == "" {
		return nil, nil
	}
	st, err := os.Stat(urlFile)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others; chmod 600 it", urlFile)
	}
	b, err := os.ReadFile(urlFile)
	if err != nil {
		return nil, err
	}
	u := strings.TrimSpace(string(b))
	if !strings.HasPrefix(u, "https://discord.com/api/webhooks/") && !strings.HasPrefix(u, "https://discordapp.com/api/webhooks/") {
		return nil, fmt.Errorf("%s doesn't hold a Discord webhook URL", urlFile)
	}
	return &Discord{URL: u, Mention: mention, Client: &http.Client{Timeout: 15 * time.Second}}, nil
}

// CaseSummary is one short line per case, then the dossier as an attached Markdown file.
func (d *Discord) Case(rec Record, dossierMarkdown string) error {
	if d == nil {
		return nil
	}
	verdict := rec.Verdict
	if verdict == "" {
		verdict = "no dossier"
	}
	if rec.Duration != "" {
		verdict += " " + rec.Duration
	}
	applied := "nothing applied"
	if len(rec.Applied) > 0 {
		applied = "applied: " + strings.Join(rec.Applied, ", ")
	} else if rec.Mode == Audit && rec.Verdict != "" && rec.Verdict != "clear" && rec.Verdict != "insufficient_evidence" {
		applied = "audit mode, not applied"
	}
	msg := fmt.Sprintf("**Case %d**: %s, %s. %.0f s", rec.Case, verdict, applied, rec.Seconds)
	if rec.Denials > 0 {
		msg += fmt.Sprintf(", %d blocked by OpenShell", rec.Denials)
	}
	if rec.Error != "" {
		msg += ". Clerk error: " + rec.Error
	}
	var file []byte
	if dossierMarkdown != "" {
		file = []byte(dossierMarkdown)
	}
	return d.post(msg, fmt.Sprintf("case-%d-dossier.md", rec.Case), file)
}

// Permban asks an admin to decide, with the one command that approves it.
func (d *Discord) Permban(id int, command string, wait time.Duration) error {
	if d == nil {
		return nil
	}
	msg := fmt.Sprintf("%s Case %d's dossier asks for a **permban**. To approve, run this on the Krampus VM within %s (doing nothing rejects it):\n```\n%s\n```",
		strings.TrimSpace(d.Mention), id, wait, command)
	return d.post(strings.TrimSpace(msg), "", nil)
}

// Appeal posts the pre-screen's recommendation with the commands that decide it. A person decides.
func (d *Discord) Appeal(a api.Appeal, decide string) error {
	if d == nil || a.Recommendation == nil {
		return nil
	}
	flags := ""
	if len(a.Recommendation.Flags) > 0 {
		flags = " (" + strings.ReplaceAll(strings.Join(a.Recommendation.Flags, ", "), "_", " ") + ")"
	}
	msg := fmt.Sprintf("%s **Appeal %s** (case %d, %s): the pre-screen recommends **%s**%s. To decide, on the Krampus VM:\n```\n%s %s uphold\n%s %s overturn\n```",
		strings.TrimSpace(d.Mention), a.ID, a.Case, a.Sanction, a.Recommendation.Recommend, flags, decide, a.ID, decide, a.ID)
	return d.post(strings.TrimSpace(msg), fmt.Sprintf("appeal-%s.md", a.ID), []byte(a.Recommendation.Markdown))
}

func (d *Discord) Text(msg string) error {
	if d == nil {
		return nil
	}
	return d.post(msg, "", nil)
}

func (d *Discord) post(content, filename string, file []byte) error {
	if len(content) > 1900 {
		content = content[:1900] + "..."
	}
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetEscapeHTML(false) // keep <@&role> mentions readable
	enc.Encode(map[string]any{"content": content, "allowed_mentions": map[string]any{"parse": []string{"roles", "users"}}})
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="payload_json"`)
	h.Set("Content-Type", "application/json")
	part, _ := w.CreatePart(h)
	part.Write(bytes.TrimSpace(payload.Bytes()))
	if file != nil {
		fw, _ := w.CreateFormFile("files[0]", filename)
		fw.Write(file)
	}
	w.Close()
	req, err := http.NewRequest(http.MethodPost, d.URL, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := d.Client.Do(req)
	if err != nil {
		return fmt.Errorf("discord: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("discord: HTTP %d", resp.StatusCode)
	}
	return nil
}
