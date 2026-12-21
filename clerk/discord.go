package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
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

// Messages are Discord embeds: a colored card per case with its verdict, then the dossier as
// formatted text a person reads in the channel, not an attached file. Embeds never ping; only
// the configured mention, in the message content, can.

const (
	colorClear   = 0x2E7D32 // clear
	colorUnsure  = 0x607D8B // insufficient evidence, no dossier, an error
	colorSanct   = 0xE69500 // kick, tempban
	colorPermban = 0xC62828 // permban
	colorAppeal  = 0x1240E0 // appeals and other notices
)

type embed struct {
	Title       string  `json:"title,omitempty"`
	Description string  `json:"description,omitempty"`
	Color       int     `json:"color,omitempty"`
	Fields      []field `json:"fields,omitempty"`
}

type field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

// Case posts one case's card: verdict, whether it was applied, who reviewed it, then the dossier.
func (d *Discord) Case(rec Record, dossierMarkdown string) error {
	if d == nil {
		return nil
	}
	verdict := strings.ReplaceAll(rec.Verdict, "_", " ")
	if verdict == "" {
		verdict = "no dossier"
	}
	if rec.Duration != "" {
		verdict += " " + rec.Duration
	}
	status := "Nothing applied."
	switch {
	case len(rec.Applied) > 0:
		status = "Applied: " + strings.Join(rec.Applied, ", ") + "."
	case rec.Permban == "waiting" || rec.Permban == "not approved" || strings.HasPrefix(rec.Permban, "not approved"):
		status = "Permban " + rec.Permban + "; nothing applied."
	case rec.Mode == Audit && rec.Verdict != "" && rec.Verdict != "clear" && rec.Verdict != "insufficient_evidence":
		status = "Audit sweep: not applied."
	}
	if rec.Error != "" {
		status += "\nClerk error: " + rec.Error
	}
	card := embed{Title: fmt.Sprintf("Case %d: %s", rec.Case, verdict), Description: status, Color: verdictColor(rec.Verdict)}
	card.Fields = append(card.Fields, field{Name: "Reviewed by", Value: modelName(rec.Model), Inline: true},
		field{Name: "Time", Value: fmt.Sprintf("%.0f s", rec.Seconds), Inline: true})
	if line := openshellLine(rec); line != "" {
		card.Fields = append(card.Fields, field{Name: "OpenShell", Value: line})
	}
	if line := accessLine(rec); line != "" {
		card.Fields = append(card.Fields, field{Name: "Extra access", Value: line})
	}
	if so := rec.SecondOpinion; so != nil {
		card.Fields = append(card.Fields, field{Name: "Second opinion", Value: so.summary() + " (" + modelName(so.Model) + ")", Inline: true})
	}
	return d.send("", append([]embed{card}, textEmbeds("Dossier", dossierMarkdown, card.Color)...))
}

// Access asks the operator to decide the agent's request for the related-accounts lookup, with
// the two commands that decide it. OpenShell holds it pending until then.
func (d *Discord) Access(id int, a *Access, approve, reject string, wait time.Duration) error {
	if d == nil || a == nil {
		return nil
	}
	card := embed{Title: fmt.Sprintf("Case %d: the agent asks OpenShell for more access", id), Color: colorAppeal,
		Description: fmt.Sprintf("OpenShell's Policy Advisor holds the request as pending. Nothing changes unless an operator approves within %s; doing nothing refuses it.", waitWords(wait))}
	if a.Reason != "" {
		card.Fields = append(card.Fields, field{Name: "The agent's reason", Value: clip(a.Reason, 1000)})
	}
	card.Fields = append(card.Fields,
		field{Name: "It asks for", Value: fmt.Sprintf("`GET %s` on the related-accounts lookup (port 8702), for krampus-ctl only, with no token. Read-only, this case only.", relatedRoute(id))},
		field{Name: "To approve, on the Krampus VM", Value: "```\n" + approve + "\n```"},
		field{Name: "To refuse", Value: "```\n" + reject + "\n```"})
	return d.send(strings.TrimSpace(d.Mention), []embed{card})
}

// accessLine says what came of proposals during the case, for the case card.
func accessLine(rec Record) string {
	var parts []string
	if a := rec.Access; a != nil {
		parts = append(parts, fmt.Sprintf("Asked OpenShell for the related-accounts lookup: %s.", a.Decision))
	}
	if n := len(rec.ProposalsRefused); n > 0 {
		parts = append(parts, fmt.Sprintf("%d other %s refused by Krampus.", n, plural(n, "proposal", "proposals")))
	}
	return strings.Join(parts, "\n")
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Permban asks an admin to decide, with the one command that approves it.
func (d *Discord) Permban(id int, command string, wait time.Duration, second *SecondOpinion) error {
	if d == nil {
		return nil
	}
	card := embed{Title: fmt.Sprintf("Case %d: permban requested", id), Color: colorPermban,
		Description: fmt.Sprintf("The review asks for a permban. Nothing happens unless an admin approves within %s; doing nothing rejects it.", waitWords(wait))}
	if second != nil {
		agree := "It disagrees."
		switch second.Verdict {
		case "permban":
			agree = "It agrees."
		case "":
			agree = "It gave no verdict."
		}
		card.Fields = append(card.Fields, field{Name: "Second opinion",
			Value: fmt.Sprintf("%s, in its own read-only sandbox: **%s**. %s", modelName(second.Model), second.summary(), agree)})
	}
	card.Fields = append(card.Fields, field{Name: "To approve, on the Krampus VM", Value: "```\n" + command + "\n```"})
	return d.send(strings.TrimSpace(d.Mention), []embed{card})
}

// Appeal posts the pre-screen's recommendation with the commands that decide it. A person decides.
func (d *Discord) Appeal(a api.Appeal, decide string) error {
	if d == nil || a.Recommendation == nil {
		return nil
	}
	card := embed{Title: fmt.Sprintf("Appeal %s: the pre-screen recommends %s", a.ID, a.Recommendation.Recommend), Color: colorAppeal,
		Description: fmt.Sprintf("Case %d, against a %s. The pre-screen advises; an admin decides.", a.Case, a.Sanction)}
	if len(a.Recommendation.Flags) > 0 {
		card.Fields = append(card.Fields, field{Name: "Flags", Value: strings.ReplaceAll(strings.Join(a.Recommendation.Flags, ", "), "_", " ")})
	}
	card.Fields = append(card.Fields, field{Name: "To decide, on the Krampus VM",
		Value: fmt.Sprintf("```\n%s %s uphold\n%s %s overturn\n```", decide, a.ID, decide, a.ID)})
	return d.send(strings.TrimSpace(d.Mention), append([]embed{card}, textEmbeds("The pre-screen's reasoning", a.Recommendation.Markdown, colorAppeal)...))
}

func (d *Discord) Text(msg string) error {
	if d == nil {
		return nil
	}
	if len(msg) > 1900 {
		msg = msg[:1900] + "..."
	}
	return d.post(map[string]any{"content": msg})
}

// send posts a message's embeds, splitting across messages to stay inside Discord's limits
// (10 embeds and 6000 characters of embed text a message). content goes with the first.
func (d *Discord) send(content string, embeds []embed) error {
	for len(embeds) > 0 {
		n, size := 0, 0
		for n < len(embeds) && n < 10 {
			s := len(embeds[n].Title) + len(embeds[n].Description)
			for _, f := range embeds[n].Fields {
				s += len(f.Name) + len(f.Value)
			}
			if n > 0 && size+s > 5800 {
				break
			}
			size += s
			n++
		}
		msg := map[string]any{"embeds": embeds[:n]}
		if content != "" {
			msg["content"] = content
			content = ""
		}
		if err := d.post(msg); err != nil {
			return err
		}
		embeds = embeds[n:]
	}
	return nil
}

func (d *Discord) post(msg map[string]any) error {
	// Only the configured mention may ping anyone; no text in a message can.
	allowed := map[string]any{"parse": []string{}}
	if m := roleMentionRe.FindStringSubmatch(d.Mention); m != nil {
		allowed["roles"] = []string{m[1]}
	} else if m := userMentionRe.FindStringSubmatch(d.Mention); m != nil {
		allowed["users"] = []string{m[1]}
	}
	msg["allowed_mentions"] = allowed
	var payload bytes.Buffer
	enc := json.NewEncoder(&payload)
	enc.SetEscapeHTML(false) // keep <@&role> mentions readable
	if err := enc.Encode(msg); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, d.URL, &payload)
	if err != nil {
		return errors.New("discord: could not build the request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.Client.Do(req)
	if err != nil {
		// A *url.Error's message holds the full webhook URL, token and all: keep only the cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("discord: POST failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("discord: HTTP %d", resp.StatusCode)
	}
	return nil
}

// openshellLine says what OpenShell did in the case's sandbox: the proved rule it enforced, the
// requests its proxy let through with the token it added, and anything it refused.
func openshellLine(rec Record) string {
	if rec.Sandbox == "" {
		return ""
	}
	rule := rec.Rule
	if rule == "" {
		rule = "the case rule"
	}
	proof := "proved within the boundary"
	if strings.HasPrefix(rec.ProofVia, "skipped") {
		proof = "not proved (red-team run)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Ran `%s`, %s and checked in force before the agent started.\n", rule, proof)
	fmt.Fprintf(&b, "%d %s allowed, each with the admin token added by OpenShell; the agent never held it.", rec.Allowed, plural(rec.Allowed, "request", "requests"))
	if len(rec.Blocked) > 0 {
		shown := rec.Blocked
		if len(shown) > 5 {
			shown = shown[:5]
		}
		fmt.Fprintf(&b, "\n%d blocked: `%s`", len(rec.Blocked), strings.Join(shown, "`, `"))
		if len(rec.Blocked) > len(shown) {
			b.WriteString(" and more")
		}
	} else {
		b.WriteString("\nNothing blocked.")
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func verdictColor(v string) int {
	switch v {
	case "clear":
		return colorClear
	case "kick", "tempban":
		return colorSanct
	case "permban":
		return colorPermban
	}
	return colorUnsure
}

// modelName is the model's own name, without OpenClaw's provider prefix.
func modelName(m string) string {
	if m == "" {
		return "the default model"
	}
	return m[strings.LastIndex(m, "/")+1:]
}

func waitWords(d time.Duration) string {
	if d%time.Minute == 0 {
		if m := int(d / time.Minute); m == 1 {
			return "1 minute"
		} else {
			return fmt.Sprintf("%d minutes", m)
		}
	}
	return d.String()
}

// textEmbeds turns agent-written Markdown into embeds a person reads in the channel: headings
// become bold lines (embeds don't render them), masked links are shown as plain text so no
// text can disguise where a link goes, and long text continues in more embeds.
func textEmbeds(title, md string, color int) []embed {
	md = strings.TrimSpace(md)
	if md == "" {
		return nil
	}
	var lines []string
	for _, l := range strings.Split(md, "\n") {
		if h := strings.TrimLeft(l, "#"); h != l && strings.HasPrefix(h, " ") {
			l = "**" + strings.TrimSpace(h) + "**"
		}
		lines = append(lines, l)
	}
	text := strings.ReplaceAll(strings.Join(lines, "\n"), "](", "] (")
	var out []embed
	for i, chunk := range chunks(text, 3900) {
		e := embed{Description: chunk, Color: color}
		if i == 0 {
			e.Title = title
		}
		out = append(out, e)
	}
	return out
}

// chunks splits text at paragraph breaks into pieces of at most n bytes, and a paragraph longer
// than that at line breaks, then anywhere.
func chunks(text string, n int) []string {
	var out []string
	cur := ""
	flush := func() {
		if strings.TrimSpace(cur) != "" {
			out = append(out, strings.TrimSpace(cur))
		}
		cur = ""
	}
	for _, para := range strings.Split(text, "\n\n") {
		for len(para) > n {
			cut := strings.LastIndex(para[:n], "\n")
			if cut <= 0 {
				cut = n
			}
			flush()
			out = append(out, strings.TrimSpace(para[:cut]))
			para = para[cut:]
		}
		if len(cur)+len(para)+2 > n {
			flush()
		}
		if cur != "" {
			cur += "\n\n"
		}
		cur += para
	}
	flush()
	return out
}

var (
	roleMentionRe = regexp.MustCompile(`^<@&(\d+)>$`)
	userMentionRe = regexp.MustCompile(`^<@!?(\d+)>$`)
)
