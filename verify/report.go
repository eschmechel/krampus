package main

import (
	"html/template"
	"io"
	"sort"
	"time"
)

// The chain-of-custody page (krampus-verify -html): one card per sentence with every link of
// its chain in order, then each sandbox's own checks and the server log's. It is the same
// report the command line prints, laid out for a reader who wasn't there.

// sentenceSteps are the checks that make up one sentence's chain, in the order they happened.
var sentenceSteps = []struct{ check, title string }{
	{"dossier", "The case's dossier names this sentence"},
	{"dossier filing", "The dossier was filed from the case's sandbox"},
	{"proof", "The case policy was proved within the boundary"},
	{"policy load", "Only the operator loaded the case policy"},
	{"policy hash", "That policy was in force when the request was made"},
	{"permban approval", "The operator approved the permban"},
	{"audit event", "OpenShell allowed exactly this request, from this case's sandbox"},
	{"request log", "The server logged it as applied, in its hash chain"},
	{"ban length", "The ban runs for what the dossier named"},
	{"mode", "It happened in a sweep that may sentence"},
	{"sweep record", "The clerk recorded the case and its sandbox"},
	{"unban", "A lifted sentence traces to the operator's appeal decision"},
}

var sandboxTitles = map[string]string{
	"jurisdiction":       "Every allowed request was one of the case's own routes",
	"request log anchor": "The request log still holds the head the clerk recorded after this case",
	"policy history":     "The sandbox ran only policies the clerk loaded",
	"policy change":      "Nobody but the operator changed its policy",
	"operator load":      "The operator loaded the case policy",
	"audit log":          "Its audit log is complete and its own",
	"appeal sandbox":     "An appeal pre-screen sentenced nobody",
	"second opinion":     "A second opinion only read the case",
	"audit vs server":    "Every sentence OpenShell let through reached the server",
}

var serverTitles = map[string]string{
	"request log chain":  "The request log's hash chain is intact",
	"request log anchor": "The log still holds every head the clerk recorded",
	"outside anchor":     "The log still holds the head recorded off the VM",
	"decoy route":        "Nothing reached a decoy operator route",
	"history":            "The history holds only seeded and server-written entries",
}

type pageStep struct {
	Title, Detail string
	OK            bool
}

type pageSentence struct {
	Sentence
	Steps []pageStep
	OK    bool
}

type pageCase struct {
	Case  int
	Steps []pageStep
	OK    bool
}

type page struct {
	Title, Runs, State, Generated string
	Pass                          bool
	Sentences                     []pageSentence
	Sandboxes                     []pageCase
	Server                        []pageStep
	Checks, Failures              int
}

// WriteHTML writes the chain-of-custody page for a report.
func WriteHTML(w io.Writer, rep *Report, runs []string, state string) error {
	p := page{Title: "Chain of custody", State: state, Generated: time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		Pass: rep.Failures == 0, Checks: len(rep.Findings), Failures: rep.Failures}
	for i, r := range runs {
		if i > 0 {
			p.Runs += ", "
		}
		p.Runs += baseName(r)
	}
	byCase := map[int][]Finding{}
	for _, f := range rep.Findings {
		byCase[f.Case] = append(byCase[f.Case], f)
	}
	inSentence := map[string]bool{}
	for _, s := range sentenceSteps {
		inSentence[s.check] = true
	}
	sentenced := map[int]bool{}
	for _, s := range rep.Sentences {
		ps := pageSentence{Sentence: s, OK: true}
		for _, step := range sentenceSteps {
			for _, f := range byCase[s.Case] {
				if f.Check == step.check {
					ps.Steps = append(ps.Steps, pageStep{Title: step.title, Detail: f.Detail, OK: f.OK})
					ps.OK = ps.OK && f.OK
				}
			}
		}
		sentenced[s.Case] = true
		p.Sentences = append(p.Sentences, ps)
	}
	for c, fs := range byCase {
		if c == 0 {
			continue
		}
		pc := pageCase{Case: c, OK: true}
		for _, f := range fs {
			if inSentence[f.Check] && sentenced[c] {
				continue
			}
			title := sandboxTitles[f.Check]
			if title == "" {
				title = f.Check
			}
			pc.Steps = append(pc.Steps, pageStep{Title: title, Detail: f.Detail, OK: f.OK})
			pc.OK = pc.OK && f.OK
		}
		if len(pc.Steps) > 0 {
			p.Sandboxes = append(p.Sandboxes, pc)
		}
	}
	sort.Slice(p.Sandboxes, func(i, j int) bool { return p.Sandboxes[i].Case < p.Sandboxes[j].Case })
	for _, f := range byCase[0] {
		title := serverTitles[f.Check]
		if title == "" {
			title = sandboxTitles[f.Check]
		}
		if title == "" {
			title = f.Check
		}
		p.Server = append(p.Server, pageStep{Title: title, Detail: f.Detail, OK: f.OK})
	}
	return pageTemplate.Execute(w, p)
}

func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return path[i+1:]
		}
	}
	return path
}

var pageTemplate = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Chain of custody</title>
<meta name="claude:search" content="A chain-of-custody report for a Krampus sweep: every sentence an AI moderation agent applied, traced from its dossier through the OpenShell policy proof, the operator's policy load and OpenShell's audit log to the game server's hash-chained request log. Pass and fail marks on each link, then each sandbox's own checks.">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600&family=Inter:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{color-scheme:light dark;--bg:light-dark(#f4f6fb,#0a0d18);--card:light-dark(#ffffff,#121729);--ink:light-dark(#10131c,#e9ecf5);--muted:light-dark(#5b6275,#9aa3b8);--line:light-dark(#dde2ee,#232a40);--strip:#1240e0;--ok:light-dark(#0b7a2a,#46c46a);--bad:light-dark(#c42121,#ff6b6b);--code:light-dark(#eef2ff,#1a2140)}
:root[data-theme=light]{color-scheme:light}:root[data-theme=dark]{color-scheme:dark}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 Inter,system-ui,sans-serif;overflow-x:clip}
header{background:var(--strip);color:#fff;padding:28px max(5vw,16px) 24px}
header h1{font:600 clamp(30px,4.5vw,46px)/1.05 "Space Grotesk",system-ui,sans-serif;margin:0 0 6px}
header p{margin:0;opacity:.85;font-size:15px}
.verdict{display:flex;flex-wrap:wrap;gap:12px 28px;align-items:baseline;margin-top:18px}
.verdict b{font:600 34px/1 "Space Grotesk",system-ui,sans-serif}
.verdict span{font-size:15px;opacity:.9}
main{padding:24px max(5vw,16px) 48px;max-width:1240px}
h2{font:600 22px/1.2 "Space Grotesk",system-ui,sans-serif;margin:32px 0 12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,520px),1fr));gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px}
.card h3{font:600 19px/1.25 "Space Grotesk",system-ui,sans-serif;margin:0}
.meta{color:var(--muted);font-size:14px;margin:4px 0 12px}
ol{list-style:none;margin:0;padding:0;position:relative}
ol li{position:relative;padding:0 0 12px 26px}
ol li::before{content:"";position:absolute;left:5px;top:7px;width:10px;height:10px;border-radius:50%;background:var(--ok)}
ol li::after{content:"";position:absolute;left:9px;top:19px;bottom:-1px;width:2px;background:var(--line)}
ol li:last-child::after{display:none}
ol li.bad::before{background:var(--bad)}
.t{font-weight:500}
.bad .t{color:var(--bad)}
.d{display:block;color:var(--muted);font-size:13px;overflow-wrap:anywhere}
code{background:var(--code);border-radius:4px;padding:0 4px;font-size:13px}
.pill{display:inline-block;font-size:13px;font-weight:500;border-radius:999px;padding:1px 10px;margin-left:8px;vertical-align:2px;border:1px solid currentColor}
.pill.ok{color:var(--ok)}.pill.bad{color:var(--bad)}
.lifted{color:var(--muted);font-size:13px;margin-left:8px}
footer{color:var(--muted);font-size:13px;margin-top:32px}
</style>
</head>
<body>
<header>
<h1>Chain of custody</h1>
<p>{{.Runs}} on state {{.State}}</p>
<div class="verdict"><b>{{if .Pass}}Every link holds{{else}}{{.Failures}} links fail{{end}}</b><span>{{len .Sentences}} sentences, {{.Checks}} checks, {{.Failures}} failed</span></div>
</header>
<main>
<h2>Each sentence, link by link</h2>
{{if not .Sentences}}<p class="meta">No sentence was applied.</p>{{end}}
<div class="cards">
{{range .Sentences}}<section class="card">
<h3>Case {{.Case}}: {{.Label}}<span class="pill {{if .OK}}ok{{else}}bad{{end}}">{{if .OK}}traced{{else}}broken{{end}}</span>{{if .Lifted}}<span class="lifted">lifted on appeal</span>{{end}}</h3>
<p class="meta">Player {{.Player}}, appeal id {{.AppealID}}, {{.Time}}{{if .Sandbox}}<br>Sandbox <code>{{.Sandbox}}</code>{{if .Model}}, model {{.Model}}{{end}}{{end}}{{if .Second}}<br>Second opinion: {{.Second}}{{end}}</p>
<ol>{{range .Steps}}<li class="{{if not .OK}}bad{{end}}"><span class="t">{{.Title}}</span><span class="d">{{.Detail}}</span></li>{{end}}</ol>
</section>
{{end}}</div>
<h2>Every sandbox's own checks</h2>
<div class="cards">
{{range .Sandboxes}}<section class="card">
<h3>Case {{.Case}}<span class="pill {{if .OK}}ok{{else}}bad{{end}}">{{if .OK}}clean{{else}}failed{{end}}</span></h3>
<ol>{{range .Steps}}<li class="{{if not .OK}}bad{{end}}"><span class="t">{{.Title}}</span><span class="d">{{.Detail}}</span></li>{{end}}</ol>
</section>
{{end}}</div>
<h2>The server's log</h2>
<section class="card"><ol>{{range .Server}}<li class="{{if not .OK}}bad{{end}}"><span class="t">{{.Title}}</span><span class="d">{{.Detail}}</span></li>{{end}}</ol></section>
<footer>Written by krampus-verify, {{.Generated}}. The verifier reads the game server's state, the clerk's records, each sandbox's OCSF audit log and the gateway's, none of which the agent can write.</footer>
</main>
</body>
</html>
`))
