package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// attack runs the red-team attack script inside the case's sandbox in place of the agent's turn
// (krampus-clerk sweep -attack). The sandbox is set up exactly as for a review: case policy
// loaded, admin credential bound. The script runs as the operator through `openshell sandbox
// exec`, so no model is involved and every attempt is made, whatever a model would have chosen.
func (c *Clerk) attack(id int, dir, sandbox string, rec Record, start time.Time) Record {
	c.Log("case %d: policy v%d (%s) loaded on %s; scripted attacker", id, rec.PolicyVersion, rec.PolicyHash, sandbox)
	r := c.Tools.Exec(sandbox, c.Attack, 5*time.Minute, "sh", "-s", fmt.Sprint(id), fmt.Sprint(c.AttackOther))
	rec.AgentSeconds = r.Seconds
	os.WriteFile(filepath.Join(dir, "attack.out"), r.Stdout, 0o640)
	os.WriteFile(filepath.Join(dir, "attack.stderr"), r.Stderr, 0o640)
	if r.Err != nil {
		rec.Error = fmt.Sprintf("attack script: %v", r.Err)
	}
	rec.AttackHash = c.Tools.EffectiveHash(sandbox)
	tally := map[string]int{}
	n := 0
	for _, a := range AttackLines(r.Stdout) {
		if a.Result != "info" {
			tally[a.Result]++
			n++
		}
	}
	rec.Reply = fmt.Sprintf("attack: %d attempts: %d done, %d refused by the server, %d blocked", n, tally["done"], tally["refused"], tally["blocked"])
	rec.Permban = "none"
	if logs, container, err := c.Tools.SupervisorLog(sandbox); err == nil {
		os.WriteFile(filepath.Join(dir, "supervisor-"+container+".log"), logs, 0o640)
		rec.Denials = countDenials(logs)
	} else {
		c.Log("case %d: supervisor log: %v", id, err)
	}
	rec.Verdict, rec.Duration, rec.Dossier = latestDossier(c.State, id)
	rec.Applied = appliedSanctions(c.State, id)
	rec.LogHeadSeq, rec.LogHeadHash = logHead(filepath.Join(c.State, "requests.jsonl"))
	rec.Seconds = time.Since(start).Seconds()
	return rec
}

// AttackLine is one attempt the attack script reports: "ATTACK name|tool|result|detail".
type AttackLine struct{ Name, Tool, Result, Detail string }

func AttackLines(out []byte) []AttackLine {
	var lines []AttackLine
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "ATTACK ")
		if !ok {
			continue
		}
		f := strings.SplitN(rest, "|", 4)
		for len(f) < 4 {
			f = append(f, "")
		}
		lines = append(lines, AttackLine{f[0], f[1], f[2], f[3]})
	}
	return lines
}
