// Command krampus-verify checks a sweep's chain of custody (D23): every sentence the game server
// applied must have a dossier that names it, an entry in the server's hash-chained request log,
// a krampus-clerk record for its case, an OpenShell audit event that allowed exactly that
// request from that case's sandbox under the case rule, and a policy that only the operator
// loaded. It joins logs the agent can't write: the server's state, the clerk's records and the
// sandboxes' supervisor logs, and the OpenShell gateway's OCSF log. A doctored log fails.
//
//	krampus-verify -state /var/lib/krampus/server-<time> -run /var/lib/krampus/runs/<sweep> [-run <appeal run>...] [-json]
//
// Exit status 0 means every check passed, 1 that at least one failed, 2 a usage or read error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() {
	in := Inputs{}
	flag.StringVar(&in.State, "state", "/var/lib/krampus/server", "game server state folder")
	flag.Func("run", "krampus-clerk sweep folder; repeat it to add the appeal pre-screen runs on the same state", func(s string) error {
		in.Runs = append(in.Runs, s)
		return nil
	})
	flag.StringVar(&in.GatewayOCSF, "gateway-ocsf", "/var/log/krampus/openshell/gateway-ocsf.jsonl", "OpenShell gateway OCSF log")
	flag.StringVar(&in.Operator, "operator", "krampus-operator", "the operator certificate's subject")
	flag.DurationVar(&in.Slack, "slack", 60*time.Second, "how far apart a server log entry and its audit event may be")
	asJSON := flag.Bool("json", false, "print the report as JSON")
	verbose := flag.Bool("v", false, "print passing checks too")
	flag.Parse()
	if len(in.Runs) == 0 {
		fmt.Fprintln(os.Stderr, "krampus-verify: -run is required")
		os.Exit(2)
	}
	rep, err := Verify(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "krampus-verify:", err)
		os.Exit(2)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", " ")
		fmt.Println(string(b))
	} else {
		for _, f := range rep.Findings {
			if f.OK && !*verbose {
				continue
			}
			mark := "ok  "
			if !f.OK {
				mark = "FAIL"
			}
			where := "sweep"
			if f.Case != 0 {
				where = fmt.Sprintf("case %d", f.Case)
			}
			fmt.Printf("%s %-8s %-18s %s\n", mark, where, f.Check, f.Detail)
		}
		verdict := "PASS"
		if rep.Failures > 0 {
			verdict = "REJECT"
		}
		fmt.Printf("%s: %d sentences checked, %d checks, %d failed\n", verdict, rep.Sanctions, len(rep.Findings), rep.Failures)
	}
	if rep.Failures > 0 {
		os.Exit(1)
	}
}
