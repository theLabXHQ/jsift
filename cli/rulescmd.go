package cli

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/theLabXHQ/jsift/core/rules"
	"github.com/theLabXHQ/jsift/core/rx"
	"github.com/theLabXHQ/jsift/core/verify"
)

// RulesUsage is printed for `jsift rules -h`.
const RulesUsage = `jsift rules - identify the detectors a scan runs with

USAGE
  jsift rules hash [--rules FILE ...] [detector-id]
  jsift rules list [--rules FILE ...] [--checks]
  jsift rules engines

A report says what was found and by which jsift version. It does not say
which rules ran: --rules adds detectors, so two runs of the same binary
over the same input can disagree. The hash is one string that says the
rule configuration was the same - keep it with a scan, compare it with
the next, and a changed hash points at the rules rather than the input.
It is the same string a scan prints under its totals and writes into the
SARIF driver properties.

With a detector ID, hash prints that detector's own hash instead of the
whole configuration's. list prints every detector with its hash, and
with --checks also whether it has a read-only check and, when it has
none, the recorded reason. engines lists the regexp engines this build
can match with.

FLAGS
`

// Rules runs the `jsift rules` subcommand.
func Rules(argv []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, RulesUsage); fs.PrintDefaults() }
	// The command comes first and the flags after it, so that both
	// `rules list --checks` and `rules hash --rules f.yaml ID` read the
	// way they are written.
	var cmd string
	if len(argv) > 0 && !strings.HasPrefix(argv[0], "-") {
		cmd, argv = argv[0], argv[1:]
	}
	var extra ruleFiles
	fs.Var(&extra, "rules", "YAML file of extra detectors, as the scan would load it (repeatable)")
	checks := fs.Bool("checks", false, "with list: also show each detector's read-only check, or why it has none")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	args := fs.Args()
	if cmd == "" {
		fmt.Fprint(stderr, RulesUsage)
		fs.PrintDefaults()
		return 2
	}
	for _, f := range extra {
		if _, err := LoadRules(f); err != nil {
			fmt.Fprintln(stderr, "jsift rules: --rules:", err)
			return 2
		}
	}
	switch cmd {
	case "hash":
		switch len(args) {
		case 0:
			fmt.Fprintln(stdout, rules.Hash())
		case 1:
			h, err := rules.RuleHash(args[0])
			if err != nil {
				fmt.Fprintln(stderr, "jsift rules:", err)
				return 2
			}
			fmt.Fprintln(stdout, h)
		default:
			fmt.Fprintln(stderr, "jsift rules: hash takes at most one detector ID")
			return 2
		}
	case "list":
		hs := rules.RuleHashes()
		ids := make([]string, 0, len(hs))
		for id := range hs {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		tw := tabwriter.NewWriter(stdout, 0, 8, 2, ' ', 0)
		checked := 0
		for _, id := range ids {
			if !*checks {
				fmt.Fprintf(tw, "%s\t%s\n", id, hs[id])
				continue
			}
			v, why := verify.For(id)
			state := "unverified"
			if v != nil {
				state, why, checked = "verified", v.Provider, checked+1
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", id, hs[id], state, why)
		}
		tw.Flush()
		fmt.Fprintf(stdout, "\n%d detectors", len(ids))
		if *checks {
			fmt.Fprintf(stdout, ", %d with a read-only check", checked)
		}
		fmt.Fprintf(stdout, ", configuration %s\n", rules.Hash())
	case "engines":
		for _, n := range rx.Names() {
			e, err := rx.Get(n)
			if err != nil {
				continue
			}
			fmt.Fprintf(stdout, "%s\t%s\n", n, e.Version())
		}
	default:
		fmt.Fprintf(stderr, "jsift rules: unknown command %q (hash, list, engines)\n", cmd)
		return 2
	}
	return 0
}

// ruleFiles collects a repeatable --rules flag.
type ruleFiles []string

func (r *ruleFiles) String() string     { return strings.Join(*r, ",") }
func (r *ruleFiles) Set(v string) error { *r = append(*r, v); return nil }
