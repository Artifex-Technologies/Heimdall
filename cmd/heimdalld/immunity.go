package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Artifex-Technologies/Heimdall/internal/config"
	"github.com/Artifex-Technologies/Heimdall/internal/contain"
	"github.com/Artifex-Technologies/Heimdall/internal/immunity"
	"github.com/Artifex-Technologies/Heimdall/internal/response"
	"github.com/Artifex-Technologies/Heimdall/internal/trust"
)

// RequestDir is where root (heimdall-requests.path) finds what it is asked: to release a held file *if it can prove* the file was
// there before (Sarina, the check-up, through the Rust heimdalld's API), and to analyse each held file (Heimdall itself). A request
// carries only which file and why; root checks the proof itself, so none can release anything the proof does not cover.
const RequestDir = immunity.RequestDir

func notifyOwner(text string) {
	if os.Getenv("HEIMDALL_IMMUNITY_DIR") == "" {
		contain.Real{}.Notify(text)
	}
}

// sarinaHere says whether Sarina is installed (the configured marker file, by default her program), so messages offer her help only
// when she is there.
func sarinaHere() bool {
	return sarinaInstalled(heimdallConfig())
}

// heimdallConfig is /etc/heimdall/config.json (the defaults when it cannot be read).
func heimdallConfig() config.Config {
	cfg, err := config.Load("/etc/heimdall/config.json")
	if err != nil {
		cfg = config.Default()
	}
	return cfg
}

func proofFuncs() (func(string, string) bool, func(string) bool) {
	ts := trust.Store{Dir: trust.DefaultDir}
	return ts.SignedFunc(), ts.BehaviourFunc()
}

// reloadClamd tells a running ClamAV daemon to load the new fingerprints (clamscan reads them on every run by itself).
func reloadClamd() {
	_ = exec.Command("systemctl", "try-reload-or-restart", "clamav-daemon.service").Run()
}

func cmdImmunity(args []string) int {
	if len(args) == 0 {
		immunityUsage()
		return 2
	}
	st := immunity.Default()
	test := os.Getenv("HEIMDALL_IMMUNITY_DIR") != ""
	needRoot := func() bool {
		if os.Geteuid() != 0 && !test {
			fmt.Fprintln(os.Stderr, "heimdalld immunity: this needs an administrator (use sudo), because only root can read the samples")
			return false
		}
		return true
	}
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "heimdalld immunity:", err); return 1 }
	switch args[0] {
	case "rule": // YARA rules drafted from Limbo's analyses, approved by the owner (docs/IMMUNITY.md)
		return cmdRule(args[1:], st)
	case "add", "suspect":
		fs := flag.NewFlagSet("immunity "+args[0], flag.ContinueOnError)
		reason := fs.String("reason", "", "why it is malware (kept with it)")
		force := fs.Bool("force", false, "also a file that belongs to an installed package")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 1 || strings.TrimSpace(*reason) == "" {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity "+args[0]+" --reason WHY FILE")
			return 2
		}
		if !needRoot() {
			return 2
		}
		path := fs.Arg(0)
		if out, err := exec.Command("pacman", "-Qoq", path).Output(); err == nil && !*force {
			return fail(fmt.Errorf("%s belongs to the package %s. Its fingerprint would flag every copy of that package (use --force if it really is malware)", path, strings.TrimSpace(string(out))))
		}
		var e immunity.Entry
		var err error
		if args[0] == "suspect" {
			e, err = st.Keep(path, *reason, "owner")
		} else {
			// the owner says it is malware: held (moved away) and learned
			e, err = st.Hold(path, path, *reason, "owner", immunity.ClamAV)
		}
		if err != nil {
			return fail(err)
		}
		if e.Status != immunity.Held || args[0] == "suspect" {
			fmt.Printf("%s %s (%s, %s)\n", e.Status, e.SHA256, e.Kind, e.Original)
			return 0
		}
		e, err = st.Confirm(e.SHA256, immunity.ClamAV)
		if err != nil {
			return fail(err)
		}
		return printConfirmed(e)
	case "hold":
		// quarantine a file: ClamAV is asked at once; the owner is told and decides (or a proof releases it)
		fs := flag.NewFlagSet("immunity hold", flag.ContinueOnError)
		reason := fs.String("reason", "", "why it is suspicious")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 1 || strings.TrimSpace(*reason) == "" {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity hold --reason WHY FILE")
			return 2
		}
		if !needRoot() {
			return 2
		}
		e, err := st.Hold(fs.Arg(0), fs.Arg(0), *reason, "owner", immunity.ClamAV)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("%s %s %s\n", e.Status, e.SHA256, e.Original)
		notifyHeld(e)
		if e.Status == immunity.Held {
			_ = immunity.QueueAnalysis(RequestDir, e.SHA256)
			queueSarina(e)
		}
		return 0
	case "take-limbo":
		// keep a copy of a file Limbo held at a guest's exchange (exchange.held): by SHA-256 only, never run
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity take-limbo SHA256")
			return 2
		}
		if !needRoot() {
			return 2
		}
		dir := immunity.LimboHeldDir
		if test {
			if d := os.Getenv("HEIMDALL_LIMBO_HELD_DIR"); d != "" {
				dir = d
			}
		}
		e, err := st.TakeFromLimbo(dir, args[1], immunity.ClamAV)
		if err != nil {
			return fail(err)
		}
		queueSarina(e)
		extra := ""
		if e.ClamAV != "" {
			extra = " (ClamAV: " + e.ClamAV + ")"
		}
		fmt.Printf("%s %s %s%s\n", e.Status, e.SHA256, e.Original, extra)
		return 0
	case "release":
		// the owner judged it good (Settings asks for the password)
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity release SHA256")
			return 2
		}
		if !needRoot() {
			return 2
		}
		e, err := st.Release(args[1], "owner")
		if err != nil {
			return fail(err)
		}
		fmt.Println("released: " + e.Original)
		return 0
	case "release-if-proven":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity release-if-proven SHA256")
			return 2
		}
		if !needRoot() {
			return 2
		}
		signed, behaviour := proofFuncs()
		e, err := st.ReleaseIfProven(args[1], signed, behaviour)
		if err != nil {
			return fail(err)
		}
		fmt.Println("released (" + e.ReleasedBy + "): " + e.Original)
		return 0
	case "analyze":
		// take a kept sample apart in Limbo now (root; holds queue this by themselves), or with --sarina ask Sarina for a
		// static analysis with her sandboxed reverse_engineer tool
		if len(args) == 3 && args[1] == "--sarina" {
			if !needRoot() {
				return 2
			}
			return askSarina(st, args[2], "owner")
		}
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity analyze [--sarina] SHA256")
			return 2
		}
		if !needRoot() {
			return 2
		}
		a, err := st.Analyze(args[1], immunity.DefaultLimbo())
		if err != nil {
			return fail(err)
		}
		fmt.Printf("analysis: %s (Limbo run %s)\n", a.Status, a.RunID)
		if a.Error != "" {
			fmt.Println(a.Error)
		}
		fmt.Print(a.Output)
		return 0
	case "inventory":
		if !needRoot() {
			return 2
		}
		n, err := st.TakeInventory(immunity.InventoryRoots)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("inventory: %d programs\n", n)
		return 0
	case "run-requests":
		// heimdall-requests.service (root): release-if-proven requests from Sarina or the check-up
		if !needRoot() {
			return 2
		}
		return runRequests(st)
	case "confirm":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity confirm SHA256 (or its first 8+ characters)")
			return 2
		}
		if !needRoot() {
			return 2
		}
		e, err := st.Confirm(args[1], immunity.ClamAV)
		if err != nil {
			return fail(err)
		}
		return printConfirmed(e)
	case "forget":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity forget SHA256")
			return 2
		}
		if !needRoot() {
			return 2
		}
		if err := st.Forget(args[1]); err != nil {
			return fail(err)
		}
		reloadClamd()
		fmt.Println("forgotten: the sample and its fingerprint were deleted")
		return 0
	case "list":
		if !needRoot() {
			return 2
		}
		es, err := st.Load()
		if err != nil {
			return fail(err)
		}
		if len(args) > 1 && args[1] == "--json" {
			_ = json.NewEncoder(os.Stdout).Encode(es)
			return 0
		}
		if len(es) == 0 {
			fmt.Println("nothing learned yet")
		}
		for _, e := range es {
			extra := ""
			if e.ClamAV != "" {
				extra = " (ClamAV: " + e.ClamAV + ")"
			}
			fmt.Printf("%-9s %s  %-8s %8d B  %s  %s: %s%s\n", e.Status, e.SHA256[:16], e.Kind, e.Size, e.Added.Local().Format("2006-01-02"), e.Original, e.Reason, extra)
		}
		return 0
	case "check":
		// any user: is this file something Heimdall has learned? (reads only the signature file, which ClamAV reads too)
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: heimdalld immunity check FILE")
			return 2
		}
		f, err := os.Open(args[1])
		if err != nil {
			return fail(err)
		}
		h := sha256.New()
		n, _ := io.Copy(h, f)
		f.Close()
		want := fmt.Sprintf("%s:%d:", hex.EncodeToString(h.Sum(nil)), n)
		b, _ := os.ReadFile(st.Signatures)
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, want) {
				fmt.Println("known: " + strings.TrimPrefix(l, want))
				return 1
			}
		}
		fmt.Println("not in Heimdall's immunity")
		return 0
	case "export":
		if !needRoot() {
			return 2
		}
		if err := st.Export(); err != nil {
			return fail(err)
		}
		reloadClamd()
		return 0
	}
	immunityUsage()
	return 2
}

func notifyHeld(e immunity.Entry) {
	what := "Heimdall moved " + e.Original + " to quarantine"
	if e.Status == immunity.Reference {
		what += ": ClamAV detects it as " + e.ClamAV + " (malware)."
	} else {
		what += " (" + e.Reason + "). ClamAV doesn't detect it. You decide what happens to it (Settings > Security)."
		if sarinaHere() {
			what += " Sarina can help you check it."
			if heimdallConfig().SarinaAnalysisMode() == "ask" {
				what += " For Sarina's static analysis: sudo heimdalld immunity analyze --sarina " + e.SHA256[:12]
			}
		}
	}
	notifyOwner(what)
}

type request struct {
	ReleaseIfProven string `json:"release_if_proven"`
	Why             string `json:"why"`
	// Analyze: take a held sample apart in Limbo. Anyone could ask, so only a held sample without an analysis yet is analysed, two
	// per run at most (each takes a minute or more).
	Analyze string `json:"analyze"`
	// TakeLimbo: keep a copy of a file Limbo held (heimdalld queues one per exchange.held); four per run at most.
	TakeLimbo string `json:"take_limbo"`
	// Sarina: have Sarina analyse a new held file (queued after a hold with sarina_analysis "auto"). Anyone could ask, so
	// root checks the switch itself and takes only a held file ClamAV does not know and Sarina has not looked at; one per
	// run, after the other requests.
	Sarina string `json:"sarina"`
}

// analyzeHeld takes one held sample apart in Limbo, if it has no analysis yet, and tells the owner what it is now ready.
func analyzeHeld(st immunity.Store, sha string) {
	es, err := st.Load()
	if err != nil {
		return
	}
	var e *immunity.Entry
	for i := range es {
		if es[i].SHA256 == sha {
			e = &es[i]
		}
	}
	if e == nil || e.Status != immunity.Held || (e.Analysis != nil && e.Analysis.Status == "done") {
		return
	}
	a, err := st.Analyze(sha, immunity.DefaultLimbo())
	if err != nil {
		fmt.Fprintln(os.Stderr, "heimdalld immunity: analysis of", sha, "not recorded:", err)
		return
	}
	fmt.Printf("analyzed %s in Limbo: %s\n", e.Original, a.Status)
	if a.Status == "done" {
		note := "Limbo analyzed " + e.Original + " in a sealed machine. The analysis is with the file in Settings > Security."
		if sarinaHere() {
			note += " Sarina's next review uses it."
		}
		notifyOwner(note)
	}
}

func runRequests(st immunity.Store) int {
	ents, err := os.ReadDir(RequestDir)
	if err != nil {
		return 0
	}
	_, contained := contain.ReadMarker(contain.MarkerPath)
	signed, behaviour := proofFuncs()
	done, analyzed, taken := 0, 0, 0
	sarinaNext := ""
	for _, ent := range ents {
		p := filepath.Join(RequestDir, ent.Name())
		// opened without following links, read at most 4 KiB
		var b []byte
		if f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0); err == nil {
			if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
				b, _ = io.ReadAll(io.LimitReader(f, 4096))
			}
			f.Close()
		}
		if os.Remove(p) != nil {
			// a folder (with something in it) would stay and set the path unit off again and again: remove the whole
			// entry; RemoveAll never follows a link
			_ = os.RemoveAll(p)
		}
		var r request
		if json.Unmarshal(b, &r) != nil {
			continue
		}
		if r.TakeLimbo != "" {
			if taken < 4 {
				taken++
				if e, err := st.TakeFromLimbo(immunity.LimboHeldDir, r.TakeLimbo, immunity.ClamAV); err != nil {
					fmt.Fprintln(os.Stderr, "heimdalld immunity: not taken from Limbo:", r.TakeLimbo, err)
				} else {
					fmt.Printf("taken from Limbo: %s %s\n", e.Status, e.SHA256)
					queueSarina(e)
				}
			}
			continue
		}
		if r.Sarina != "" {
			if sarinaNext == "" {
				sarinaNext = r.Sarina
			}
			continue
		}
		if r.Analyze != "" {
			if analyzed < 2 {
				analyzed++
				analyzeHeld(st, r.Analyze)
			}
			continue
		}
		if done >= 20 || r.ReleaseIfProven == "" {
			continue
		}
		done++
		if contained {
			fmt.Fprintln(os.Stderr, "heimdalld immunity: no release while Sarina is contained:", r.ReleaseIfProven)
			continue
		}
		e, err := st.ReleaseIfProven(r.ReleaseIfProven, signed, behaviour)
		if err != nil {
			fmt.Fprintln(os.Stderr, "heimdalld immunity: not released:", r.ReleaseIfProven, err)
			continue
		}
		why := strings.Join(strings.Fields(r.Why), " ")
		if len(why) > 200 {
			why = why[:200]
		}
		fmt.Println("released (" + e.ReleasedBy + "): " + e.Original)
		notifyOwner("Heimdall released " + e.Original + " from quarantine: " + e.ReleasedBy + ". Reason for the request: " + why)
	}
	if sarinaNext != "" {
		sarinaHeld(st, sarinaNext)
	}
	return 0
}

// newUnknown says whether a held file is one Sarina may be asked about by herself: held (or kept from Limbo), ClamAV does
// not know it, and she has not looked at it yet.
func newUnknown(e immunity.Entry) bool {
	return (e.Status == immunity.Held || e.Status == immunity.Suspect) && e.ClamAV == "" && e.Sarina == nil
}

// queueSarina leaves a request for Sarina's analysis of a new held file when the owner allows it without asking
// (sarina_analysis "auto"). Root's run-requests checks everything again: the request only names the file.
func queueSarina(e immunity.Entry) {
	if newUnknown(e) && heimdallConfig().SarinaAnalysisMode() == "auto" {
		_ = immunity.QueueSarina(RequestDir, e.SHA256)
	}
}

// sarinaHeld runs a queued request for Sarina's analysis, if the switch still allows it and the file still qualifies.
func sarinaHeld(st immunity.Store, sha string) {
	if heimdallConfig().SarinaAnalysisMode() != "auto" {
		fmt.Fprintln(os.Stderr, "heimdalld immunity: Sarina is not asked by herself (sarina_analysis is not \"auto\"):", sha)
		return
	}
	es, err := st.Load()
	if err != nil {
		return
	}
	for _, e := range es {
		if e.SHA256 == sha {
			if newUnknown(e) {
				askSarina(st, sha, "auto")
			}
			return
		}
	}
}

// askSarina has Sarina analyse a held file now (the owner's `analyze --sarina`, or a queued request): the switch, her
// presence and containment are checked first; then the sample is lent to her sandbox, she is asked in a session whose only
// tool is reverse_engineer, and what she said is kept with the held file and shown labelled as hers.
func askSarina(st immunity.Store, sha, trigger string) int {
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "heimdalld immunity:", err); return 1 }
	cfg := heimdallConfig()
	if cfg.SarinaAnalysisMode() == "off" {
		return fail(errors.New("Heimdall isn't allowed to ask Sarina: sarina_analysis is off in /etc/heimdall/config.json (with \"ask\", you can ask her yourself)"))
	}
	if cfg.SarinaURL == "" || !sarinaInstalled(cfg) {
		return fail(errors.New("Sarina isn't set up for Heimdall (sarina_url in /etc/heimdall/config.json)"))
	}
	if _, contained := contain.ReadMarker(contain.MarkerPath); contained {
		return fail(errors.New("Sarina is contained, so she can't be asked until you release her"))
	}
	token := cfg.SarinaToken
	if token == "" {
		token = os.Getenv("HEIMDALL_SARINA_TOKEN")
	}
	client, err := response.NewSarina(cfg.SarinaURL, token, cfg.SarinaCwd)
	if err != nil {
		return fail(err)
	}
	client.SetTimeout(immunity.DefaultSarinaWait)
	rules := ruleDrafts()
	a, err := st.AnalyseWithSarina(context.Background(), sha, immunity.SarinaJob{Share: immunity.DefaultSarinaShare, Analyst: client, Trigger: trigger, Rules: &rules,
		Library: immunity.DefaultSarinaLibrary})
	if err != nil {
		return fail(err)
	}
	fmt.Printf("Sarina's analysis: %s\n", a.Status)
	if a.Error != "" {
		fmt.Println(a.Error)
	}
	if a.Output != "" {
		fmt.Println("--- what Sarina says (her reading of an untrusted file: evidence, not a verdict) ---")
		fmt.Println(strings.TrimRight(a.Output, "\n"))
		fmt.Println("---")
	}
	if a.RuleDraft != "" {
		fmt.Printf("her YARA rule is draft %s: sudo heimdalld immunity rule test %s (nothing uses it until you approve it)\n", a.RuleDraft, a.RuleDraft)
	}
	if a.Status != "done" {
		return 1
	}
	notifyOwner("Sarina finished analyzing a file in quarantine. Her analysis is with the file in Settings > Security. She read an untrusted file, so take it as evidence, not a verdict.")
	return 0
}

func printConfirmed(e immunity.Entry) int {
	switch e.Status {
	case immunity.Reference:
		fmt.Printf("ClamAV already detects it (%s), so there's nothing new to learn. The sample is kept\n", e.ClamAV)
	case immunity.Immune:
		reloadClamd()
		fmt.Printf("learned: from now on, every scan reports a copy of it as %s\n", e.Name())
	}
	return 0
}

func immunityUsage() {
	fmt.Fprint(os.Stderr, strings.TrimLeft(`
heimdalld immunity: malware Heimdall has learned that ClamAV (the reference) doesn't detect (see docs/IMMUNITY.md)
  heimdalld immunity hold --reason WHY FILE     quarantine it: ClamAV checks it at once, and you're told and decide (sudo)
  heimdalld immunity take-limbo SHA256          keep a copy of a file Limbo held at a guest's exchange (sudo; never run)
  heimdalld immunity release SHA256             it's good: put it back exactly as it was (sudo; Settings asks for the password)
  heimdalld immunity release-if-proven SHA256   put it back only if Heimdall can prove it was there before (sudo)
  heimdalld immunity add --reason WHY FILE      it's malware: quarantine it, and learn it if ClamAV doesn't detect it (sudo)
  heimdalld immunity suspect --reason WHY FILE  only keep it, for later (sudo); containments do this with their evidence
  heimdalld immunity confirm SHA256             a file in quarantine or a suspect is malware: learn it (sudo)
  heimdalld immunity analyze SHA256             analyze a kept sample in Limbo's sealed machine now (sudo; quarantine queues it)
  heimdalld immunity analyze --sarina SHA256    ask Sarina for a static analysis (sudo; sarina_analysis "ask" or "auto")
  heimdalld immunity inventory                  check the programs outside the packages again (sudo; runs daily by itself)
  heimdalld immunity list [--json]              held, immune (learned), reference (ClamAV's), released, and suspect (sudo)
  heimdalld immunity forget SHA256              a mistake: delete the sample and its fingerprint (sudo)
  heimdalld immunity check FILE                 has Heimdall learned this file? (any user; exit 1 if it has)
`, "\n"))
}
