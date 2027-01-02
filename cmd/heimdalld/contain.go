package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Artifex-Technologies/Heimdall/internal/config"
	"github.com/Artifex-Technologies/Heimdall/internal/contain"
	"github.com/Artifex-Technologies/Heimdall/internal/immunity"
	"github.com/Artifex-Technologies/Heimdall/internal/trust"
)

func cmdContain(args []string) int {
	if len(args) == 0 {
		containUsage()
		return 2
	}
	marker := contain.MarkerPath
	if p := os.Getenv("HEIMDALL_CONTAIN_MARKER"); p != "" {
		marker = p // tests
	}
	needRoot := func() bool {
		if os.Geteuid() != 0 && os.Getenv("HEIMDALL_CONTAIN_MARKER") == "" {
			fmt.Fprintln(os.Stderr, "heimdalld contain: this needs an administrator (use sudo)")
			return false
		}
		return true
	}
	logger := log.New(os.Stderr, "heimdalld contain: ", 0)
	runner := func() *contain.Runner {
		// her sessions, kept as evidence: the folder Heimdall watches, and each user's own
		var sessions []string
		if cfg, err := config.Load("/etc/heimdall/config.json"); err == nil && cfg.AgentSessionDir != "" {
			sessions = append(sessions, cfg.AgentSessionDir)
		}
		homes, _ := filepath.Glob("/home/*/.sarina/sessions")
		sessions = append(sessions, homes...)
		imm := immunity.Default()
		return &contain.Runner{Sys: contain.Real{Trust: trust.Store{Dir: trust.DefaultDir}, SessionDirs: sessions, Immunity: &imm}, MarkerPath: marker,
			Log: func(s string) { logger.Println(s) }}
	}
	switch args[0] {
	case "evidence":
		// the saved collections, newest first (root: they are root-only)
		ents, err := os.ReadDir(contain.EvidenceDir)
		if err != nil {
			fmt.Println("no evidence has been saved (or you need sudo to read it)")
			return 0
		}
		for i := len(ents) - 1; i >= 0; i-- {
			fmt.Println(filepath.Join(contain.EvidenceDir, ents[i].Name()))
		}
		return 0
	case "status":
		m, locked := contain.ReadMarker(marker)
		cfg := contain.LoadConfig(contain.ConfigPath)
		if !locked {
			fmt.Println("Sarina: not contained")
		} else {
			fmt.Printf("Sarina: %s since %s\nreason: %s\n", m.Level, m.Since.Local().Format("2006-01-02 15:04"), m.Reason)
		}
		fmt.Printf("automatic containment: %s\nautomatic emergency: %s\n", onOff(cfg.AutoContain), onOff(cfg.AutoEmergency))
		if locked {
			return 1
		}
		return 0
	case "now":
		fs := flag.NewFlagSet("contain now", flag.ContinueOnError)
		reason := fs.String("reason", "you asked for it", "why (saved with the lock)")
		escalate := fs.Bool("escalate", false, "if Sarina isn't contained after a minute, continue with the emergency step")
		if fs.Parse(args[1:]) != nil || !needRoot() {
			return 2
		}
		if err := runner().Run(contain.Request{Reason: *reason}, contain.Config{}, *escalate); err != nil {
			logger.Println(err)
			return 1
		}
		return 0
	case "emergency":
		fs := flag.NewFlagSet("contain emergency", flag.ContinueOnError)
		yes := fs.Bool("yes", false, "really do it: this closes the desktop and every game without saving, and restarts your computer")
		reason := fs.String("reason", "you asked for the emergency step", "why (saved with the lock)")
		if fs.Parse(args[1:]) != nil || !needRoot() {
			return 2
		}
		if !*yes {
			fmt.Fprintln(os.Stderr, "heimdalld contain emergency: this closes the desktop and every app that uses the graphics card without saving, resets the card, and restarts your computer. To do it, add --yes")
			return 2
		}
		if err := runner().Emergency(*reason); err != nil {
			logger.Println(err)
			return 1
		}
		return 0
	case "run-request":
		// the root unit (heimdall-contain.service), when heimdalld asked
		if !needRoot() {
			return 2
		}
		b, err := os.ReadFile(contain.RequestPath)
		if err != nil {
			return 0
		}
		_ = os.Remove(contain.RequestPath)
		var req contain.Request
		if json.Unmarshal(b, &req) != nil || strings.TrimSpace(req.Reason) == "" {
			logger.Println("ignored an unreadable request")
			return 1
		}
		cfg := contain.LoadConfig(contain.ConfigPath)
		if !cfg.AutoContain {
			logger.Println("ignored a request: automatic containment is off (" + contain.ConfigPath + ")")
			return 0
		}
		req.Auto = true // whatever the file says: it came from heimdalld
		if len(req.Reason) > 300 {
			req.Reason = req.Reason[:300]
		}
		if err := runner().Run(req, cfg, false); err != nil {
			logger.Println(err)
			return 1
		}
		return 0
	case "release":
		// put back the approved behaviour files, then lift the lock (root: Settings asks for the password)
		if !needRoot() {
			return 2
		}
		st := trust.Store{Dir: trust.DefaultDir}
		if _, err := st.Load(); err == nil {
			back, err := st.Restore(nil)
			for _, r := range back {
				fmt.Printf("restored %s (it was %s)\n", r.Path, r.Why)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "heimdalld contain: couldn't restore the approved files, so the lock stays:", err)
				return 1
			}
		} else {
			fmt.Println("no signed list (heimdalld trust init), so there's nothing to restore")
		}
		if err := contain.Release(marker); err != nil {
			fmt.Fprintln(os.Stderr, "heimdalld contain:", err)
			return 1
		}
		// what the containment held and Heimdall can prove was there before (the owner's signature, or the inventory a day before)
		// goes back now; the rest stays held for the owner to judge
		imm := immunity.Default()
		signed, behaviour := proofFuncs()
		if es, err := imm.Load(); err == nil {
			for _, e := range es {
				if e.Status != immunity.Held || e.Source != "containment" {
					continue
				}
				if r, err := imm.ReleaseIfProven(e.SHA256, signed, behaviour); err == nil {
					fmt.Printf("put back %s (%s)\n", r.Original, r.ReleasedBy)
				} else {
					fmt.Printf("still held, for you to judge: %s\n", e.Original)
				}
			}
		}
		if os.Getenv("HEIMDALL_CONTAIN_MARKER") == "" {
			_ = exec.Command("systemctl", "start", "ollama.service").Run()
		}
		fmt.Println("released: Sarina can start again")
		return 0
	}
	containUsage()
	return 2
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off (" + contain.ConfigPath + ")"
}

func containUsage() {
	fmt.Fprint(os.Stderr, strings.TrimLeft(`
heimdalld contain: stop a compromised AI agent (see docs/CONTAIN.md)
  heimdalld contain status                    is Sarina contained, and what can Heimdall do by itself
  heimdalld contain now [--reason R] [--escalate]
                                              unload the models, stop Sarina, and lock her out (sudo); --escalate: the
                                              emergency step follows if she isn't contained after a minute
  heimdalld contain emergency --yes           the last resort (sudo): restore the approved files, close everything on the
                                              graphics card (games and the desktop too), reset the card, and restart
  heimdalld contain evidence                  the saved evidence folders (sudo): what ran, connections, logs, sessions,
                                              and copies of the unapproved files
  heimdalld contain release                   restore the approved files and remove the lock (sudo)
`, "\n"))
}
