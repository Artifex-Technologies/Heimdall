package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fake struct{}

func (fake) Name() string    { return "fake" }
func (fake) Available() bool { return true }
func (fake) ScanFile(_ context.Context, p string) (Result, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return Result{Path: p}, err
	}
	if strings.Contains(string(raw), "EVIL") {
		return Result{Path: p, Infected: true, Signature: "Test.Evil"}, nil
	}
	return Result{Path: p}, nil
}

func write(t *testing.T, dir, name, body string) string {
	p := filepath.Join(dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseClamOutput(t *testing.T) {
	r := ParseClamOutput("/a", "/a: Eicar-Signature FOUND\n")
	if !r.Infected || r.Signature != "Eicar-Signature" {
		t.Fatalf("%+v", r)
	}
	if r := ParseClamOutput("/a", "/a: OK\n"); r.Infected || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	if r := ParseClamOutput("/a", "/a: Can't open file ERROR\n"); r.Error == "" {
		t.Fatalf("%+v", r)
	}
}

// One file can have two lines: a limit ClamAV stopped at or a signature, and then "Virus(es) detected ERROR". The worse answer
// counts, in whatever order they come (HEI-117).
func TestTwoAnswersAboutOneFile(t *testing.T) {
	const limit, virus, sig = "Heuristics.Limits.Exceeded.MaxFileSize FOUND", "Virus(es) detected ERROR", "Test.Virus FOUND"
	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"limit":           {[]string{limit, virus}, "Heuristics.Limits.Exceeded.MaxFileSize"},
		"find":            {[]string{sig, virus}, "Test.Virus"},
		"limit then find": {[]string{limit, sig, virus}, "Test.Virus"},
		"find then limit": {[]string{sig, limit, virus}, "Test.Virus"},
		"find then OK":    {[]string{sig, "OK"}, "Test.Virus"},
		// the first line is a neighbour's name: "evil: Excluded", a line break, and more
		"excluded then find": {[]string{"Excluded", sig, "Virus(es) detected ERROR"}, "Test.Virus"},
	} {
		out := ""
		for _, l := range tc.lines {
			out += "/x/f: " + l + "\n"
		}
		if r := ParseClamOutput("/x/f", out); !r.Infected || r.Signature != tc.want {
			t.Errorf("%s: one file: %+v", name, r)
		}
		dir := t.TempDir()
		script := filepath.Join(dir, "clamscan")
		os.WriteFile(filepath.Join(dir, "out"), []byte(out), 0o644)
		os.WriteFile(script, []byte("#!/bin/sh\ncat '"+dir+"/out'\nexit 1\n"), 0o755)
		r := (&ClamAV{bin: script}).ScanBatch(context.Background(), []string{"/x/f"})[0]
		if !r.Infected || r.Signature != tc.want || r.Error != "" {
			t.Errorf("%s: a batch: %+v", name, r)
		}
	}
}

// clamdscan says "OK" for a path clamd.conf excludes and for a link (a file can become one after it was collected), and scans
// neither (HEI-121). The stand-in answers as clamdscan 1.5.5 does, the exclusion with --verbose only.
func TestAnAnswerThatScannedNothingIsNeverClean(t *testing.T) {
	dir := t.TempDir()
	clean, excluded, link := write(t, dir, "clean", "fine"), write(t, dir, "excluded", "fine"), filepath.Join(dir, "link")
	if err := os.Symlink("clean", link); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "clamdscan")
	os.WriteFile(bin, []byte(`#!/bin/sh
v=
for a; do
  case "$a" in
    --verbose) v=1 ;;
    --*) ;;
    */excluded) [ -z "$v" ] || echo "$a: Excluded"; echo "$a: OK" ;;
    *) echo "$a: OK" ;;
  esac
done
`), 0o755)
	c := &ClamAV{bin: bin}
	r := c.ScanBatch(context.Background(), []string{clean, excluded, link})
	if r[0].Error != "" || r[1].Error != excludedError || r[2].Error != linkError {
		t.Errorf("a batch: %+v", r)
	}
	for p, ok := range map[string]bool{clean: true, excluded: false, link: false} {
		if r, err := c.ScanFile(context.Background(), p); (err == nil) != ok {
			t.Errorf("one file: %+v %v", r, err)
		}
	}
}

func TestExcluder(t *testing.T) {
	e := Excluder{Patterns: []string{"/home/u/Games", "*.iso", "/x/file.bin", ""}}
	for p, want := range map[string]bool{
		"/home/u/Games":              true,
		"/home/u/Games/a/b":          true,
		"/home/u/GamesExtra/a":       false, // a prefix of the name is not the folder
		"/home/u/Downloads/disk.iso": true,
		"/x/file.bin":                true,
		"/x/file.bin2":               false,
		"/home/u/Downloads/a.txt":    false,
	} {
		if got := e.Match(p); got != want {
			t.Errorf("%s: got %v want %v", p, got, want)
		}
	}
}

func TestCollectRunAndState(t *testing.T) {
	dir := t.TempDir()
	good := write(t, dir, "docs/a.txt", "hello")
	bad := write(t, dir, "docs/b.txt", "xx EVIL xx")
	write(t, dir, "games/c.txt", "EVIL but excluded")
	write(t, dir, "big.bin", strings.Repeat("z", 5000))
	statePath := filepath.Join(t.TempDir(), "state.json")
	st := LoadState(statePath)
	opts := Options{Exclude: Excluder{Patterns: []string{filepath.Join(dir, "games")}}, MaxBytes: 1000, State: st}

	files, err := Collect([]string{dir}, opts)
	if err != nil || len(files) != 2 || files[0] != good || files[1] != bad {
		t.Fatalf("collect: %v %v", err, files)
	}
	res := Run(context.Background(), fake{}, files, st)
	if len(res) != 2 || res[0].Infected || !res[1].Infected || res[1].Signature != "Test.Evil" {
		t.Fatalf("results: %+v", res)
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}

	// a second run, from the saved state: nothing changed, so nothing to scan
	again, _ := Collect([]string{dir}, Options{Exclude: opts.Exclude, MaxBytes: 1000, State: LoadState(statePath)})
	if len(again) != 0 {
		t.Fatalf("unchanged files were scanned again: %v", again)
	}
	// a changed file is scanned again
	write(t, dir, "docs/a.txt", "hello, changed")
	again, _ = Collect([]string{dir}, Options{Exclude: opts.Exclude, MaxBytes: 1000, State: LoadState(statePath)})
	if len(again) != 1 || again[0] != good {
		t.Fatalf("changed file: %v", again)
	}
}

func TestUnavailableScannerReportsAnError(t *testing.T) {
	c := &ClamAV{}
	if c.Available() {
		t.Fatal("no binary means unavailable")
	}
	if _, err := c.ScanFile(context.Background(), "/x"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestClamAVWithAStandInProgram(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "clamscan")
	os.WriteFile(script, []byte(`#!/bin/sh
code=0
seen=0
for a; do
  [ "$a" = "--" ] && seen=1 && continue
  [ $seen = 1 ] || continue
  case "$a" in
    *bad*) echo "$a: Test.Virus FOUND"; [ $code = 0 ] && code=1 ;;
    *broken*) echo "$a: Can't open file ERROR"; code=2 ;;
    *missing*) ;;
    *) echo "$a: OK" ;;
  esac
done
exit $code
`), 0o755)
	c := &ClamAV{bin: script}
	if r, err := c.ScanFile(context.Background(), "/x/fine.txt"); err != nil || r.Infected {
		t.Fatalf("clean: %+v %v", r, err)
	}
	if r, err := c.ScanFile(context.Background(), "/x/bad.exe"); err != nil || !r.Infected || r.Signature != "Test.Virus" {
		t.Fatalf("found: %+v %v", r, err)
	}
	if _, err := c.ScanFile(context.Background(), "/x/broken.bin"); err == nil {
		t.Fatal("an unreadable file must be an error, not a clean result")
	}
	// one run for several files
	r := c.ScanBatch(context.Background(), []string{"/x/fine.txt", "/x/bad.exe", "/x/broken.bin", "/x/missing.dat"})
	if r[0].Infected || r[0].Error != "" || !r[1].Infected || r[1].Signature != "Test.Virus" || r[2].Error == "" || r[3].Error == "" {
		t.Fatalf("batch: %+v", r)
	}
}

func TestNewSignaturesMeanEverythingIsScannedAgain(t *testing.T) {
	st := &State{Files: map[string]stamp{"/a": {1, 2}}}
	st.UseSignatures("")
	if len(st.Files) != 1 {
		t.Fatal("same (no) signatures: kept")
	}
	st.UseSignatures("64:123")
	if len(st.Files) != 0 || st.Signatures != "64:123" {
		t.Fatal("new signatures: forgotten")
	}
}
