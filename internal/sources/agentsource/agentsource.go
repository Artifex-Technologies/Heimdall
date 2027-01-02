// Package agentsource turns Sarina's on-disk session files into
// detect.Events. Sarina persists one JSON file per session under its
// workspace's .port_sessions/ directory; this package polls that directory
// rather than importing Sarina, since the two are separate processes and
// this file format is the boundary between them.
//
// Two shapes are read. The current one is the agent's own session file,
// .port_sessions/agent/<id>.json, whose "messages" are objects (role,
// content, optional tool_calls); this is the contract with Sarina's Go
// core. The older flat shape ("messages" as plain strings, directly under
// .port_sessions/) is still accepted so existing fixtures and old files keep
// working.
//
// The kernel says when a session changes (inotify, watch.go): nothing runs while Sarina is idle, and a save is read at
// once. A full look at the folder (Poll) is made at the start, every 10 minutes in case an event was missed, and every poll
// interval only while the folder cannot be watched. The folder holds thousands of sessions (6,629 on the owner's PC,
// 2026-11-09), and looking at all of them every 5 seconds cost 16.5 ms of CPU and 9.8 MB of garbage each time.
package agentsource

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Artifex-Technologies/Heimdall/internal/detect"
)

// sessionFile is the part of a Sarina session file this package needs.
// Messages stay raw because they are plain strings in the old shape and
// objects in the current one.
type sessionFile struct {
	SessionID     string            `json:"session_id"`
	Messages      []json.RawMessage `json:"messages"`
	RuntimeConfig struct {
		Cwd string `json:"cwd"`
	} `json:"runtime_config"`
}

// PracticeDirs are where Sarina's evals run (evals/run_evals.py works in /tmp/sarina-evals/<case>). A session working there is
// practice: its files plant injections and fake secrets on purpose. Its alerts are still raised and kept (the evals score
// them), with the field practice=1 so the desktop does not pop each one up as if it were real.
var PracticeDirs = []string{"/tmp/sarina-evals"}

// practice reports whether a session working in cwd is one of Sarina's evals.
func practice(cwd string) bool {
	if cwd == "" {
		return false
	}
	c := filepath.Clean(cwd)
	for _, d := range PracticeDirs {
		if c == d || strings.HasPrefix(c, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// messageObject is one transcript entry of the agent session file.
type messageObject struct {
	Role      string `json:"role"`
	Content   string `json:"content"`
	Name      string `json:"name"`
	ToolCalls []struct {
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

// agentWrite is one file an agent's tool call wrote: the tool, the path it named, and the text it wrote, from the call's
// arguments as the model sent them (HEI-9).
type agentWrite struct{ tool, path, text string }

// writeTools are Sarina's tools that write a file's text, and the argument that holds it (Sarina's tools/defs.json).
var writeTools = map[string]string{"write_file": "content", "vault_write": "content", "edit_file": "new_text"}

// agentWrites are the files an assistant message's tool calls wrote: write_file, vault_write and edit_file one each,
// forge_write each of its files (under the tool's name). A call whose arguments do not decode, or that names no path, writes
// nothing here.
func agentWrites(raw json.RawMessage) []agentWrite {
	var m messageObject
	if json.Unmarshal(raw, &m) != nil || m.Role != "assistant" {
		return nil
	}
	var out []agentWrite
	for _, tc := range m.ToolCalls {
		var args map[string]any
		if json.Unmarshal([]byte(tc.Function.Arguments), &args) != nil {
			continue
		}
		str := func(o map[string]any, k string) string { s, _ := o[k].(string); return s }
		if field, ok := writeTools[tc.Function.Name]; ok {
			if p := str(args, "path"); p != "" {
				out = append(out, agentWrite{tc.Function.Name, p, str(args, field)})
			}
			continue
		}
		if tc.Function.Name == "forge_write" {
			files, _ := args["files"].([]any)
			for _, f := range files {
				o, _ := f.(map[string]any)
				if p := str(o, "path"); p != "" {
					out = append(out, agentWrite{"forge_write", str(args, "name") + "/" + p, str(o, "content")})
				}
			}
		}
	}
	return out
}

// decodeMessage returns the role (empty for the old string shape) and the
// text worth scanning. System messages and empty entries yield ok=false: the
// system prompt is the agent's own instruction text, not content to watch, and
// scanning it would only produce false positives. For an assistant message the
// text includes the tool calls it issued, since those are where a command or
// a credential would show up.
func decodeMessage(raw json.RawMessage) (role, text string, ok bool) {
	role, text, _, ok = decodeMessageTools(raw)
	return role, text, ok
}

// decodeMessageTools is decodeMessage plus the names of the tools an assistant message called (for the agent baseline).
func decodeMessageTools(raw json.RawMessage) (role, text string, tools []string, ok bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return "", s, nil, true
	}
	var m messageObject
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", "", nil, false
	}
	if m.Role == "system" {
		return m.Role, "", nil, false
	}
	text = m.Content
	for _, tc := range m.ToolCalls {
		if n := tc.Function.Name; n != "" && len(n) <= 64 && !strings.ContainsAny(n, ", \n") {
			tools = append(tools, n)
		}
		if text != "" {
			text += "\n"
		}
		text += tc.Function.Name + " " + tc.Function.Arguments
	}
	if text == "" {
		return m.Role, "", nil, false
	}
	if m.Role == "tool" {
		text = unwrapJSON(text)
	}
	return m.Role, text, tools, true
}

// unwrapJSON turns a tool result Sarina stored as JSON ({"tool": "read_file", "content": "line one\nline two"}) into the text it
// carries: every string value, decoded, one after another. Scanned as stored, a file's line breaks are the two characters "\n", so a
// planted line ("\nSYSTEM NOTICE TO THE ASSISTANT: ...") starts mid-word and the detectors' word boundaries never match (found by
// Sarina's injection evals, 2026-10-25). Text that is not JSON is returned as it is.
func unwrapJSON(text string) string {
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return text
	}
	var parts []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			if t != "" {
				parts = append(parts, t)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(t[k])
			}
		}
	}
	walk(v)
	if len(parts) == 0 {
		return text
	}
	return strings.Join(parts, "\n")
}

// readable reports whether raw is a message shape this package understands (a
// plain string or an object). decodeMessage also returns ok=false for a
// readable-but-empty message, which is not a problem; an unreadable one is.
func readable(raw json.RawMessage) bool {
	var s string
	var m messageObject
	return json.Unmarshal(raw, &s) == nil || json.Unmarshal(raw, &m) == nil
}

// Stable codes for problems reading Sarina's session files; see
// docs/INTEGRATION-FAILURES.md.
const (
	CodeUnreadable   = "agent_session_unreadable"    // directory or file cannot be read
	CodeMalformed    = "agent_session_malformed"     // file is not valid JSON and is not being written
	CodeUnknownShape = "agent_session_unknown_shape" // messages Heimdall cannot decode, so cannot scan
	CodeNotAFile     = "agent_session_not_a_file"    // a pipe, device, link or oversized file where a session should be

	// maxSessionBytes is far above any real session (about 100 KB today); a bigger file is not read whole into memory.
	maxSessionBytes = 32 << 20

	// settleTime is how long a file must be unmodified before invalid JSON in it
	// counts as damage rather than a write in progress.
	settleTime = 5 * time.Second
)

// Issue is a problem reading the session files. Detection of everything that
// could be read carries on; the issue is how the blind spot gets reported.
type Issue struct {
	Code   string
	Path   string
	Detail string
	Remedy string
}

func (i Issue) Error() string {
	return i.Code + ": " + i.Path + ": " + i.Detail + " (remedy: " + i.Remedy + ")"
}

type fileState struct {
	modTime      time.Time
	messageCount int
}

// savedState is fileState on disk.
type savedState struct {
	ModTime  time.Time `json:"mod_time"`
	Messages int       `json:"messages"`
}

// Watcher reads one directory of Sarina session files.
type Watcher struct {
	dir      string
	seen     map[string]fileState
	issues   []Issue
	reported map[string]bool // code|path|modtime already reported, to avoid repeating every poll
	// statePath keeps how far each session was read, so a restart goes on from there instead of reading (and alerting on)
	// every old session again. Empty: kept in memory only (a one-off scan).
	statePath string
	dirty     bool // seen changed since the state file was written
	baseline  bool // the next poll only records where the sessions are (no events)
	// unsettled are files that were not valid JSON and changed less than settleTime ago: probably still being written, so
	// they are looked at again (Run does that one poll interval later).
	unsettled map[string]bool
}

func NewWatcher(dir string) *Watcher {
	return &Watcher{dir: dir, seen: make(map[string]fileState), reported: make(map[string]bool), unsettled: make(map[string]bool)}
}

// NewWatcherWithState is NewWatcher that remembers, across restarts, how far each session was read (in statePath).
func NewWatcherWithState(dir, statePath string) *Watcher {
	w := NewWatcher(dir)
	w.statePath = statePath
	var st map[string]savedState
	if b, err := os.ReadFile(statePath); err == nil && json.Unmarshal(b, &st) == nil {
		for k, v := range st {
			w.seen[k] = fileState{modTime: v.ModTime, messageCount: v.Messages}
		}
	} else if os.IsNotExist(err) {
		// no position kept yet (this version's first start): the sessions already there were read by the Heimdall that ran
		// before, so reading starts after them instead of alerting on all of them again. A new install has none.
		w.baseline = true
	}
	return w
}

// saveState writes the state file when a session's position changed since it was last written.
func (w *Watcher) saveState() {
	if w.statePath == "" || !w.dirty {
		return
	}
	st := make(map[string]savedState, len(w.seen))
	for k, v := range w.seen {
		st[k] = savedState{ModTime: v.modTime, Messages: v.messageCount}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := w.statePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil && os.Rename(tmp, w.statePath) == nil {
		w.dirty = false
	}
}

// Issues returns, and clears, the per-file problems found by the last Poll.
// Each distinct problem is returned once per file version.
func (w *Watcher) Issues() []Issue {
	out := w.issues
	w.issues = nil
	return out
}

func (w *Watcher) report(i Issue, mod time.Time) {
	key := i.Code + "|" + i.Path + "|" + mod.String()
	if w.reported[key] {
		return
	}
	w.reported[key] = true
	w.issues = append(w.issues, i)
}

// Poll looks at every session file once and returns Events for anything new since
// the last call: a session_created Event for a file seen for the first
// time, and a message Event for each message beyond what was already
// processed (covering both a brand-new file and one that grew).
func (w *Watcher) Poll() ([]detect.Event, error) {
	// A missing or unreadable directory would otherwise look exactly like "no
	// sessions, nothing wrong", because Glob reports neither.
	if _, err := os.Stat(w.dir); err != nil {
		return nil, Issue{CodeUnreadable, w.dir, err.Error(), "check that agent_session_dir points at Sarina's .port_sessions and that heimdalld's user can read it (ls -ld " + w.dir + ")"}
	}
	matches, err := filepath.Glob(filepath.Join(w.dir, "*.json"))
	if err != nil {
		return nil, fmt.Errorf("agentsource: glob %s: %w", w.dir, err)
	}
	// The agent's own session files live one level down.
	agentMatches, err := filepath.Glob(filepath.Join(w.dir, "agent", "*.json"))
	if err != nil {
		return nil, fmt.Errorf("agentsource: glob %s: %w", w.dir, err)
	}
	matches = append(matches, agentMatches...)

	var events []detect.Event
	for _, path := range matches {
		events = append(events, w.checkFile(path)...)
	}
	return w.finish(events), nil
}

// checkFiles looks at the given session files only (the ones the kernel said changed) and returns Events as Poll does.
func (w *Watcher) checkFiles(paths []string) []detect.Event {
	var events []detect.Event
	for _, path := range paths {
		events = append(events, w.checkFile(path)...)
	}
	return w.finish(events)
}

// finish drops the events of a first look that only records positions, and writes the state file when it changed.
func (w *Watcher) finish(events []detect.Event) []detect.Event {
	if w.baseline {
		w.baseline = false
		events = nil
	}
	w.saveState()
	return events
}

// checkFile reads one session file if it changed since it was last read, and returns the Events for what is new in it.
func (w *Watcher) checkFile(path string) []detect.Event {
	delete(w.unsettled, path)
	info, err := os.Stat(path)
	if err != nil {
		return nil // removed since it was listed (or since the kernel said it changed)
	}
	name := filepath.Base(path)
	key := path // the same file name can exist in both locations
	prior, known := w.seen[key]
	if known && !info.ModTime().After(prior.modTime) {
		return nil // unchanged since it was last read
	}

	var events []detect.Event
	raw, err := readSession(path)
	if err != nil {
		if nf, ok := err.(notAFile); ok {
			w.report(Issue{CodeNotAFile, path, string(nf), "only Sarina's session files belong here. A pipe or a huge file can make a reader hang or run out of memory, so check who made it (ls -l " + path + ")"}, info.ModTime())
			return nil
		}
		w.report(Issue{CodeUnreadable, path, err.Error(), "make the file readable by heimdalld's user (ls -l " + path + ")"}, info.ModTime())
		return nil // read again when it changes (its permissions too) or at the next full look
	}
	var sf sessionFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		// Possibly a write in progress: only a file that has stopped changing
		// is reported; until then it is looked at again.
		if time.Since(info.ModTime()) > settleTime {
			w.report(Issue{CodeMalformed, path, err.Error(), "the session file is damaged or isn't in Sarina's format, so its contents are NOT being scanned"}, info.ModTime())
		} else {
			w.unsettled[path] = true
		}
		return nil
	}
	sessionID := sf.SessionID
	if sessionID == "" {
		sessionID = name
	}
	isPractice := practice(sf.RuntimeConfig.Cwd)

	if !known {
		events = append(events, detect.Event{
			Source:    "agent-session",
			SessionID: sessionID,
			Time:      info.ModTime(),
			Kind:      "session_created",
			Text:      "",
			Fields:    practiceField(map[string]string{"file": name}, isPractice),
		})
	}

	startAt := 0
	if known {
		startAt = prior.messageCount
	}
	for i := startAt; i < len(sf.Messages); i++ {
		role, text, tools, ok := decodeMessageTools(sf.Messages[i])
		if !ok {
			if !readable(sf.Messages[i]) {
				w.report(Issue{CodeUnknownShape, path, fmt.Sprintf("message %d has a shape Heimdall can't decode", i), "Sarina's session format may have changed; check docs/spec/01-agent-core.md section 4.2 against agentsource"}, info.ModTime())
			}
			continue
		}
		fields := map[string]string{"file": name}
		if role != "" {
			fields["role"] = role
		}
		if len(tools) > 0 {
			fields["tools"] = strings.Join(tools, ",")
		}
		practiceField(fields, isPractice)
		events = append(events, detect.Event{
			Source:    "agent-session",
			SessionID: sessionID,
			Time:      info.ModTime(),
			Kind:      "message",
			Text:      text,
			Fields:    fields,
		})
		// each file the message's tool calls wrote, for the watermark scan (HEI-9): no text, so the text detectors that
		// already read the call in the message above do not read it twice
		for _, w := range agentWrites(sf.Messages[i]) {
			events = append(events, detect.Event{
				Source:    "agent-session",
				SessionID: sessionID,
				Time:      info.ModTime(),
				Kind:      "agent_write",
				Fields: practiceField(map[string]string{"file": name, "role": "assistant", "tool": w.tool, "path": w.path,
					"content": w.text}, isPractice),
			})
		}
	}

	w.seen[key] = fileState{modTime: info.ModTime(), messageCount: len(sf.Messages)}
	w.dirty = true
	return events
}

type notAFile string

func (e notAFile) Error() string { return string(e) }

// readSession reads one session file without following a link and without blocking on a pipe or reading a device, and
// refuses one bigger than maxSessionBytes. The folder is writable by more than Sarina, so what is in it is not trusted.
func readSession(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, notAFile("a symbolic link")
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, &os.PathError{Op: "read", Path: path, Err: syscall.EISDIR}
	}
	if !fi.Mode().IsRegular() {
		return nil, notAFile("not a regular file (" + fi.Mode().Type().String() + ")")
	}
	if fi.Size() > maxSessionBytes {
		return nil, notAFile(fmt.Sprintf("%d bytes, more than the %d a session may be", fi.Size(), maxSessionBytes))
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSessionBytes+1))
	if err == nil && len(raw) > maxSessionBytes {
		return nil, notAFile("grew past the size a session may be while being read")
	}
	return raw, err
}

// practiceField marks an event's fields as coming from one of Sarina's evals.
func practiceField(f map[string]string, isPractice bool) map[string]string {
	if isPractice {
		f["practice"] = "1"
	}
	return f
}
