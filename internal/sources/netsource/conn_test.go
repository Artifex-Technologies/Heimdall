package netsource

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Artifex-Technologies/Heimdall/internal/detect"
)

// A fake /proc: one process (pid 4242, "curl", in app slice lapp_demo) holding socket 777, which is an established
// connection to 5.0.0.10:443 (hex 0A000005:01BB); and a loopback connection that must be ignored.
func fakeProc(t *testing.T) string {
	root := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "net"), 0o755))
	must(os.WriteFile(filepath.Join(root, "net/tcp"), []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:C000 0A000005:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 777 1 0000000000000000 20 4 30 10 -1
   1: 0100007F:C001 0100007F:223D 01 00000000:00000000 00:00000000 00000000  1000        0 778 1 0000000000000000 20 4 30 10 -1
`), 0o644))
	pid := filepath.Join(root, "4242")
	must(os.MkdirAll(filepath.Join(pid, "fd"), 0o755))
	must(os.Symlink("socket:[777]", filepath.Join(pid, "fd", "5")))
	must(os.WriteFile(filepath.Join(pid, "comm"), []byte("curl\n"), 0o644))
	must(os.WriteFile(filepath.Join(pid, "cgroup"), []byte("0::/user.slice/user-1000.slice/user@1000.service/lapp_demo.slice/x.scope\n"), 0o644))
	return root
}

func TestConnWatcherLearnsThenReportsNew(t *testing.T) {
	root := fakeProc(t)
	state := filepath.Join(t.TempDir(), "state.json")
	policy := filepath.Join(t.TempDir(), "policy.json")
	os.WriteFile(policy, []byte(`{"rules":{"1000":{"demo":"block"}}}`), 0o644)

	w := newConnWatcher(root, state, policy)
	ev, err := w.Poll()
	if err != nil || len(ev) != 1 {
		t.Fatalf("first poll: %v %+v", err, ev)
	}
	f := ev[0].Fields
	if f["process"] != "curl" || f["app"] != "demo" || f["remote_addr"] != "5.0.0.10" || f["remote_port"] != "443" || f["learning"] != "1" || f["blocked"] != "1" {
		t.Fatalf("fields: %+v", f)
	}
	if ev, _ = w.Poll(); len(ev) != 0 {
		t.Fatalf("a known connection must not be reported again: %+v", ev)
	}
	// A restart keeps the memory and is no longer learning.
	w2 := newConnWatcher(root, state, policy)
	if ev, _ = w2.Poll(); len(ev) != 0 {
		t.Fatalf("state was not kept: %+v", ev)
	}
	os.Remove(filepath.Join(root, "4242/fd/5"))
	os.Symlink("socket:[999]", filepath.Join(root, "4242/fd/5"))
	w3 := newConnWatcher(root, state, policy)
	ev, _ = w3.Poll() // owner now unknown: a new (process, destination) pair, and no longer learning
	if len(ev) != 1 || ev[0].Fields["process"] != "unknown" || ev[0].Fields["learning"] != "" {
		t.Fatalf("unknown owner: %+v", ev)
	}
}

// inboundProc is a fake /proc for HEI-4: sshd listening on 0.0.0.0:22 with a client from 203.0.113.5; a remote desktop
// listening on [::]:47984 with an IPv6 client and an IPv4 one (seen through the IPv6 socket as ::ffff:203.0.113.7); heimdalld
// listening on 10.0.0.2:8931 and also connecting out to a peer's 8931; curl on local port 9000 while only another address
// listens on 9000.
func inboundProc(t *testing.T) (root string, write func(rows4, rows6 []string)) {
	root = t.TempDir()
	write = func(rows4, rows6 []string) {
		for name, rows := range map[string][]string{"tcp": rows4, "tcp6": rows6} {
			text := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
			for i, r := range rows {
				text += fmt.Sprintf("%4d: %s 00000000:00000000 00:00000000 00000000  1000        0 %s 1 0000000000000000 20 4 30 10 -1\n", i, r[:strings.LastIndex(r, " ")], r[strings.LastIndex(r, " ")+1:])
			}
			if err := os.WriteFile(filepath.Join(root, "net", name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	os.MkdirAll(filepath.Join(root, "net"), 0o755)
	for pid, p := range map[string]struct {
		comm  string
		socks []string
	}{"11": {"sshd", []string{"201", "202", "203"}}, "12": {"sunshine", []string{"301", "302"}}, "13": {"heimdalld", []string{"401", "402"}}, "14": {"curl", []string{"501"}}} {
		os.MkdirAll(filepath.Join(root, pid, "fd"), 0o755)
		os.WriteFile(filepath.Join(root, pid, "comm"), []byte(p.comm+"\n"), 0o644)
		for i, ino := range p.socks {
			os.Symlink("socket:["+ino+"]", filepath.Join(root, pid, "fd", strconv.Itoa(3+i)))
		}
	}
	return root, write
}

// HEI-4: an inbound connection is keyed by (program, local port, remote address); outbound ones keep their key.
func TestConnWatcherKeysInboundByLocalPort(t *testing.T) {
	const (
		listen4 = "00000000:0016 00000000:0000 0A 100"                                                 // 0.0.0.0:22
		ssh1    = "0200000A:0016 057100CB:C351 01 201"                                                 // 10.0.0.2:22 <- 203.0.113.5:50001
		ssh2    = "0200000A:0016 057100CB:C352 01 202"                                                 // the same client from port 50002
		ssh3    = "0200000A:0016 067100CB:C353 01 203"                                                 // another client, 203.0.113.6
		mesh    = "0200000A:22E3 00000000:0000 0A 400"                                                 // 10.0.0.2:8931 (one address only)
		meshIn  = "0200000A:22E3 146433C6:A410 01 402"                                                 // <- 198.51.100.20:42000
		meshOut = "0200000A:A028 146433C6:22E3 01 401"                                                 // 10.0.0.2:41000 -> 198.51.100.20:8931
		other   = "0300000A:2328 00000000:0000 0A 500"                                                 // 10.0.0.3:9000 listens
		curl    = "0200000A:2328 1E6433C6:01BB 01 501"                                                 // 10.0.0.2:9000 -> 198.51.100.30:443: not to 10.0.0.3
		listen6 = "00000000000000000000000000000000:BB70 00000000000000000000000000000000:0000 0A 300" // [::]:47984
		rdp6    = "B80D0120000000000000000002000000:BB70 B80D0120000000000000000005000000:9C40 01 301" // <- [2001:db8::5]:40000
		rdp4    = "0000000000000000FFFF00000200000A:BB70 0000000000000000FFFF0000077100CB:9C41 01 302" // <- 203.0.113.7:40001
	)
	root, write := inboundProc(t)
	state := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(state, []byte(`{"known":[]}`), 0o600)
	w := newConnWatcher(root, state, "")
	write([]string{listen4, ssh1, mesh, meshIn, meshOut, other, curl}, []string{listen6, rdp6, rdp4})
	ev, err := w.Poll()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]detect.Event{}
	for _, e := range ev {
		got[e.Fields["process"]+" "+e.Fields["remote_addr"]+" "+e.Fields["local_port"]] = e
	}
	for k, dir := range map[string]string{
		"sshd 203.0.113.5 22": "in", "sunshine 2001:db8::5 47984": "in", "sunshine 203.0.113.7 47984": "in",
		"heimdalld 198.51.100.20 8931": "in", "heimdalld 198.51.100.20 41000": "", "curl 198.51.100.30 9000": "",
	} {
		if e, ok := got[k]; !ok || e.Fields["direction"] != dir {
			t.Errorf("%s: direction %q, want %q (events %v)", k, e.Fields["direction"], dir, got)
		}
	}
	if len(ev) != 6 {
		t.Fatalf("%d events, want 6: %v", len(ev), got)
	}
	if e := got["sshd 203.0.113.5 22"]; e.Fields["remote_port"] != "50001" || e.Text != "sshd (pid 11) accepted a connection on port 22 from 203.0.113.5" {
		t.Errorf("inbound fields or text: %+v", e)
	}
	// the same client again from a new source port: nothing new; another client: one event
	write([]string{listen4, ssh2, ssh3, mesh, meshIn, meshOut, other, curl}, []string{listen6, rdp6, rdp4})
	if ev, _ = w.Poll(); len(ev) != 1 || ev[0].Fields["remote_addr"] != "203.0.113.6" || ev[0].Fields["direction"] != "in" {
		t.Fatalf("second look: %+v", ev)
	}
	raw, _ := os.ReadFile(state)
	for _, k := range []string{`"sshd|in:22|203.0.113.5"`, `"sshd|in:22|203.0.113.6"`, `"sunshine|in:47984|2001:db8::5"`, `"sunshine|in:47984|203.0.113.7"`, `"heimdalld|in:8931|198.51.100.20"`, `"heimdalld|198.51.100.20|8931"`, `"curl|198.51.100.30|443"`} {
		if !strings.Contains(string(raw), k) {
			t.Errorf("%s not in the state: %s", k, raw)
		}
	}
	// with the listener gone (a restart of the server), its connections are judged as made from here, as before
	write([]string{ssh2}, nil)
	if ev, _ = w.Poll(); len(ev) != 1 || ev[0].Fields["direction"] != "" || ev[0].Fields["remote_port"] != "50002" {
		t.Fatalf("no listener: %+v", ev)
	}
}
