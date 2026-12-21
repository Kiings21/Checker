package main

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"nova/source/internal/catalog"
	"os"
	"strings"
	"testing"
	"time"
)

var lab = []byte("NOVA LAB ONLY - inert positive control")
var h = catalog.Digest(lab)
var gameHash = catalog.Digest([]byte("lab game only"))

func sample() *Scan {
	return &Scan{ctx: context.Background(), r: Report{Publisher: "test-only"}, rules: catalog.Rules{Files: map[string]catalog.Entry{h: {Name: "laboratory", Reference: "test fixture"}}, Games: map[string]catalog.Entry{gameHash: {Name: "fake game", Reference: "fixture"}}}}
}
func TestDecision(t *testing.T) {
	for _, c := range []struct {
		ok, cancel bool
		kind, want string
	}{
		{true, false, "", green}, {true, false, "info", green}, {false, false, "", ""}, {true, true, "", ""}, {true, false, "review", yellow}, {false, false, "confirmed", red}} {
		r := Report{Sources: []Source{{OK: c.ok}}, Evidence: []Evidence{{Kind: c.kind}}}
		r.finish(c.cancel)
		if r.Status != c.want {
			t.Fatal(r)
		}
	}
	r := Report{}
	r.finish(false)
	if r.Status == green {
		t.Fatal("empty")
	}
}
func TestPE(t *testing.T) {
	b := make([]byte, 4096)
	copy(b, "MZ")
	b[60] = 128
	copy(b[128:], "PE\x00\x00")
	b[134] = 2
	binary.LittleEndian.PutUint16(b[132:], 0x8664)
	binary.LittleEndian.PutUint16(b[152:], 0x20b)
	if !validPE(b) {
		t.Fatal("valid header")
	}
	for i := 0; i < 154; i++ {
		if validPE(b[:i]) {
			t.Fatal(i)
		}
	}
	b[131] = 1
	if validPE(b) {
		t.Fatal("incorrect PE")
	}
}
func TestAntiCleaner(t *testing.T) {
	s := sample()
	stamp := now()
	a := Event{ID: 7, When: stamp, Image: "GTA5.exe", Module: "c:/x", Hash: h, Record: 45}
	b := Event{ID: 26, When: stamp, File: "C:/X", Hash: h, Record: 50}
	s.analyze(Trace{Events: []Event{b, a}})
	s.r.finish(false)
	if len(s.r.Evidence) != 3 || s.r.Status != yellow {
		t.Fatal(s.r)
	}
	s = sample()
	s.clears([]Event{{ID: 1102, Record: 42, When: stamp}})
	s.r.finish(false)
	if s.r.Complete || s.r.Status != "" || s.r.Evidence[0].Kind != "info" {
		t.Fatal(s.r)
	}
}
func TestTimeCorrelation(t *testing.T) {
	for _, v := range []struct {
		delta  int
		target string
		want   int
	}{{5, "game", 1}, {121, "game", 0}, {1, "other", 0}} {
		s := sample()
		a := Event{ID: 10, When: now(), Guid: "src", TargetGuid: "game", Access: "0x28", Target: "GTA5.exe"}
		b := a
		b.ID = 8
		b.When = time.Now().Add(time.Duration(v.delta) * time.Second).UTC().Format(time.RFC3339)
		b.TargetGuid = v.target
		s.analyze(Trace{Events: []Event{a, b}})
		if len(s.r.Evidence) != v.want {
			t.Fatal(s.r)
		}
	}
}
func TestConsent(t *testing.T) {
	for _, q := range []Request{{Mode: "game", Days: 1}, {Mode: "web", Days: 7, Consent: true, Email: "a@example.org"}, {Mode: "other", Days: 7, Consent: true}, {Mode: "game", Days: 7, Consent: true, After: true, Watch: true}} {
		if new(App).start(q) == nil {
			t.Fatal(q)
		}
	}
}
func TestIPC(t *testing.T) {
	a := &App{secret: random(32), host: "127.0.0.1:1024"}
	for _, v := range []struct {
		origin, key string
		want        int
	}{{"https://other.invalid", a.secret, 403}, {"http://" + a.host, "", 403}, {"http://" + a.host, a.secret, 200}} {
		r := httptest.NewRequest("POST", "http://"+a.host+"/state", nil)
		r.Header.Set("Origin", v.origin)
		r.Header.Set("X-Nova", v.key)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != v.want {
			t.Fatal(w.Code)
		}
	}
}
func TestOfflineUpdate(t *testing.T) {
	a := App{path: t.TempDir() + "/data", protect: func(b []byte, _ bool) ([]byte, error) { return b, nil }}
	pub, k, _ := ed25519.GenerateKey(nil)
	fp := catalog.Digest(pub)
	r := sample().rules
	r.Version = 2
	r.Domains = []string{"example.org"}
	r.Expires = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	b, _ := json.Marshal(r)
	p := catalog.Packet{Signature: ed25519.Sign(k, b), Public: pub, Payload: b}
	raw, _ := json.Marshal(p)
	if a.update(raw, "") == nil || a.update(raw, "invalid") == nil {
		t.Fatal("pin")
	}
	if e := a.update(raw, fp); e != nil {
		t.Fatal(e)
	}
	if a.update(raw, fp) == nil {
		t.Fatal("rollback")
	}
	a.load()
	if a.rules.Version != 2 {
		t.Fatal(a.rules)
	}
	if _, _, e := catalog.Verify(raw, fp, 1, time.Now().Add(2*time.Hour)); e == nil {
		t.Fatal("expiration")
	}
	p.Payload[4] ^= 1
	raw, _ = json.Marshal(p)
	if _, _, e := catalog.Verify(raw, fp, 1, time.Now()); e == nil {
		t.Fatal("tampering")
	}
}

type scores struct{ tp, fp, tn, fn int }

func (m *scores) add(pos, det bool) {
	if pos {
		if det {
			m.tp++
		} else {
			m.fn++
		}
	} else if det {
		m.fp++
	} else {
		m.tn++
	}
}
func (m scores) log(t *testing.T, k string) {
	t.Logf("%s TP=%d FP=%d TN=%d FN=%d Recall=%.3f Precision=%.3f F1=%.3f FPR=%.3f", k, m.tp, m.fp, m.tn, m.fn, float64(m.tp)/float64(m.tp+m.fn), float64(m.tp)/float64(m.tp+m.fp), float64(2*m.tp)/float64(2*m.tp+m.fp+m.fn), float64(m.fp)/float64(m.fp+m.tn))
}
func TestSyntheticMetrics(t *testing.T) {
	var files, events, devices, web scores
	for i, name := range []string{"a.exe", "b.xyz", "moved/renamed", "deleted", "modified", "same.exe", "foo.txt", "a.dll", "clean", "misc"} {
		dir := t.TempDir()
		os.Mkdir(dir+"/moved", 0700)
		p := dir + "/" + name
		body := lab
		if i == 4 {
			body = append([]byte(string(lab)), 1)
		} else if i >= 5 {
			body = []byte(name)
		}
		if e := os.WriteFile(p, body, 0600); e != nil {
			t.Fatal(e)
		}
		if i == 3 {
			if e := os.Remove(p); e != nil {
				t.Fatal(e)
			}
		}
		s := sample()
		s.folder(dir)
		files.add(i < 5, len(s.r.Evidence) > 0)
	}
	for i := 0; i < 10; i++ {
		s := sample()
		a := Event{ID: 1, Record: 1, When: now(), Guid: "g", Image: "C:\\GTA5.exe", Hash: gameHash}
		b := a
		b.ID = 7
		b.Hash = h
		b.Record = 2
		switch i {
		case 0: // ordinary launch
		case 1:
			a.When = time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)
			b.Module = "C:/Temp/renamed.tmp"
			b.Record = 75
		case 2:
			a.When = time.Now().Add(-30 * time.Hour).UTC().Format(time.RFC3339)
			b.When = time.Now().Add(-29 * time.Hour).UTC().Format(time.RFC3339)
			a.Image = "D:/game/GTA5.exe"
			b.Image = "D:/GAME/gta5.EXE"
			a.Record = 500
			b.Record = 611
		case 3:
			b.Hash = ""
		case 4:
			b = Event{}
		case 5:
			b.Guid = "other"
		case 6:
			b.Hash = gameHash
		case 7:
			a.Image = "c:/other.exe"
		case 8:
			b.Record = 1
		case 9:
			b.ID = 1
		}
		s.analyze(Trace{Events: []Event{b, a}})
		s.r.finish(false)
		events.add(i < 5, s.r.Status == red)
	}
	d := Device{Name: "LAB", ID: "test", Class: "fixture", Compatible: "synthetic", Service: "unit", Firmware: "test"}
	for i := 0; i < 8; i++ {
		x := d
		x.Name = fmt.Sprintf("item %d", i)
		if i == 2 {
			x.Firmware = "unknown"
		}
		if i == 3 {
			x.Service = "unknown"
		}
		if i > 4 {
			x.Compatible += x.Name
		}
		s := sample()
		s.rules.Devices = map[string]catalog.Entry{fingerprint(d): {Name: "test", Reference: "fixture"}}
		s.hardware([]Device{x})
		devices.add(i < 4, len(s.r.Evidence) > 0)
	}
	for i, u := range []string{"https://leetcheats.com", "https://a.leetcheats.com/", "HTTPS://VANISH-CHEAT.COM:443", "https://vanish-cheat.com./", "https://notleetcheats.com", "http://leetcheats.com.test", "https://test.org/?x=leetcheats.com", "http://vanish-cheat.com@other.org", "file:///leetcheats.com", "https://example.org"} {
		web.add(i < 4, hostMatch(u, catalog.Builtin.Domains) != "")
	}
	files.log(t, "files")
	events.log(t, "events")
	devices.log(t, "devices")
	web.log(t, "domains")
	if files != (scores{3, 0, 5, 2}) || events != (scores{3, 0, 5, 2}) || devices != (scores{2, 1, 3, 2}) || web != (scores{4, 0, 6, 0}) {
		t.Fail()
	}
}
func TestNoSyntheticRules(t *testing.T) {
	b, _ := json.Marshal(catalog.Builtin)
	if strings.Contains(string(b), h) || len(catalog.Builtin.Files)+len(catalog.Builtin.Devices)+len(catalog.Builtin.Games) != 0 {
		t.Fatal("builtin contamination")
	}
}
