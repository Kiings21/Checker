package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"nova/source/internal/catalog"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCleanAndUnavailable(t *testing.T) {
	for _, c := range []string{"DMA", "Live", "After", "Stop", "noPCI", "noGame", "noHistory"} {
		t.Run(c, func(t *testing.T) {
			s := Scan{}
			switch c {
			case "DMA":
				s.hardware([]Device{{ID: "lab", Compatible: "synthetic", Remapping: "1"}})
			case "Live":
				s.source("Память", "ok", true)
				s.extra("Sysmon", "нет", false)
				s.extra("Каталог", "нет", false)
			case "After":
				s.source("История", "ok", true)
				s.clears([]Event{{ID: 1102}})
			case "Stop":
				s.source("Какие-то данные", "", true)
			case "noPCI":
				s.hardware(nil)
			case "noGame", "noHistory":
				s.source("Обязательный источник", "", false)
			}
			s.r.finish(c == "Stop")
			want := green
			if c == "Stop" || strings.HasPrefix(c, "no") {
				want = ""
			}
			if s.r.Status != want || s.r.Complete != (want == green) {
				t.Fatal(c, s.r)
			}
		})
	}
}
func TestDMASignals(t *testing.T) {
	d := Device{ID: "mock", Compatible: "mock", Location: "slot", Firmware: "a", Signed: "True", Service: "driver"}
	old := []Device{d}
	d.Firmware = "b"
	s := Scan{previous: old}
	s.hardware([]Device{d})
	s.r.finish(false)
	if s.r.Status != green || len(s.r.Evidence) == 0 {
		t.Fatal(s.r)
	}
	d.Signed = "False"
	d.Service = "other"
	s = Scan{previous: old}
	s.hardware([]Device{d})
	s.r.finish(false)
	if s.r.Status != yellow {
		t.Fatal(s.r)
	}
	s = Scan{}
	s.req.FirmwareHash = h
	s.rules.Firmware = map[string]catalog.Entry{h: {Name: "lab", Reference: "fixture"}}
	s.firmware()
	s.r.finish(false)
	if s.r.Status != yellow || s.r.FirmwareHash != h {
		t.Fatal(s.r)
	}
}
func TestChainVariants(t *testing.T) {
	stamp := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct{ name, want string }{
		{"access only", green}, {"trusted overlay", green}, {"wrong pid", green}, {"stale", green}, {"correlated", yellow}, {"deleted", yellow}, {"cleaner", green}} {
		s := Scan{}
		s.source("Память", "", true)
		a := Event{ID: 1, Record: 1, Guid: "source", Image: "X", Hash: h, When: stamp.Format(time.RFC3339)}
		b := a
		b.ID = 10
		b.Record = 2
		b.Access = "0x28"
		b.Target = "GTA5.exe"
		b.TargetGuid = "target"
		c := b
		c.ID = 8
		c.Record = 3
		c.PID = "100"
		events := []Event{b, a, c}
		switch tc.name {
		case "trusted overlay", "correlated":
			s.private = map[string][]time.Time{"100": {stamp.Add(time.Second)}}
		case "wrong pid":
			s.private = map[string][]time.Time{"101": {stamp.Add(time.Second)}}
		case "stale":
			s.private = map[string][]time.Time{"100": {stamp.Add(time.Minute)}}
		case "deleted":
			events = append(events, Event{ID: 26, Record: 4, File: "X", Hash: h, When: a.When})
		case "cleaner":
			events = append(events, Event{ID: 1102, Record: 4, When: a.When})
		}
		if tc.name == "trusted overlay" {
			s.rules.Trusted = map[string]catalog.Entry{h: {Name: "lab", Reference: "fixture"}}
		}
		s.analyze(Trace{Events: events})
		s.r.finish(false)
		if s.r.Status != tc.want {
			t.Fatal(tc.name, s.r)
		}
	}
}
func TestDefenderCorroboration(t *testing.T) {
	for _, v := range []bool{false, true} {
		s := Scan{}
		s.source("Память", "", true)
		a := Event{ID: 1116, Channel: "GameHack:LAB", File: "X", When: now()}
		if v {
			s.targetEvents = []Event{{ID: 7, Image: "GTA5.exe", Module: "X", When: now()}}
		}
		s.defender([]Event{a})
		s.r.finish(false)
		if (s.r.Status == yellow) != v {
			t.Fatal(s.r)
		}
	}
}
func fakePE() []byte {
	b := make([]byte, 1024)
	copy(b, "MZ")
	b[60] = 128
	copy(b[128:], "PE\x00\x00")
	b[134] = 1
	binary.LittleEndian.PutUint16(b[132:], 0x8664)
	binary.LittleEndian.PutUint16(b[148:], 240)
	binary.LittleEndian.PutUint16(b[152:], 0x20b)
	binary.LittleEndian.PutUint32(b[392+16:], 128)
	binary.LittleEndian.PutUint32(b[392+20:], 512)
	binary.LittleEndian.PutUint32(b[392+36:], 0x20000000)
	copy(b[512:], lab)
	return b
}
func TestModifiedWrapperAndWorkers(t *testing.T) {
	b := fakePE()
	original := catalog.Digest(b)
	digest := codeHash(bytes.NewReader(b), int64(len(b)))
	if digest == "" || imageID(b) == "" {
		t.Fatal("header")
	}
	b[999]++
	if original == catalog.Digest(b) {
		t.Fatal("file")
	}
	dir := t.TempDir()
	p := dir + "/different.bin"
	if e := os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	s := Scan{ctx: context.Background()}
	s.rules.Code = map[string]catalog.Entry{digest: {Name: "lab", Reference: "fixture"}}
	s.deepFolder(dir)
	s.r.finish(false)
	if s.r.Status != yellow || s.r.Stats.Files != 1 {
		t.Fatal(s.r)
	}
	b[513]++
	if digest == codeHash(bytes.NewReader(b), int64(len(b))) {
		t.Fatal("code changed")
	}
	b[392+23] = 255
	if codeHash(bytes.NewReader(b), int64(len(b))) != "" {
		t.Fatal("bounds")
	}
}
func TestSavedThenRemoved(t *testing.T) {
	s := sample()
	s.r.Start = now()
	s.req.Days = 1
	s.old = []Report{{ID: "lab", Modules: []Module{{Name: "removed", Hash: h, Last: now()}}}}
	s.recall()
	s.r.finish(false)
	if s.r.Status != yellow || s.r.Complete {
		t.Fatal(s.r)
	}
}
func TestReplaceSamePath(t *testing.T) {
	s := sample()
	p := t.TempDir() + "/same"
	if os.WriteFile(p, []byte("ordinary"), 0600) != nil {
		t.Fatal("write")
	}
	a, _ := s.file(p, "test")
	if os.WriteFile(p, lab, 0600) != nil {
		t.Fatal("write")
	}
	b, _ := s.file(p, "test")
	if a == b || b != h || len(s.r.Evidence) != 1 {
		t.Fatal(s.r)
	}
}
func TestEvidenceCap(t *testing.T) {
	s := sample()
	for i := 0; i < 510; i++ {
		s.add(Evidence{Title: string(rune(100 + i)), Kind: "info"})
	}
	s.add(Evidence{Title: "proof", Kind: "confirmed"})
	s.r.finish(false)
	if len(s.r.Evidence) > 500 || s.r.Status != red {
		t.Fatal("priority")
	}
}
func TestDownloadModuleWithoutCatalog(t *testing.T) {
	b := fakePE()
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/copy.dat", b, 0600); err != nil {
		t.Fatal(err)
	}
	s := Scan{ctx: context.Background()}
	s.source("Память", "", true)
	s.r.Modules = []Module{{Name: "demo.dll", Hash: catalog.Digest(b), Code: codeHash(bytes.NewReader(b), int64(len(b))), Last: now()}}
	s.deepFolder(dir)
	s.r.finish(false)
	if len(s.r.Evidence) != 1 || s.r.Status != green {
		t.Fatal(s.r)
	}
}
