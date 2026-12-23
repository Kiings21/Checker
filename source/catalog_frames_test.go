package main

import (
	"crypto/ed25519"
	"encoding/json"
	"nova/source/internal/catalog"
	"strings"
	"testing"
	"time"
)

func TestSignedFrameRoundTrip(t *testing.T) {
	r := sample().rules
	r.Version = 2
	r.Domains = []string{"example.org"}
	r.Expires = stamp(time.Now().Add(time.Hour))
	pub, priv, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(r)
	b, _ := json.Marshal(catalog.Packet{Public: pub, Payload: data, Signature: ed25519.Sign(priv, data)})
	verified, fp, e := catalog.Verify(b, catalog.Digest(pub), 1, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	for _, test := range []string{"valid", "no-publisher", "expired", "partial", "pid", "one", "other-build", "unmatched", "trusted", "equal-time", "changed", "cancel", "edited-file", "edited-game", "invalid-mode", "old"} {
		t.Run(test, func(t *testing.T) {
			s := localSample()
			s.rules = verified
			s.r.Version = verified.Version
			s.r.Publisher = fp
			switch test {
			case "expired":
				s.rules.Expires = stamp(time.Now().Add(-time.Hour))
			case "no-publisher":
				s.r.Publisher = ""
			case "trusted":
				s.rules.Trusted = map[string]catalog.Entry{h: {Name: "fixture"}}
			}
			g, p := lowerPath(labGame), lowerPath(labPath)
			start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
			at := func(n int) string { return stamp(start.Add(time.Duration(n) * time.Second)) }
			add := func(id string, sec int, gh, mh string, full bool) {
				s.remember(g, gh)
				s.remember(p, mh)
				s.compareFrames(id, at(sec), map[string]string{g: gh, p: mh}, full)
			}
			gh, mh := gameHash, h
			if test == "other-build" {
				gh = catalog.Digest([]byte("other game"))
			}
			if test == "unmatched" {
				mh = catalog.Digest([]byte("other file"))
			}
			add("first", 0, gh, mh, true)
			id := "first"
			sec := 2
			if test == "changed" {
				mh = catalog.Digest([]byte("replaced"))
			}
			if test == "partial" {
				s.compareFrames(id, at(1), nil, false)
			}
			if test == "pid" {
				id = "second"
			}
			if test == "equal-time" {
				sec = 0
			}
			if test != "one" {
				add(id, sec, gh, mh, true)
			}
			s.finalizeSentinel(test == "cancel")
			switch test {
			case "old":
				asLegacy(&s.r, priorBuild)
			case "invalid-mode":
				s.r.Mode = "dma"
			case "edited-file":
				s.r.Modules[1].Samples = 1
			case "edited-game":
				s.r.Modules[0].Hash = h
			}
			raw, _ := json.Marshal(s.r)
			rr, e := importReport(raw)
			if e != nil || strings.Contains(strings.ToLower(string(raw)), "private") {
				t.Fatal(e)
			}
			n := 0
			for _, e := range rr.Evidence {
				if e.Kind == "review" {
					n++
					if e.Rule != "catalog-frame" || !e.Fragile || len(e.Critical) != 2 {
						t.Fatal(e)
					}
				}
			}
			if (test == "valid") != (n == 1) || n > 1 || rr.Status == red {
				t.Fatal(n, rr.Evidence)
			}
		})
	}
}
func TestPCIBurstAndSharedContainer(t *testing.T) {
	now := time.Now().Add(-time.Hour).Truncate(time.Second)
	id := "PCI\\VEN_ABCD&DEV_1234&SUBSYS_12345678&REV_02"
	inst := id + "\\PRIVATE"
	for _, burst := range []bool{false, true} {
		s := localSample()
		s.req.Mode = "dma"
		s.r.Mode = "dma"
		s.r.Publisher = "fixture"
		s.rules.DeviceProfiles = map[string]catalog.DeviceProfile{"ABCD:1234:12345678": {Class: "02", Revisions: []string{"01"}, Reference: "fixture"}}
		dev := Device{ID: id, Group: "PCI-01", Class: "Net", Compatible: "PCI\\CC_0200"}
		snap := pciSnapshot{Instances: []string{inst, inst + "2"}, List: []Device{dev, dev}}
		log := map[string]time.Time{inst: now, inst + "2": now.Add(time.Second)}
		if burst {
			log["PCI\\OTHER"] = now.Add(time.Minute)
		}
		s.hardwareContext(snap, log, []launchRecord{{path: "pcileech.exe", at: now}, {path: "memprocfs.exe", at: now}})
		s.finalizeSentinel(false)
		reviews := 0
		for _, e := range s.r.Evidence {
			if e.Kind == "review" {
				reviews++
			}
		}
		if reviews > 1 || burst != (reviews == 0) {
			t.Fatal(burst, reviews)
		}
	}
}
func TestLocalNoDuplicateOrPartial(t *testing.T) {
	at := time.Now().UTC().Add(-time.Hour)
	for _, partial := range []bool{false, true} {
		s := localSample()
		if partial {
			s.omitPartial("crash")
		} else {
			s.targetEvents = []Event{{ID: 26, Record: 2, When: stamp(at.Add(time.Minute)), File: labPath, Hash: h}}
		}
		s.correlateCrash(labGame, at, []string{labPath})
		s.retain(labPath, "bin", "bin", at.Add(time.Minute))
		s.localLinks()
		s.finalizeSentinel(false)
		count := 0
		for _, e := range s.r.Evidence {
			if e.Kind == "review" {
				count++
			}
		}
		if count > 1 || partial != (count == 0) {
			t.Fatal(partial, s.r.Evidence)
		}
	}
}
