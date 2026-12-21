package main

import (
	"encoding/binary"
	"nova/source/internal/catalog"
	"testing"
	"time"
	"unicode/utf16"
)

func TestRot13AndFileTime(t *testing.T) {
	if rot13("P:\\Hfref\\Grfg.rkr") != "C:\\Users\\Test.exe" || rot13(rot13("Nova")) != "Nova" {
		t.Fatal("rot13")
	}
	want := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(want.Unix()+11644473600)*10000000)
	if got := fileTime(b); !got.Equal(want) {
		t.Fatal(got)
	}
	for _, bad := range [][]byte{nil, make([]byte, 8), {1, 2, 3}} {
		if !fileTime(bad).IsZero() {
			t.Fatal("must reject", bad)
		}
	}
}

func TestUTF16Strings(t *testing.T) {
	u := utf16.Encode([]rune("config.json"))
	b := []byte{0xff, 0x01, 0x00}
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	b = append(b, 0, 0, 0x07, 0)
	got := utf16Strings(b, 4)
	found := false
	for _, v := range got {
		if v == "config.json" {
			found = true
		}
	}
	if !found {
		t.Fatal(got)
	}
}

func TestKeywordTraces(t *testing.T) {
	s := sample()
	s.req.Days = 7
	s.regTraces([]regItem{
		{Source: "MUICache", Path: `C:\Users\p\Downloads\vanish-cheat.exe`, Name: "Vanish"},
		{Source: "MUICache", Path: `C:\Program Files\Steam\steam.exe`, Name: "Steam"},
		{Source: "BAM", Path: `C:\Users\p\Downloads\old.exe`, Dated: true, When: time.Now().Add(-90 * 24 * time.Hour)},
	})
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
		t.Fatal(s.r.Evidence)
	}
	s = sample()
	s.req.Days = 7
	var list []regItem
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		list = append(list, regItem{Source: "UserAssist", Path: `C:\Users\p\Downloads\` + n + `.exe`})
	}
	s.regTraces(list)
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
		t.Fatal("aggregate of removed programs", s.r.Evidence)
	}
}

func TestRegistryGaps(t *testing.T) {
	s := sample()
	s.regGaps(regStats{InstallAge: 40 * 24 * time.Hour, UARead: true, PCARead: true, MUIRead: true})
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
		t.Fatal("old system with empty stores", s.r.Evidence)
	}
	s = sample()
	s.regGaps(regStats{InstallAge: 2 * 24 * time.Hour})
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
		t.Fatal("fresh install must stay informational", s.r.Evidence)
	}
	s = sample()
	s.regGaps(regStats{InstallAge: 40 * 24 * time.Hour, UserAssist: 80, MUI: 50, PCA: 20})
	if len(s.r.Evidence) != 0 {
		t.Fatal("healthy history", s.r.Evidence)
	}
}

func TestDriverTraces(t *testing.T) {
	if driverFile(`\SystemRoot\System32\drivers\x.sys`, `C:\Windows`) != `C:\Windows\System32\drivers\x.sys` ||
		driverFile(`\??\C:\Temp\a.sys`, `C:\Windows`) != `C:\Temp\a.sys` ||
		driverFile(`System32\DRIVERS\y.sys`, `C:\Windows`) != `C:\Windows\System32\DRIVERS\y.sys` {
		t.Fatal("driver path normalisation")
	}
	s := sample()
	s.req.Days = 7
	s.driverTraces([]regDriver{
		{Name: "iqvw64e", Image: `\??\C:\Users\p\AppData\Local\Temp\iqvw64e.sys`, Type: 1, Start: 3, Written: time.Now()},
		{Name: "tempdrv", Image: `\??\C:\Users\p\AppData\Local\Temp\zz.sys`, Type: 1, Start: 3, Written: time.Now().Add(-400 * 24 * time.Hour)},
		{Name: "disk", Image: `\SystemRoot\System32\drivers\disk.sys`, Type: 1, Start: 0},
	}, `C:\Windows`)
	review := 0
	for _, e := range s.r.Evidence {
		if e.Kind == "review" {
			review++
		}
	}
	if len(s.r.Evidence) != 2 || review != 1 {
		t.Fatal(s.r.Evidence)
	}
}

func TestDMAHeuristics(t *testing.T) {
	fpga := Device{Name: "PCI Device", Class: "", ID: `PCI\VEN_10EE&DEV_0666&SUBSYS_00000000&REV_02`}
	if score, _ := dmaScore(fpga); score < 3 {
		t.Fatal("FPGA without a driver", score)
	}
	spoof := Device{Name: "Realtek PCIe GbE", Class: "Net", Service: "rt640x64", ID: `PCI\VEN_10EC&DEV_8168&SUBSYS_816810EC&REV_15`,
		Compatible: `PCI\VEN_10EC&DEV_8168&REV_15|PCI\VEN_10EC&CC_058000|PCI\CC_058000|PCI\CC_0580`}
	if cc, bad := classMismatch(spoof.Class, spoof.Compatible); !bad || cc != "05" {
		t.Fatal("class mismatch", cc, bad)
	}
	if score, _ := dmaScore(spoof); score < 3 {
		t.Fatal("copied identifiers", score)
	}
	genuine := spoof
	genuine.Compatible = `PCI\VEN_10EC&DEV_8168&REV_15|PCI\VEN_10EC&CC_020000|PCI\CC_020000|PCI\CC_0200`
	if score, _ := dmaScore(genuine); score != 0 {
		t.Fatal("genuine adapter must score zero", score)
	}
	nic := Device{Name: "Intel Ethernet", Class: "Net", Service: "e1dexpress", ID: `PCI\VEN_8086&DEV_15F3&SUBSYS_00000000&REV_03`}
	if score, _ := dmaScore(nic); score != 0 {
		t.Fatal("bound device with empty subsystem must stay quiet", score)
	}
	s := sample()
	s.dmaSignals(spoof)
	s.dmaSignals(genuine)
	if len(s.r.Evidence) != 1 || s.r.Evidence[0].Kind != "info" {
		t.Fatal(s.r.Evidence)
	}
}

func TestKeywordCatalogRules(t *testing.T) {
	r := catalog.Rules{Version: 2, Expires: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), Domains: []string{"example.org"},
		Keywords: map[string]catalog.Entry{"sample-tool": {Name: "Sample", Reference: "fixture reference"}},
		Drivers:  map[string]catalog.Entry{"sample.sys": {Name: "Sample driver", Reference: "fixture reference"}}}
	if e := catalog.Validate(r, 1, time.Now()); e != nil {
		t.Fatal(e)
	}
	r.Keywords = map[string]catalog.Entry{"Upper": {Name: "Sample", Reference: "fixture reference"}}
	if catalog.Validate(r, 1, time.Now()) == nil {
		t.Fatal("keywords must be lowercase")
	}
	r.Keywords = map[string]catalog.Entry{"ab": {Name: "Sample", Reference: "fixture reference"}}
	if catalog.Validate(r, 1, time.Now()) == nil {
		t.Fatal("short keywords match too much")
	}
}
