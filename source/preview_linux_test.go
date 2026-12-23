package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Local browser integration harness, excluded from production.
func TestUIHarness(t *testing.T) {
	if os.Getenv("NOVA_UI_TEST") != "1" {
		t.Skip("requires Playwright integration runner")
	}
	if os.Getenv("NOVA_TEST_ADMIN") == "1" {
		role = "admin"
		defer func() { role = "player" }()
	}
	tmp := t.TempDir()
	t.Setenv("LOCALAPPDATA", tmp)
	t.Setenv("APPDATA", tmp)
	root := filepath.Join(tmp, "Google", "Chrome", "User Data", "Default")
	if os.MkdirAll(root, 0700) != nil {
		t.Fatal("dir")
	}
	fixture(t, filepath.Join(root, "History"), false)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := &App{host: l.Addr().String(), secret: random(32), path: filepath.Join(tmp, "db"), protect: func(b []byte, _ bool) ([]byte, error) { return b, nil }}
	a.load()
	a.run = func(s *Scan) {
		if s.req.Mode == "dma" {
			s.firmware()
			if s.req.FirmwareHash != "" {
				s.r.Board = "Synthetic board"
				s.hardware([]Device{{ID: "lab", Compatible: "synthetic", Name: "Устройство теста"}})
			} else {
				s.hardware(nil)
			}
			return
		}
		if s.req.Days != 1 {
			l := liveAudit{}
			pp := map[uint32]string{}
			if s.req.Days == 7 {
				pp[44] = "GTA5.exe"
			}
			l.probe(s, pp, nil, func(uint32) (int, int, int, bool) { return 1, 0, 1, true })
			l.finalize(s)
			s.source("Тестовый сеанс", "", true)
			if s.deepGame() {
				s.beginRegistry(RegistryFrame{At: s.r.Start, Counts: map[string]int{"MUICache": 50, "UserAssist": 80}})
				s.acceptRegEvents(registryLog{Read: 4, Events: []regRemoval{{Action: "DeleteValue", Store: "MUICache", When: now(), Record: 5}}})
				s.r.Modules = []Module{{Name: "lab.dll", Hash: h, First: now(), Last: now(), Samples: 2, Signature: "NotSigned"}, {Name: "overlay.dll", Signature: "Valid", Samples: 2, First: now(), Last: now()}, {Name: "lab.dll", Hash: fmt.Sprintf("%064x", 2), Samples: 1, First: now(), Last: now()}}
				s.r.Registry.Changes = []regDiff{{Store: "MUICache", From: s.r.Registry.Start.At, To: time.Now().UTC().Format(time.RFC3339Nano), Before: 45, After: 45, Missing: 1, Added: 1}}
				s.endRegistry(RegistryFrame{At: now(), Counts: map[string]int{"MUICache": 49, "PCA": 45}})
			}
			s.targetEvents = []Event{{ID: 1, Record: 1, When: stamp(time.Now().Add(-5 * time.Minute)), Image: "lab.exe"}, {ID: 1, Record: 2, When: stamp(time.Now().Add(-time.Minute)), Image: "GTA5.exe", Guid: "T"}, {ID: 7, Record: 3, When: now(), Guid: "T", Image: "GTA5.exe", Module: "lab.dll", Hash: h}}
			if s.req.Days == 7 {
				old := time.Now().Add(-30 * time.Minute)
				s.targetEvents = append(s.targetEvents, Event{ID: 1, Record: 4, When: stamp(old), Image: "GTA5.exe", Guid: "T2"}, Event{ID: 25, Record: 5, When: stamp(old.Add(time.Second)), Image: "GTA5.exe", Guid: "T2"})
				for i := 0; i < 3; i++ {
					s.targetEvents[i].Record += 10
				}
				s.analyze(Trace{Events: s.targetEvents})
			}
			s.add(Evidence{Time: now(), Source: "Синтетический тест", Rule: "module-alert", Facts: []observation{sysFact(s.targetEvents[2], "load", "lab.dll"), obs("Defender 1116", "defender", "alert", "lab.dll", now())}, Title: "Загрузка игрового модуля", Run: 12, Fact: "lab.dll", Alternative: "Возможен оверлей."})
			testTime := time.Now().UTC().Truncate(time.Second).Add(-12 * time.Minute)
			s.correlateCrash(labGame, testTime, []string{labPath})
			s.retain(labPath, "bin", "Корзина · тестовые данные", testTime.Add(time.Minute))
			s.timeline()
			return
		}
		s.source("Доступный источник", "", true)
		s.availability("Security", "Недостаточно прав", unavailable)
		s.step("Сопоставление переименований NTFS", 50)
		ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		defer cancel()
		<-ctx.Done()
	}
	fmt.Printf("TESTURL http://%s/#%s\n", a.host, a.secret)
	go http.Serve(l, a)
	fmt.Scanln()
}
