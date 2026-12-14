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
		if s.req.Mode == "web" {
			s.browsers()
			return
		}
		if s.req.Mode == "dma" {
			s.firmware()
			if s.req.FirmwareHash != "" {
				s.hardware([]Device{{ID: "lab", Compatible: "synthetic", Name: "Устройство теста"}})
			} else {
				s.hardware(nil)
			}
			return
		}
		if s.req.Deep && s.req.Cross {
			s.targetEvents = []Event{{ID: 1, Record: 1, When: stamp(time.Now().Add(-5 * time.Minute)), Image: "lab.exe"}, {ID: 1, Record: 2, When: stamp(time.Now().Add(-time.Minute)), Image: "GTA5.exe", Guid: "T"}, {ID: 7, Record: 3, When: now(), Guid: "T", Image: "GTA5.exe", Module: "lab.dll", Hash: h}}
			s.timeline()
			return
		}
		s.step("Контроль отмены", 10)
		ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		defer cancel()
		select {
		case <-ctx.Done():
		case <-s.stopWatch:
		}
	}
	fmt.Printf("TESTURL http://%s/#%s\n", a.host, a.secret)
	go http.Serve(l, a)
	fmt.Scanln()
}
