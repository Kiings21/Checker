package main

import (
	"bytes"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

func TestDPAPI(t *testing.T) {
	v := []byte("Nova RP - harmless local round trip")
	b, e := crypt(v, true)
	if e != nil || bytes.Equal(v, b) {
		t.Fatal(e)
	}
	x, e := crypt(b, false)
	if e != nil || !bytes.Equal(v, x) {
		t.Fatal(e)
	}
}
func TestLocalAPI(t *testing.T) {
	p, e := processes()
	if e != nil || p[uint32(os.Getpid())] == "" {
		t.Fatal(e)
	}
	sys, e := windows.GetSystemDirectory()
	if e != nil || !filepath.IsAbs(sys) {
		t.Fatal(e)
	}
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid()))
	if e != nil {
		t.Fatal(e)
	}
	defer windows.CloseHandle(h)
	if imageName(h) == "" {
		t.Fatal("own process image path")
	}
}

func TestNativeTimeAndMetadata(t *testing.T) {
	if processStart(windows.CurrentProcess()).IsZero() {
		t.Fatal("process start")
	}
	if _, err := hToken(windows.CurrentProcess()); err != nil {
		t.Fatal(err)
	}
	sys, e := windows.GetSystemDirectory()
	if e != nil {
		t.Fatal(e)
	}
	if originalName(filepath.Join(sys, "kernel32.dll")) == "" {
		t.Fatal("version resource")
	}
}
