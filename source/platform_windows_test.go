package main

import (
	"bytes"
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"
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

// Read-only sanity check on real Windows, independent of user launch history.
func TestRegistryMetadataWindows(t *testing.T) {
	const p = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
	n, ok := valueCount(registry.LOCAL_MACHINE, p)
	if !ok || n == 0 {
		t.Fatal("Windows version key metadata not readable")
	}
	if _, ok := valueCount(registry.CURRENT_USER, "Software\\NovaRP-test-absent-"+random(8)); ok {
		t.Fatal("missing registry key treated as readable")
	}
}
func crypt(data []byte, seal bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("пустая запись")
	}
	input := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var e error
	if seal {
		e = windows.CryptProtectData(&input, nil, nil, 0, nil, 1, &out)
	} else {
		e = windows.CryptUnprotectData(&input, nil, nil, 0, nil, 1, &out)
	}
	runtime.KeepAlive(data)
	if e != nil {
		return nil, e
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...), nil
}
