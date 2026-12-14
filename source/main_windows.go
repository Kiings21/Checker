package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"net"
	"net/http"
	"os"

	"path/filepath"
	"runtime"
	"time"
	"unsafe"
)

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
func launch() error {
	dir, e := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if e != nil {
		return e
	}
	dir = filepath.Join(dir, "NovaRP", "Inspector")
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer l.Close()
	a := &App{host: l.Addr().String(), secret: random(32), path: filepath.Join(dir, "store.dat"), protect: crypt, seen: time.Now()}
	a.run = func(s *Scan) {
		switch s.req.Mode {
		case "dma":
			s.dma()
		case "web":
			s.browsers()
		case "game":
			s.cheats()
		}
	}
	a.load()
	server := &http.Server{Handler: a, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	defer server.Close()
	go server.Serve(l)
	address := "http://" + a.host + "/#" + a.secret
	manual := len(os.Args) == 2 && os.Args[1] == "--choose"
	ok, e := openApp(address, manual)
	if !ok || e != nil {
		return e
	}
	a.Lock()
	a.seen = time.Now()
	a.Unlock()
	offered := manual
	for {
		time.Sleep(2 * time.Second)
		a.Lock()
		if !a.connected && !offered && time.Since(a.seen) > 20*time.Second {
			a.Unlock()
			offered = true
			answer, _ := windows.MessageBox(0, wide("Интерфейс не открылся. Выбрать другой браузер?"), wide("Nova RP"), windows.MB_OKCANCEL|windows.MB_ICONINFORMATION)
			if answer == 1 {
				if _, err := openApp(address, true); err != nil {
					return err
				}
			}
			a.Lock()
			a.seen = time.Now()
			a.Unlock()
			continue
		}
		expired := time.Since(a.seen) > 100*time.Second
		running := a.state.Running
		if expired && running {
			a.cancel()
		}
		a.Unlock()
		if expired && !running {
			return nil
		}
	}
}
func main() {
	if len(os.Args) == 3 && os.Args[1] == "--archive-read" {
		archiveWorker(os.Args[2])
		return
	}
	if e := launch(); e != nil {
		text, _ := windows.UTF16PtrFromString(e.Error())
		title, _ := windows.UTF16PtrFromString("Nova RP")
		windows.MessageBox(0, text, title, windows.MB_ICONERROR)
	}
}
