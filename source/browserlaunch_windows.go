package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"
)

// OPENFILENAMEW layout for the 64-bit Windows target.
type openFileName struct {
	size                           uint32
	owner, instance                uintptr
	filter, custom                 *uint16
	customMax, filterIndex         uint32
	file                           *uint16
	fileMax                        uint32
	fileTitle                      *uint16
	fileTitleMax                   uint32
	initial, title                 *uint16
	flags                          uint32
	offset, extension              uint16
	defExt                         *uint16
	data, hook, template, reserved uintptr
	reserved2, flagsEx             uint32
}

func wide(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func chooseBrowser(url string) (bool, error) {
	dialog := windows.NewLazySystemDLL("comdlg32.dll")
	buf := make([]uint16, 32768)
	filter := append(windows.StringToUTF16("Браузер (*.exe)"), windows.StringToUTF16("*.exe")...)
	filter = append(filter, 0)
	o := openFileName{filter: &filter[0], file: &buf[0], fileMax: uint32(len(buf)), filterIndex: 1,
		title: wide("Nova Sentinel · Выберите установленный браузер"), initial: wide(os.Getenv("ProgramFiles")),
		flags: 0x80000 | 0x1000 | 0x800 | 0x8 | 0x4}
	o.size = uint32(unsafe.Sizeof(o))
	result, _, _ := dialog.NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&o)))
	runtime.KeepAlive(o)
	if result == 0 {
		code, _, _ := dialog.NewProc("CommDlgExtendedError").Call()
		if code != 0 {
			return false, fmt.Errorf("Не удалось открыть окно выбора браузера (код %d).", code)
		}
		return false, nil
	}
	file := windows.UTF16ToString(buf)
	if !filepath.IsAbs(file) || len(filepath.VolumeName(file)) != 2 || !strings.EqualFold(filepath.Ext(file), ".exe") {
		return false, fmt.Errorf("Выберите локальный EXE-файл браузера.")
	}
	answer, _ := windows.MessageBox(0, wide("Запустить выбранный браузер?\n\n"+file+"\n\nПодтверждайте только знакомое приложение."), wide("Nova Sentinel"), windows.MB_OKCANCEL|windows.MB_ICONQUESTION|windows.MB_DEFBUTTON2)
	if answer != 1 {
		return false, nil
	}
	cmd := exec.Command(file, url)
	cmd.Dir = filepath.Dir(file)
	if cmd.Start() != nil {
		return false, fmt.Errorf("Не удалось запустить выбранный браузер. Проверьте путь к его EXE-файлу.")
	}
	go cmd.Wait()
	return true, nil
}
func openApp(address string, choose bool) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if e := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); e == nil {
		defer windows.CoUninitialize()
	}
	if !choose {
		if installedApp(address) {
			return true, nil
		}
		if windows.ShellExecute(0, wide("open"), wide(address), nil, nil, windows.SW_SHOWNORMAL) == nil {
			return true, nil
		}
	}
	return chooseBrowser(address)
}

func launchBrowser(path, address string) bool {
	c := exec.Command(path, "--app="+address, "--window-size=1280,850")
	c.Dir = filepath.Dir(path)
	if c.Start() != nil {
		return false
	}
	go c.Wait()
	return true
}
