package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

func inflatePF(b []byte) []byte {
	if len(b) < 9 || string(b[:3]) != "MAM" {
		return b
	}
	if b[3] != 4 {
		return nil
	}
	n := le.Uint32(b[4:])
	if n < 296 || n > 8<<20 {
		return nil
	}
	dll := windows.NewLazySystemDLL("ntdll.dll")
	get := dll.NewProc("RtlGetCompressionWorkSpaceSize")
	dec := dll.NewProc("RtlDecompressBufferEx")
	if get.Find() != nil || dec.Find() != nil {
		return nil
	}
	var a, w, done uint32
	st, _, _ := get.Call(4, uintptr(unsafe.Pointer(&a)), uintptr(unsafe.Pointer(&w)))
	if st != 0 || w == 0 || w > 8<<20 {
		return nil
	}
	work := make([]byte, w)
	out := make([]byte, n)
	st, _, _ = dec.Call(4, uintptr(unsafe.Pointer(&out[0])), uintptr(n), uintptr(unsafe.Pointer(&b[8])), uintptr(len(b)-8), uintptr(unsafe.Pointer(&done)), uintptr(unsafe.Pointer(&work[0])))
	if st != 0 || done != n {
		return nil
	}
	return out
}
func (s *Scan) historyStores() {
	dir, e := windows.GetWindowsDirectory()
	if e == nil {
		dir = filepath.Join(dir, "Prefetch")
		items, err := os.ReadDir(dir)
		read, bad, times := 0, 0, 0
		for _, d := range items {
			if s.ctx.Err() != nil {
				return
			}
			if !d.Type().IsRegular() || !strings.EqualFold(filepath.Ext(d.Name()), ".pf") {
				continue
			}
			if read+bad >= 1500 {
				bad++
				break
			}
			f, e := os.Open(filepath.Join(dir, d.Name()))
			if e != nil {
				bad++
				continue
			}
			b, e := io.ReadAll(io.LimitReader(f, 4<<20))
			f.Close()
			if e != nil {
				bad++
				continue
			}
			name, count, ts := prefetchInfo(inflatePF(b))
			if name == "" {
				bad++
				continue
			}
			read++
			for _, t := range ts {
				if time.Since(t) < 0 || time.Since(t) > time.Duration(s.req.Days)*24*time.Hour {
					continue
				}
				times++
				s.starts = append(s.starts, launchRecord{t, name, "Prefetch", "", 0})
				if key, _, ok := s.keywordHit(name); ok {
					s.add(Evidence{stamp(t), "Windows · Prefetch", "Имя из каталога в истории", fmt.Sprintf("%s · %s · счётчик %d · %s", name, key, count, stamp(t)), "Сведения относятся к компьютеру, учётная запись не установлена. Нулевой счётчик может означать неизвестную версию формата.", "info"})
				}
			}
		}
		s.extra("Prefetch", fmt.Sprintf("Файлов %d · отметок %d · пропусков %d. Данные всего ПК.", read, times, bad), err == nil && bad == 0 && read > 0)
	}
	k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`, 0)
	var names []string
	if e == nil {
		b, _, err := k.GetBinaryValue("AppCompatCache")
		k.Close()
		if err == nil {
			names = shimNames(b)
		}
	}
	s.cachedNames("AppCompatCache", names)
	names = nil
	if k, e := openKey(registry.LOCAL_MACHINE, `Amcache\Root\InventoryApplicationFile`, 0); e == nil {
		keys, _ := subKeys(k, 5000)
		for _, key := range keys {
			if s.ctx.Err() != nil {
				break
			}
			if child, e := openKey(k, key, 0); e == nil {
				p := regString(child, "LowerCaseLongPath")
				child.Close()
				if programArtifact(p) {
					names = append(names, basename(p))
				}
			}
		}
		k.Close()
	}
	s.cachedNames("Amcache · доступная ветвь", names)
	if k, e := openKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`, 0); e == nil {
		names = nil
		keys, _ := valueNames(k, 50)
		for _, key := range keys {
			v := strings.TrimSpace(regString(k, key))
			if key == "MRUList" || v == "" {
				continue
			}
			var p string
			if v[0] == '"' {
				p, _, _ = strings.Cut(v[1:], "\"")
			} else {
				p, _, _ = strings.Cut(v, " ")
			}
			p = strings.TrimSuffix(p, `\1`)
			if strings.HasSuffix(strings.ToLower(p), ".exe") {
				names = append(names, basename(p))
			}
		}
		k.Close()
		s.cachedNames("RunMRU", names)
	} else {
		s.extra("RunMRU", "История команд недоступна", false)
	}
}
func (s *Scan) cachedNames(src string, names []string) {
	for _, n := range names {
		if key, _, ok := s.keywordHit(n); ok {
			s.add(Evidence{"", src, "Имя в системном кэше", "Слово · " + key + " · указано время проверки", "Наличие записи не устанавливает запуск или владельца.", "info"})
		}
	}
	s.extra(src, fmt.Sprintf("Доступных названий %d. При отсутствии доступа настройки Windows не меняются.", len(names)), len(names) > 0)
}
func (s *Scan) readJournal() {
	ids := map[uint64]string{}
	dir, e := windows.GetWindowsDirectory()
	if e != nil || len(dir) < 3 {
		return
	}
	for p, h := range s.files {
		if s.ctx.Err() != nil {
			return
		}
		if len(ids) >= 1024 {
			break
		}
		if systemPath(p) || !strings.EqualFold(filepath.VolumeName(p), dir[:2]) {
			continue
		}
		f, e := os.Open(p)
		if e != nil {
			continue
		}
		var info windows.ByHandleFileInformation
		st, err := f.Stat()
		if err == nil && s.meta[p] != nil && os.SameFile(st, s.meta[p]) && windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) == nil {
			ids[uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)] = h
		}
		f.Close()
	}
	rows, ok := s.volume(dir[:2], ids)
	s.addRenames(rows, ids)
	s.extra("Журнал USN · системный том", fmt.Sprintf("ID файлов %d · записей %d. При ограничениях возможны отказ Windows или усечение журнала.", len(ids), len(rows)), ok && len(ids) > 0)
}
func (s *Scan) volume(drive string, ids map[uint64]string) ([]change, bool) {
	if len(ids) == 0 {
		return nil, false
	}
	path, _ := windows.UTF16PtrFromString(`\\.\` + drive)
	h, e := windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		return nil, false
	}
	defer windows.CloseHandle(h)
	out := make([]byte, 128<<10)
	var n uint32
	if windows.DeviceIoControl(h, 0x900f4, nil, 0, &out[0], uint32(len(out)), &n, nil) != nil || n < 56 {
		return nil, false
	}
	id, pos, end := le.Uint64(out), le.Uint64(out[8:]), le.Uint64(out[16:])
	full := true
	if end > pos+64<<20 {
		pos = end - (64 << 20)
		full = false
	}
	in := make([]byte, 40)
	le.PutUint32(in[8:], 0x3000)
	le.PutUint64(in[32:], id)
	var rows []change
	for i := 0; i < 512 && pos < end; i++ {
		if s.ctx.Err() != nil {
			return rows, false
		}
		le.PutUint64(in, pos)
		if windows.DeviceIoControl(h, 0x900bb, &in[0], 40, &out[0], uint32(len(out)), &n, nil) != nil || n < 8 {
			return rows, false
		}
		next := le.Uint64(out)
		if next <= pos {
			return rows, false
		}
		page, ok := journalRecords(out[8:n], ids)
		rows = append(rows, page...)
		if !ok || len(rows) > 10000 {
			return rows, false
		}
		pos = next
	}
	return rows, full && pos >= end
}
