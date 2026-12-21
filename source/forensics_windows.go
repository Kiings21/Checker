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
	s.shellHistory()
	dir, e := windows.GetWindowsDirectory()
	if e != nil {
		s.extra("Prefetch", "Нет каталога Windows", false)
	}
	if e == nil {
		dir = filepath.Join(dir, "Prefetch")
		pf := map[string]time.Time{}
		var latest, changed time.Time
		if st, e := os.Stat(dir); e == nil {
			changed = st.ModTime()
		}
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
			if st, e := d.Info(); e == nil && st.ModTime().After(latest) {
				latest = st.ModTime()
			}
			for _, t := range ts {
				if time.Since(t) < 0 || time.Since(t) > time.Duration(s.req.Days)*24*time.Hour {
					continue
				}
				times++
				if t.After(pf[strings.ToLower(name)]) {
					pf[strings.ToLower(name)] = t
				}
				s.starts = append(s.starts, launchRecord{t, name, "Prefetch", "", 0})
				if key, _ := s.product(name); key != "" {
					s.add(Evidence{Time: stamp(t), Source: "Windows · Prefetch", Title: "Имя из каталога в истории", Fact: fmt.Sprintf("%s · %s · счётчик %d · %s", name, key, count, stamp(t)), Alternative: "Сведения относятся к компьютеру, учётная запись не установлена. Нулевой счётчик может означать неизвестную версию формата.", Kind: "info"})
				}
			}
		}
		s.pfCoverage(read, err == nil && bad == 0, windows.DurationSinceBoot(), changed, latest)
		s.missingRuns(pf, s.missing)
		s.counted("Prefetch", fmt.Sprintf("Файлов %d · отметок %d · пропусков %d. Данные всего ПК.", read, times, bad), read, err == nil && bad == 0)
	}
	k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`, 0)
	var names []string
	cacheRead := false
	if e == nil {
		b, _, err := k.GetBinaryValue("AppCompatCache")
		k.Close()
		if err == nil {
			names = shimNames(b)
			cacheRead = len(names) > 0
		}
	}
	s.cachedNames("AppCompatCache", names, cacheRead)
	amRead := false
	names = nil
	if k, e := openKey(registry.LOCAL_MACHINE, `Amcache\Root\InventoryApplicationFile`, 0); e == nil {
		keys, full := subKeys(k, 5000)
		amRead = full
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
			} else {
				amRead = false
			}
		}
		k.Close()
	}
	s.cachedNames("Amcache · доступная ветвь", names, amRead)
	if k, e := openKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`, 0); e == nil {
		names = nil
		keys, full := valueNames(k, 50)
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
		s.cachedNames("RunMRU", names, full)
	} else {
		s.extra("RunMRU", "История команд недоступна", false)
	}
}
func (s *Scan) cachedNames(src string, names []string, full bool) {
	for _, n := range names {
		if key, _ := s.product(n); key != "" {
			s.add(Evidence{Time: "", Source: src, Title: "Имя в системном кэше", Fact: "Слово · " + key + " · указано время проверки", Alternative: "Наличие записи не устанавливает запуск или владельца.", Kind: "info"})
		}
	}
	s.counted(src, fmt.Sprintf("Доступных названий %d. При отсутствии доступа настройки Windows не меняются.", len(names)), len(names), full)
}
func (s *Scan) readJournal() {
	dir, err := windows.GetWindowsDirectory()
	if err != nil || len(dir) < 3 || !localDisk(dir) {
		s.extra("Журнал USN · системный том", "Не удалось определить локальный том", false)
		return
	}
	s.readVolumeJournal(dir[:2], true)
	if !s.req.Drives || s.ctx.Err() != nil {
		return
	}
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		s.extra("Журналы USN", "Список фиксированных дисков недоступен.", false)
		return
	}
	for i := 0; i < 26 && s.ctx.Err() == nil; i++ {
		drive := string(rune('A'+i)) + ":"
		if mask&(1<<i) == 0 || strings.EqualFold(drive, dir[:2]) || !localDisk(drive+`\`) {
			continue
		}
		root, _ := windows.UTF16PtrFromString(drive + `\`)
		var fs [64]uint16
		if windows.GetVolumeInformation(root, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) != nil {
			s.extra("Журнал USN · "+drive, "Тип файловой системы недоступен.", false)
			continue
		}
		if !strings.EqualFold(windows.UTF16ToString(fs[:]), "NTFS") {
			s.availability("Журнал USN · "+drive, "Проверяются только тома NTFS.", notApplicable)
			continue
		}
		s.readVolumeJournal(drive, false)
	}
}
func (s *Scan) readVolumeJournal(drive string, primary bool) {
	label := "Журнал USN · " + drive
	s.step(label, 50)
	var decoder journalDecoder
	rows, ok, reason := s.volume(drive, primary, &decoder)
	if !ok && len(rows) == 0 {
		s.availability(label, reason, unavailable)
		return
	}
	ids := map[uint64]string{}
	miss := 0
	for p, h := range s.files {
		if s.ctx.Err() != nil {
			return
		}

		if systemPath(p) || !strings.EqualFold(filepath.VolumeName(p), drive) {
			continue
		}
		if len(ids) >= 1024 {
			miss++
			continue
		}
		f, e := os.Open(p)
		if e != nil {
			miss++
			continue
		}
		var info windows.ByHandleFileInformation
		st, err := f.Stat()
		if err == nil && s.meta[p] != nil && os.SameFile(st, s.meta[p]) && st.Size() == s.meta[p].Size() && st.ModTime().Equal(s.meta[p].ModTime()) && windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) == nil {
			ref := journalRef{major: 2, low: uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)}
			ids[decoder.token(ref)] = h
		} else {
			miss++
		}
		f.Close()
	}
	s.volumeLifetimes(drive, rows, time.Now())
	s.addRenames(rows, ids)
	s.counted(label, fmt.Sprintf("ID файлов %d · записей программ %d · пропусков %d. %s", len(ids), len(rows), miss, reason), len(rows), ok && miss == 0)
}
func (s *Scan) volume(drive string, primary bool, decoder *journalDecoder) ([]change, bool, string) {
	path, _ := windows.UTF16PtrFromString(`\\.\` + drive)
	h, e := windows.CreateFile(path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		if e == windows.ERROR_ACCESS_DENIED {
			return nil, false, "Windows отказала в чтении тома. Остальные источники проверяются независимо."
		}
		return nil, false, "Том недоступен для чтения."
	}
	defer windows.CloseHandle(h)
	out := make([]byte, 128<<10)
	var n uint32
	if windows.DeviceIoControl(h, 0x900f4, nil, 0, &out[0], uint32(len(out)), &n, nil) != nil || n < 56 {
		return nil, false, "Нет доступного журнала NTFS или не удалось прочитать его параметры."
	}
	id, pos, end := le.Uint64(out), le.Uint64(out[8:]), le.Uint64(out[16:])
	if end < pos {
		return nil, false, "Нет доступного журнала NTFS или не удалось прочитать его параметры."
	}
	var serial uint32
	root, _ := windows.UTF16PtrFromString(drive + `\`)
	first := pos
	full := true
	if end-pos > 64<<20 {
		pos = end - (64 << 20)
		full = false
	}
	// READ_USN_JOURNAL_DATA_V1 with version negotiation. Old providers
	// can fall back to the original V0 input on the first request only.
	in := make([]byte, 48)
	le.PutUint16(in[40:], 2)
	le.PutUint16(in[42:], 3)
	le.PutUint32(in[8:], lifeMask)
	le.PutUint64(in[32:], id)
	var rows []change
	for i := 0; i < 512 && pos < end; i++ {
		if s.ctx.Err() != nil {
			return nil, false, "Не удалось проверить непрерывность журнала. Данные этого тома исключены."
		}
		le.PutUint64(in, pos)
		read := func() error {
			return windows.DeviceIoControl(h, 0x900bb, &in[0], uint32(len(in)), &out[0], uint32(len(out)), &n, nil)
		}
		err := read()
		if i == 0 && err == windows.ERROR_INVALID_PARAMETER {
			in = in[:40]
			err = read()
		}
		if err != nil || n < 8 || n > uint32(len(out)) {
			return nil, false, "Не удалось проверить непрерывность журнала. Данные этого тома исключены."
		}
		next := le.Uint64(out)
		if next <= pos {
			return nil, false, "Не удалось проверить непрерывность журнала. Данные этого тома исключены."
		}
		page, ok := decoder.page(out[8:n], nil)
		rows = append(rows, page...)
		if !ok || len(rows) > 50000 {
			rows = rows[:min(len(rows), 50000)]
			full = false
			break
		}
		pos = next
	}
	if windows.DeviceIoControl(h, 0x900f4, nil, 0, &out[0], uint32(len(out)), &n, nil) != nil || n < 56 {
		return nil, false, "Не удалось проверить непрерывность журнала. Данные этого тома исключены."
	}
	after := le.Uint64(out)
	s.journalContinuity(id, after)
	if id != after {
		if primary {
			s.currentUSN = nil
		}
		return nil, false, "Нет доступного журнала NTFS или не удалось прочитать его параметры."
	}
	if primary && windows.GetVolumeInformation(root, nil, 0, &serial, nil, nil, nil, 0) == nil && serial != 0 {
		s.checkJournal(journalMark{serial, id, end}, first)
	}
	if !full || pos < end {
		return rows, false, "Прочитана часть истории. Предел 64 МиБ, 50 000 записей или неизвестный формат."
	}
	return rows, true, "Прочитана доступная выборка USN. Поддерживаются записи V2 и V3."
}
