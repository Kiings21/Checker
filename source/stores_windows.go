package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *Scan) shellHistory() {
	win, e := windows.GetWindowsDirectory()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil || err != nil || !fixedPath(win) {
		s.extra("Корзина", "Не удалось определить локальный профиль", false)
	} else {
		root := filepath.Join(filepath.VolumeName(win)+`\`, "$Recycle.Bin", u.User.Sid.String())
		s.shellFolder(root, true)
		if s.req.Drives {
			mask, err := windows.GetLogicalDrives()
			if err != nil {
				s.extra("Корзина · тома", "Не удалось получить список дисков.", false)
			}
			for i := 0; i < 26 && s.ctx.Err() == nil; i++ {
				drive := string(rune('A'+i)) + ":"
				if mask&(1<<i) == 0 || strings.EqualFold(drive, filepath.VolumeName(win)) || !localDisk(drive+"\\") {
					continue
				}
				s.shellFolder(filepath.Join(drive+"\\", "$Recycle.Bin", u.User.Sid.String()), true)
			}
		}
	}
	recent, e := windows.KnownFolderPath(windows.FOLDERID_Recent, 0)
	if e == nil && fixedPath(recent) {
		s.shellFolder(recent, false)
	} else {
		s.extra("Recent", "Локальный каталог недоступен", false)
	}
}
func (s *Scan) shellFolder(root string, bin bool) {
	source := "Recent · LNK"
	if bin {
		source = "Корзина · $I/$R " + filepath.VolumeName(root)
	}
	// Skip junctions and links, including a redirected parent of the SID folder.
	for p := root; filepath.Dir(p) != p; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			s.extra(source, "Нет доступа, перенаправление или каталог отсутствует", false)
			return
		}
	}
	dir, e := os.Open(root)
	if e != nil {
		s.extra(source, "Чтение каталога недоступно", false)
		return
	}
	defer dir.Close()
	items, e := dir.ReadDir(3001)
	full := (e == nil || e == io.EOF) && len(items) <= 3000
	n, pairs := 0, 0
	var pending []binObservation
	for _, item := range items[:min(len(items), 3000)] {
		if s.ctx.Err() != nil {
			return
		}
		name := item.Name()
		if !item.Type().IsRegular() {
			continue
		}
		if !bin {
			if strings.EqualFold(filepath.Ext(name), ".lnk") {
				n++
				base := strings.TrimSuffix(name, filepath.Ext(name))
				if key, _ := s.product(base); key != "" {
					if st, e := item.Info(); e == nil && time.Since(st.ModTime()) >= 0 && time.Since(st.ModTime()) <= time.Duration(s.req.Days)*24*time.Hour {
						s.cleanup(st.ModTime(), source, "Совпадение в имени ярлыка", key+" · цель ярлыка не читалась")
					}
				}
			}
			continue
		}
		if !strings.HasPrefix(strings.ToUpper(name), "$I") || !programArtifact(name) {
			continue
		}
		if st, err := item.Info(); err != nil || offlineOrLink(st) || st.Size() > 65564 {
			full = false
			continue
		}
		f, e := os.Open(filepath.Join(root, name))
		if e != nil {
			full = false
			continue
		}
		b, e := io.ReadAll(io.LimitReader(f, 65565))
		f.Close()
		target, t := recycleTarget(b)
		base := basename(target)
		if e != nil || target == "" || !strings.EqualFold(filepath.VolumeName(target), filepath.VolumeName(root)) {
			full = false
			continue
		}
		if time.Since(t) < 0 || time.Since(t) > time.Duration(s.req.Days)*24*time.Hour {
			continue
		}
		n++
		st, e := os.Lstat(filepath.Join(root, "$R"+name[2:]))
		if e == nil && st.Mode().IsRegular() {
			pairs++
			if !offlineOrLink(st) && strings.EqualFold(filepath.Ext(name), filepath.Ext(target)) {
				pending = append(pending, binObservation{target, t})
			} else {
				full = false
			}
		} else if e != nil && !os.IsNotExist(e) {
			full = false
			continue
		}
		if key, _ := s.product(base); key != "" {
			s.cleanup(t, source, "Имя программы в метаданных удаления", base+" · "+key)
		}
	}
	msg := fmt.Sprintf("Записей %d · предел 3000 объектов", n)
	if bin {
		msg += fmt.Sprintf(" · пар %d", pairs)
	}
	if !full {
		msg += " · лимит, ошибка доступа или формата"
	}
	s.acceptBinVolume(pending, full)
	s.counted(source, msg, n, full)
}
