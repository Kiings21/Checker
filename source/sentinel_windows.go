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

func (s *Scan) moreHistory() {
	s.step("Отчёты о сбоях GTA V", 87)
	n, files, read, unknown := 0, 0, 0, 0
	for _, env := range []string{"ProgramData", "LOCALAPPDATA"} {
		for _, part := range []string{"ReportArchive", "ReportQueue"} {
			base := filepath.Join(os.Getenv(env), "Microsoft", "Windows", "WER", part)
			if !fixedPath(base) {
				unknown++
				continue
			}
			st, e := os.Lstat(base)
			if os.IsNotExist(e) {
				continue
			}
			if e != nil || offlineOrLink(st) {
				unknown++
				continue
			}
			f, e := os.Open(base)
			if e != nil {
				unknown++
				continue
			}
			dirs, e := f.ReadDir(2049)
			f.Close()
			if e != nil && e != io.EOF || len(dirs) > 2048 {
				unknown++
			}
			read++
			for _, d := range dirs {
				if s.ctx.Err() != nil {
					return
				}
				name := strings.ToLower(d.Name())
				if !d.IsDir() || (!strings.HasPrefix(name, "appcrash_gta5.exe_") && !strings.HasPrefix(name, "appcrash_ragemp_v.exe_")) {
					continue
				}
				if files >= 64 {
					unknown++
					break
				}
				files++
				st, e := d.Info()
				if e != nil || offlineOrLink(st) {
					unknown++
					continue
				}
				p := filepath.Join(base, d.Name(), "Report.wer")
				st, e = os.Lstat(p)
				if e != nil || !st.Mode().IsRegular() || offlineOrLink(st) || st.Size() > 512<<10 {
					unknown++
					continue
				}
				file, e := os.Open(p)
				if e != nil {
					unknown++
					continue
				}
				b, e := io.ReadAll(io.LimitReader(file, (512<<10)+1))
				file.Close()
				game, at, list := parseCrash(b)
				if e != nil || game == "" || at.IsZero() || time.Since(at) < 0 || len(list) == 0 {
					unknown++
					continue
				}
				if time.Since(at) > time.Duration(s.req.Days)*24*time.Hour {
					continue
				}
				n++
				s.correlateCrash(game, at, list)
			}
		}
	}
	if unknown > 0 {
		s.omitPartial("crash")
	}
	if read == 0 {
		s.availability("WER · сбои игры", "Каталоги отчётов отсутствуют или закрыты.", unavailable)
	} else {
		s.counted("WER · сбои игры", fmt.Sprintf("Отчётов с модулями за период %d · пропусков %d. Дампы не читаются.", n, unknown), n, unknown == 0)
	}
}
func installedApp(address string) bool {
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramFilesX86, windows.FOLDERID_ProgramFiles} {
		root, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			continue
		}
		for _, exe := range []string{"Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"} {
			path := filepath.Join(root, exe)
			if _, err := os.Stat(path); err == nil && launchBrowser(path, address) {
				return true
			}
		}
	}
	return false
}

func (s *Scan) readLaunchLog() {
	root, e := windows.GetWindowsDirectory()
	if e != nil {
		s.availability(pcaLog, "Нет пути Windows.", unavailable)
		return
	}
	p := filepath.Join(root, "AppCompat", "pca", "PcaAppLaunchDic.txt")
	for _, name := range []string{filepath.Dir(filepath.Dir(p)), filepath.Dir(p), p} {
		st, err := os.Lstat(name)
		if os.IsNotExist(err) {
			s.availability(pcaLog, "Журнал отсутствует на этой конфигурации Windows.", notApplicable)
			return
		}
		if err != nil || offlineOrLink(st) || name == p && (!st.Mode().IsRegular() || st.Size() > 4<<20) {
			s.availability(pcaLog, "Нет доступа, перенаправление или превышение лимита 4 МиБ.", unavailable)
			return
		}
	}
	f, e := os.Open(p)
	if e != nil {
		s.availability(pcaLog, "Чтение запрещено или файл занят.", unavailable)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		s.availability(pcaLog, "Не удалось прочитать журнал.", unavailable)
		return
	}
	s.addPCA(data)
}
