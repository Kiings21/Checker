package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type VolumeStats struct {
	Root                                                  string
	Entries, Candidates, Hashed, Denied, Skipped, Limited int
	Bytes                                                 int64
}

func executableName(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".exe", ".dll", ".sys", ".asi", ".scr", ".com", ".cpl", ".ocx", ".pyd", ".drv":
		return true
	}
	return false
}

// Independent per-volume budgets. A busy drive cannot consume the next game's
// sampling allowance. Only aggregate counts and matches reach the report.
func (s *Scan) scanVolume(root string, sizes map[int64]bool, skip func(os.FileInfo) bool, budget int64, progress int) {
	x := VolumeStats{Root: root}
	src := "Локальный диск · " + root
	catalog := len(s.rules.Files)+len(s.rules.Code)+len(s.rules.Tools) > 0
	var queues [3][]fileInput
	// Bound reporting when a directory contains thousands of duplicate names.
	names := 0
	reportName := func(path, hash string) {
		label, _ := s.product(path)
		if label == "" {
			return
		}
		if names >= 1000 {
			x.Limited++
			return
		}
		names++
		s.nameSignal(path, "", hash, "", src)

	}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if e != nil {
			x.Denied++
			return nil
		}
		if x.Entries >= 2000000 {
			x.Limited++
			return filepath.SkipAll
		}
		x.Entries++
		if x.Entries%100000 == 0 {
			s.step(fmt.Sprintf("%s · объектов %d", src, x.Entries), progress)
		}
		if d.Type()&os.ModeSymlink != 0 {
			x.Skipped++
			return nil
		}
		if !d.IsDir() && !executableName(d.Name()) {
			return nil
		}
		st, e := d.Info()
		if e != nil || skip != nil && skip(st) {
			if e != nil {
				x.Denied++
			} else {
				x.Skipped++
			}
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !st.Mode().IsRegular() {
			return nil
		}
		x.Candidates++
		label, _ := s.product(d.Name())
		tier := 2
		switch {
		case label != "" || sizes[st.Size()]:
			tier = 0
		case !systemPath(p):
			tier = 1
		case !catalog:
			return nil
		}
		if st.Size() > 512<<20 || len(queues[tier]) >= 50000 {
			x.Limited++
			if label != "" {
				reportName(p, "")
			}
			return nil
		}
		queues[tier] = append(queues[tier], fileInput{p, st})
		return nil
	})
	for i := range queues {
		for _, in := range queues[i] {
			if s.ctx.Err() != nil {
				return
			}
			if in.info.Size() > budget {
				x.Limited++
				if i == 0 {
					reportName(in.path, "")
				}
				continue
			}
			budget -= in.info.Size()
			r := readCandidate(s.ctx, in)
			if r.retry {
				s.r.Stats.Retried++
			}
			if r.hash == "" {
				x.Denied++
				if i == 0 {
					reportName(in.path, "")
				}
				continue
			}
			x.Hashed++
			if x.Hashed%5000 == 0 {
				s.step(fmt.Sprintf("%s · хешей %d", src, x.Hashed), progress)
			}
			x.Bytes += r.size
			s.r.Stats.Files++
			s.r.Stats.Bytes += r.size
			s.match(r.hash, src, "", "Файл на диске", basename(r.path), false)
			if i == 0 {
				reportName(r.path, r.hash)
				if _, strong := s.product(r.path); strong && validHash(r.code) && len(s.archiveItems) < 10000 {
					s.archiveItems = append(s.archiveItems, archiveItem{src, EntryInfo{Name: basename(r.path), Hash: r.hash, Code: r.code}})
				}
			}
			if r.code != "" {
				s.r.Stats.Executables++
				if rule, ok := s.rules.Code[r.code]; ok && !s.trusted(r.hash) {
					s.add(Evidence{Time: "", Source: src, Title: "Совпали исполняемые секции · " + rule.Name, Fact: basename(r.path) + " · " + r.code + " · " + rule.Reference, Alternative: "Код может быть общим у разных программ.", Kind: "review"})
				}
			}
		}
	}
	if s.ctx.Err() != nil {
		return
	}
	s.r.Volumes = append(s.r.Volumes, x)
	s.counted(src, fmt.Sprintf("Объектов %d · имён программ %d · выборочно проверено по SHA-256 %d (%d МиБ) · ошибок доступа или чтения %d · исключены ссылки и автономные объекты %d · пропусков по лимиту %d", x.Entries, x.Candidates, x.Hashed, x.Bytes>>20, x.Denied, x.Skipped, x.Limited), x.Entries, err == nil && x.Denied+x.Limited == 0)
}
