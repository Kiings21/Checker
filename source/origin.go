package main

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Keep only allowlisted hosts. Do not retain URL paths, parameters or raw streams.
func originHosts(r io.Reader, domains []string) (string, string, bool) {
	sc := bufio.NewScanner(io.LimitReader(r, 32769))
	in, found := false, false
	host, ref := "", ""
	n := 0
	for sc.Scan() {
		n += len(sc.Bytes()) + 1
		if n > 32768 {
			return "", "", false
		}
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if strings.HasPrefix(line, "[") {
			in = strings.EqualFold(line, "[ZoneTransfer]")
			found = found || in
			continue
		}
		if !in {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "hosturl":
			host = hostMatch(strings.TrimSpace(value), domains)
		case "referrerurl":
			ref = hostMatch(strings.TrimSpace(value), domains)
		}
	}
	return host, ref, found && sc.Err() == nil
}

type moduleFrame struct {
	at    string
	files map[string]string
}

// Compare only completed enumerations for the same process lifetime.
func (s *Scan) compareFrames(key, at string, current map[string]string, complete bool) {
	if !complete && key != "" {
		if s.incompleteFrame == nil {
			s.incompleteFrame = map[string]bool{}
		}
		s.incompleteFrame[key] = true
	}
	if !complete || !(s.req.Mode == "game" && s.req.Memory) || key == "" || len(current) == 0 {
		return
	}
	if s.frames == nil {
		s.frames = map[string]moduleFrame{}
	}
	old := s.frames[key]
	for k := range s.stable {
		if strings.HasPrefix(k, key+"|") {
			delete(s.stable, k)
		}
	}
	if !s.incompleteFrame[key] {
		s.repeatedModule(key, old, current, at)
		if old.at != "" && len(s.rules.Files) > 0 {
			s.catalogFrame(old, current, at)
		}
	}
	delete(s.incompleteFrame, key)
	s.frames[key] = moduleFrame{at, current}
	if old.at == "" {
		return
	}
	missing := []string{}
	for p := range old.files {
		if _, ok := current[p]; !ok {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	for _, p := range missing {
		s.vanished = append(s.vanished, vanishedModule{old.at, at, p, old.files[p]})
		s.add(Evidence{Time: at, Source: "Снимки модулей · " + key, Title: "Модуль исчез из списка процесса", Fact: basename(p) + " · был виден " + old.at + " · отсутствует " + at + " · прежний SHA-256 файла " + old.files[p], Alternative: "Обычная выгрузка, обновление или перезагрузка плагина. Точное время и причина не установлены.", Kind: "info"})
	}
}

func (s *Scan) relationToModule(hash string) (string, bool) {
	if hash == "" || s.trusted(hash) {
		return "", false
	}
	for _, m := range s.r.Modules {
		if hash == m.Hash {
			return fmt.Sprintf("%s · снимок %s", m.Name, m.Last), true
		}
	}
	for _, r := range s.old {
		for _, m := range r.Modules {
			if hash == m.Hash && near(s.r.Start, m.Last, time.Duration(s.req.Days)*24*time.Hour) {
				return m.Name + " · снимок " + r.ID + " · " + m.Last, true
			}
		}
	}
	return "", false
}
