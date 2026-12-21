package main

import (
	"fmt"
	"strings"
	"time"
)

// A snapshot identifies a path, not the contents of the process. Require
// independent provenance and identical full-file hashes from complete frames.
// The archive check is separate and does not require browser permission.
func (s *Scan) liveOrigins() {
	if !s.req.Memory || !s.req.Cross || s.req.Mode != "game" || len(s.downloads) == 0 {
		return
	}
	linked := map[string]bool{}
	for key, frame := range s.frames {
		if s.incompleteFrame[key] {
			continue
		}
		for path, h := range frame.files {
			d, ok := s.downloads[h]
			if !ok || linked[h] || !validHash(h) || !s.stable[key+"|"+fileKey(path, h)] || s.trusted(h) || !userArea(path) || !strings.HasSuffix(lowerPath(path), ".dll") {
				continue
			}
			idx, ok := s.moduleIndex[lowerPath(path)+"|"+h]
			if !ok || idx < 0 || idx >= len(s.r.Modules) {
				continue
			}
			m := s.r.Modules[idx]
			first, at := parseTime(m.First), parseTime(d.At)
			if m.Samples < 2 || m.Hash != h || !validHash(m.Code) || !strings.EqualFold(m.Name, basename(path)) || (m.Signature != "NotSigned" && m.Signature != "HashMismatch") || at.IsZero() || first.Before(at) || first.Sub(at) > 24*time.Hour || parseTime(frame.at).Before(first) || parseTime(frame.at).After(time.Now()) {
				continue
			}
			linked[h] = true
			s.add(Evidence{basis: liveDownload, Time: frame.at, Kind: "review", Source: d.Profile + " + снимки игры + проверка подписи", Title: "Недавняя загрузка совпала с DLL в повторных снимках", Fact: fmt.Sprintf("%s · %s · %s · SHA-256 %s", m.Name, d.Domain, d.At, h), Alternative: "Возможны разрешённая модификация или оверлей. Хеш относится к файлу на диске. Назначение кода не установлено."})
		}
	}
}
