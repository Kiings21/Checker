package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Both snapshots come from a single PID/creation-time pair and complete
// module enumerations. They are ONE witness. The second class is the
// file content on disk. A file hash never attests to the bytes in memory.
func (s *Scan) catalogFrame(previous moduleFrame, current map[string]string, at string) {
	if !s.req.Memory || s.req.Mode != "game" || !validHash(s.r.Publisher) || s.rules.Version <= 1 || s.r.Version != s.rules.Version || !parseTime(s.rules.Expires).After(time.Now()) || s.moduleLimit {
		return
	}
	start, end := parseTime(previous.at), parseTime(at)
	if start.IsZero() || !end.After(start) || end.After(time.Now()) {
		return
	}
	game, digest := "", ""
	var modules []string
	for p, hash := range current {
		if localKey(p) == "" || previous.files[p] != hash || !validHash(hash) {
			continue
		}
		if gameImage(p) {
			if _, known := s.rules.Games[hash]; !known {
				continue
			}
			if game != "" {
				return
			}
			game, digest = basename(p), hash
			continue
		}
		if systemPath(p) || s.trusted(hash) || !(strings.HasSuffix(p, ".dll") || strings.HasSuffix(p, ".asi")) {
			continue
		}
		if _, ok := s.rules.Files[hash]; ok {
			modules = append(modules, p)
		}
	}
	if game == "" {
		return
	}
	sort.Strings(modules)
	for _, p := range modules {
		hash, name := current[p], basename(p)
		rule := s.rules.Files[hash]
		live := obs("Повторные снимки игры", "memory", "module", name, previous.at)
		live.End = at
		file := obs("Подписанный каталог · файл", "fs_content", "hash", name, at)
		file.SHA256 = hash
		client := obs("Подписанный каталог · игра", "fs_content", "game", game, at)
		client.SHA256 = digest
		evidence := Evidence{Rule: "catalog-frame", Source: "Модули процесса + SHA-256 файлов", Time: at, Facts: []observation{live, file, client}, Title: "Модуль из каталога в двух снимках игры", Fact: fmt.Sprintf("%s · %s · %s · SHA-256 %s · %s", game, name, rule.Name, hash, rule.Reference), Alternative: "Сверьте отпечаток издателя и версию каталога. Возможны ошибка классификации или подмена файла на диске после загрузки. Назначение модуля в сеансе не установлено."}
		if s.r.frameSupport(evidence) {
			s.add(evidence)
		}
	}
}

// This only checks consistency of a player's report. It does not authenticate
// the report, its publisher field, or the claimed catalog.
func (r *Report) frameSupport(e Evidence) bool {
	if r.Mode != "game" || !validHash(r.Publisher) || r.Version <= 1 || len(e.Facts) != 3 {
		return false
	}
	for _, f := range e.Facts[1:] {
		found := false
		for _, m := range r.Modules {
			if m.Hash == f.SHA256 && m.Samples >= 2 && strings.EqualFold(m.Name, f.Object) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func validFrameProof(f []observation) bool {
	if len(f) != 3 {
		return false
	}
	a, b, c := f[0], f[1], f[2]
	start, end := parseTime(a.Start), parseTime(a.End)
	return !start.IsZero() && end.After(start) && !end.After(time.Now()) && a.End == b.Start && a.End == c.Start && b.Start == b.End && c.Start == c.End && a.Object == b.Object && basename(a.Object) == a.Object &&
		(strings.HasSuffix(a.Object, ".dll") || strings.HasSuffix(a.Object, ".asi")) && gameImage(c.Object) && basename(c.Object) == c.Object && validHash(b.SHA256) && validHash(c.SHA256) && b.SHA256 != c.SHA256 && len(a.Parents)+len(b.Parents)+len(c.Parents) == 0
}
