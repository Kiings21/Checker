package main

import (
	"strings"
	"time"
)

type archiveItem struct {
	source string
	entry  EntryInfo
}
type vanishedModule struct{ from, to, path, hash string }

// Link optional observations only to this scan, never to an unrelated old game.
func (s *Scan) reconcileArtifacts() {
	byCode := map[string][]Module{}
	linked := map[string]bool{}
	for _, m := range s.r.Modules {
		if validHash(m.Code) && validHash(m.Hash) && !s.trusted(m.Hash) && !gameImage(m.Name) {
			byCode[m.Code] = append(byCode[m.Code], m)
		}
	}
	for _, a := range s.archiveItems {
		v := a.entry
		if !validHash(v.Hash) || s.trusted(v.Hash) {
			continue
		}
		_, strong := s.product(v.Name)
		if !strong && !(v.Features.meaningful() && (v.Features.Game || v.Features.Fishing)) {
			continue
		}
		for _, m := range byCode[v.Code] {
			if strings.EqualFold(basename(v.Name), m.Name) || linked[m.Hash] {
				continue
			}
			linked[m.Hash] = true
			detail := "Совпадает SHA-256 файла"
			if m.Hash != v.Hash {
				detail = "Совпадают исполняемые секции при разных SHA-256 файлов"
			}
			fact := basename(v.Name) + " → " + m.Name + " · " + detail + " · код " + v.Code + " · SHA-256 файлов " + v.Hash + " / " + m.Hash
			c := s.dossier(m.Name, m.Hash)
			c.review = true
			c.note(m.Last, a.source, detail+" · "+basename(v.Name), m.Name)
			s.add(Evidence{Time: m.Last, Source: a.source + " + снимок игры", Title: "Код программы из другого файла в модуле игры", Fact: fact, Alternative: "Возможны общая библиотека или переупаковка. Проверьте происхождение обоих файлов.", Kind: "review"})
		}
	}
	deletes := indexDeletes(s.targetEvents)
	for _, m := range s.vanished {
		if !userArea(m.path) || s.trusted(m.hash) || !validHash(m.hash) {
			continue
		}
		start, end := parseTime(m.from), parseTime(m.to)
		if start.IsZero() || !end.After(start) {
			continue
		}
		for _, v := range deletes[fileKey(m.path, m.hash)] {
			at := parseTime(v.When)
			if v.OtherUser || at.Before(start) || at.After(end) || at.After(time.Now()) {
				continue
			}
			src := "Снимки игры + " + sysref(v)
			c := s.dossier(m.path, m.hash)
			c.review = true
			c.note(v.When, src, "Удаление между снимками одного процесса", m.path)
			s.add(Evidence{Facts: []observation{sysFact(v, "delete", v.File)}, Time: v.When, Source: src, Tag: "cleanup", Title: "Модуль исчез из игры, файл удалён между снимками", Fact: basename(m.path) + " · совпали путь и SHA-256 " + m.hash + " · " + m.from + " — " + m.to, Alternative: "Возможны карантин или штатная очистка. Проверить процесс, удаливший файл.", Kind: "review"})
			break
		}
	}
}
