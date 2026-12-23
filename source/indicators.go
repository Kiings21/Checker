package main

import (
	"fmt"
	"nova/source/internal/catalog"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Fold cosmetic separators only for built-in compound names. Do not silently
// broaden an administrator's custom substring rules or join path components.
var joinName = strings.NewReplacer("-", "", "_", "", ".", "", " ", "", ":", "", "(", "", ")", "")

func (s *Scan) compound(text string) (string, catalog.Entry, bool) {
	if s.req.Mode == "dma" || s.rules.Version > 1 && len(s.rules.Keywords) > 0 {
		return "", catalog.Entry{}, false
	}
	compact := joinName.Replace(text)
	for _, key := range s.keywordKeys {
		if _, built := catalog.Builtin.Keywords[key]; !built || strings.ContainsAny(key, ".-") {
			continue
		}
		if strings.Contains(compact, key) {
			return key, s.terms()[key], true
		}
	}
	return "", catalog.Entry{}, false
}

// Names are context. An unqualified short name must be the entire executable
// stem. It never escalates a case, including when it appears in a PE resource.
func (s *Scan) product(file string) (string, bool) {
	if file == "" || s.req.Mode != "game" {
		return "", false
	}
	leaf := strings.ToLower(basename(file))
	if key, rule, ok := s.keywordHit(leaf); ok {
		_, built := catalog.Builtin.Keywords[key]
		return rule.Name, built && (strings.HasPrefix(key, "vanish") || strings.HasPrefix(key, "ваниш") || strings.HasPrefix(key, "leet") || strings.HasPrefix(key, "1337") || key == "unicoreragemp" || key == "nightfallmajestic" || key == "ret9majestic" || key == "0xcheats" || key == "zeuscheats")
	}
	if s.rules.Version > 1 && len(s.rules.Keywords) > 0 {
		return "", false
	}
	ext := filepath.Ext(leaf)
	switch ext {
	case ".exe", ".dll", ".asi", ".sys", ".zip", ".rar", ".7z":
	default:
		return "", false
	}
	switch strings.TrimSuffix(leaf, ext) {
	case "ваниш", "vanish":
		return "Vanish · короткое имя", false
	case "1337", "leet":
		return "Leet (1337) · короткое имя", false
	}
	return "", false
}

func (s *Scan) nameSignal(path, original, h, at, source string) {
	if s.req.Mode != "game" || s.trusted(h) || path == "" {
		return
	}
	label, strong := s.product(path)
	from := "Имя файла"
	if alt, specific := s.product(original); alt != "" && (!strong || specific) && !strings.EqualFold(basename(original), basename(path)) {
		label, strong = alt, specific
		from = "Внутреннее имя " + basename(original)
	}
	if label == "" {
		return
	}
	if at == "" {
		at = now()
	}
	c := s.dossier(path, h)
	if strong && validHash(h) {
		c.product = label
	}
	c.note(at, source, from+" · "+label, path)
	fact := basename(path) + " · " + from
	if validHash(h) {
		fact += " · " + h
	}
	s.add(Evidence{Time: at, Source: source, Title: "Совпадение названия · " + label, Fact: fact, Alternative: "Имя и метаданные можно изменить. Само совпадение не доказывает использование чита.", Kind: "info"})
}

func (s *Scan) relatedRemoval(x, v Event, h string, game Event, after bool) {
	c := s.dossier(v.File, h)
	c.link(game.Guid)
	action := "Удаление связанного файла"
	self := x.ID != 7 && v.Guid != "" && x.Guid == v.Guid && strings.EqualFold(x.Image, v.Image)
	if self {
		action = "Процесс удалил собственный файл"
	}
	detail := action + " · " + basename(v.Image)
	if after {
		detail += " · после выхода"
	}
	c.note(v.When, sysref(v), detail, v.File)
	if s.trusted(h) {
		return
	}
	kind := "info"
	if (x.ID == 8 || self && x.ID == 10 && writeAccess(x.Access)) && near(x.When, v.When, time.Hour) {
		kind = "review"
		c.review = true
	}
	s.add(Evidence{Facts: []observation{sysFact(v, "delete", v.File)}, Run: game.Record, Time: v.When, Source: sysref(x) + " + " + sysref(v), Title: action, Fact: fmt.Sprintf("%s · %s · %s · SHA-256 %s", basename(v.File), basename(game.Image), detail, h), Alternative: "Путь и хеш совпали. Обновление, карантин и временные файлы могут объяснить удаление. Требуется сверка с сеансом.", Kind: kind})
}

func writeAccess(value string) bool {
	mask, err := strconv.ParseUint(value, 0, 32)
	return err == nil && mask&0x28 == 0x28
}
func fileKey(path, h string) string { return h + "|" + lowerPath(path) }
