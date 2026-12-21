package main

import (
	"nova/source/internal/peid"

	"fmt"
	"io"
	"nova/source/internal/catalog"
	"path/filepath"
	"strings"
	"time"
)

func codeHash(f io.ReaderAt, n int64) string { return peid.CodeHash(f, n) }
func (s *Scan) trusted(hash string) bool {
	_, a := s.rules.Games[hash]
	_, b := s.rules.Trusted[hash]
	return hash != "" && (a || b)
}
func (s *Scan) remember(path, hash string) {
	if s.moduleIndex == nil {
		s.moduleIndex = map[string]int{}
	}
	key := strings.ToLower(path) + "|" + hash
	if idx, ok := s.moduleIndex[key]; ok {
		m := &s.r.Modules[idx]
		m.Last = now()
		m.Samples++
		return
	}
	if len(s.r.Modules) >= 1500 {
		if !s.moduleLimit {
			s.availability("Список модулей", "Достигнут предел 1500 модулей.", partial)
			s.moduleLimit = true
		}
		return
	}
	s.nameSignal(path, "", hash, "", "Снимок игры")
	s.moduleIndex[key] = len(s.r.Modules)
	s.r.Modules = append(s.r.Modules, Module{Name: basename(path), Hash: hash, Code: s.codes[path], First: now(), Last: now(), Samples: 1})
	if s.trusted(hash) {
		s.r.Stats.Trusted++
	}
	if isGame(path) && len(s.rules.Games) > 0 {
		if _, ok := s.rules.Games[hash]; !ok {
			s.add(Evidence{Time: "", Source: "Сборки игры", Title: "Версия вне каталога", Fact: filepath.Base(path) + " · " + hash, Alternative: "Новая сборка или другой клиент. Само по себе не нарушение.", Kind: "info"})
		}
	}
}
func (s *Scan) recall() {
	total := 0
	for _, rep := range s.old {
		for _, m := range rep.Modules {
			if !near(s.r.Start, m.Last, time.Duration(s.req.Days)*24*time.Hour) {
				continue
			}
			total++
			src := "Сохранённый снимок " + rep.ID
			s.nameSignal(m.Name, "", m.Hash, m.Last, src)
			s.match(m.Hash, src, m.Last, "Ранее наблюдался путь модуля", m.Name, false)
			if rule, ok := s.rules.Code[m.Code]; ok && !s.trusted(m.Hash) {
				s.add(Evidence{Time: m.Last, Source: src, Title: "Совпадение кода · " + rule.Name, Fact: m.Name + " · " + m.Code + " · " + rule.Reference, Alternative: "Сравнение с прежним снимком диска. Проверьте происхождение файла.", Kind: "review"})
			}
		}
	}
	s.dependent("Повторная сверка снимков", fmt.Sprintf("Отчётов %d · записей модулей %d", len(s.old), total), total > 0)
}
func (s *Scan) deviceSignals(d *Device) {
	fields := []string{d.Fingerprint, d.Provider, d.Signer, d.Driver, d.FirmwareDate, d.Remapping, d.Parent}
	d.Profile = catalog.Digest([]byte(strings.Join(fields, "\x00")))
	if rule, ok := s.rules.Devices[d.Profile]; ok && !d.Partial && d.ID != "" && d.Compatible != "" {
		s.add(Evidence{Time: "", Source: "Расширенный профиль PCI", Title: rule.Name, Fact: d.Name + " · " + d.Profile + " · " + rule.Reference, Alternative: "Проверьте само устройство. Совместимое оборудование может сообщать те же свойства.", Kind: "review"})
	}
	for _, old := range s.previous {
		if d.Partial || old.Partial || d.Location == "" || d.Location != old.Location || old.ID != d.ID || d.ID == "" {
			continue
		}
		var changes []string
		for _, v := range [][3]string{{"Прошивка", old.Firmware, d.Firmware}, {"Дата прошивки", old.FirmwareDate, d.FirmwareDate}, {"Драйвер", old.Driver, d.Driver}, {"Служба", old.Service, d.Service}, {"Подпись", old.Signed, d.Signed}, {"DMA remapping", old.Remapping, d.Remapping}, {"Поставщик", old.Provider, d.Provider}} {
			if v[1] != "" && v[2] != "" && v[1] != v[2] {
				changes = append(changes, v[0]+" "+v[1]+" → "+v[2])
			}
		}
		if len(changes) > 0 {
			k := "info"
			if old.Signed == "True" && d.Signed == "False" && old.Firmware != "" && d.Firmware != "" && d.Firmware != old.Firmware && old.Service != d.Service && d.Service != "" && old.Service != "" && !d.Partial {
				k = "review"
			}
			s.add(Evidence{Time: "", Source: "PnP + предыдущий снимок", Title: d.Name + " · изменились свойства", Fact: strings.Join(changes, " · "), Alternative: "Проверьте историю обновлений и совместимость устройств. Свойства не доказывают работу DMA-чита.", Kind: k})
		}
		break
	}
}
func (s *Scan) firmware() {
	digest := strings.ToLower(s.req.FirmwareHash)
	if digest == "" {
		return
	}
	s.r.FirmwareHash = digest
	s.dependent("Выбранный образ прошивки", fmt.Sprintf("SHA-256 %s · эталонов %d", digest, len(s.rules.Firmware)), len(s.rules.Firmware) > 0)
	if entry, ok := s.rules.Firmware[digest]; ok {
		s.add(Evidence{Time: "", Source: "Локальный файл прошивки", Title: entry.Name, Fact: digest + " · " + entry.Reference, Alternative: "Совпал выбранный файл. Установка на плату не подтверждена.", Kind: "review"})
	}
}

// Compare only observed siblings for a recognized game build, never infer missing DLLs.
func (s *Scan) checkManifest(image string, frame map[string]string, at, source string) {
	game := lowerPath(image)
	pos := strings.LastIndexByte(game, '\\')
	if pos < 2 || !gameImage(image) || s.r.Publisher == "" {
		return
	}
	hash := frame[game]
	expected := s.rules.Manifests[hash]
	if len(expected) == 0 {
		return
	}
	for name, accepted := range expected {
		actual := frame[game[:pos+1]+name]
		if !validHash(actual) || s.trusted(actual) {
			continue
		}
		ok := false
		for _, allow := range accepted {
			if actual == allow {
				ok = true
				break
			}
		}
		if !ok {
			s.add(Evidence{Time: at, Source: source, Title: "Версия DLL вне манифеста сборки", Fact: name + " · SHA-256 " + actual + " · сборка " + hash, Alternative: "Проверьте версию клиента, разрешённые модификации и дату обновления. Несовпадение не доказывает применение чита.", Kind: "review"})
		}
	}
}
