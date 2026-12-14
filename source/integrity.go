package main

import (
	"nova/internal/peid"

	"fmt"
	"io"
	"nova/internal/catalog"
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
		return
	}
	s.moduleIndex[key] = len(s.r.Modules)
	s.r.Modules = append(s.r.Modules, Module{Name: filepath.Base(path), Hash: hash, Code: s.codes[path], First: now(), Last: now(), Samples: 1})
	if s.trusted(hash) {
		s.r.Stats.Trusted++
	}
	if isGame(path) && len(s.rules.Games) > 0 {
		if _, ok := s.rules.Games[hash]; !ok {
			s.add(Evidence{"", "Сборки игры", "Версия вне каталога", filepath.Base(path) + " · " + hash, "Новая сборка или другой клиент. Само по себе не нарушение.", "info"})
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
			s.match(m.Hash, src, m.Last, "Ранее наблюдался путь модуля", m.Name, false)
			if rule, ok := s.rules.Code[m.Code]; ok && !s.trusted(m.Hash) {
				s.add(Evidence{m.Last, src, "Совпадение кода · " + rule.Name, m.Name + " · " + m.Code + " · " + rule.Reference, "Сравнение с прежним снимком диска. Проверьте происхождение файла.", "review"})
			}
		}
	}
	s.extra("Повторная сверка снимков", fmt.Sprintf("Отчётов %d · записей модулей %d", len(s.old), total), total > 0)
}
func (s *Scan) deviceSignals(d *Device) {
	fields := []string{d.Fingerprint, d.Provider, d.Signer, d.Driver, d.FirmwareDate, d.Remapping, d.Parent}
	d.Profile = catalog.Digest([]byte(strings.Join(fields, "\x00")))
	if rule, ok := s.rules.Devices[d.Profile]; ok && !d.Partial && d.ID != "" && d.Compatible != "" {
		s.add(Evidence{"", "Расширенный профиль PCI", rule.Name, d.Name + " · " + d.Profile + " · " + rule.Reference, "Проверьте само устройство. Совместимое оборудование может сообщать те же свойства.", "review"})
	}
	for _, old := range s.previous {
		if d.Location == "" || d.Location != old.Location || old.ID != d.ID || d.ID == "" {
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
			s.add(Evidence{"", "PnP + предыдущий снимок", d.Name + " · изменились свойства", strings.Join(changes, " · "), "Проверьте историю обновлений и совместимость устройств. Свойства не доказывают работу DMA-чита.", k})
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
	s.extra("Выбранный образ прошивки", fmt.Sprintf("SHA-256 %s · эталонов %d", digest, len(s.rules.Firmware)), len(s.rules.Firmware) > 0)
	if entry, ok := s.rules.Firmware[digest]; ok {
		s.add(Evidence{"", "Локальный файл прошивки", entry.Name, digest + " · " + entry.Reference, "Совпал выбранный файл. Установка на плату не подтверждена.", "review"})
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
			s.add(Evidence{at, source, "Версия DLL вне манифеста сборки", name + " · SHA-256 " + actual + " · сборка " + hash, "Проверьте версию клиента, разрешённые модификации и дату обновления. Несовпадение не доказывает применение чита.", "review"})
		}
	}
}
