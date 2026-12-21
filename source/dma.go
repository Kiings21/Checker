package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var pciIDPattern = regexp.MustCompile(`(?i)VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})(?:&SUBSYS_([0-9A-F]{8}))?(?:&REV_([0-9A-F]{2}))?`)
var pciClassPattern = regexp.MustCompile(`(?i)CC_([0-9A-F]{2})([0-9A-F]{2})?`)

// fpgaVendors are PCI vendors of programmable logic. Boards of this kind sit
// in some capture and lab devices, so the vendor alone is a weak signal.
var fpgaVendors = map[string]string{"10EE": "Xilinx / AMD", "1172": "Altera / Intel FPGA", "1204": "Lattice Semiconductor"}

type pciID struct{ Ven, Dev, Sub, Rev string }

func parsePCI(id string) (pciID, bool) {
	m := pciIDPattern.FindStringSubmatch(id)
	if m == nil {
		return pciID{}, false
	}
	return pciID{strings.ToUpper(m[1]), strings.ToUpper(m[2]), strings.ToUpper(m[3]), strings.ToUpper(m[4])}, true
}

// expectedBase maps a Windows device class to the PCI base class code it must have.
var expectedBase = map[string]string{
	"NET": "02", "MEDIA": "04", "DISPLAY": "03", "HDC": "01", "SCSIADAPTER": "01", "DISKDRIVE": "01", "USB": "0C", "1394": "0C", "BLUETOOTH": "0D",
}

// classMismatch reports when the installed class and the PCI class code disagree.
// A driver is matched by vendor and device number, and firmware that copies those
// numbers from a real adapter still keeps the class code of the board itself.
func classMismatch(class, compatible string) (string, bool) {
	want, ok := expectedBase[strings.ToUpper(strings.TrimSpace(class))]
	if !ok {
		return "", false
	}
	found := []string{}
	for _, m := range pciClassPattern.FindAllStringSubmatch(compatible, -1) {
		found = append(found, strings.ToUpper(m[1]))
	}
	if len(found) == 0 {
		return "", false
	}
	for _, f := range found {
		if f == want {
			return "", false
		}
	}
	return found[0], true
}

// dmaScore adds up independent weak signals. One of them proves nothing; the
// weights make a single one informational and a combination worth a manual check.
func dmaScore(d Device) (int, []string) {
	score := 0
	var why []string
	id, ok := parsePCI(d.ID)
	if !ok {
		return 0, nil
	}
	vendor, fpga := fpgaVendors[id.Ven]
	if fpga {
		score += 2
		why = append(why, "код производителя FPGA · "+vendor+" ("+id.Ven+")")
	}
	driverless := strings.TrimSpace(d.Service) == "" || d.Problem == "28"
	if driverless {
		score++
		why = append(why, "служба драйвера не назначена")
	}
	if cc, bad := classMismatch(d.Class, d.Compatible); bad {
		score += 3
		why = append(why, fmt.Sprintf("класс Windows «%s» не совпадает с кодом класса PCI CC_%s", d.Class, cc))
	}
	if id.Sub == "00000000" || id.Sub == "FFFFFFFF" {
		if fpga || driverless {
			score++
			why = append(why, "пустой идентификатор подсистемы "+id.Sub)
		}
	}
	low := strings.ToLower(d.Name + " " + d.Bus)
	for _, v := range []string{"data acquisition", "signal processing", "base system device", "pci device", "memory controller"} {
		if strings.Contains(low, v) && driverless {
			score++
			why = append(why, "общее название без драйвера: «"+strings.TrimSpace(d.Name)+"»")
			break
		}
	}
	return score, why
}

func (s *Scan) dmaSignals(d Device) {
	score, why := dmaScore(d)
	if score < 2 {
		return
	}
	kind := "info"
	// CONFLICT: multiple PnP properties still represent a single primary source.
	s.add(Evidence{Time: "", Source: "PnP · PCI · эвристика DMA", Title: "Признаки нестандартного PCIe-устройства", Fact: fmt.Sprintf("%s · %s · %s", d.Name, d.ID, strings.Join(why, " · ")), Alternative: "Профессиональное и лабораторное оборудование, платы захвата и редкие контроллеры дают такие же признаки. Нужен осмотр устройства и сверка модели.", Kind: kind})
}

// dmaGroups finds identical hardware IDs that differ in driver binding. Cloned
// identifiers of a real adapter next to the real one are a typical sign of spoofing.
func (s *Scan) dmaGroups(list []Device) {
	groups := map[string][]Device{}
	for _, d := range list {
		if d.ID == "" || d.Partial {
			continue
		}
		groups[strings.ToUpper(d.ID)] = append(groups[strings.ToUpper(d.ID)], d)
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		g := groups[id]
		if len(g) < 2 {
			continue
		}
		bound, free := 0, 0
		for _, d := range g {
			if strings.TrimSpace(d.Service) == "" {
				free++
			} else {
				bound++
			}
		}
		if bound > 0 && free > 0 {
			s.add(Evidence{Time: "", Source: "PnP · PCI · эвристика DMA", Title: "Одинаковый идентификатор у устройств с разной привязкой драйвера", Fact: fmt.Sprintf("%s · устройств %d · с драйвером %d · без драйвера %d", id, len(g), bound, free), Alternative: "Многопортовые карты показывают одинаковые идентификаторы, а один порт может не иметь драйвера. Сверьте расположение на шине.", Kind: "info"})
		}
	}
}

// Compare occupied PCI locations only on the same board. Incomplete
// inventories cannot establish that a slot stopped being visible.
func (s *Scan) compareSlots() {
	if s.previousBoard == "" || s.r.Board != s.previousBoard || len(s.previous) == 0 || len(s.r.Devices) == 0 {
		return
	}
	positions := func(ds []Device) (map[string]bool, bool) {
		slots := map[string]bool{}
		for _, d := range ds {
			if d.Partial || d.Location == "" || d.ID == "" || d.Compatible == "" {
				return nil, false
			}
			slots[strings.ToUpper(d.Location)] = true
		}
		return slots, true
	}
	before, ok1 := positions(s.previous)
	current, ok2 := positions(s.r.Devices)
	if !ok1 || !ok2 {
		s.extra("Расположение PCI", "Неполная опись. Изменения состава слотов не оценивались.", false)
		return
	}
	delta := func(ds []Device, other map[string]bool, title string) int {
		count := 0
		for _, d := range ds {
			if !other[strings.ToUpper(d.Location)] {
				count++
				if count <= 12 {
					s.add(Evidence{Time: "", Source: "Сравнение PCI", Title: title, Fact: d.Name + " · " + d.ID + " · " + d.Location, Alternative: "Изменение топологии после обновления или подключения оборудования. Совпадение модели платы и BIOS не удостоверяет идентичность ПК.", Kind: "info"})
				}
			}
		}
		return count
	}
	added := delta(s.r.Devices, before, "Новое расположение устройства PCI")
	lost := delta(s.previous, current, "Прежнее расположение PCI больше не видно")
	s.extra("Расположение PCI", fmt.Sprintf("Устройств в новых расположениях %d · в исчезнувших %d. Показано до 12 в каждой группе.", added, lost), added <= 12 && lost <= 12)
}
