package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

// firmwareTables lists ACPI table signatures. The returned identifiers are the
// four signature bytes, so they are compared as text.
func firmwareTables() ([]string, bool) {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("EnumSystemFirmwareTables")
	const acpi = 0x41435049 // 'ACPI'
	n, _, _ := proc.Call(acpi, 0, 0)
	if n == 0 || n > 1<<20 {
		return nil, false
	}
	buf := make([]byte, n)
	got, _, _ := proc.Call(acpi, uintptr(unsafe.Pointer(&buf[0])), n)
	if got == 0 || got > n {
		return nil, false
	}
	var out []string
	for i := 0; i+4 <= int(got); i += 4 {
		out = append(out, string(buf[i:i+4]))
	}
	return out, true
}

// iommu checks whether firmware exposes DMA remapping hardware. Without it the
// system cannot restrict what a PCIe device reads, whatever Windows reports.
func (s *Scan) iommu() {
	tables, ok := firmwareTables()
	if !ok {
		s.extra("IOMMU в прошивке", "Таблицы ACPI недоступны с текущими правами", false)
		return
	}
	var found []string
	for _, t := range tables {
		switch t {
		case "DMAR":
			found = append(found, "DMAR (Intel VT-d)")
		case "IVRS":
			found = append(found, "IVRS (AMD-Vi)")
		}
	}
	if len(found) == 0 {
		s.extra("IOMMU в прошивке", "Таблицы DMAR и IVRS не найдены: VT-d или AMD-Vi, как правило, выключены в BIOS или не поддерживаются. Это не признак нарушения.", false)
		s.add(Evidence{Time: "", Source: "ACPI · DMAR / IVRS", Title: "IOMMU не обнаружена", Fact: "Прошивка не публикует таблицы переназначения DMA", Alternative: "Так настроены многие платы по умолчанию. Для режимов с защитой от DMA требуется включить VT-d или AMD-Vi.", Kind: "info"})
		return
	}
	s.extra("IOMMU в прошивке", "Найдено: "+strings.Join(found, ", ")+". Это означает, что IOMMU видна системе. Защита зависит от настроек Windows.", true)
}

// AllowedBuses is historical configuration, not a live protection state.
func (s *Scan) dmaPolicy() {
	k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DmaSecurity\AllowedBuses`, 0)
	if e != nil {
		if e == registry.ErrNotExist {
			s.extra("Политика DMA", "Раздел AllowedBuses не задан", true)
		} else {
			s.extra("Политика DMA", "Не удалось прочитать AllowedBuses", false)
		}
		return
	}
	defer k.Close()
	names, full := valueNames(k, 200)
	s.extra("Политика DMA", fmt.Sprintf("Записей AllowedBuses %d. Настройка не доказывает использование платы.", len(names)), full)
	if len(names) == 0 {
		return
	}
	s.add(Evidence{Time: "", Source: "Реестр · DmaSecurity", Title: "Заданы шины, разрешённые для DMA", Fact: fmt.Sprintf("Записей %d", len(names)), Alternative: "Список заполняют производители ПК и администраторы ради совместимости. Запись не определяет фактическое состояние защиты.", Kind: "info"})
}

// pciHistory reads remembered PCI devices. Windows keeps a record after a card
// is removed, so a board of programmable logic can be seen when it is not installed.
func (s *Scan) pciHistory(p pciSnapshot) {
	live := map[string]bool{}
	for _, v := range p.Instances {
		live[strings.ToUpper(v)] = true
	}
	reliable := len(live) == len(p.List) && len(live) > 0 && !p.Fallback && !live[""]
	total, ghost := 0, 0
	root, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\PCI`, 0)
	if e != nil {
		s.extra("История PCI в реестре", "Раздел Enum\\PCI недоступен", false)
		return
	}
	defer root.Close()
	ids, full := subKeys(root, 5000)
	found := 0
	for _, hw := range ids {
		if s.ctx.Err() != nil || total >= 20000 {
			full = false
			break
		}
		id, ok := parsePCI(hw)
		if !ok {
			full = false
		}
		vendor, fpga := fpgaVendors[id.Ven]

		hk, e := openKey(root, hw, 0)
		if e != nil {
			full = false
			continue
		}
		insts, all := subKeys(hk, 1000)
		full = full && all
		for _, in := range insts {
			if s.ctx.Err() != nil || total >= 20000 {
				full = false
				break
			}
			total++
			absent := reliable && !live[strings.ToUpper(`PCI\`+hw+`\`+in)]
			if absent {
				if s.r.GhostPCI == nil {
					s.r.GhostPCI = map[string]int{}
				}
				s.r.GhostPCI[id.Ven+":"+id.Dev+":"+id.Sub]++
				ghost++
			}
			if !fpga {
				continue
			}
			ik, e := openKey(hk, in, 0)
			if e != nil {
				full = false
				continue
			}
			found++
			service, class := regString(ik, "Service"), regString(ik, "Class")
			var when time.Time
			if ki, e := ik.Stat(); e == nil {
				when = ki.ModTime().UTC()
			}
			kind := "info"
			status := "состояние неизвестно"
			if absent {
				status = "нет в текущем списке PnP"
			} else if reliable {
				status = "есть в PnP"
			}

			s.add(Evidence{Time: stamp(when), Source: "Реестр · Enum\\PCI", Title: "В истории PCI есть ID производителя FPGA", Fact: fmt.Sprintf("%s · %s · %s · служба «%s» · класс «%s»", vendor, id.Ven+":"+id.Dev+":"+id.Sub, status, service, class), Alternative: "Запись остаётся и после извлечения платы, поэтому текущее подключение не доказано. Время ключа показывает последнее изменение сведений об устройстве.", Kind: kind})
			ik.Close()
		}
		hk.Close()
	}
	s.counted("История PCI в реестре", fmt.Sprintf("Типов %d · экземпляров %d · FPGA %d · вне списка PnP %d. Сравнение возможно только при полной описи.", len(ids), total, found, ghost), total, full && reliable)
}

func (s *Scan) platformDMA() {
	s.step("Платформа: IOMMU, политика DMA и история PCI", 10)
	s.iommu()
	s.dmaPolicy()

}
func (s *Scan) installHistory() (map[string]time.Time, []launchRecord) {
	dir, e := windows.GetWindowsDirectory()
	if e != nil {
		s.extra("История установки", "Каталог Windows недоступен", false)
		return nil, nil
	}
	var installs map[string]time.Time
	full := false
	f, e := os.Open(filepath.Join(dir, "INF", "setupapi.dev.log"))
	if e == nil {
		defer f.Close()
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
			const limit = 8 << 20
			cut := st.Size() > limit
			if cut {
				_, e = f.Seek(-limit, io.SeekEnd)
			}
			if e == nil {
				if b, err := io.ReadAll(io.LimitReader(f, limit)); err == nil {
					installs, full = setupEvents(b, time.Local, time.Now(), s.req.Days)
					full = full && !cut
				}
			}
		}
	}
	s.counted("SetupAPI · PCI", "Начало установки, местное время Windows. До 8 МиБ с конца. Возможны отказ, усечение или неизвестный формат.", len(installs), full)
	pf := filepath.Join(dir, "Prefetch")
	items, e := os.ReadDir(pf)
	ok := e == nil
	var tools []launchRecord
	read := 0
	for _, d := range items {
		if s.ctx.Err() != nil {
			return nil, nil
		}
		name := strings.ToLower(d.Name())
		if !d.Type().IsRegular() || !strings.HasSuffix(name, ".pf") {
			continue
		}
		base, _, _ := strings.Cut(name, "-")
		switch base {
		case "pcileech.exe", "memprocfs.exe", "vivado.exe", "openfpgaloader.exe":
		default:
			continue
		}
		if read >= 64 {
			ok = false
			break
		}
		read++
		file, e := os.Open(filepath.Join(pf, d.Name()))
		if e != nil {
			ok = false
			continue
		}
		b, e := io.ReadAll(io.LimitReader(file, 4<<20))
		file.Close()
		n, _, times := prefetchInfo(inflatePF(b))
		if e != nil || !strings.EqualFold(n, base) {
			ok = false
			continue
		}
		for _, t := range times {
			if time.Since(t) >= 0 && time.Since(t) <= time.Duration(s.req.Days)*24*time.Hour {
				tools = append(tools, launchRecord{at: t, path: base})
				s.hw(t, "Prefetch · DMA", "Имя инструмента в истории ПК", base+" · пользователь не установлен", "info")
			}
		}
	}
	s.counted("Prefetch · DMA", "Только четыре имени инструментов. Предел 64 файла, возможны отказ доступа или неподдерживаемый формат.", len(tools), ok)
	return installs, tools
}
