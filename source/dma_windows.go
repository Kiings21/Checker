package main

import (
	"fmt"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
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
		s.add(Evidence{"", "ACPI · DMAR / IVRS", "IOMMU не обнаружена", "Прошивка не публикует таблицы переназначения DMA", "Так настроены многие платы по умолчанию. Для режимов с защитой от DMA требуется включить VT-d или AMD-Vi.", "info"})
		return
	}
	s.extra("IOMMU в прошивке", "Найдено: "+strings.Join(found, ", ")+". Это означает, что IOMMU видна системе. Защита зависит от настроек Windows.", true)
}

// dmaPolicy reads the list of buses exempted from Kernel DMA Protection.
func (s *Scan) dmaPolicy() {
	k, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DmaSecurity\AllowedBuses`, 0)
	if e != nil {
		return
	}
	defer k.Close()
	names, _ := valueNames(k, 200)
	if len(names) == 0 {
		return
	}
	list := make([]string, 0, len(names))
	for _, n := range names {
		list = append(list, n+"="+regString(k, n))
	}
	s.add(Evidence{"", "Реестр · DmaSecurity", "Заданы шины, разрешённые для DMA", fmt.Sprintf("Записей %d", len(list)), "Список заполняют производители ПК и администраторы ради совместимости. Запись не определяет фактическое состояние защиты.", "info"})
}

// pciHistory reads remembered PCI devices. Windows keeps a record after a card
// is removed, so a board of programmable logic can be seen when it is not installed.
func (s *Scan) pciHistory() {
	root, e := openKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\PCI`, 0)
	if e != nil {
		s.extra("История PCI в реестре", "Раздел Enum\\PCI недоступен", false)
		return
	}
	defer root.Close()
	ids, full := subKeys(root, 5000)
	found := 0
	for _, hw := range ids {
		id, ok := parsePCI(hw)
		if !ok {
			continue
		}
		vendor, fpga := fpgaVendors[id.Ven]
		if !fpga {
			continue
		}
		hk, e := openKey(root, hw, 0)
		if e != nil {
			continue
		}
		insts, _ := subKeys(hk, 50)
		for _, in := range insts {
			ik, e := openKey(hk, in, 0)
			if e != nil {
				continue
			}
			found++
			service, class := regString(ik, "Service"), regString(ik, "Class")
			var when time.Time
			if ki, e := ik.Stat(); e == nil {
				when = ki.ModTime().UTC()
			}
			kind := "info"

			s.add(Evidence{stamp(when), "Реестр · Enum\\PCI", "В истории PCI есть ID производителя FPGA", fmt.Sprintf("%s · %s · %s · служба «%s» · класс «%s»", vendor, hw, "экземпляр скрыт", service, class), "Запись остаётся и после извлечения платы, поэтому текущее подключение не доказано. Время ключа показывает последнее изменение сведений об устройстве.", kind})
			ik.Close()
		}
		hk.Close()
	}
	s.extra("История PCI в реестре", fmt.Sprintf("Просмотрено типов устройств %d · следов плат с программируемой логикой %d", len(ids), found), full)
}

func (s *Scan) platformDMA() {
	s.step("Платформа: IOMMU, политика DMA и история PCI", 10)
	s.iommu()
	s.dmaPolicy()
	s.pciHistory()
}
