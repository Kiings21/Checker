package main

import (
	"golang.org/x/sys/windows"
	"os"
	"syscall"
)

func offlineOrLink(st os.FileInfo) bool {
	x, ok := st.Sys().(*syscall.Win32FileAttributeData)
	// Reparse points, offline files and placeholders requiring recall.
	return !ok || x.FileAttributes&(0x400|0x1000|0x40000|0x400000) != 0
}
func (s *Scan) scanDisks(observed map[string]string) {
	mask, err := windows.GetLogicalDrives()
	sizes := map[int64]bool{}
	for p := range observed {
		if st := s.meta[p]; st != nil {
			sizes[st.Size()] = true
		}
	}
	var roots []string
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + ":\\"
		if localDisk(root) {
			roots = append(roots, root)
		}
	}
	if err != nil || len(roots) == 0 {
		s.extra("Локальные диски", "Не удалось получить список фиксированных дисков.", false)
		return
	}
	for i, root := range roots {
		if s.ctx.Err() != nil {
			return
		}
		progress := 36 + 13*i/len(roots)
		s.step("Программы на диске "+root, progress)
		s.scanVolume(root, sizes, offlineOrLink, 8<<30, progress)
	}
}
