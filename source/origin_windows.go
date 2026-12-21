package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// Only inspect files already hashed in the selected scan.
func (s *Scan) zones() {
	if !s.req.Cross {
		return
	}
	count, miss, hits := 0, 0, 0
	paths := []string{}
	for p := range s.files {
		if fixedPath(p) && !strings.Contains(p[2:], ":") && !systemPath(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for i, p := range paths {
		if s.ctx.Err() != nil {
			return
		}
		if i >= 3000 {
			miss += len(paths) - i
			break
		}
		old := s.meta[p]
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || old == nil || !os.SameFile(old, fi) || fi.Size() != old.Size() || !fi.ModTime().Equal(old.ModTime()) {
			miss++
			continue
		}
		f, e := os.Open(p + ":Zone.Identifier")
		if e != nil {
			if !os.IsNotExist(e) {
				miss++
			}
			continue
		}
		host, ref, ok := originHosts(f, s.rules.Domains)
		f.Close()
		if !ok {
			miss++
			continue
		}
		count++
		if host == "" && ref == "" {
			continue
		}
		hits++
		label := "Ссылка перехода · " + ref
		if host != "" {
			label = "Источник · " + host
		}
		h := s.files[p]
		kind := "info"
		if detail, ok := s.relationToModule(h); ok && host != "" {
			kind = "review"
			label += " · совпал файл модуля " + detail
		}
		s.add(Evidence{Time: "", Source: "Windows · Zone.Identifier", Title: "Домен в метке происхождения файла", Fact: basename(p) + " · " + label + " · SHA-256 " + h, Alternative: "Метка может наследоваться из архива, изменяться или указывать на перенаправление. Показано время проверки.", Kind: kind})
	}
	s.counted("Метки происхождения Windows", fmt.Sprintf("Кандидатов %d · меток прочитано %d · совпало %d · пропусков %d. Метка необязательна.", len(paths), count, hits, miss), count, miss == 0)
}
