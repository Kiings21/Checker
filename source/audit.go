package main

import (
	"archive/zip"
	"bytes"
	"fmt"
	"github.com/bodgit/sevenzip"
	"github.com/nwaples/rardecode/v2"
	"io"
	"nova/source/internal/catalog"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Selected struct {
	Name string
	Data []byte
}
type Traits struct{ Visual, Input, Game, Repeat, Fishing bool }

func traits(b []byte) Traits {
	l := bytes.ToLower(b)
	has := func(terms ...string) bool {
		for _, term := range terms {
			if bytes.Contains(l, []byte(term)) {
				return true
			}
		}
		return false
	}
	return Traits{
		has("pixelsearch", "imagesearch", "pixelgetcolor", "cv2.", "opencv_world", "imagegrab.grab", "bitblt", "dxcam.", "mss.mss(", "locateonscreen"),
		has("sendinput", "mouse_event", "mouseclick", "pyautogui.click", "pydirectinput.", "keybd_event", "sendplay", "mouse.move(", "sendkeys", "pressmousebutton", "click,", "click(", "click ", "send ", "send,", "keypress"),
		has("gta5.exe", "ragemp_v.exe", "ragemp.exe", "gta v", "gta5rp", "grand theft auto v"),
		has("while ", "loop ", "loop,", "settimer", "repeatcount", "repeat until", "<repeat>", "\"repeat\""),
		has("fishing", "fishingbot", "рыбал", "подсеч", "fishbot"),
	}
}
func (t Traits) meaningful() bool {
	return t.Input && (t.Visual || t.Repeat) && (t.Visual || t.Game || t.Fishing)
}
func (t Traits) summary() string {
	var a []string
	for _, f := range []struct {
		on   bool
		name string
	}{{t.Visual, "обработка изображения"}, {t.Input, "ввод"}, {t.Repeat, "повторы"}, {t.Game, "упоминание игры"}, {t.Fishing, "лексика рыбалки"}} {
		if f.on {
			a = append(a, f.name)
		}
	}
	return strings.Join(a, " · ")
}
func script(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".ahk", ".au3", ".py", ".pyw", ".lua":
		return true
	}
	return false
}
func profile(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".xml", ".json", ".amc", ".macro":
		return true
	}
	return false
}
func (s *Scan) classify(name, h, src string, t Traits) {
	if !t.meaningful() || s.trusted(h) {
		return
	}
	c := s.dossier(name, h)
	c.feature = true
	c.specific = c.specific || t.Game || t.Fishing
	c.note(now(), src, "Строковые признаки · "+t.summary(), name)
	s.add(Evidence{Time: "", Source: src, Title: "Возможности автоматизации", Fact: basename(name) + " · " + t.summary() + " · " + h, Alternative: "Строки могут принадлежать библиотеке, оверлею или средству доступности. Запуск и использование не установлены.", Kind: "info"})
}
func (s *Scan) selected() {
	for _, f := range s.req.Inputs {
		if strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
			s.activityCSV(f.Data)
			continue
		}
		h := catalog.Digest(f.Data)
		s.match(h, "Выбранный файл", "", "Совпадение содержимого", f.Name, false)
		t := traits(f.Data)
		s.classify(f.Name, h, "Выбранный файл", t)
		if profile(f.Name) && t.Repeat && t.Input && !t.meaningful() {
			s.add(Evidence{Time: "", Source: "Выбранный профиль", Title: "Указания на повторный ввод", Fact: f.Name + " · " + h, Alternative: "Обнаружены текстовые маркеры. Формат и применение макроса не установлены.", Kind: "info"})
		}
	}
	if len(s.req.Inputs) > 0 {
		s.extra("Переданные скрипты и профили", fmt.Sprintf("Просмотрено %d · содержимое не сохраняется", len(s.req.Inputs)), true)
	}
}

type EntryInfo struct {
	Name, Hash, Code string
	Features         Traits
}
type ArchiveResult struct {
	Entries []EntryInfo
	Partial bool
}

func unpack(f *os.File, n int64, ext string) (out ArchiveResult) {
	out.Partial = true
	budget := int64(128 << 20)
	count := 0
	visit := func(name string, size int64, r io.Reader) bool {
		count++
		if count > 300 || size < 0 || size > 32<<20 || size > budget {
			return false
		}
		budget -= size
		head := make([]byte, min(size, 2))
		if _, e := io.ReadFull(r, head); e != nil {
			return false
		}
		if string(head) != "MZ" && !script(name) {
			return true
		}
		b, e := io.ReadAll(io.LimitReader(io.MultiReader(bytes.NewReader(head), r), size+1))
		if e != nil || int64(len(b)) != size {
			return false
		}
		if !script(name) && !validPE(b) {
			return true
		}
		leaf := basename(name)
		if len(leaf) > 260 {
			return false
		}
		code := ""
		if validPE(b) {
			code = codeHash(bytes.NewReader(b), size)
		}
		out.Entries = append(out.Entries, EntryInfo{leaf, catalog.Digest(b), code, traits(b[:min(len(b), 4<<20)])})
		return true
	}
	switch ext {
	case ".zip":
		z, e := zip.NewReader(f, n)
		if e != nil || len(z.File) > 300 {
			return
		}
		for _, v := range z.File {
			if !v.Mode().IsRegular() {
				continue
			}
			r, e := v.Open()
			if e != nil {
				return
			}
			ok := visit(v.Name, int64(v.UncompressedSize64), r)
			r.Close()
			if !ok {
				return
			}
		}
	case ".7z":
		z, e := sevenzip.NewReader(f, n)
		if e != nil || len(z.File) > 300 {
			return
		}
		for _, v := range z.File {
			if !v.Mode().IsRegular() {
				continue
			}
			r, e := v.Open()
			if e != nil {
				return
			}
			ok := visit(v.Name, int64(v.UncompressedSize), r)
			r.Close()
			if !ok {
				return
			}
		}
	case ".rar":
		z, e := rardecode.NewReader(f, rardecode.MaxDictionarySize(64<<20))
		if e != nil {
			return
		}
		for {
			v, e := z.Next()
			if e == io.EOF {
				break
			}
			if e != nil || v.UnKnownSize || !visit(v.Name, v.UnPackedSize, z) {
				return
			}
		}
	default:
		return
	}
	out.Partial = false
	return
}
func (s *Scan) archiveHits(p string, x ArchiveResult) {
	for _, v := range x.Entries {
		src := "Архив · " + basename(p)
		if !x.Partial && v.Code != "" && validHash(v.Hash) {
			s.archiveItems = append(s.archiveItems, archiveItem{src, v})
		}
		s.match(v.Hash, src, "", "Содержимое архива", v.Name, false)
		if rule, ok := s.rules.Code[v.Code]; ok && !s.trusted(v.Hash) {
			s.add(Evidence{Time: "", Source: src, Title: "Совпали секции · " + rule.Name, Fact: v.Name + " · " + v.Code, Alternative: "Возможен общий код. Запуск не доказан.", Kind: "review"})
		}
		s.classify(v.Name, v.Hash, src, v.Features)
		s.nameSignal(v.Name, "", v.Hash, "", src)
		if info, ok := s.relationToModule(v.Hash); ok {
			s.dossier(v.Name, v.Hash).note(now(), src, "Совпадение с файлом модуля · "+info, v.Name)
		}
	}
}
func (s *Scan) inspectLocal(root string, archive func(string) ArchiveResult, metadata func(string) string) {
	scripts, archives, gaps, examined := 0, 0, 0, 0
	if root != "" {
		walked := 0
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
			if s.ctx.Err() != nil {
				return s.ctx.Err()
			}
			walked++
			if walked > 12000 {
				return fmt.Errorf("limit")
			}
			if e != nil {
				gaps++
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			switch {
			case s.req.Analyze && script(p):
				if scripts >= 200 {
					gaps++
					return nil
				}
				info, e := d.Info()
				if e != nil || info.Size() > 1<<20 {
					gaps++
					return nil
				}
				f, e := os.Open(p)
				if e != nil {
					gaps++
					return nil
				}
				b, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
				f.Close()
				if e != nil || int64(len(b)) != info.Size() {
					gaps++
					return nil
				}
				h := catalog.Digest(b)
				scripts++
				s.match(h, "Скрипты", "", "Файл на диске", basename(p), false)
				s.classify(p, h, "Скрипты · загрузки", traits(b))
			case s.req.Archives && (ext == ".zip" || ext == ".rar" || ext == ".7z"):
				if archives >= 25 {
					gaps++
					return nil
				}
				archives++
				s.nameSignal(p, "", "", "", "Имя архива")
				x := archive(p)
				if x.Partial {
					gaps++
				}
				s.archiveHits(p, x)
			}
			return nil
		})
		if err != nil {
			gaps++
		}
	} else {
		gaps++
	}
	if s.req.Analyze {
		var paths []string
		for p, h := range s.files {
			if !systemPath(p) && !s.trusted(h) && s.codes[p] != "" {
				paths = append(paths, p)
			}
		}
		sort.Strings(paths)
		budget := int64(384 << 20)
		for _, p := range paths {
			if s.ctx.Err() != nil {
				return
			}
			if budget <= 0 || examined >= 400 {
				gaps++
				break
			}
			f, e := os.Open(p)
			if e != nil {
				gaps++
				continue
			}
			st, e := f.Stat()
			old := s.meta[p]
			if e != nil || old == nil || !os.SameFile(st, old) || st.Size() != old.Size() || !st.ModTime().Equal(old.ModTime()) {
				f.Close()
				gaps++
				continue
			}
			b, e := io.ReadAll(io.LimitReader(f, min(4<<20, budget)))
			f.Close()
			if e != nil {
				gaps++
				continue
			}
			budget -= int64(len(b))
			examined++
			h := s.files[p]
			s.classify(p, h, "Строки PE", traits(b))
			name := strings.ToLower(basename(p))
			original := metadata(p)
			if original != "" && !strings.EqualFold(original, name) {
				s.nameSignal(p, original, h, "", "Метаданные PE")
			}
			switch name {
			case "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "runtimebroker.exe", "explorer.exe", "services.exe":
				fact := name + " · вне системного каталога · " + h
				if original != "" {
					fact += " · внутреннее имя " + original
				}
				s.add(Evidence{Time: "", Source: "Метаданные PE", Title: "Имя системного процесса в другом каталоге", Fact: fact, Alternative: "Возможна резервная копия или переносимая программа. Имя и метаданные можно изменить.", Kind: "info"})
			}
			if original != "" && !strings.EqualFold(original, name) {
				s.dossier(p, h).note(now(), "Версия PE", "Внутреннее имя · "+original, p)
			}
		}
	}
	s.counted("Анализ файлов", fmt.Sprintf("Образов PE %d · скриптов %d · архивов %d · пропусков или ограничений %d", examined, scripts, archives, gaps), examined+scripts+archives, gaps == 0)
}
