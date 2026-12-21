package main

import (
	"context"
	"database/sql"
	"fmt"
	_ "github.com/ncruces/go-sqlite3/driver"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const epoch int64 = 11644473600000000

type Browser struct {
	Name, Root string
	Firefox    bool
}

func browserList() []Browser {
	l, r := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
	return []Browser{
		{"Chrome", filepath.Join(l, "Google", "Chrome", "User Data"), false},
		{"Edge", filepath.Join(l, "Microsoft", "Edge", "User Data"), false},
		{"Brave", filepath.Join(l, "BraveSoftware", "Brave-Browser", "User Data"), false},
		{"Яндекс Браузер", filepath.Join(l, "Yandex", "YandexBrowser", "User Data"), false},
		{"Vivaldi", filepath.Join(l, "Vivaldi", "User Data"), false},
		{"Opera", filepath.Join(r, "Opera Software", "Opera Stable"), false},
		{"Opera GX", filepath.Join(r, "Opera Software", "Opera GX Stable"), false},
		{"Firefox", filepath.Join(r, "Mozilla", "Firefox", "Profiles"), true},
	}
}
func hostMatch(raw string, list []string) string {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	for _, d := range list {
		if h == d || strings.HasSuffix(h, "."+d) {
			return d
		}
	}
	return ""
}
func (s *Scan) browserChecks() {
	if s.ctx.Err() != nil || s.req.Mode != "game" || !(s.req.Cross || s.req.BrowserHistory) {
		return
	}
	first := len(s.r.Sources)
	s.browsers()
	for i := first; i < len(s.r.Sources); i++ {
		s.r.Sources[i].Optional = true
	}
	if s.ctx.Err() == nil && s.req.Cross {
		s.crossLink()
		s.zones()
	}
}

func (s *Scan) history(path, name string, ff bool, days int) {
	// CONFLICT: even mode=ro can create WAL shared memory. Ignore live sidecars.
	for _, suffix := range []string{"-wal", "-journal"} {
		if st, e := os.Lstat(path + suffix); e == nil && st.Size() > 0 || e != nil && !os.IsNotExist(e) {
			s.extra(name, "Есть несведённый журнал SQLite или нет доступа. Данные могут быть неполными.", false)
			break
		}
	}
	ctx, stop := context.WithTimeout(s.ctx, 35*time.Second)
	defer stop()
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p, RawQuery: "mode=ro&immutable=1&_pragma=query_only(1)&_pragma=trusted_schema(0)&_pragma=busy_timeout(1200)"}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		s.source(name, "SQLite недоступна", false)
		return
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	visits := "SELECT u.url,v.visit_time,0 FROM visits v JOIN urls u ON u.id=v.url WHERE v.visit_time>=?"
	downloads := "SELECT c.url,d.start_time,1 FROM downloads d JOIN downloads_url_chains c ON c.id=d.id WHERE d.start_time>=?"
	queries := []string{visits, downloads}
	off := epoch
	if ff {
		off = 0
		queries = []string{"SELECT p.url,v.visit_date,CASE WHEN v.visit_type=7 THEN 1 ELSE 0 END FROM moz_historyvisits v JOIN moz_places p ON v.place_id=p.id WHERE v.visit_date>=?"}
	}
	start := time.Now().AddDate(0, 0, -days).UnixMicro()
	if (s.req.Cross || s.req.Mode == "game") && !s.req.BrowserHistory {
		queries = nil
	} else if !ff {
		s.downloadNames(ctx, db, name, start)
	}
	hashIndex := -1
	if s.req.Cross && !ff {
		hashIndex = len(queries)
		queries = append(queries, "SELECT c.url,d.end_time,lower(hex(d.hash)) FROM downloads d JOIN downloads_url_chains c ON c.id=d.id WHERE d.end_time>=? AND d.state=1 AND typeof(d.hash)='blob' AND length(d.hash)=32")
	}
	for i, q := range queries {
		hashes := i == hashIndex
		label := name + " · посещения"
		if ff {
			label += " и загрузки"
		} else if i == 1 {
			label = name + " · загрузки"
		}
		// Restrict the projection in SQLite. Paths, queries, fragments and
		// authorities containing userinfo never leave the SQL engine.
		q = "WITH raw(u,stamp,k) AS (" + q + "), split AS (SELECT substr(u,1,instr(u,'://')+2) AS scheme, substr(u,instr(u,'://')+3) AS rest,stamp,k FROM raw), hosts AS (SELECT scheme,substr(rest,1,min(instr(rest||'/','/'),instr(rest||'?','?'),instr(rest||'#','#'))-1) AS authority,stamp,k FROM split) SELECT scheme||authority,stamp,k FROM hosts WHERE instr(authority,'@')=0 AND length(authority)<=300 AND lower(scheme) IN ('http://','https://')"
		if hashes {
			label = name + " · SHA-256 загрузок"
		}
		rows, e := db.QueryContext(ctx, q, start+off)
		if e != nil {
			s.source(label, "Нет доступа к таблицам. Закройте браузер и повторите.", false)
			continue
		}
		n := 0
		ok := true
		type hit struct {
			at    int64
			count int
		}
		found := map[string]hit{}
		for rows.Next() {
			var raw string
			var stamp int64
			var kind int
			var hash string
			var dst any = &kind
			if hashes {
				dst = &hash
			}
			if rows.Scan(&raw, &stamp, dst) != nil {
				ok = false
				break
			}
			n++
			if n > 500000 {
				ok = false
				break
			}
			if stamp-off > time.Now().Add(time.Minute).UnixMicro() {
				ok = false
				continue
			}
			if h := hostMatch(raw, s.rules.Domains); h != "" {
				if hashes {
					if s.downloads == nil {
						s.downloads = map[string]download{}
					}
					at := time.UnixMicro(stamp - off).UTC()
					if prev, exists := s.downloads[hash]; !exists || at.Before(parseTime(prev.At)) {
						s.downloads[hash] = download{at.Format(time.RFC3339Nano), h, name}
					}
					found[h] = hit{}
					continue
				}
				k := "Посещение · " + h
				if kind == 1 {
					k = "Запись о загрузке · " + h
				}
				a := found[k]
				a.count++
				a.at = max(a.at, stamp-off)
				found[k] = a
			}
		}
		if rows.Err() != nil {
			ok = false
		}
		rows.Close()
		if hashes {
			s.counted(label, fmt.Sprintf("Записей с хешами %d · совпавших доменов %d. Без сохранённого SHA-256 сопоставление недоступно.", n, len(found)), n, ok)
			continue
		}
		for k, a := range found {
			severity := "info"
			if strings.HasPrefix(k, "Запись о загрузке") {
				severity = "review"
			}
			s.add(Evidence{Time: time.UnixMicro(a.at).UTC().Format(time.RFC3339), Source: label, Title: k, Fact: fmt.Sprintf("Записей %d · указано последнее время", a.count), Alternative: "Переход по ссылке, исследование или прерванная загрузка. Запуск и использование не установлены.", Kind: severity})
		}
		detail := fmt.Sprintf("Совпавших групп %d · окно %d дн.", len(found), days)
		if !ok {
			detail += " · чтение неполное или неверные даты"
		}
		s.counted(label, detail, n, ok)
		s.r.Sources[len(s.r.Sources)-1].Optional = false // browserChecks makes embedded checks optional.
	}
}
func installed(name string) bool {
	rel := map[string]string{"Chrome": "Google/Chrome/Application/chrome.exe", "Edge": "Microsoft/Edge/Application/msedge.exe", "Яндекс Браузер": "Yandex/YandexBrowser/Application/browser.exe", "Firefox": "Mozilla Firefox/firefox.exe", "Vivaldi": "Vivaldi/Application/vivaldi.exe", "Brave": "BraveSoftware/Brave-Browser/Application/brave.exe", "Opera": "Opera/opera.exe", "Opera GX": "Opera GX/opera.exe"}[name]
	if rel == "" {
		return false
	}
	for _, root := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA"), filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs")} {
		if !filepath.IsAbs(root) {
			continue
		}
		if i, e := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); e == nil && i.Mode().IsRegular() {
			return true
		}
	}
	return false
}
func (s *Scan) browsers() {
	s.step("Проверка выбранных данных браузеров", 97)
	list := browserList()
	profiles := 0
	for _, b := range list {
		if s.ctx.Err() != nil {
			return
		}
		if b.Firefox && !s.req.BrowserHistory {
			continue
		}
		s.step("Сверка данных · "+b.Name, 97)
		present := installed(b.Name)
		if present {
			s.source(b.Name+" · установка", "Найден исполняемый файл в штатном каталоге", true)
		}
		if !filepath.IsAbs(b.Root) {
			s.source(b.Name, "Недоступен путь профиля", false)
			continue
		}
		entries, e := os.ReadDir(b.Root)
		if os.IsNotExist(e) {
			if present {
				s.dependent(b.Name, "Не найден каталог профилей", false)
			}
			continue
		}
		if e != nil {
			s.source(b.Name, "Нет доступа к профилям", false)
			continue
		}
		paths := []string{b.Root}
		for _, f := range entries {
			if f.IsDir() && f.Type()&os.ModeSymlink == 0 {
				paths = append(paths, filepath.Join(b.Root, f.Name()))
			}
		}
		file := "History"
		if b.Firefox {
			file = "places.sqlite"
		}
		count := 0
		for _, p := range paths {
			if s.ctx.Err() != nil {
				return
			}
			path := filepath.Join(p, file)
			st, err := os.Lstat(path)
			if os.IsNotExist(err) {
				name := filepath.Base(p)
				_, pe := os.Stat(filepath.Join(p, "prefs.js"))
				if (b.Firefox && pe == nil) || name == "Default" || strings.HasPrefix(name, "Profile ") {
					s.dependent(b.Name, "Профиль без истории", false)
				}
				continue
			}
			count++
			profiles++
			label := fmt.Sprintf("%s · профиль %d", b.Name, count)
			if err != nil || !st.Mode().IsRegular() {
				s.source(label, "База недоступна", false)
				continue
			}
			s.history(path, label, b.Firefox, s.req.Days)
		}
		if count == 0 {
			s.dependent(b.Name, "Каталог найден, доступной истории нет", false)
		}
	}
	s.dependent("Профили браузеров", fmt.Sprintf("Найдено баз %d · стандартные каталоги текущей учётной записи", profiles), profiles > 0)
}
