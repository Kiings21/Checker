package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Web scan only. SQL strips directories and returns only matching catalog keys,
// group counts and times. Values are bound parameters, not SQL fragments.
func (s *Scan) downloadNames(ctx context.Context, db *sql.DB, name string, start int64) {
	if s.req.Mode != "web" || s.req.Cross {
		return
	}
	s.terms()
	keys := s.keywordKeys
	label := name + " · имена загрузок"
	if len(keys) == 0 || len(keys) > 128 {
		s.extra(label, "Лимит поиска по именам 128 слов.", false)
		return
	}
	var params []any
	values := []string{}
	for _, k := range keys {
		params = append(params, k)
		values = append(values, "(?)")
	}
	params = append(params, start+epoch)
	q := `WITH RECURSIVE terms(term) AS (VALUES ` + strings.Join(values, ",") + `),
 parts(p,t,i) AS (
 SELECT replace(target_path,char(92),'/'),start_time,0 FROM downloads
 WHERE start_time>=? AND state=1 AND length(target_path) BETWEEN 1 AND 2048
 UNION ALL SELECT substr(p,instr(p,'/')+1),t,i+1 FROM parts WHERE instr(p,'/')>0 AND i<64),
 names(n,t) AS (SELECT lower(p),t FROM parts WHERE instr(p,'/')=0)
 SELECT term,max(t),count(*) FROM names JOIN terms ON instr(n,term)>0
 WHERE substr(n,-4) IN ('.exe','.dll','.sys','.asi','.msi','.zip','.rar','.bin') OR substr(n,-3)='.7z' GROUP BY term`
	rows, err := db.QueryContext(ctx, q, params...)
	if err != nil {
		s.extra(label, "Схема загрузок недоступна или не поддерживается.", false)
		return
	}
	defer rows.Close()
	matched := 0
	ok := true
	for rows.Next() {
		var word string
		var when, count int64
		if rows.Scan(&word, &when, &count) != nil || when-epoch > time.Now().UnixMicro() {
			ok = false
			continue
		}
		matched++
		s.add(Evidence{time.UnixMicro(when - epoch).UTC().Format(time.RFC3339), label, "Слово в имени скачанного файла", fmt.Sprintf("«%s» · совпадений %d · последняя запись", word, count), "Название можно изменить. Программы для работы с оборудованием и архивы могут быть легитимными.", "info"})
	}
	s.extra(label, fmt.Sprintf("Ключевых слов с совпадениями %d. Без сохранения имён файлов и каталогов.", matched), ok && rows.Err() == nil)
}
