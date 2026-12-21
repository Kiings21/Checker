package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Only with explicit browser history selection. SQL strips directories and returns only matching catalog keys,
// group counts and times. Values are bound parameters, not SQL fragments.
func (s *Scan) downloadNames(ctx context.Context, db *sql.DB, name string, start int64) {
	if !s.req.BrowserHistory || s.req.Mode != "game" {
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
	// Match only the last component. SQLite lower() is ASCII by default.
	built := s.rules.Version <= 1 || len(s.rules.Keywords) == 0
	if built {
		for _, short := range []string{"vanish", "ваниш", "leet", "1337"} {
			params = append(params, short)
			values = append(values, "(?)")
		}
	}
	compare := "instr(n,term)>0"
	if built {
		compare = `CASE WHEN term IN ('vanish','ваниш','leet','1337') THEN substr(n,1,length(n)-CASE WHEN substr(n,-3)='.7z' THEN 3 ELSE 4 END)=term
   ELSE instr(n,term)>0 OR (instr(term,'-')=0 AND instr(term,'.')=0 AND instr(folded,term)>0) END`
	}
	params = append(params, start+epoch)
	q := `WITH RECURSIVE terms(term) AS (VALUES ` + strings.Join(values, ",") + `),
 parts(p,t,i) AS (
 SELECT replace(target_path,char(92),'/'),start_time,0 FROM downloads
 WHERE start_time>=? AND state=1 AND length(target_path) BETWEEN 1 AND 2048
 UNION ALL SELECT substr(p,instr(p,'/')+1),t,i+1 FROM parts WHERE instr(p,'/')>0 AND i<64),
 names(n,t) AS (SELECT replace(replace(replace(replace(replace(lower(p),'В','в'),'А','а'),'Н','н'),'И','и'),'Ш','ш'),t FROM parts WHERE instr(p,'/')=0),
 normalized(n,t,folded) AS MATERIALIZED (SELECT n,t,replace(replace(replace(replace(replace(replace(replace(n,' ',''),'-',''),'_',''),'.',''),':',''),'(',''),')','') FROM names)
 SELECT term,max(t),count(*) FROM normalized JOIN terms ON ` + compare + `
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
		s.add(Evidence{Time: time.UnixMicro(when - epoch).UTC().Format(time.RFC3339), Source: label, Title: "Слово в имени скачанного файла", Fact: fmt.Sprintf("«%s» · совпадений %d · последняя запись", word, count), Alternative: "Название можно изменить. Программы для работы с оборудованием и архивы могут быть легитимными.", Kind: "info"})
	}
	s.extra(label, fmt.Sprintf("Ключевых слов с совпадениями %d. Без сохранения имён файлов и каталогов.", matched), ok && rows.Err() == nil)
}
