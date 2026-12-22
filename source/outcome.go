package main

import "strings"

// Keep the verdict strict. The outcome describes only observations in scope.
type constraint struct {
	Name, Reason, Action string
	Required             bool
}

func explain(v Source) constraint {
	c := constraint{v.Name, v.Detail, "", !v.Optional}
	switch {
	case v.Name == "Эталоны игры и модулей":
		c.Action = "Проверьте подписанный пакет в настройках Checker."
	case v.Name == "Модули выбранного сеанса" || v.Name == "История игры" || v.Name == "Последний сеанс" || v.Name == "История загрузки модулей игры":
		c.Action = "При согласии игрока повторите проверку во время игры с чтением памяти."
	case v.Name == "Память и модули игры" || v.Name == "Список процессов":
		c.Action = "Дождитесь загрузки игры и повторите проверку, не закрывая клиент. Защиту отключать не нужно."
	case v.Name == "Непрерывность журналов" || v.Name == "Непрерывность Sysmon":
		c.Action = "Уточните причину очистки и сопоставьте время с серверным журналом."
	case v.Name == pcaLog:
		c.Action = "Отметки PCA зависят от версии Windows. Сверьте время по журналам запусков и Prefetch."
	case v.Name == "Локальная сверка":
		c.Action = "Проверьте доступность метаданных сбоев, удаления и антивируса. При усечении выберите более короткий период."
	case v.Name == "Реестр · снимки":
		c.Action = "Откройте раздел «Реестр и очистка». В общих счётчиках «нет данных» означает, что снимок раздела недоступен."
	case v.Name == "Устройства PCI" || v.Name == "Windows PnP":
		c.Action = "Сверьте список в диспетчере устройств. Дождитесь окончания установки драйверов."
	case strings.Contains(v.Name, "Kernel DMA"):
		c.Action = "В msinfo32 проверьте строку «Защита DMA ядра»."
	case strings.Contains(v.Name, "USN"):
		c.Action = "Для цепочек удаления нужен доступный журнал NTFS. По этому источнику история может быть неполной."
	case strings.Contains(v.Name, " · профиль ") || strings.Contains(v.Detail, "SQLite"):
		c.Action = "Сверьте доступность источника. Проверка профилей браузера в этой версии отключена."
	case strings.Contains(v.Detail, "предел выборки") || strings.Contains(v.Detail, "не охватывает"):
		c.Action = "Для проверки недавнего сеанса выберите более короткий период. Старые события при этом не восстановятся."
	case strings.Contains(v.Name, "Sysmon") || strings.HasPrefix(v.Name, "Security"):
		c.Action = "Часть событий Windows недоступна. Сверьте время сеанса с журналом сервера."
	case strings.Contains(v.Name, "Prefetch"):
		c.Action = "Сверьте время запуска по другим источникам. Отсутствие Prefetch не доказывает очистку."
	}
	return c
}

func (r *Report) describe() {
	r.Constraints = nil
	if r.Cancelled {
		r.Constraints = append(r.Constraints, constraint{"Проверка остановлена", "Собрана только часть данных.", "Для полного отчёта запустите проверку заново.", true})
	}
	for _, optional := range []bool{false, true} {
		for _, v := range r.Sources {
			if v.Optional != optional || v.State == notApplicable || v.OK && v.State != partial && v.State != unavailable {
				continue
			}
			r.Constraints = append(r.Constraints, explain(v))
		}
	}
	if r.Limited {
		for _, e := range r.Evidence {
			if e.Tag != "cleanup" {
				continue
			}
			switch e.Title {
			case "Смена журнала между проверками", "Пробел в доступной истории", "Идентификатор журнала изменился", "Нет файлов Prefetch при длительной работе Windows", "Prefetch отключён", "Заметное сокращение истории", "Хранилища следов запуска пусты", "Служба журнала событий отключена":
				r.Constraints = append(r.Constraints, constraint{e.Source, e.Title, "Сверьте с другими источниками. Причина пропуска не установлена.", false})
			}
		}
	}
	if r.Limited && len(r.Constraints) == 0 {
		reason := "Не удалось проверить основные источники."
		if r.Complete {
			reason = "Обнаружено ограничение истории. Проверьте раздел очистки."
		}
		r.Constraints = append(r.Constraints, constraint{"Охват проверки", reason, "", !r.Complete})
	}
	switch {
	case r.Status == red:
		r.Outcome = "Есть совпадение с подписанным эталоном"
	case r.Status == yellow:
		r.Outcome = "Есть находки для ручной проверки"
	case r.Cancelled:
		r.Outcome = "Проверка отменена"
	case !r.Complete:
		r.Outcome = "Недостаточно данных для вывода"
	case r.Limited:
		r.Outcome = "В проверенных данных нет находок для разбора"
	default:
		r.Outcome = green
	}
}
