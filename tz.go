package main

// Часовой пояс: процессы Entware не видят пояс Keenetic и живут в UTC.
// Берём «clock timezone» из конфигурации роутера; tzdata встроена в бинарник.

import (
	"log"
	"strings"
	"time"
	_ "time/tzdata"
)

func setTimezone() {
	rc, err := ndm("show running-config")
	if err != nil {
		return
	}
	for _, l := range strings.Split(rc, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "clock timezone ") {
			name := strings.TrimSpace(strings.TrimPrefix(t, "clock timezone "))
			if loc, err := time.LoadLocation(name); err == nil {
				time.Local = loc
				log.Printf("timezone %s", name)
			}
			return
		}
	}
}
