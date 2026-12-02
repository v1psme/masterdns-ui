package main

// Proxy-соединение Keenetic (SOCKS5 127.0.0.1:18000) для политик и слежение за каналом.
//
// Keenetic считает Proxy-соединение «подключённым», пока отвечает локальный SOCKS-порт, даже если
// туннель за ним мёртв, — и политика не переходит на следующий канал. Поэтому панель сама проверяет
// выход через туннель и выключает/включает соединение (interface ProxyN down/up).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	proxyDesc = "MasterDNS"
	wdMarker  = dir + "/.proxy-down-by-watchdog"
	wdFailMax = 3 // подряд неудачных проверок → выключить
	wdOKMin   = 2 // подряд удачных → включить обратно
)

var wdWake = make(chan struct{}, 1)

func ndm(cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ndmc", "-c", cmd).CombinedOutput()
	s := strings.ReplaceAll(string(out), "\x1b[K", "")
	if err == nil && !strings.HasPrefix(cmd, "show ") && regexp.MustCompile(`(?i)\berror\b`).MatchString(s) {
		err = errors.New(strings.TrimSpace(s))
	}
	return s, err
}

type ProxyInfo struct {
	Name     string   `json:"name"`
	Desc     string   `json:"desc"`
	Up       bool     `json:"up"`
	Policies []string `json:"policies"`
	Others   []string `json:"others,omitempty"` // остальные ProxyN — для выбора свободного номера
}

var ifaceRe = regexp.MustCompile(`^interface (Proxy\d+)$`)

// findProxy ищет в конфигурации Keenetic Proxy-соединение на 127.0.0.1:18000.
func findProxy() ProxyInfo {
	p, _ := readProxy()
	return p
}

func readProxy() (ProxyInfo, error) {
	rc, err := ndm("show running-config")
	if err != nil {
		return ProxyInfo{}, err
	}
	var p ProxyInfo
	var cur, curDesc, policy string
	curUp, curOurs := true, false
	flush := func() {
		if cur == "" {
			return
		}
		if curOurs && p.Name == "" {
			p.Name, p.Desc, p.Up = cur, curDesc, curUp
		} else {
			p.Others = append(p.Others, cur)
		}
		cur, curDesc, curUp, curOurs = "", "", true, false
	}
	for _, l := range strings.Split(rc, "\n") {
		t := strings.TrimSpace(l)
		if m := ifaceRe.FindStringSubmatch(t); m != nil {
			flush()
			cur = m[1]
			continue
		}
		if strings.HasPrefix(t, "ip policy ") {
			policy = strings.TrimPrefix(t, "ip policy ")
			continue
		}
		if t == "!" {
			flush()
			policy = ""
			continue
		}
		if cur != "" {
			switch {
			case strings.HasPrefix(t, "description "):
				curDesc = strings.Trim(strings.TrimPrefix(t, "description "), `"`)
			case t == "proxy upstream 127.0.0.1 "+socksPrt:
				curOurs = true
			case t == "down":
				curUp = false
			case t == "up":
				curUp = true
			}
		}
		if policy != "" && strings.HasPrefix(t, "permit global ") && p.Name != "" && strings.Fields(t)[2] == p.Name {
			p.Policies = append(p.Policies, policy)
		}
	}
	flush()
	// политики могли идти раньше интерфейса — второй проход
	if p.Name != "" && len(p.Policies) == 0 {
		policy = ""
		for _, l := range strings.Split(rc, "\n") {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "ip policy ") {
				policy = strings.TrimPrefix(t, "ip policy ")
			} else if t == "!" {
				policy = ""
			} else if policy != "" && t == "permit global "+p.Name {
				p.Policies = append(p.Policies, policy)
			}
		}
	}
	return p, nil
}

func createProxy() (string, error) {
	p, err := readProxy()
	if err != nil { // без списка занятых номеров можно испортить чужой ProxyN
		return "", errors.New("не удалось прочитать конфигурацию Keenetic, попробуйте ещё раз")
	}
	if p.Name != "" {
		return fmt.Sprintf("Соединение уже есть: %s «%s».", p.Name, p.Desc), nil
	}
	used := map[string]bool{}
	for _, o := range p.Others {
		used[o] = true
	}
	n := 0
	for used[fmt.Sprintf("Proxy%d", n)] {
		n++
	}
	name := fmt.Sprintf("Proxy%d", n)
	steps := []struct {
		cmd      string
		optional bool
	}{
		{"interface " + name, false},
		{"interface " + name + " description " + proxyDesc, false},
		{"interface " + name + " proxy protocol socks5", false},
		{"interface " + name + " proxy upstream 127.0.0.1 " + socksPrt, false},
		{"interface " + name + " proxy socks5-udp", true},
		{"interface " + name + " security-level public", true},
		{"interface " + name + " ip global auto", false},
		{"interface " + name + " up", false},
	}
	for _, st := range steps {
		if out, err := ndm(st.cmd); err != nil && !st.optional {
			ndm("no interface " + name)
			return "", fmt.Errorf("Keenetic не принял «%s»: %s", st.cmd, strings.TrimSpace(out))
		}
	}
	ndm("system configuration save")
	// на медленных Keenetic новое соединение попадает в running-config не сразу
	found := false
	for i := 0; i < 6 && !found; i++ {
		if i > 0 {
			time.Sleep(2 * time.Second)
		}
		found = findProxy().Name == name
	}
	if !found {
		return "", errors.New("соединение не появилось в конфигурации")
	}
	os.Remove(wdMarker)
	log.Printf("proxy %s created", name)
	return fmt.Sprintf("Создано соединение %s «%s» (SOCKS5 127.0.0.1:%s). Добавьте его в нужную политику в веб-интерфейсе роутера: «Приоритеты подключений».", name, proxyDesc, socksPrt), nil
}

func deleteProxy() (string, error) {
	p := findProxy()
	if p.Name == "" {
		return "Соединения нет.", nil
	}
	if out, err := ndm("no interface " + p.Name); err != nil {
		return "", fmt.Errorf("Keenetic не удалил %s: %s", p.Name, strings.TrimSpace(out))
	}
	ndm("system configuration save")
	os.Remove(wdMarker)
	log.Printf("proxy %s deleted", p.Name)
	return "Соединение " + p.Name + " удалено (и убрано из политик).", nil
}

// ---------- слежение за каналом ----------

type WatchState struct {
	Healthy   bool   `json:"healthy"`
	Checked   string `json:"checked,omitempty"`
	LastOK    string `json:"lastOK,omitempty"`
	Fails     int    `json:"fails"`
	DownByUs  bool   `json:"downByUs"`
	LastEvent string `json:"lastEvent,omitempty"`

	okAt, checkAt   time.Time
	okPid, checkPid string // pid клиента при проверке: после его перезапуска итог не считается
}

// tunnelUp — туннель работает: недавняя удачная проверка выхода; если проверок ещё не было — итог MTU из журнала.
func tunnelUp(pid string, socks bool, valid string, w WatchState, interval time.Duration, now time.Time) bool {
	if pid == "" || !socks {
		return false
	}
	window := 2*interval + time.Minute // сама проверка длится до 50 с
	if w.okPid == pid && now.Sub(w.okAt) <= window {
		return true
	}
	if w.checkPid == pid && now.Sub(w.checkAt) <= window {
		return false
	}
	return valid != "" && !strings.HasPrefix(valid, "0")
}

var (
	wsMu sync.Mutex
	ws   WatchState
)

func watchState() WatchState {
	wsMu.Lock()
	defer wsMu.Unlock()
	w := ws
	_, err := os.Stat(wdMarker)
	w.DownByUs = err == nil
	return w
}

// probe — выход через туннель работает?
func probe() bool {
	if pidOf("masterdns-clien") == "" {
		return false
	}
	px, _ := url.Parse("socks5://127.0.0.1:" + socksPrt)
	c := &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(px), DisableKeepAlives: true}}
	for _, u := range []string{"http://cp.cloudflare.com/generate_204", "http://www.gstatic.com/generate_204"} {
		r, err := c.Get(u)
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 204 || r.StatusCode == 200 {
				return true
			}
		}
	}
	return false
}

func event(s string) {
	log.Print(s)
	exec.Command("logger", "-t", "masterdns-ui", s).Run()
	wsMu.Lock()
	ws.LastEvent = time.Now().Format("02.01 15:04:05") + " " + s
	wsMu.Unlock()
}

func watchdogLoop() {
	oks := 0
	for {
		select {
		case <-time.After(time.Duration(getSettings().WatchInterval) * time.Second):
		case <-wdWake:
		}
		if !getSettings().Watchdog {
			continue
		}
		p := findProxy()
		if p.Name == "" {
			continue
		}
		pid := pidOf("masterdns-clien")
		ok := probe()
		t := time.Now()
		now := t.Format("02.01 15:04:05")
		wsMu.Lock()
		ws.Healthy, ws.Checked = ok, now
		ws.checkAt, ws.checkPid = t, pid
		if ok {
			ws.okAt, ws.okPid = t, pid
			ws.LastOK, ws.Fails = now, 0
			oks++
		} else {
			ws.Fails++
			oks = 0
		}
		fails := ws.Fails
		wsMu.Unlock()
		_, err := os.Stat(wdMarker)
		downByUs := err == nil
		switch {
		case p.Up && fails >= wdFailMax:
			if _, err := ndm("interface " + p.Name + " down"); err == nil {
				os.WriteFile(wdMarker, []byte(now), 0600)
				event(fmt.Sprintf("туннель не работает (%d проверок подряд) — %s выключено, политика перейдёт на следующий канал", fails, p.Name))
			}
		case !p.Up && downByUs && oks >= wdOKMin:
			if _, err := ndm("interface " + p.Name + " up"); err == nil {
				os.Remove(wdMarker)
				event("туннель снова работает — " + p.Name + " включено")
			}
		}
	}
}
