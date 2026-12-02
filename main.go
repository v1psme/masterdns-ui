// masterdns-ui — лёгкая веб-панель для клиента MasterDNS на роутере Keenetic/Entware.
//
// Вход без пароля из LAN; в настройках можно требовать логин/пароль администратора роутера (проверяет сам Keenetic через /auth).
// Позволяет вставить ссылку masterdns:// или ключ, править резолверы, управлять службой,
// смотреть состояние и проверять выход. Ключ никогда не отдаётся обратно в браузер.
//
// Сборка: CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o masterdns-ui
// Запуск:  masterdns-ui [-listen 192.168.1.1:2223] [-auth http://127.0.0.1/auth]
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dir      = "/opt/etc/masterdns"
	cfgPath  = dir + "/client_config.toml"
	resPath  = dir + "/client_resolvers.txt"
	svcPath  = "/opt/etc/init.d/S97masterdns"
	logPath  = "/opt/var/log/masterdns.log"
	binPath  = "/opt/sbin/masterdns-client"
	uiPath   = dir + "/ui.json"
	socksPrt = "18000"
)

//go:embed index.html
var indexHTML []byte

var (
	authURL  string
	mu       sync.Mutex // одна операция с конфигом/службой за раз
	sessMu   sync.Mutex
	sessions = map[string]time.Time{}
	failMu   sync.Mutex
	fails    = map[string][]time.Time{}

	setMu    sync.RWMutex
	settings = Settings{RequireLogin: false, Watchdog: true, WatchInterval: 60}
)

// Settings — настройки панели, /opt/etc/masterdns/ui.json
type Settings struct {
	RequireLogin bool `json:"requireLogin"` // требовать логин/пароль роутера
	AutoUpdate   bool `json:"autoUpdate"`   // автообновление MasterDNS и панели с GitHub
	Watchdog     bool `json:"watchdog"`     // выключать Proxy-соединение, когда туннель не работает
	// WatchInterval — как часто проверять канал, секунд (15…3600)
	WatchInterval int `json:"watchInterval"`
}

func loadSettings() {
	if b, err := os.ReadFile(uiPath); err == nil {
		json.Unmarshal(b, &settings) // отсутствующие поля остаются по умолчанию
	}
	settings.WatchInterval = clampInterval(settings.WatchInterval)
}

func clampInterval(n int) int {
	switch {
	case n == 0:
		return 60
	case n < 15:
		return 15
	case n > 3600:
		return 3600
	}
	return n
}

func saveSettings() error {
	b, _ := json.Marshal(settings)
	if err := os.WriteFile(uiPath, b, 0600); err != nil {
		return err
	}
	return os.Chmod(uiPath, 0600) // WriteFile не меняет права существующего файла
}

func getSettings() Settings {
	setMu.RLock()
	defer setMu.RUnlock()
	return settings
}

func loginRequired() bool { return getSettings().RequireLogin }

func issueSession(w http.ResponseWriter) {
	tok := newToken()
	sessMu.Lock()
	for k, v := range sessions {
		if time.Now().After(v) {
			delete(sessions, k)
		}
	}
	sessions[tok] = time.Now().Add(12 * time.Hour)
	sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "mdui", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 3600})
}

// ---------- вход через Keenetic /auth ----------

func ndmLogin(login, pass string) error {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: transport4}
	r, err := c.Get(authURL)
	if err != nil {
		return fmt.Errorf("роутер не отвечает: %v", err)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	if r.StatusCode == 200 {
		return errors.New("неожиданный ответ /auth")
	}
	realm, ch := r.Header.Get("X-NDM-Realm"), r.Header.Get("X-NDM-Challenge")
	if realm == "" || ch == "" {
		return errors.New("роутер не выдал challenge")
	}
	m := md5.Sum([]byte(login + ":" + realm + ":" + pass))
	s := sha256.Sum256([]byte(ch + hex.EncodeToString(m[:])))
	body, _ := json.Marshal(map[string]string{"login": login, "password": hex.EncodeToString(s[:])})
	r2, err := c.Post(authURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	io.Copy(io.Discard, r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 {
		return errors.New("неверный логин или пароль")
	}
	return nil
}

func newToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func authed(r *http.Request) bool {
	c, err := r.Cookie("mdui")
	if err != nil {
		return false
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	exp, ok := sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(sessions, c.Value)
		return false
	}
	return true
}

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func tooManyFails(ip string) bool {
	failMu.Lock()
	defer failMu.Unlock()
	var keep []time.Time
	for _, t := range fails[ip] {
		if time.Since(t) < 5*time.Minute {
			keep = append(keep, t)
		}
	}
	fails[ip] = keep
	return len(keep) >= 5
}

func addFail(ip string) {
	failMu.Lock()
	fails[ip] = append(fails[ip], time.Now())
	failMu.Unlock()
}

// ---------- конфиг ----------

var keyLineRe = regexp.MustCompile(`(?m)^ENCRYPTION_KEY\s*=.*$`)

func cfgGet(txt, k string) string {
	for _, l := range strings.Split(txt, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, k) {
			rest := strings.TrimSpace(strings.TrimPrefix(l, k))
			if strings.HasPrefix(rest, "=") {
				return strings.Trim(strings.TrimSpace(rest[1:]), `"`)
			}
		}
	}
	return ""
}

func cfgSet(txt, k, v string) string {
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(k) + `\s*=.*$`)
	line := k + " = " + v
	if re.MatchString(txt) {
		return re.ReplaceAllLiteralString(txt, line)
	}
	if txt != "" && !strings.HasSuffix(txt, "\n") {
		txt += "\n"
	}
	return txt + line + "\n"
}

func fixLocal(txt string) string {
	txt = cfgSet(txt, "LISTEN_IP", `"127.0.0.1"`)
	txt = cfgSet(txt, "LISTEN_PORT", socksPrt)
	txt = cfgSet(txt, "PROTOCOL_TYPE", `"SOCKS5"`)
	txt = cfgSet(txt, "RESOLVERS_FILE_PATH", `"client_resolvers.txt"`)
	return txt
}

func checkKey(key, method string) error {
	if method == "0" {
		return nil
	}
	if key == "" {
		return errors.New("пустой ключ")
	}
	if !regexp.MustCompile(`^[0-9A-Za-z]+$`).MatchString(key) {
		return errors.New("в ключе недопустимые символы")
	}
	if method == "2" && len(key) != 32 {
		return fmt.Errorf("для ChaCha20 нужен ключ из 32 символов, а введено %d — сервер такой не примет", len(key))
	}
	return nil
}

func writeCfg(txt string) error {
	if old, err := os.ReadFile(cfgPath); err == nil {
		os.WriteFile(cfgPath+".bak", old, 0600)
	}
	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(txt), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, cfgPath)
}

func ensureResolvers() {
	if st, err := os.Stat(resPath); err == nil && st.Size() > 0 {
		return
	}
	os.WriteFile(resPath, []byte("77.88.8.8:53\n77.88.8.1:53\n"), 0600)
}

func resolvers() []string {
	b, _ := os.ReadFile(resPath)
	seen := map[string]bool{}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || !(l[0] >= '0' && l[0] <= '9') {
			continue
		}
		l = strings.TrimSuffix(l, ":53")
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// ---------- служба ----------

func svc(action string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// без перехвата вывода: init-скрипт оставляет фоновый цикл, и его наследованный pipe подвешивал бы ожидание
	cmd := exec.CommandContext(ctx, svcPath, action)
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return err.Error()
	}
	return ""
}

func pidOf(name string) string {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(b)), name) { // comm обрезан до 15 символов
			return e.Name()
		}
	}
	return ""
}

func rssMB(pid string) int {
	b, _ := os.ReadFile("/proc/" + pid + "/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			f := strings.Fields(l)
			if len(f) > 1 {
				n, _ := strconv.Atoi(f[1])
				return n / 1024
			}
		}
	}
	return 0
}

func autostart() bool {
	st, err := os.Stat(svcPath)
	return err == nil && st.Mode()&0111 != 0
}

func socksUp() bool {
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+socksPrt, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func logTail(n int) []string {
	f, err := os.Open(logPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 256*1024)
	for sc.Scan() {
		l := sc.Text()
		if strings.Contains(l, "=====") {
			continue
		}
		lines = append(lines, l)
		if len(lines) > n*4 {
			lines = lines[len(lines)-n:]
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

func lastMatch(lines []string, sub string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], sub) {
			return lines[i]
		}
	}
	return ""
}

func after(s, sep string) string {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return strings.TrimSpace(s[i+len(sep):])
	}
	return s
}

// Итог проверки MTU клиент пишет в журнал один раз после подключения, дальше идёт статистика,
// поэтому итог держим в памяти и дочитываем только новые строки. Новый pid клиента — сброс.
type mtuState struct {
	pid, valid, mtu string
	off             int64
}

var (
	mtuMu sync.Mutex
	mtuSt mtuState
)

func mtuResult(pid string) (valid, mtu string) {
	if pid == "" {
		return "", ""
	}
	mtuMu.Lock()
	defer mtuMu.Unlock()
	if mtuSt.pid != pid {
		mtuSt = mtuState{pid: pid, off: mtuSt.off}
	}
	f, err := os.Open(logPath)
	if err != nil {
		return mtuSt.valid, mtuSt.mtu
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() < mtuSt.off {
		mtuSt.off = 0 // журнал обрезан
	}
	f.Seek(mtuSt.off, io.SeekStart)
	r := bufio.NewReader(f)
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			break // недописанную строку дочитаем в следующий раз
		}
		mtuSt.off += int64(len(l))
		l = strings.TrimSpace(l)
		if strings.Contains(l, "Total valid resolvers after MTU testing:") {
			mtuSt.valid = after(l, "testing:")
		} else if strings.Contains(l, "Selected Synced") {
			mtuSt.mtu = strings.ReplaceAll(after(l, "]"), "Selected Synced ", "")
		}
	}
	return mtuSt.valid, mtuSt.mtu
}

// ждём итог проверки MTU (до 60 с)
func waitResult() (bool, string) {
	for i := 0; i < 30; i++ {
		time.Sleep(2 * time.Second)
		l := logTail(200)
		if v := lastMatch(l, "Total valid resolvers after MTU testing:"); v != "" && !strings.Contains(v, "testing: 0 ") {
			return true, "Туннель поднят: " + after(v, "testing:") + " резолверов. " + strings.ReplaceAll(after(lastMatch(l, "Selected Synced"), "]"), "Selected Synced ", "")
		}
		if lastMatch(l, "No valid connections found") != "" {
			return false, "Сервер отверг все проверки — проверьте ключ/ссылку и резолверы. Если домен новый — подождите несколько минут: DNS мог запомнить, что его нет; клиент продолжает попытки."
		}
	}
	return false, "Нет итога за 60 с — смотрите журнал."
}

func restartAndWait() (bool, string) {
	if _, err := os.Stat(binPath); err != nil {
		return false, "MasterDNS не установлен — нажмите «Установить» в разделе «Компоненты»."
	}
	ensureService()
	svc("stop")
	time.Sleep(time.Second)
	os.WriteFile(logPath, nil, 0644)
	mtuMu.Lock()
	mtuSt = mtuState{} // журнал начат заново
	mtuMu.Unlock()
	svc("start")
	return waitResult()
}

// ---------- API ----------

type resp map[string]any

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(v)
}

func status() resp {
	cfg, _ := os.ReadFile(cfgPath)
	t := string(cfg)
	key := cfgGet(t, "ENCRYPTION_KEY")
	pid := pidOf("masterdns-clien")
	l := logTail(300)
	var errs []string
	for _, x := range l {
		if strings.Contains(x, "[ERROR]") || strings.Contains(x, "Rejected") {
			errs = append(errs, after(x, "] "))
		}
	}
	if len(errs) > 3 {
		errs = errs[len(errs)-3:]
	}
	valid, mtu := mtuResult(pid)
	socks, w, set := socksUp(), watchState(), getSettings()
	st := resp{
		"up":         tunnelUp(pid, socks, valid, w, time.Duration(set.WatchInterval)*time.Second, time.Now()),
		"configured": len(cfg) > 0,
		"domain":     strings.Trim(cfgGet(t, "DOMAINS"), "[]\" "),
		"method":     cfgGet(t, "DATA_ENCRYPTION_METHOD"),
		"keySet":     key != "",
		"keyLen":     len(key),
		"running":    pid != "",
		"autostart":  autostart(),
		"socks":      socks,
		"socksAddr":  "127.0.0.1:" + socksPrt,
		"resolvers":  resolvers(),
		"valid":      valid,
		"mtu":        mtu,
		"errors":     errs,
		"settings":   set,
		"proxy":      findProxy(),
		"watch":      w,
		"binary":     binaryVersion(),
		"panel":      version,
		"arch":       runtime.GOARCH,
		"updates":    cachedUpdates(),
	}
	if pid != "" {
		st["rssMB"] = rssMB(pid)
	}
	return st
}

func handleAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.Header.Get("X-Requested-With") != "mdui" {
		jsonOut(w, 403, resp{"error": "bad request"})
		return
	}
	switch r.URL.Path {
	case "/api/status":
		jsonOut(w, 200, status())

	case "/api/log":
		jsonOut(w, 200, resp{"lines": logTail(60)})

	case "/api/link":
		var in struct{ Link string }
		if readJSON(r, &in) != nil {
			jsonOut(w, 400, resp{"error": "неверный запрос"})
			return
		}
		link := strings.Join(strings.Fields(in.Link), "")
		if !strings.HasPrefix(link, "masterdns://v1/") {
			jsonOut(w, 400, resp{"error": "ссылка должна начинаться с masterdns://v1/"})
			return
		}
		b64 := strings.TrimRight(strings.TrimPrefix(link, "masterdns://v1/"), "=")
		raw, err := base64.RawURLEncoding.DecodeString(b64)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(b64)
		}
		if err != nil {
			jsonOut(w, 400, resp{"error": "ссылка повреждена или обрезана — скопируйте целиком"})
			return
		}
		t := string(raw)
		if cfgGet(t, "DOMAINS") == "" || !keyLineRe.MatchString(t) {
			jsonOut(w, 400, resp{"error": "это не ссылка MasterDNS (нет DOMAINS/ENCRYPTION_KEY)"})
			return
		}
		if err := checkKey(cfgGet(t, "ENCRYPTION_KEY"), cfgGet(t, "DATA_ENCRYPTION_METHOD")); err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if err := writeCfg(fixLocal(t)); err != nil {
			jsonOut(w, 500, resp{"error": err.Error()})
			return
		}
		ensureResolvers()
		ok, msg := restartAndWait()
		jsonOut(w, 200, resp{"ok": ok, "message": "Ссылка сохранена. " + msg})

	case "/api/key":
		var in struct{ Key string }
		if readJSON(r, &in) != nil {
			jsonOut(w, 400, resp{"error": "неверный запрос"})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		cfg, err := os.ReadFile(cfgPath)
		if err != nil {
			jsonOut(w, 400, resp{"error": "сначала вставьте ссылку из личного кабинета"})
			return
		}
		key := strings.Join(strings.Fields(in.Key), "")
		t := string(cfg)
		if err := checkKey(key, cfgGet(t, "DATA_ENCRYPTION_METHOD")); err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		if err := writeCfg(fixLocal(cfgSet(t, "ENCRYPTION_KEY", `"`+key+`"`))); err != nil {
			jsonOut(w, 500, resp{"error": err.Error()})
			return
		}
		ok, msg := restartAndWait()
		jsonOut(w, 200, resp{"ok": ok, "message": "Ключ сохранён. " + msg})

	case "/api/resolvers":
		var in struct{ List string }
		if readJSON(r, &in) != nil {
			jsonOut(w, 400, resp{"error": "неверный запрос"})
			return
		}
		ipRe := regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?$`)
		var out []string
		for _, l := range strings.FieldsFunc(in.List, func(r rune) bool { return r == '\n' || r == ',' || r == ' ' || r == '\r' }) {
			if !ipRe.MatchString(l) {
				jsonOut(w, 400, resp{"error": "неверный адрес: " + l})
				return
			}
			if !strings.Contains(l, ":") {
				l += ":53"
			}
			out = append(out, l)
		}
		if len(out) == 0 {
			jsonOut(w, 400, resp{"error": "список пуст"})
			return
		}
		mu.Lock()
		defer mu.Unlock()
		os.WriteFile(resPath, []byte(strings.Join(out, "\n")+"\n"), 0600)
		if pidOf("masterdns-clien") == "" {
			jsonOut(w, 200, resp{"ok": true, "message": "Резолверы сохранены."})
			return
		}
		ok, msg := restartAndWait()
		jsonOut(w, 200, resp{"ok": ok, "message": "Резолверы сохранены. " + msg})

	case "/api/action":
		var in struct{ Action string }
		readJSON(r, &in)
		mu.Lock()
		defer mu.Unlock()
		switch in.Action {
		case "start", "restart":
			ok, msg := restartAndWait()
			jsonOut(w, 200, resp{"ok": ok, "message": msg})
		case "stop":
			svc("stop")
			if p := findProxy(); p.Name != "" && getSettings().Watchdog && p.Up {
				ndm("interface " + p.Name + " down")
			}
			jsonOut(w, 200, resp{"ok": true, "message": "Остановлен."})
		case "enable":
			os.Chmod(svcPath, 0755)
			jsonOut(w, 200, resp{"ok": true, "message": "Автозапуск включён."})
		case "disable":
			svc("stop")
			os.Chmod(svcPath, 0644)
			jsonOut(w, 200, resp{"ok": true, "message": "Остановлен, автозапуск выключен."})
		default:
			jsonOut(w, 400, resp{"error": "неизвестное действие"})
		}

	case "/api/test":
		px, _ := url.Parse("socks5://127.0.0.1:" + socksPrt)
		c := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(px)}}
		t0 := time.Now()
		rsp, err := c.Get("http://icanhazip.com")
		if err != nil {
			jsonOut(w, 200, resp{"ok": false, "message": "Нет выхода через туннель: " + err.Error()})
			return
		}
		ipb, _ := io.ReadAll(io.LimitReader(rsp.Body, 100))
		rsp.Body.Close()
		lat := time.Since(t0)
		t1 := time.Now()
		var n int64
		if r2, err := c.Get("https://speed.cloudflare.com/__down?bytes=300000"); err == nil {
			n, _ = io.Copy(io.Discard, r2.Body)
			r2.Body.Close()
		}
		sp := float64(n) / time.Since(t1).Seconds() / 1024
		jsonOut(w, 200, resp{"ok": true, "message": fmt.Sprintf("Выход: %s (ответ %.1f с). Скорость: %.0f КБ/с (%.2f Мбит/с)",
			strings.TrimSpace(string(ipb)), lat.Seconds(), sp, sp*8/1024)})

	case "/api/settings":
		var in struct {
			RequireLogin, AutoUpdate, Watchdog *bool
			WatchInterval                      *int
		}
		if readJSON(r, &in) != nil {
			jsonOut(w, 400, resp{"error": "неверный запрос"})
			return
		}
		var m []string
		setMu.Lock()
		if in.RequireLogin != nil {
			settings.RequireLogin = *in.RequireLogin
			m = append(m, map[bool]string{true: "Теперь при входе нужен логин и пароль роутера.", false: "Вход без пароля (только из локальной сети)."}[*in.RequireLogin])
		}
		if in.AutoUpdate != nil {
			settings.AutoUpdate = *in.AutoUpdate
			m = append(m, map[bool]string{true: "Автообновление включено (проверка раз в сутки).", false: "Автообновление выключено."}[*in.AutoUpdate])
		}
		if in.Watchdog != nil {
			settings.Watchdog = *in.Watchdog
			m = append(m, map[bool]string{true: "Слежение за каналом включено.", false: "Слежение за каналом выключено."}[*in.Watchdog])
		}
		if in.WatchInterval != nil {
			settings.WatchInterval = clampInterval(*in.WatchInterval)
			m = append(m, fmt.Sprintf("Проверка канала каждые %d с.", settings.WatchInterval))
			select { // применить сразу, не дожидаясь старого интервала
			case wdWake <- struct{}{}:
			default:
			}
		}
		err := saveSettings()
		setMu.Unlock()
		if err != nil {
			jsonOut(w, 500, resp{"error": err.Error()})
			return
		}
		if in.RequireLogin != nil && *in.RequireLogin && !authed(r) {
			issueSession(w) // включивший не вылетает сразу
		}
		if in.Watchdog != nil && !*in.Watchdog {
			if p := findProxy(); p.Name != "" && !p.Up {
				ndm("interface " + p.Name + " up") // слежение выключили — не оставляем соединение выключенным
			}
		}
		log.Printf("settings %+v from %s", getSettings(), clientIP(r))
		jsonOut(w, 200, resp{"ok": true, "message": strings.Join(m, " ")})

	case "/api/proxy":
		var in struct{ Action string }
		readJSON(r, &in)
		mu.Lock()
		defer mu.Unlock()
		var msg string
		var err error
		switch in.Action {
		case "create":
			msg, err = createProxy()
		case "delete":
			msg, err = deleteProxy()
		default:
			err = errors.New("неизвестное действие")
		}
		if err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		jsonOut(w, 200, resp{"ok": true, "message": msg})

	case "/api/updates":
		var in struct{ Force bool }
		readJSON(r, &in)
		jsonOut(w, 200, checkUpdates(in.Force))

	case "/api/progress":
		jsonOut(w, 200, getProgress())

	case "/api/install":
		var in struct{ What string }
		readJSON(r, &in)
		mu.Lock()
		defer mu.Unlock()
		var msg string
		var restart bool
		var err error
		switch in.What {
		case "masterdns":
			msg, err = installMasterDNS()
		case "panel":
			msg, restart, err = updatePanel()
		default:
			err = errors.New("неизвестный компонент")
		}
		if err != nil {
			jsonOut(w, 400, resp{"error": err.Error()})
			return
		}
		jsonOut(w, 200, resp{"ok": true, "message": msg, "restart": restart})

	case "/api/logout":
		if c, err := r.Cookie("mdui"); err == nil {
			sessMu.Lock()
			delete(sessions, c.Value)
			sessMu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: "mdui", Value: "", Path: "/", MaxAge: -1})
		jsonOut(w, 200, resp{"ok": true})

	default:
		jsonOut(w, 404, resp{"error": "not found"})
	}
}

// hostOK — панель открывают только по IP или localhost. Имя в Host — признак DNS rebinding:
// чужой сайт подменяет свой адрес на LAN-адрес панели.
func hostOK(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil
}

func checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostOK(r.Host) {
			http.Error(w, "Откройте панель по IP-адресу роутера.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("X-Requested-With") != "mdui" {
		jsonOut(w, 405, resp{"error": "method"})
		return
	}
	ip := clientIP(r)
	if tooManyFails(ip) {
		jsonOut(w, 429, resp{"error": "Слишком много попыток, подождите 5 минут"})
		return
	}
	var in struct{ Login, Password string }
	if readJSON(r, &in) != nil || in.Login == "" {
		jsonOut(w, 400, resp{"error": "введите логин и пароль"})
		return
	}
	if err := ndmLogin(in.Login, in.Password); err != nil {
		addFail(ip)
		time.Sleep(time.Second)
		jsonOut(w, 401, resp{"error": err.Error()})
		return
	}
	issueSession(w)
	log.Printf("login ok: %s from %s", in.Login, ip)
	jsonOut(w, 200, resp{"ok": true})
}

func lanAddr() string {
	if ifc, err := net.InterfaceByName("br0"); err == nil {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
					return n.IP.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func main() {
	listen := flag.String("listen", "", "адрес:порт (по умолчанию IP br0:2223)")
	flag.StringVar(&authURL, "auth", "", "адрес /auth веб-интерфейса Keenetic (по умолчанию http://<IP br0>/auth)")
	noauth := flag.Bool("noauth-loopback", false, "без входа — только для проверки, допускается лишь при -listen 127.0.0.1:…")
	showVer := flag.Bool("version", false, "показать версию")
	flag.Parse()
	if *showVer {
		fmt.Println(version)
		return
	}
	loadSettings()
	setTimezone()
	if *noauth && !strings.HasPrefix(*listen, "127.0.0.1:") {
		log.Fatal("-noauth-loopback допустим только с -listen 127.0.0.1:порт")
	}
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(25)
	debug.SetMemoryLimit(16 << 20)
	if *listen == "" {
		*listen = lanAddr() + ":2223"
	}
	if authURL == "" {
		authURL = "http://" + lanAddr() + "/auth"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'")
		w.Write(indexHTML)
	})
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		if !*noauth && loginRequired() && !authed(r) {
			jsonOut(w, 401, resp{"error": "нужен вход"})
			return
		}
		handleAPI(w, r)
	})
	srv := &http.Server{Addr: *listen, Handler: checkHost(mux), ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 300 * time.Second, IdleTimeout: 60 * time.Second}
	go watchdogLoop()
	go autoUpdateLoop()
	log.Printf("masterdns-ui %s on http://%s", version, *listen)
	log.Fatal(srv.ListenAndServe())
}
