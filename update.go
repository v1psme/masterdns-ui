package main

// Установка и обновление с GitHub: бинарник MasterDNS (masterking32/MasterDnsVPN) и сама панель.
// Всё скачивается напрямую (не через туннель), sha256 сверяется с GitHub (поле digest ассета).

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const mdnsRepo = "masterking32/MasterDnsVPN"

// задаются при сборке: -ldflags "-X main.version=v1.2.0 -X main.repo=owner/name"
var (
	version = "dev"
	repo    = ""
)

type asset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

type release struct {
	Tag    string  `json:"tag_name"`
	Assets []asset `json:"assets"`
}

// transport4 — только IPv4: IPv6-маршрут роутера может вести в неработающее Proxy-соединение,
// и тогда запросы по IPv6 зависают.
var transport4 = &http.Transport{
	Proxy:               nil,
	ForceAttemptHTTP2:   true,
	TLSHandshakeTimeout: 20 * time.Second,
	IdleConnTimeout:     60 * time.Second,
	DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 30 * time.Second}).DialContext(ctx, "tcp4", addr)
	},
}

var gh = &http.Client{Timeout: 3 * time.Minute, Transport: transport4}

func latestRelease(r string) (*release, error) {
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/"+r+"/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "masterdns-ui")
	resp, err := gh.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub недоступен: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub ответил %d для %s", resp.StatusCode, r)
	}
	var rel release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func (r *release) find(name string) *asset {
	for i := range r.Assets {
		if r.Assets[i].Name == name {
			return &r.Assets[i]
		}
	}
	return nil
}

// sha256 ассета: поле digest, иначе файл SHA256SUMS(.txt) в том же релизе
func (r *release) sum(a *asset) (string, error) {
	if strings.HasPrefix(a.Digest, "sha256:") {
		return strings.TrimPrefix(a.Digest, "sha256:"), nil
	}
	for _, n := range []string{"SHA256SUMS", "SHA256SUMS.txt", "sha256sums.txt"} {
		if s := r.find(n); s != nil {
			resp, err := gh.Get(s.URL)
			if err != nil {
				return "", err
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			for _, l := range strings.Split(string(b), "\n") {
				f := strings.Fields(l)
				if len(f) == 2 && strings.TrimPrefix(f[1], "*") == a.Name {
					return f[0], nil
				}
			}
		}
	}
	return "", errors.New("в релизе нет контрольной суммы для " + a.Name)
}

// ---------- версии ----------

var verRe = regexp.MustCompile(`v\d{4}\.\d+\.\d+\.\d+-[0-9a-f]+`)

var (
	bvMu    sync.Mutex
	bvMtime time.Time
	bvCache string
)

// binaryVersion — версия установленного MasterDNS ("" — не установлен)
func binaryVersion() string {
	st, err := os.Stat(binPath)
	if err != nil {
		return ""
	}
	bvMu.Lock()
	defer bvMu.Unlock()
	if st.ModTime().Equal(bvMtime) {
		return bvCache
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, binPath, "-version").CombinedOutput()
	v := verRe.FindString(string(out))
	if v == "" {
		v = "установлен (версия неизвестна)"
	}
	bvMtime, bvCache = st.ModTime(), v
	return v
}

// MasterDNS: теги вида v2026.11.18.210322-7198b45 — сравниваем часть до «-»
func mdnsNewer(latest, installed string) bool {
	if !verRe.MatchString(installed) {
		return true
	}
	return strings.SplitN(latest, "-", 2)[0] > strings.SplitN(installed, "-", 2)[0]
}

// панель: semver vX.Y.Z
func semverNewer(latest, cur string) bool {
	p := func(s string) []int {
		var r []int
		for _, x := range strings.Split(strings.TrimPrefix(s, "v"), ".") {
			n, _ := strconv.Atoi(strings.SplitN(x, "-", 2)[0])
			r = append(r, n)
		}
		return r
	}
	a, b := p(latest), p(cur)
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func mdnsAssetName() string {
	m := map[string]string{"arm64": "ARM64", "mipsle": "MIPSLE", "mips": "MIPS", "arm": "ARMV7", "amd64": "AMD64", "386": "X86"}
	return "MasterDnsVPN_Client_Linux_" + m[runtime.GOARCH] + ".tar.gz"
}

func panelAssetName() string { return "masterdns-ui-linux-" + runtime.GOARCH }

// ---------- проверка обновлений (кэш 6 ч) ----------

type Updates struct {
	MasterDNS    string `json:"masterdns,omitempty"` // последняя версия на GitHub
	MasterDNSNew bool   `json:"masterdnsNew"`        // есть новее установленной
	Panel        string `json:"panel,omitempty"`     // последняя версия панели
	PanelNew     bool   `json:"panelNew"`            //
	PanelRepo    string `json:"panelRepo,omitempty"` //
	Checked      string `json:"checked,omitempty"`   //
	Error        string `json:"error,omitempty"`     //
	checkedAt    time.Time
}

var (
	updMu sync.Mutex
	upd   Updates
)

func cachedUpdates() Updates {
	updMu.Lock()
	defer updMu.Unlock()
	u := upd
	if u.MasterDNS != "" {
		u.MasterDNSNew = mdnsNewer(u.MasterDNS, binaryVersion())
	}
	return u
}

func checkUpdates(force bool) Updates {
	updMu.Lock()
	fresh := time.Since(upd.checkedAt) < 6*time.Hour
	updMu.Unlock()
	if fresh && !force {
		return cachedUpdates()
	}
	u := Updates{PanelRepo: repo, checkedAt: time.Now(), Checked: time.Now().Format("02.01 15:04")}
	var errs []string
	if r, err := latestRelease(mdnsRepo); err == nil {
		u.MasterDNS = r.Tag
	} else {
		errs = append(errs, "MasterDNS: "+err.Error())
	}
	if repo != "" {
		if r, err := latestRelease(repo); err == nil {
			u.Panel = r.Tag
			u.PanelNew = semverNewer(r.Tag, version)
		} else {
			errs = append(errs, "панель: "+err.Error())
		}
	}
	u.Error = strings.Join(errs, "; ")
	updMu.Lock()
	upd = u
	updMu.Unlock()
	return cachedUpdates()
}

// ---------- ход установки ----------

// Progress — ход текущей установки для шкалы в панели (phase: "", check, download, install)
type Progress struct {
	Phase string `json:"phase"`
	Done  int64  `json:"done"`
	Total int64  `json:"total"` // 0 — размер неизвестен
}

var (
	progMu sync.Mutex
	prog   Progress
)

func setPhase(phase string, total int64) {
	progMu.Lock()
	prog = Progress{Phase: phase, Total: total}
	progMu.Unlock()
}

func getProgress() Progress {
	progMu.Lock()
	defer progMu.Unlock()
	return prog
}

type progReader struct{ r io.Reader }

func (p progReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	progMu.Lock()
	prog.Done += int64(n)
	progMu.Unlock()
	return n, err
}

// ---------- установка MasterDNS ----------

func download(a *asset, want string, handle func(io.Reader) error) error {
	resp, err := gh.Get(a.URL)
	if err != nil {
		return fmt.Errorf("загрузка %s: %v", a.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("загрузка %s: HTTP %d", a.Name, resp.StatusCode)
	}
	total := resp.ContentLength
	if total <= 0 {
		total = a.Size
	}
	setPhase("download", total)
	h := sha256.New()
	if err := handle(io.TeeReader(io.LimitReader(progReader{resp.Body}, 64<<20), h)); err != nil {
		return err
	}
	setPhase("install", 0)
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, want) {
		return fmt.Errorf("контрольная сумма %s не совпала — файл не установлен", a.Name)
	}
	return nil
}

func installMasterDNS() (string, error) {
	setPhase("check", 0)
	defer setPhase("", 0)
	rel, err := latestRelease(mdnsRepo)
	if err != nil {
		return "", err
	}
	a := rel.find(mdnsAssetName())
	if a == nil {
		return "", fmt.Errorf("в релизе %s нет сборки для этого роутера (%s)", rel.Tag, mdnsAssetName())
	}
	sum, err := rel.sum(a)
	if err != nil {
		return "", err
	}
	tmp := binPath + ".new"
	err = download(a, sum, func(r io.Reader) error {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		tr := tar.NewReader(gz)
		found := false
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			base := h.Name[strings.LastIndex(h.Name, "/")+1:]
			isDoc := strings.HasSuffix(base, ".html") || strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".toml") || strings.HasSuffix(base, ".md")
			if h.Typeflag == tar.TypeReg && strings.HasPrefix(base, "MasterDnsVPN_Client_Linux") && !isDoc {
				f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
				if err != nil {
					return err
				}
				if _, err := io.Copy(f, tr); err != nil {
					f.Close()
					return err
				}
				f.Close()
				found = true
			}
		}
		io.Copy(io.Discard, r) // дочитать до конца, чтобы сошлась сумма всего архива
		if !found {
			return errors.New("в архиве нет бинарника клиента")
		}
		return nil
	})
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	out, _ := exec.CommandContext(ctx, tmp, "-version").CombinedOutput()
	cancel()
	if !verRe.Match(out) {
		os.Remove(tmp)
		return "", errors.New("скачанный бинарник не запускается на этом роутере")
	}
	wasRunning := pidOf("masterdns-clien") != ""
	if wasRunning {
		svc("stop")
	}
	if err := os.Rename(tmp, binPath); err != nil {
		return "", err
	}
	os.MkdirAll(dir, 0700)
	ensureResolvers()
	ensureService()
	msg := "MasterDNS " + rel.Tag + " установлен."
	if wasRunning {
		ok, m := restartAndWait()
		msg += " " + m
		if !ok {
			msg += " Если сервер старой версии — версии клиента и сервера должны быть совместимы."
		}
	} else if _, err := os.Stat(cfgPath); err != nil {
		msg += " Теперь вставьте ссылку из личного кабинета."
	}
	log.Print(msg)
	return msg, nil
}

// ---------- обновление панели ----------

// updatePanel: второе значение — панель перезапускается на новую версию
func updatePanel() (string, bool, error) {
	setPhase("check", 0)
	defer setPhase("", 0)
	if repo == "" {
		return "", false, errors.New("в этой сборке не задан репозиторий панели")
	}
	rel, err := latestRelease(repo)
	if err != nil {
		return "", false, err
	}
	if !semverNewer(rel.Tag, version) {
		return "Панель уже последней версии (" + version + ").", false, nil
	}
	a := rel.find(panelAssetName())
	if a == nil {
		return "", false, fmt.Errorf("в релизе %s нет сборки %s", rel.Tag, panelAssetName())
	}
	sum, err := rel.sum(a)
	if err != nil {
		return "", false, err
	}
	self, err := os.Executable()
	if err != nil {
		return "", false, err
	}
	tmp := self + ".new"
	err = download(a, sum, func(r io.Reader) error {
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(f, r)
		return err
	})
	if err != nil {
		os.Remove(tmp)
		return "", false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	out, _ := exec.CommandContext(ctx, tmp, "-version").CombinedOutput()
	cancel()
	if strings.TrimSpace(string(out)) != rel.Tag {
		os.Remove(tmp)
		return "", false, errors.New("новая версия панели не запускается — оставлена текущая")
	}
	if err := os.Rename(tmp, self); err != nil {
		return "", false, err
	}
	log.Printf("panel updated %s -> %s, restarting", version, rel.Tag)
	go func() { time.Sleep(time.Second); os.Exit(0) }() // служба перезапустит через 5 с
	return "Панель обновлена до " + rel.Tag + ", перезапускается.", true, nil
}

func autoUpdateLoop() {
	time.Sleep(10 * time.Minute)
	for {
		if getSettings().AutoUpdate {
			u := checkUpdates(true)
			if u.MasterDNSNew && binaryVersion() != "" {
				mu.Lock()
				msg, err := installMasterDNS()
				mu.Unlock()
				if err != nil {
					event("автообновление MasterDNS: " + err.Error())
				} else {
					event("автообновление: " + msg)
				}
			}
			if u.PanelNew {
				mu.Lock()
				msg, _, err := updatePanel()
				mu.Unlock()
				if err != nil {
					event("автообновление панели: " + err.Error())
				} else {
					event("автообновление: " + msg)
				}
			}
		}
		time.Sleep(24 * time.Hour)
	}
}

// ensureService — init-скрипт MasterDNS, если его ещё нет (свежая установка)
func ensureService() {
	if _, err := os.Stat(svcPath); err == nil {
		return
	}
	os.WriteFile(svcPath, []byte(svcScript), 0755)
}

const svcScript = `#!/bin/sh
# MasterDNS client -> SOCKS5 127.0.0.1:18000 (создан masterdns-ui). Цикл с перезапуском.
BIN=/opt/sbin/masterdns-client; DIR=/opt/etc/masterdns; LOG=/opt/var/log/masterdns.log; PIDF=/var/run/masterdns-loop.pid
loop() {
  while :; do
    cd $DIR; $BIN -config $DIR/client_config.toml -resolvers $DIR/client_resolvers.txt >>$LOG 2>&1
    logger -t masterdns "exited rc=$?, restart in 10 s"
    tail -n 2000 $LOG > $LOG.tmp 2>/dev/null && mv $LOG.tmp $LOG
    sleep 10
  done
}
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && exit 0
           [ -f $DIR/client_config.toml ] || { echo "no config"; exit 0; }
           ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF; killall masterdns-client 2>/dev/null ;;
  restart) $0 stop; sleep 2; $0 start ;;
  status)  pidof masterdns-client >/dev/null && echo alive || echo dead ;;
esac
`
