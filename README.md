# masterdns-ui

Лёгкая веб-панель для [MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN) на роутерах Keenetic / Netcraze с Entware.
MasterDNS — туннель через DNS-запросы: медленный, но проходит там, где оператор пускает только «белый список» сайтов.

Панель — один бинарник на Go без зависимостей (~6 МБ, ~8 МБ памяти), порт **2223**, только локальная сеть.

![Панель MasterDNS](docs/panel.png)

<sub>На снимке демонстрационные данные.</sub>

## Установка

На роутере (SSH в Entware):

```sh
curl -4fsSL https://github.com/v1psme/masterdns-ui/releases/latest/download/install.sh | sh
```

Тот же скрипт без релиза: `https://raw.githubusercontent.com/v1psme/masterdns-ui/main/install.sh`.

Откройте `http://<IP роутера>:2223`, (по умолчанию без пароля, только из домашней сети) и:

1. **Компоненты → Установить MasterDNS** — скачает клиент с GitHub под архитектуру роутера (sha256 сверяется).
2. **Ссылка из личного кабинета** — вставьте `masterdns://v1/...`, нажмите «Сохранить и подключить».
3. **Соединение для политик → Создать Proxy-соединение** — появится `ProxyN «MasterDNS»` (SOCKS5 127.0.0.1:18000).
   Добавьте его в политику: веб-интерфейс роутера → «Приоритеты подключений», последним.

Удаление панели: `curl -4fsSL https://github.com/v1psme/masterdns-ui/releases/latest/download/install.sh | sh -s uninstall`

## Возможности

- Запуск / остановка / перезапуск клиента, автозапуск, журнал.
- Ссылка `masterdns://` или только ключ; проверка длины ключа (ChaCha20 — 32 символа: с другой длиной сервер молча создаёт свой ключ).
  Сохранённый ключ в браузер не отдаётся.
- DNS-резолверы (по умолчанию Яндекс DNS 77.88.8.8 / 77.88.8.1).
- Проверка выхода и скорости через туннель.
- **Слежение за каналом.** Keenetic считает Proxy-соединение рабочим, пока отвечает локальный порт, даже если туннель мёртв, —
  и политика не переходит на следующий канал. Панель проверяет выход через туннель (по умолчанию раз в минуту, интервал задаётся в панели, 15–3600 с): 3 неудачи подряд — `interface ProxyN down`,
  2 удачи — `up`.
- Версии MasterDNS и панели с GitHub, кнопки обновления, галочка «Автообновление» (раз в сутки).
  Версия клиента должна быть совместима с сервером.
- Вход через `/auth` самого Keenetic; галочка «Требовать логин и пароль» (по умолчанию выключена — вход без пароля из LAN).
- Панель открывается только по IP-адресу: запросы по доменному имени отклоняются (защита от DNS rebinding).
- Часовой пояс берётся из настроек роутера.

## Файлы на роутере

| Путь | Что |
|---|---|
| `/opt/sbin/masterdns-ui`, `/opt/etc/init.d/S98masterdns-ui` | панель и её служба |
| `/opt/sbin/masterdns-client`, `/opt/etc/init.d/S97masterdns` | клиент MasterDNS и его служба |
| `/opt/etc/masterdns/` (700) | `client_config.toml`, `client_resolvers.txt`, `ui.json` |
| `/opt/var/log/masterdns.log`, `/opt/var/log/masterdns-ui.log` | журналы |

## Сборка

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=v0.3.6 -X main.repo=v1psme/masterdns-ui" .
# MIPS (KN-1212 и т.п.): GOARCH=mipsle GOMIPS=softfloat
```

Релиз: `git tag v0.3.6 && git push --tags` — GitHub Actions соберёт arm64 / mipsle / mips / arm и выложит с `SHA256SUMS`.
