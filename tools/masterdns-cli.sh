#!/bin/sh
# masterdns — управление клиентом MasterDNS (DNS-туннель) на роутере Keenetic/Entware.
#
#   masterdns                 меню
#   masterdns link            вставить ссылку masterdns://v1/... из ЛК (ввод скрыт)
#   masterdns key             вставить только ключ (домен и шифрование не меняются)
#   masterdns resolvers       показать DNS-резолверы
#   masterdns resolvers yandex | add IP[:порт] | del IP[:порт] | set (вставить список)
#   masterdns status          состояние: служба, SOCKS, резолверы, MTU, ошибки
#   masterdns test            проверка выхода и скорости через SOCKS
#   masterdns start|stop|restart|enable|disable|log [N]
#
# Ссылку/ключ можно подать и через stdin:  masterdns link < файл
# Ключ не попадает в аргументы командной строки, историю и журнал.
# Трафик в туннель направляется прокси-подключением Keenetic: SOCKS5 127.0.0.1:18000.

DIR=/opt/etc/masterdns
CFG=$DIR/client_config.toml
RES=$DIR/client_resolvers.txt
SVC=/opt/etc/init.d/S97masterdns
LOG=/opt/var/log/masterdns.log
BIN=/opt/sbin/masterdns-client
PORT=18000
umask 077; mkdir -p "$DIR"; chmod 700 "$DIR"

say()  { echo "$*"; }
die()  { echo "ОШИБКА: $*" >&2; exit 1; }
cfgv() { sed -n "s/^$1 *= *//p" "$CFG" 2>/dev/null | head -1 | tr -d '"'; }

read_secret() {   # $1 = приглашение; результат в $SECRET
    if [ -t 0 ]; then
        printf '%s' "$1"; stty -echo 2>/dev/null; read -r SECRET; stty echo 2>/dev/null; echo
    else
        read -r SECRET
    fi
    SECRET=$(echo "$SECRET" | tr -d ' \r\t')
}

set_kv() {   # $1 ключ, $2 значение (уже с кавычками, если нужно)
    if grep -q "^$1 *=" "$CFG"; then sed -i "s|^$1 *=.*|$1 = $2|" "$CFG"; else echo "$1 = $2" >> "$CFG"; fi
}

check_key() {   # $1 ключ, $2 метод
    [ -n "$1" ] || { [ "$2" = 0 ] && return 0; die "пустой ключ"; }
    echo "$1" | grep -qE '^[0-9A-Za-z]+$' || die "в ключе недопустимые символы"
    case $2 in
        2) [ ${#1} -eq 32 ] || die "для ChaCha20 нужен ключ из 32 символов, а введено ${#1} (сервер в этом случае молча создаёт свой ключ — не подключится)" ;;
    esac
}

wait_result() {   # ждём итог проверки MTU в журнале (до 60 с)
    i=0
    while [ $i -lt 30 ]; do
        sleep 2; i=$((i+1))
        if grep -q "Total valid resolvers after MTU testing: [1-9]" "$LOG" 2>/dev/null; then
            say "OK: туннель поднят — $(grep 'Total valid resolvers' "$LOG" | tail -1 | sed 's/.*testing: //') резолверов, $(grep 'Selected Synced' "$LOG" | tail -1 | sed 's/.*MTU RESULTS\] //; s/Selected Synced //g')"
            return 0
        fi
        if grep -q "No valid connections found" "$LOG" 2>/dev/null; then
            say "НЕ ПОДКЛЮЧИЛОСЬ: сервер отверг все проверки."
            grep -E "Rejected" "$LOG" | tail -3 | sed 's/.*\] //'
            say "Проверьте ключ/ссылку (masterdns link) и резолверы (masterdns resolvers)."
            return 1
        fi
    done
    say "Нет итога за 60 с — смотрите: masterdns log"; return 1
}

svc_restart() {
    [ -x "$SVC" ] || { chmod 755 "$SVC" 2>/dev/null || die "нет службы $SVC"; }
    $SVC stop >/dev/null 2>&1; sleep 1; : > "$LOG"; $SVC start >/dev/null 2>&1; say "Служба перезапущена, проверяю подключение..."
    wait_result
}

backup() { [ -f "$CFG" ] && cp -p "$CFG" "$CFG.bak"; }

fix_local() {   # локальные параметры роутера — всегда свои, что бы ни пришло в ссылке
    set_kv LISTEN_IP '"127.0.0.1"'
    old=$(cfgv LISTEN_PORT); [ -n "$old" ] && [ "$old" != "$PORT" ] && say "Порт SOCKS из ссылки $old заменён на $PORT (на него настроен Keenetic)"
    set_kv LISTEN_PORT "$PORT"
    set_kv PROTOCOL_TYPE '"SOCKS5"'
    set_kv RESOLVERS_FILE_PATH '"client_resolvers.txt"'
    chmod 600 "$CFG"
}

cmd_link() {
    read_secret "Вставьте ссылку masterdns://v1/... и нажмите Enter: "
    case $SECRET in masterdns://v1/*) ;; *) die "ссылка должна начинаться с masterdns://v1/" ;; esac
    b=$(echo "${SECRET#masterdns://v1/}" | tr '_-' '/+')
    case $(( ${#b} % 4 )) in 2) b="$b==" ;; 3) b="$b=" ;; 1) die "ссылка обрезана — скопируйте целиком" ;; esac
    T=$DIR/.new.toml
    echo "$b" | base64 -d > "$T" 2>/dev/null
    grep -q '^DOMAINS' "$T" && grep -q '^ENCRYPTION_KEY' "$T" || { rm -f "$T"; die "ссылка не распознана (нет DOMAINS/ENCRYPTION_KEY)"; }
    m=$(sed -n 's/^DATA_ENCRYPTION_METHOD *= *//p' "$T" | head -1)
    k=$(sed -n 's/^ENCRYPTION_KEY *= *"\(.*\)".*/\1/p' "$T" | head -1)
    ( check_key "$k" "${m:-0}" ) || { rm -f "$T"; exit 1; }
    backup; mv "$T" "$CFG"; fix_local
    [ -s "$RES" ] || res_yandex quiet
    say "Ссылка сохранена: домен $(cfgv DOMAINS), шифрование $(cfgv DATA_ENCRYPTION_METHOD)"
    svc_restart
}

cmd_key() {
    [ -f "$CFG" ] || die "сначала вставьте ссылку: masterdns link"
    read_secret "Вставьте ключ и нажмите Enter: "
    check_key "$SECRET" "$(cfgv DATA_ENCRYPTION_METHOD)"
    backup; set_kv ENCRYPTION_KEY "\"$SECRET\""; fix_local
    say "Ключ сохранён (${#SECRET} симв.)"
    svc_restart
}

res_list() { grep -E '^[0-9]' "$RES" 2>/dev/null | sed 's/:53$//' | sort -u; }   # без авто-блока клиента
res_yandex() { printf '77.88.8.8:53\n77.88.8.1:53\n' > "$RES"; [ "$1" = quiet ] || say "Резолверы: Яндекс DNS 77.88.8.8, 77.88.8.1"; }
norm() { case $1 in *:*) echo "$1" ;; *) echo "$1:53" ;; esac; }
valid_ip() { echo "$1" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]{1,5})?$'; }

cmd_resolvers() {
    case $1 in
        ''|show) say "Резолверы:"; r=$(res_list); [ -n "$r" ] && echo "$r" | sed 's/^/  /' || say "  (нет)"; return ;;
        yandex)  res_yandex ;;
        add)     valid_ip "$2" || die "формат: masterdns resolvers add 77.88.8.8[:53]"
                 r=$(norm "$2"); grep -qx "$r" "$RES" 2>/dev/null || echo "$r" >> "$RES"; say "Добавлен $r" ;;
        del)     r=$(norm "$2"); grep -vxE "$r|${r%:53}" "$RES" > "$RES.tmp"; mv "$RES.tmp" "$RES"; say "Удалён $r" ;;
        set)     say "Вставьте резолверы по одному в строке (IP или IP:порт), в конце пустая строка:"
                 : > "$RES.tmp"
                 while read -r l; do l=$(echo "$l" | tr -d ' \r'); [ -z "$l" ] && break
                     valid_ip "$l" && norm "$l" >> "$RES.tmp" || say "  пропущено: $l"; done
                 [ -s "$RES.tmp" ] || { rm -f "$RES.tmp"; die "список пуст — не изменено"; }
                 mv "$RES.tmp" "$RES" ;;
        *) die "masterdns resolvers [show|yandex|add IP|del IP|set]" ;;
    esac
    chmod 600 "$RES"; cmd_resolvers show
    pidof masterdns-client >/dev/null && svc_restart
}

cmd_status() {
    say "Программа:  $($BIN -version 2>/dev/null | grep -oE 'v[0-9][0-9.]+-[0-9a-f]+' | head -1)"
    if pidof masterdns-client >/dev/null; then say "Служба:     работает (pid $(pidof masterdns-client))"; else say "Служба:     остановлена"; fi
    [ -x "$SVC" ] && say "Автозапуск: включён" || say "Автозапуск: выключен"
    netstat -lnt 2>/dev/null | grep -q "127.0.0.1:$PORT " && say "SOCKS5:     127.0.0.1:$PORT слушает" || say "SOCKS5:     127.0.0.1:$PORT НЕ слушает"
    if [ -f "$CFG" ]; then
        k=$(cfgv ENCRYPTION_KEY)
        if [ -n "$k" ]; then ks="задан (${#k} симв.)"; else ks="НЕ задан"; fi; k=
        say "Домен:      $(cfgv DOMAINS)   шифрование: $(cfgv DATA_ENCRYPTION_METHOD)   ключ: $ks"
    else say "Настройки:  нет — выполните masterdns link"; fi
    say "Резолверы:  $(res_list | tr '\n' ' ')"
    l=$(grep 'Total valid resolvers' "$LOG" 2>/dev/null | tail -1 | sed 's/.*testing: //'); [ -n "$l" ] && say "Рабочих:    $l, $(grep 'Selected Synced' "$LOG" | tail -1 | sed 's/.*MTU RESULTS\] //; s/Selected Synced //g')"
    e=$(grep -E '\[ERROR\]|Rejected' "$LOG" 2>/dev/null | tail -2 | sed 's/.*\] //'); [ -n "$e" ] && { say "Последние ошибки:"; echo "$e" | sed 's/^/  /'; }
    pidof masterdns-client >/dev/null && say "Память:     $(awk '/VmRSS/{printf "%d МБ", $2/1024}' /proc/$(pidof masterdns-client)/status)"
}

cmd_test() {
    pidof masterdns-client >/dev/null || die "служба не запущена: masterdns start"
    say "Выход через туннель:"
    curl -s -m 30 -w "  (%{time_total} с)\n" --socks5-hostname 127.0.0.1:$PORT http://icanhazip.com || say "  нет ответа"
    say "Скорость (скачивание 300 КБ):"
    curl -s -m 60 -o /dev/null -w "  %{size_download} байт, %{speed_download} байт/с\n" --socks5-hostname 127.0.0.1:$PORT "https://speed.cloudflare.com/__down?bytes=300000" || say "  не удалось"
}

menu() {
    while :; do
        echo; echo "=== MasterDNS ==="
        echo " 1) Вставить ссылку из ЛК (masterdns://)"
        echo " 2) Вставить только ключ"
        echo " 3) Состояние"
        echo " 4) Проверка (выход и скорость)"
        echo " 5) Резолверы: показать / Яндекс / добавить"
        echo " 6) Перезапустить   7) Остановить   8) Журнал"
        echo " 0) Выход"
        printf "Выбор: "; read -r c
        case $c in
            1) ( cmd_link ) ;; 2) ( cmd_key ) ;; 3) ( cmd_status ) ;; 4) ( cmd_test ) ;;
            5) ( cmd_resolvers show ); printf "y=Яндекс, a=добавить IP, Enter=назад: "; read -r r
               case $r in y) ( cmd_resolvers yandex ) ;; a) printf "IP[:порт]: "; read -r ip; ( cmd_resolvers add "$ip" ) ;; esac ;;
            6) ( svc_restart ) ;; 7) $SVC stop ;; 8) tail -n 30 "$LOG" ;;
            0|q|'') exit 0 ;;
        esac
    done
}

case $1 in
    '')        menu ;;
    link)      cmd_link ;;
    key)       cmd_key ;;
    resolvers) shift; cmd_resolvers "$@" ;;
    status)    cmd_status ;;
    test)      cmd_test ;;
    start)     [ -x "$SVC" ] || chmod 755 "$SVC"; : > "$LOG"; $SVC start >/dev/null 2>&1; wait_result ;;
    restart)   svc_restart ;;
    stop)      $SVC stop ;;
    enable)    chmod 755 "$SVC"; say "Автозапуск включён" ;;
    disable)   $SVC stop; chmod 644 "$SVC"; say "Остановлен, автозапуск выключен" ;;
    log)       tail -n "${2:-40}" "$LOG" ;;
    -h|--help|help) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//' ;;
    *) die "неизвестная команда: $1 (masterdns help)" ;;
esac
