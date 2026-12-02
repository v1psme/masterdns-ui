#!/bin/sh
# Установка веб-панели MasterDNS на роутер Keenetic/Netcraze с Entware.
#   curl -4fsSL https://github.com/v1psme/masterdns-ui/releases/latest/download/install.sh | sh
#   ... | sh -s uninstall     — удалить панель (MasterDNS и его настройки остаются)
set -e
REPO="${REPO:-v1psme/masterdns-ui}"
BIN=/opt/sbin/masterdns-ui
INIT=/opt/etc/init.d/S98masterdns-ui
PORT=2223

[ -d /opt/etc/init.d ] || { echo "Нужен Entware (/opt). Установите его на роутер и повторите."; exit 1; }

if [ "$1" = uninstall ]; then
    [ -x $INIT ] && $INIT stop || true
    rm -f $INIT $BIN
    echo "Панель удалена. MasterDNS (/opt/sbin/masterdns-client, /opt/etc/masterdns) не тронут."
    exit 0
fi

ARCH=$(opkg print-architecture 2>/dev/null | awk '$1=="arch" && $2!="all" {print $2}' | head -1)
case "$ARCH" in
    aarch64*) A=arm64 ;;
    mipsel*)  A=mipsle ;;
    mips*)    A=mips ;;
    armv7*)   A=arm ;;
    *) case "$(uname -m)" in aarch64) A=arm64 ;; armv7*) A=arm ;; *) echo "Неизвестная архитектура: ${ARCH:-$(uname -m)}"; exit 1 ;; esac ;;
esac

URL=https://github.com/$REPO/releases/latest/download
TMP=/opt/tmp/masterdns-ui.$$; mkdir -p /opt/tmp
echo "Скачиваю панель для $A..."
curl -4fsSL -o $TMP "$URL/masterdns-ui-linux-$A" || { echo "Не удалось скачать с GitHub"; rm -f $TMP; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
    SUM=$(curl -4fsSL "$URL/SHA256SUMS" | awk -v f="masterdns-ui-linux-$A" '$2==f || $2=="*"f {print $1}')
    [ -n "$SUM" ] && [ "$(sha256sum $TMP | awk '{print $1}')" = "$SUM" ] || { echo "Контрольная сумма не совпала — не устанавливаю"; rm -f $TMP; exit 1; }
fi
chmod 755 $TMP
$TMP -version >/dev/null 2>&1 || { echo "Бинарник не запускается на этом роутере"; rm -f $TMP; exit 1; }
[ -x $INIT ] && $INIT stop >/dev/null 2>&1 || true
mv $TMP $BIN

cat > $INIT <<'EOS'
#!/bin/sh
# Веб-панель MasterDNS: http://<IP роутера>:2223
BIN=/opt/sbin/masterdns-ui; LOG=/opt/var/log/masterdns-ui.log; PIDF=/var/run/masterdns-ui-loop.pid
loop() { while :; do $BIN >>$LOG 2>&1; tail -n 200 $LOG > $LOG.t 2>/dev/null && mv $LOG.t $LOG; sleep 5; done; }
case "$1" in
  start)   [ -f $PIDF ] && kill -0 $(cat $PIDF) 2>/dev/null && { echo "masterdns-ui running"; exit 0; }
           sleep 3; ( loop ) </dev/null >/dev/null 2>&1 & echo $! > $PIDF; echo "masterdns-ui started" ;;
  stop)    [ -f $PIDF ] && kill $(cat $PIDF) 2>/dev/null; rm -f $PIDF; killall masterdns-ui 2>/dev/null; echo "masterdns-ui stopped" ;;
  restart) $0 stop; sleep 1; $0 start ;;
  status)  pidof masterdns-ui >/dev/null && echo "alive $(pidof masterdns-ui)" || echo dead ;;
esac
EOS
chmod 755 $INIT
mkdir -p /opt/var/log
$INIT start </dev/null >/dev/null 2>&1
IP=$(ip -4 addr show br0 2>/dev/null | awk '/inet /{sub(/\/.*/,"",$2); print $2; exit}')
echo "Готово: $($BIN -version). Откройте http://${IP:-<IP роутера>}:$PORT"
if grep -q '"requireLogin":true' /opt/etc/masterdns/ui.json 2>/dev/null; then
    echo "Вход — логин и пароль администратора роутера."
else
    echo "Панель открывается без пароля из домашней сети. Вход по паролю включается в «Настройки панели»."
fi
if [ ! -x /opt/sbin/masterdns-client ]; then
    echo "В панели: «Установить MasterDNS», затем вставьте ссылку из личного кабинета."
elif [ ! -s /opt/etc/masterdns/client_config.toml ]; then
    echo "В панели: вставьте ссылку из личного кабинета."
fi
