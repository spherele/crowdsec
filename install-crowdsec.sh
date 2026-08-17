#!/usr/bin/env bash
#
# install-crowdsec.sh — установка CrowdSec + firewall bouncer + утилита мониторинга (csmon)
#
# v2 — с учётом всех проблем, вылезших при первой обкатке на реальном сервере:
#   - /dev/null (и соседние device-файлы) может иметь неверные права (0644 вместо 0666),
#     из-за чего apt/_apt не может писать в /dev/null -> "gpgv ... required" и т.п.
#   - LAPI CrowdSec по умолчанию слушает 127.0.0.1:8080 — это частый конфликт
#     на серверах с прокси/панелями (xray, x-ui, sing-box и т.п.)
#   - Скрипт больше не падает молча на середине (set -e слишком строгий) —
#     некритичные шаги теперь просто предупреждают и не прерывают установку,
#     а csmon создаётся в любом случае, даже если что-то выше не удалось.
#
# Использование:
#   sudo bash install-crowdsec.sh                     # обычная установка
#   sudo bash install-crowdsec.sh --enroll-key=XXXXX  # + подключить веб-консоль app.crowdsec.net
#
set -uo pipefail   # без -e: критичные шаги проверяем вручную, некритичные не должны рушить весь скрипт

LOG_PREFIX="[crowdsec-install]"
ENROLL_KEY=""
FATAL=0   # если что-то по-настоящему критичное не удалось — сообщим в конце, но всё равно доедем до csmon

log()  { echo -e "${LOG_PREFIX} $*"; }
warn() { echo -e "${LOG_PREFIX} ВНИМАНИЕ: $*" >&2; }
err()  { echo -e "${LOG_PREFIX} ОШИБКА: $*" >&2; FATAL=1; }

# ---- разбор аргументов ----
for arg in "$@"; do
  case "$arg" in
    --enroll-key=*) ENROLL_KEY="${arg#*=}" ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Неизвестный аргумент: $arg" >&2
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Запускайте от root (sudo bash $0 ...)" >&2
  exit 1
fi

if ! command -v apt >/dev/null 2>&1; then
  echo "Скрипт рассчитан на Debian/Ubuntu (apt не найден)." >&2
  exit 1
fi

# ===========================================================================
log "0/9: preflight — проверяю системные device-файлы и место на диске..."

# Известная проблема: /dev/null и соседи иногда получают права 0644 вместо 0666
# (например, из-за неудачного hardening-скрипта), из-за чего непривилегированный
# пользователь _apt не может в них писать, и apt валится с ошибками GPG-проверки.
for dev in /dev/null /dev/zero /dev/random /dev/urandom /dev/full; do
  if [[ -e "$dev" ]]; then
    perms=$(stat -c '%a' "$dev" 2>/dev/null || echo "")
    if [[ -n "$perms" && "$perms" != "666" ]]; then
      warn "$dev имеет права $perms вместо 666 — исправляю (chmod 666)"
      chmod 666 "$dev" || warn "не удалось поправить права на $dev"
    fi
  else
    warn "$dev отсутствует! Пытаюсь пересоздать device node..."
    case "$dev" in
      /dev/null)    mknod -m 666 /dev/null    c 1 3 ;;
      /dev/zero)    mknod -m 666 /dev/zero    c 1 5 ;;
      /dev/random)  mknod -m 666 /dev/random  c 1 8 ;;
      /dev/urandom) mknod -m 666 /dev/urandom c 1 9 ;;
      /dev/full)    mknod -m 666 /dev/full    c 1 7 ;;
    esac 2>/dev/null || warn "не удалось создать $dev — если это контейнер (OpenVZ/LXC) без CAP_MKNOD, нужен перезапуск ВМ из панели хостинга"
  fi
done

# Закрепляем правильные права навсегда, чтобы они не слетели снова после
# перезагрузки (если их сбрасывает какой-то tmpfiles/udev-правило).
cat > /etc/tmpfiles.d/99-fix-dev-perms.conf <<'EOF'
# Восстановлено install-crowdsec.sh — /dev/null и соседи иногда получают
# неверные права (0644) при старте системы, из-за чего ломается apt (_apt
# не может писать в /dev/null). Форсируем стандартные 0666.
z /dev/null    0666 root root
z /dev/zero    0666 root root
z /dev/random  0666 root root
z /dev/urandom 0666 root root
z /dev/full    0666 root root
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/99-fix-dev-perms.conf >/dev/null 2>&1 || true

df -h / | tail -1 | awk '{ if ($5+0 > 90) print "[crowdsec-install] ВНИМАНИЕ: диск заполнен на " $5 " — возможны проблемы при установке пакетов" }'

# ===========================================================================
log "1/9: устанавливаю зависимости и обновляю индекс пакетов..."
if ! apt update -y; then
  warn "apt update завершился с ошибками (см. вывод выше). Продолжаю с тем, что есть в кэше — если ниже что-то не поставится, почините репозитории и перезапустите скрипт."
fi

apt install -y curl gnupg apt-transport-https ca-certificates iproute2 || err "не удалось поставить базовые зависимости"

# gpgv нужен apt для проверки подписей репозиториев — если его нет, чинить сеть/репо бессмысленно
if ! command -v gpgv >/dev/null 2>&1; then
  warn "gpgv не найден, пробую переустановить gnupg/gpgv..."
  apt install -y --reinstall gnupg gpgv || warn "не удалось восстановить gpgv — apt update может продолжать ругаться на подписи"
fi

# ===========================================================================
log "2/9: устанавливаю CrowdSec из официального репозитория..."
if ! command -v cscli >/dev/null 2>&1; then
  if curl -s https://install.crowdsec.net | bash; then
    apt install -y crowdsec || err "не удалось установить пакет crowdsec"
  else
    err "официальный install-скрипт CrowdSec завершился с ошибкой"
  fi
else
  log "CrowdSec уже установлен, пропускаю установку пакета."
fi

if ! command -v cscli >/dev/null 2>&1; then
  err "cscli так и не появился в системе — дальнейшие шаги (коллекции, enroll) будут пропущены"
fi

CONFIG=/etc/crowdsec/config.yaml
CREDS=/etc/crowdsec/local_api_credentials.yaml

# ===========================================================================
log "3/9: проверяю порт Local API (по умолчанию 127.0.0.1:8080) на конфликты..."

port_busy() {
  ss -tln 2>/dev/null | awk '{print $4}' | grep -qE "(^|:)$1\$"
}

find_free_port() {
  local start="$1" p="$1"
  for _ in $(seq 1 20); do
    if ! port_busy "$p"; then echo "$p"; return 0; fi
    p=$((p + 1))
  done
  echo "$start"  # не нашли свободный — вернём как есть, дальше просто предупредим
}

LAPI_PORT=8080
if [[ -f "$CONFIG" ]]; then
  cur=$(grep -oP 'listen_uri:\s*127\.0\.0\.1:\K[0-9]+' "$CONFIG" | head -1)
  [[ -n "$cur" ]] && LAPI_PORT="$cur"
fi

if port_busy "$LAPI_PORT"; then
  occupied_by=$(ss -tlnp 2>/dev/null | awk -v p=":$LAPI_PORT\$" '$4 ~ p {print $0}')
  warn "порт $LAPI_PORT уже занят другим процессом:"
  echo "  $occupied_by" >&2
  NEW_PORT=$(find_free_port $((LAPI_PORT + 1)))
  log "переключаю CrowdSec LAPI на порт $NEW_PORT"

  cp -f "$CONFIG" "${CONFIG}.bak.$(date +%s)" 2>/dev/null || true
  sed -i "s#listen_uri: 127.0.0.1:${LAPI_PORT}#listen_uri: 127.0.0.1:${NEW_PORT}#" "$CONFIG"
  [[ -f "$CREDS" ]] && sed -i "s#http://127.0.0.1:${LAPI_PORT}#http://127.0.0.1:${NEW_PORT}#" "$CREDS"

  LAPI_PORT="$NEW_PORT"
else
  log "порт $LAPI_PORT свободен, оставляю по умолчанию."
fi

# ===========================================================================
log "4/9: устанавливаю firewall bouncer..."
BOUNCER_CFG=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml

if command -v nft >/dev/null 2>&1 && update-alternatives --query iptables 2>/dev/null | grep -q nft; then
  BOUNCER_PKG="crowdsec-firewall-bouncer-nftables"
else
  BOUNCER_PKG="crowdsec-firewall-bouncer-iptables"
fi

if ! dpkg -l 2>/dev/null | grep -q crowdsec-firewall-bouncer; then
  if ! apt install -y "$BOUNCER_PKG"; then
    warn "не удалось поставить $BOUNCER_PKG, пробую альтернативный пакет..."
    ALT_PKG="crowdsec-firewall-bouncer-iptables"
    [[ "$BOUNCER_PKG" == "crowdsec-firewall-bouncer-iptables" ]] && ALT_PKG="crowdsec-firewall-bouncer-nftables"
    apt install -y "$ALT_PKG" || err "firewall bouncer не установлен"
  fi
else
  log "firewall bouncer уже установлен, пропускаю."
fi

# У бансера свой конфиг с адресом LAPI — синхронизируем порт, если он отличается
if [[ -f "$BOUNCER_CFG" ]]; then
  if ! grep -q "127.0.0.1:${LAPI_PORT}" "$BOUNCER_CFG"; then
    cp -f "$BOUNCER_CFG" "${BOUNCER_CFG}.bak.$(date +%s)" 2>/dev/null || true
    sed -i -E "s#http://127\.0\.0\.1:[0-9]+#http://127.0.0.1:${LAPI_PORT}#" "$BOUNCER_CFG"
    log "синхронизировал порт LAPI ($LAPI_PORT) в конфиге firewall bouncer"
  fi
fi

# ===========================================================================
log "5/9: включаю коллекции парсеров/сценариев..."
if command -v cscli >/dev/null 2>&1; then
  cscli collections install crowdsecurity/sshd  || warn "не удалось поставить коллекцию sshd"
  cscli collections install crowdsecurity/linux || warn "не удалось поставить коллекцию linux"
  if command -v nginx >/dev/null 2>&1 || [[ -d /etc/nginx ]]; then
    log "обнаружен nginx — ставлю коллекцию crowdsecurity/nginx"
    cscli collections install crowdsecurity/nginx || warn "не удалось поставить коллекцию nginx"
  fi
else
  warn "cscli недоступен, коллекции пропущены"
fi

# ===========================================================================
log "6/9: проверяю Prometheus-метрики (127.0.0.1:6060/metrics)..."
PROM_PORT=6060
if [[ -f "$CONFIG" ]]; then
  curp=$(grep -A5 '^prometheus:' "$CONFIG" | grep -oP 'listen_port:\s*\K[0-9]+' | head -1)
  [[ -n "$curp" ]] && PROM_PORT="$curp"

  if port_busy "$PROM_PORT"; then
    warn "порт метрик $PROM_PORT занят, ищу свободный..."
    NEW_PROM=$(find_free_port $((PROM_PORT + 1)))
    sed -i -E "0,/^prometheus:/{s#listen_port: ${PROM_PORT}#listen_port: ${NEW_PROM}#}" "$CONFIG"
    PROM_PORT="$NEW_PROM"
    log "метрики переключены на порт $PROM_PORT"
  fi

  # Включаем блок, только если он реально выключен (по умолчанию CrowdSec ставит enabled: true) —
  # правим точечно awk'ом внутри секции prometheus:, не трогая остальной файл/комментарии.
  if grep -A5 '^prometheus:' "$CONFIG" | grep -q 'enabled:[[:space:]]*false'; then
    awk '
      /^prometheus:/ { inprom=1; print; next }
      inprom && /^[^[:space:]]/ { inprom=0 }
      inprom && /enabled:[[:space:]]*false/ { sub(/false/,"true"); print; next }
      { print }
    ' "$CONFIG" > "${CONFIG}.tmp" && mv "${CONFIG}.tmp" "$CONFIG"
    log "включил Prometheus-метрики в конфиге"
  else
    log "Prometheus-метрики уже включены."
  fi
else
  warn "$CONFIG не найден, шаг метрик пропущен"
fi

# ===========================================================================
log "7/9: применяю конфигурацию (проверка + перезапуск сервисов)..."

if command -v crowdsec >/dev/null 2>&1; then
  if ! crowdsec -c "$CONFIG" -t >/tmp/crowdsec-test.log 2>&1; then
    err "проверка конфига (crowdsec -t) не прошла — см. /tmp/crowdsec-test.log"
    cat /tmp/crowdsec-test.log >&2
  fi
fi

restart_and_check() {
  local svc="$1"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable "$svc" >/dev/null 2>&1 || true
  systemctl restart "$svc" 2>/dev/null
  for _ in $(seq 1 10); do
    systemctl is-active --quiet "$svc" && return 0
    sleep 1
  done
  return 1
}

if restart_and_check crowdsec; then
  log "crowdsec.service запущен и активен (LAPI: 127.0.0.1:${LAPI_PORT}, метрики: 127.0.0.1:${PROM_PORT})"
else
  err "crowdsec.service не поднялся. Диагностика:"
  systemctl status crowdsec --no-pager -l 2>&1 | tail -15 >&2
  journalctl -xeu crowdsec.service --no-pager 2>&1 | tail -30 >&2
fi

if systemctl list-unit-files 2>/dev/null | grep -q crowdsec-firewall-bouncer; then
  if restart_and_check crowdsec-firewall-bouncer; then
    log "crowdsec-firewall-bouncer.service запущен и активен"
  else
    err "crowdsec-firewall-bouncer.service не поднялся:"
    systemctl status crowdsec-firewall-bouncer --no-pager -l 2>&1 | tail -15 >&2
  fi
fi

# ===========================================================================
if [[ -n "$ENROLL_KEY" ]]; then
  log "8/9: подключаю машину к веб-консоли app.crowdsec.net..."
  if command -v cscli >/dev/null 2>&1; then
    cscli console enroll "$ENROLL_KEY" && restart_and_check crowdsec \
      || warn "enroll не удался — проверьте ключ и попробуйте вручную: sudo cscli console enroll <ключ>"
  else
    warn "cscli недоступен, enroll пропущен"
  fi
else
  log "8/9: enroll-ключ не передан, пропускаю подключение к веб-консоли."
  log "     (подключить позже: sudo cscli console enroll <ключ с app.crowdsec.net>)"
fi

# ===========================================================================
log "9/9: устанавливаю утилиту мониторинга csmon..."
cat > /usr/local/bin/csmon <<EOF_CSMON
#!/usr/bin/env bash
#
# csmon — быстрый мониторинг CrowdSec
#
# Использование:
#   csmon              — общая сводка (метрики + активные баны + bouncer'ы)
#   csmon status       — то же самое, что без аргументов
#   csmon alerts       — список последних алертов
#   csmon decisions    — список активных банов/решений
#   csmon bouncers     — список подключённых bouncer'ов
#   csmon collections  — список установленных коллекций
#   csmon metrics      — полные метрики движка
#   csmon ports        — на каких портах слушают LAPI и Prometheus
#   csmon logs         — живые логи crowdsec (journalctl -f)
#   csmon logs-bouncer — живые логи firewall bouncer
#   csmon top [N]      — топ N IP по количеству банов (по умолчанию 10)
#
set -euo pipefail

if [[ \$EUID -ne 0 ]]; then
  echo "Нужны права root (используйте sudo csmon ...)" >&2
  exit 1
fi

cmd="\${1:-status}"

case "\$cmd" in
  status)
    echo "== Статус сервисов =="
    systemctl is-active crowdsec 2>/dev/null | sed 's/^/crowdsec: /'
    systemctl is-active crowdsec-firewall-bouncer 2>/dev/null | sed 's/^/firewall-bouncer: /'
    echo
    echo "== Метрики движка =="
    cscli metrics show engine 2>/dev/null || cscli metrics
    echo
    echo "== Активные баны (decisions) =="
    cscli decisions list
    echo
    echo "== Bouncer'ы =="
    cscli bouncers list
    ;;
  alerts)      cscli alerts list "\${@:2}" ;;
  decisions)   cscli decisions list "\${@:2}" ;;
  bouncers)    cscli bouncers list ;;
  collections) cscli collections list ;;
  metrics)     cscli metrics ;;
  ports)
    echo "LAPI:       \$(grep -oP 'listen_uri:\s*\K\S+' /etc/crowdsec/config.yaml | head -1)"
    echo "Prometheus: \$(grep -A5 '^prometheus:' /etc/crowdsec/config.yaml | grep -oP 'listen_addr:\s*\K\S+' | head -1):\$(grep -A5 '^prometheus:' /etc/crowdsec/config.yaml | grep -oP 'listen_port:\s*\K[0-9]+' | head -1)"
    ;;
  logs)         journalctl -u crowdsec -f ;;
  logs-bouncer) journalctl -u crowdsec-firewall-bouncer -f ;;
  top)
    n="\${2:-10}"
    echo "== Топ \$n IP по банам =="
    cscli decisions list -o json 2>/dev/null \\
      | python3 -c "
import json,sys
from collections import Counter
try:
    data = json.load(sys.stdin) or []
except Exception:
    data = []
c = Counter(d.get('value','?') for d in data)
for ip, count in c.most_common(int('\$n')):
    print(f'{count:>5}  {ip}')
"
    ;;
  -h|--help) grep '^#' "\$0" | sed 's/^# \{0,1\}//' ;;
  *) echo "Неизвестная команда: \$cmd (см. csmon --help)" >&2; exit 1 ;;
esac
EOF_CSMON
chmod +x /usr/local/bin/csmon

# ===========================================================================
echo
echo "======================================================================"
if [[ "$FATAL" -eq 1 ]]; then
  echo " Установка завершена С ПРЕДУПРЕЖДЕНИЯМИ — см. строки ОШИБКА выше."
else
  echo " CrowdSec установлен и настроен успешно."
fi
echo
echo " LAPI:       127.0.0.1:${LAPI_PORT}"
echo " Prometheus: 127.0.0.1:${PROM_PORT}/metrics"
echo
echo " Мониторинг:"
echo "   sudo csmon              — общая сводка"
echo "   sudo csmon ports        — какие порты сейчас используются"
echo "   sudo csmon alerts       — последние алерты"
echo "   sudo csmon decisions    — активные баны"
echo "   sudo csmon top          — топ забаненных IP"
echo "   sudo csmon logs         — живые логи движка"
echo "   sudo csmon --help       — все команды"
echo
if [[ -z "$ENROLL_KEY" ]]; then
  echo " Веб-консоль (app.crowdsec.net) не подключена."
  echo " Подключить: sudo cscli console enroll <ключ>"
fi
echo "======================================================================"