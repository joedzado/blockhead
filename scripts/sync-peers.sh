#!/bin/sh
# Pushes primary Blockhead shared config (upstreams, rewrites, lists) and runtime
# files (user-rules.txt, clients.conf, pause.until) to each remote peer in peers.conf.
# Preserves each peer's own listen, data, log, and pid lines.
set -u

CONF="${BLOCKHEAD_CONFIG:-$HOME/.config/blockhead/blockhead.conf}"
DATA_DIR="$(awk '$1=="data"{print $2; exit}' "$CONF")"
DATA_DIR="${DATA_DIR:-$HOME/.local/share/blockhead}"
# If data points to .../lists, parent is the data root.
case "$DATA_DIR" in
  */lists) DATA_ROOT="${DATA_DIR%/lists}" ;;
  *) DATA_ROOT="$DATA_DIR" ;;
esac
PEERS="$DATA_ROOT/peers.conf"
STATUS_OUT="$DATA_ROOT/peers-sync.tsv"
TMP_OUT="$STATUS_OUT.tmp"
TMP_SHARED="$(mktemp)"
trap 'rm -f "$TMP_SHARED" "$TMP_OUT"' EXIT

if [ ! -f "$CONF" ]; then
  echo "missing config: $CONF" >&2
  exit 1
fi
if [ ! -f "$PEERS" ]; then
  exit 0
fi

# Shared directives distributed by primary.
grep -E '^(upstream|rewrite|list) ' "$CONF" > "$TMP_SHARED" || true
NOW="$(date +%s)"
: > "$TMP_OUT"

while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    ''|'#'*) continue ;;
  esac
  set -- $line
  name="${1:-}"
  addr="${2:-}"
  ssh_target="${3:-}"
  ssh_port="${4:-22}"
  if [ -z "$name" ] || [ -z "$ssh_target" ] || [ "$ssh_target" = "-" ] || [ "$ssh_target" = "local" ]; then
    continue
  fi
  port="${addr##*:}"
  case "$port" in
    *[!0-9]*|'') port="53" ;;
  esac

  remote_cmd="mkdir -p ~/.config/blockhead ~/.local/share/blockhead/lists"
  if ! ssh -n -p "$ssh_port" -o BatchMode=yes -o ConnectTimeout=5 "$ssh_target" "$remote_cmd" 2>/dev/null; then
    printf '%s\t%s\tFAIL\tssh unreachable\n' "$name" "$NOW" >> "$TMP_OUT"
    continue
  fi

  # Rewrite remote blockhead.conf keeping remote listen/data/log/pid lines.
  REMOTE_CONF_SCRIPT='
    set -e
    CONF="$HOME/.config/blockhead/blockhead.conf"
    TMP="$CONF.tmp"
    touch "$CONF"
    {
      echo "# Synced from primary Blockhead"
      grep -E "^(listen|data|log|pid|threads|cache-mb|log-mb|refresh-hours) " "$CONF" || true
      cat
    } > "$TMP"
    grep -q "^listen " "$TMP" || printf "listen 0.0.0.0:%s\n" "'"$port"'" >> "$TMP"
    grep -q "^data " "$TMP" || printf "data %s/.local/share/blockhead/lists\n" "$HOME" >> "$TMP"
    grep -q "^log " "$TMP" || printf "log %s/.local/share/blockhead/query.log\n" "$HOME" >> "$TMP"
    grep -q "^pid " "$TMP" || printf "pid %s/.local/share/blockhead/blockhead.pid\n" "$HOME" >> "$TMP"
    mv -f "$TMP" "$CONF"
  '
  if ! ssh -p "$ssh_port" -o BatchMode=yes -o ConnectTimeout=5 "$ssh_target" "$REMOTE_CONF_SCRIPT" < "$TMP_SHARED" 2>/dev/null; then
    printf '%s\t%s\tFAIL\tconfig write failed\n' "$name" "$NOW" >> "$TMP_OUT"
    continue
  fi

  # Push optional runtime files if present on primary (pipe over ssh for DSM compatibility).
  for f in user-rules.txt clients.conf pause.until; do
    if [ -f "$DATA_DIR/$f" ]; then
      ssh -p "$ssh_port" -o BatchMode=yes -o ConnectTimeout=5 "$ssh_target" "cat > \$HOME/.local/share/blockhead/lists/$f" < "$DATA_DIR/$f" 2>/dev/null || true
    fi
  done

  # SIGHUP remote blockhead if running so user-rules/lists refresh cleanly.
  ssh -n -p "$ssh_port" -o BatchMode=yes -o ConnectTimeout=5 "$ssh_target" '
    PID_FILE="$HOME/.local/share/blockhead/blockhead.pid"
    if [ -f "$PID_FILE" ]; then
      p="$(cat "$PID_FILE" 2>/dev/null || true)"
      case "$p" in
        [0-9]*)
          if [ -r "/proc/$p/comm" ] && [ "$(cat "/proc/$p/comm")" = "blockhead" ]; then
            kill -HUP "$p" 2>/dev/null || true
          fi
          ;;
      esac
    fi
  ' 2>/dev/null || true

  printf '%s\t%s\tOK\tsynced\n' "$name" "$NOW" >> "$TMP_OUT"
done < "$PEERS"

mv -f "$TMP_OUT" "$STATUS_OUT"
