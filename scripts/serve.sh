#!/bin/sh
# Runs the installed server (e.g. under launchd or systemd) with bounded logs.
# Every start is noted, so a crash shows as a start nobody asked for. Both logs are kept short.
D="$HOME/.local/share/blockhead"
for f in starts.log server.log; do
    [ -f "$D/$f" ] && tail -n 500 "$D/$f" > "$D/$f.tmp" && mv "$D/$f.tmp" "$D/$f"
done
echo "$(date '+%Y-%m-%d %H:%M:%S') start" >> "$D/starts.log"
exec "$D/bin/blockhead" serve --config "$HOME/.config/blockhead/blockhead.conf" 2>> "$D/server.log"
