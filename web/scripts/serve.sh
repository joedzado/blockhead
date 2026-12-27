#!/bin/sh
# Runs the built web page on 127.0.0.1 only; the proxy fronts it and signs people in.
cd "$(dirname "$0")/.." || exit 1
exec ./build/revet --bind 127.0.0.1 --port "${1:-3200}"
