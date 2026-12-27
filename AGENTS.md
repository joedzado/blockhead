# Blockhead

Lightweight C++23 DNS server with blocklist filtering, serve-stale caching, and hedged upstream racing.

- Build: `make`. Tests: `make && make test` (ASan/UBSan unit tests, parity checks on three builds, end-to-end server test, log reader test).
- Run: `blockhead serve --config FILE` (see `scripts/serve.sh`).
- Web UI: `web/` (`cd web && revet build`), bound to `127.0.0.1:3200`. `web/src/bh_*.cpp` pull in the server's own sources; `web/revet.toml [app] config` names the server's config file.
- Never load-test a live port 53; use a spare loopback port (`--listen 127.0.0.1:5399`).
- `scripts/perf-sample.sh` / `scripts/perf-summary.sh`: bounded 48 h TSV perf sampling (override via `BLOCKHEAD_WEB_URL`, `BLOCKHEAD_WEB_LABEL`, `BLOCKHEAD_DATA`, `BLOCKHEAD_BIN`, `BLOCKHEAD_LOG`).
- `scripts/site-probe.py`: Safari WebDriver timing correlated with `query.log` (`--remote user@host.local` runs Safari over SSH).
- `run/` is scratch and git-ignored.
