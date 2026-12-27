# <img src="docs/logo.gif" width="32" height="32" alt="Blockhead logo" align="absmiddle"> Blockhead

Fast, tiny C++23 DNS blocker designed to replace AdGuard Home's core DNS path: blocklist filtering, serve-stale caching, hedged upstream racing, and a fixed-size query log in ~320 KB and ~5 MB RAM.

## Benchmarks

Measured with 226.7k filter rules (AdGuard DNS Filter, URLHaus, PhishTank/OpenPhish), loopback stub upstream, and every query logged (0 errors across all runs).

![64-Client DNS Throughput (QPS)](docs/bench-qps.svg)

![Latency, Startup & Memory](docs/bench-resources.svg)

| Metric | Blockhead Apple M4 (macOS) | AdGuard Apple M4 (macOS) | Blockhead Celeron J4125 (Linux) | AdGuard Celeron J4125 (Linux) | Blockhead Pi Zero 2 W (Linux) | AdGuard Pi Zero 2 W (Linux) |
|---|---|---|---|---|---|---|
| Startup | 13 ms | 181 ms | 28 ms | 903 ms | 141 ms | 2,858 ms |
| Peak RSS after load | 9.0 MB | 242.1 MB | 7.8 MB | 259.2 MB | 9.1 MB | 189.6 MB |
| Filter (allowed / blocked) | 29 / 29 ns | 1,908 / 3,812 ns | 181 / 206 ns | 10.6 / 22.0 µs | 1,116 / 1,032 ns | 55.0 / 122.4 µs |
| Load lists | 3.1 ms | 107.6 ms | 21.1 ms | 554.7 ms | 114.7 ms | 2,563.4 ms |
| 1-client p50 (hit / miss) | 18 / 81 µs | 39 / 157 µs | 31 / 95 µs | 140 / 282 µs | 100 / 417 µs | 887 / 1,851 µs |
| Cache hit (64 clients) | 210.3k qps | 92.6k qps | 114.0k qps | 21.6k qps | 27.3k qps | 4.1k qps |
| Cache miss (64 clients) | 13.2k qps | 8.6k qps | 44.3k qps | 12.0k qps | 9.6k qps | 1.7k qps |
| Blocked (64 clients) | 210.2k qps | 87.8k qps | 118.3k qps | 21.3k qps | 27.8k qps | 2.3k qps |
| Rewrite (64 clients) | 214.6k qps | 101.6k qps | 135.7k qps | 27.6k qps | 32.0k qps | 5.1k qps |
| Live mix (64 clients) | 93.7k qps | 76.1k qps | 113.1k qps | 20.1k qps | 24.6k qps | 3.5k qps |

## Migrating from AdGuard Home

| AdGuard Home | Blockhead |
|---|---|
| `bind_hosts` + `port: 53` | `listen 0.0.0.0:53` |
| `upstream_dns` | `upstream <IP[:port]>`, `tls://<host[:port]>`, or `https://<host[:port]>/dns-query` (repeatable) |
| `filters` URLs / files | `list <URL or path>` (repeatable, fetched into `data`) |
| `filtering.rewrites` | `rewrite name=IP`, `rewrite *.name=IP`, or `rewrite name=target` (CNAME) |
| Conditional upstreams | `forward suffix=upstream` |
| Client bypass | `bypass IP[/PREFIX]` or `bypass-schedule IP[/PREFIX] HH:MM-HH:MM` |
| Rule modifiers | `important`, `badfilter`, `dnstype`, `client`, `dnsrewrite` |
| `querylog` (JSON lines) | `log query.log` + `log-mb 16` (fixed-size binary ring) |
| `cache_size` | `cache-mb 4` |

Not implemented (non-goals for the core server): DHCP server, DoQ/DNSCrypt upstreams, DoH server listener, DNSSEC cryptographic validation.

## Build

```sh
make
```

Produces `build/blockhead`. Compiles with `-std=c++23 -O2 -fno-rtti`, hardening flags, and NEON/SSE2 fast paths with a scalar fallback (zero external dependencies by default).

For optional DNS-over-TLS (`tls://` upstreams and `dot-listen`) and DNS-over-HTTPS (`https://` upstreams) with TLS 1.2+ certificate verification:

```sh
make TLS=1
```

Docker & systemd:

```sh
docker build -t blockhead .                  # add --build-arg TLS=1 for DoT/DoH
cp contrib/blockhead.service /etc/systemd/system/
```

## Run

```sh
./build/blockhead serve --config blockhead.conf
```

Config file uses one `key value` per line (`#` starts a comment). The same keys work as CLI flags (`--key value`):

| Key | Purpose | Default |
|---|---|---|
| `listen` | Bind address (`host:port`) | `127.0.0.1:5353` |
| `upstream` | Upstream DNS (`IP[:port]`, or `tls://` / `https://` with `TLS=1`, repeatable) | required |
| `list` | Blocklist file or `http(s)://` URL (repeatable) | none |
| `rewrite` | `name=IP`, `*.name=IP`, or `name=target` CNAME rewrite (repeatable) | none |
| `bypass` | `IP` or `IP/PREFIX` exempt from filtering (repeatable) | none |
| `bypass-schedule` | `IP[/PREFIX] HH:MM-HH:MM` scheduled client bypass window (repeatable) | none |
| `forward` | `suffix=upstream` conditional forwarding rule (repeatable) | none |
| `data` | Directory for downloaded lists and runtime files | none |
| `refresh-hours` | Remote list refresh interval (`0` disables) | `24` |
| `threads` | UDP worker threads (`0` = 1) | `0` |
| `cache-mb` | Answer cache ceiling in MB | `4` |
| `log` | Fixed-size ring query log path | disabled |
| `log-mb` | Query log ceiling in MB | `16` |
| `pid` | PID file path | none |
| `index` | Precompiled rule index file (`mmap`ed on startup) | none |
| `metrics-listen` | HTTP `ADDR:PORT` serving Prometheus `/metrics` | disabled |
| `dot-listen` | DNS-over-TLS listener `ADDR:PORT` (requires `TLS=1`, `dot-cert`, `dot-key`) | disabled |
| `dot-cert` | PEM certificate chain path for `dot-listen` | none |
| `dot-key` | PEM private key path for `dot-listen` | none |
| `vip` | Virtual IP CIDR (`IPv4[/PREFIX]` or `IPv6[/PREFIX]`) for active/standby failover | disabled |
| `vip-iface` | Network interface for VIP alias | auto |
| `vip-peer` | Peer DNS address (`IPv4[:PORT]`) for VIP health checks (repeatable) | none |

Send `SIGHUP` to refresh remote lists and swap rules live without dropping traffic.

## Query Log, Reports & Precompiled Index

```sh
./build/blockhead log query.log -n 50 [--blocked] [--name TEXT]
./build/blockhead report query.log [HOURS]
./build/blockhead compile rules.idx list1.txt list2.txt
```

## Caching, Upstream & Failover Behavior

- **Bounded arena cache:** 16 sharded arenas with exact-page allocation that grows on demand up to `cache-mb` and shrinks back after bursts.
- **Serve-stale:** answers expired within a 1-hour grace window are returned immediately (5 s wire TTL) and refreshed asynchronously in the background.
- **Hedged racing:** upstreams are selected by smoothed RTT; if the first does not answer within 50 ms, the next-fastest unasked upstream is raced alongside it without cancelling earlier sockets.
- **In-flight coalescing:** concurrent identical UDP questions share one upstream query.
- **Virtual IP failover:** built-in active/standby VIP management (`vip`, `vip-iface`, `vip-peer`) with priority ordering across peers.

## Web UI

`web/` contains an optional web dashboard (overview stats, searchable query log, blocklist/rewrite/upstream/bypass/forward management, pause toggle, encrypted peer onboarding & config sync, and VIP failover). It supports local passkey/Argon2id accounts by default, or reverse-proxy `Remote-User` auth (`BLOCKHEAD_AUTH=proxy`).

## Scripts

- `scripts/serve.sh` — example supervisor wrapper with bounded startup/error logs.
- `scripts/sync-peers.sh` — SSH-based config and runtime file sync to secondary peers.
- `scripts/perf-sample.sh` / `scripts/perf-summary.sh` — bounded 48 h TSV metrics sampler and summary printer (configured via `BLOCKHEAD_DATA`, `BLOCKHEAD_BIN`, `BLOCKHEAD_LOG`, `BLOCKHEAD_WEB_URL`, `BLOCKHEAD_WEB_LABEL`).
- `scripts/site-probe.py` — Safari WebDriver timing probe correlated with `query.log` (`--remote user@host.local` runs Safari over SSH).

## License

MIT — see [LICENSE](LICENSE).
