#!/usr/bin/env python3
"""Behaviour and abuse test for `blockhead serve`.

Starts blockhead on a free loopback port against an upstream made here, checks
the cases a load test does not reach (TTL ageing, truncation, TCP, retries,
forged replies), then sends garbage from both sides. Run it on the
sanitizer build: any memory error fails the test.

usage: server_test.py BLOCKHEAD_BINARY
"""
import functools, http.server, os, random, signal, socket, struct, subprocess, sys, tempfile, threading, time

random.seed(7)
A, AAAA, TXT, OPT = 1, 28, 16, 41


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wire_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def query(name, qtype=A, edns=None, do=False, qid=None, rd=True):
    qid = random.randrange(65536) if qid is None else qid
    msg = struct.pack(">HHHHHH", qid, 0x0100 if rd else 0, 1, 0, 0, 1 if edns else 0)
    msg += wire_name(name) + struct.pack(">HH", qtype, 1)
    if edns:
        msg += b"\0" + struct.pack(">HHIH", OPT, edns, 0x8000 if do else 0, 0)
    return msg


def skip_name(msg, at):
    while True:
        n = msg[at]
        if n == 0:
            return at + 1
        if n & 0xC0 == 0xC0:
            return at + 2
        at += 1 + n


def parse(msg):
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    at = 12
    for _ in range(qd):
        at = skip_name(msg, at) + 4
    records = []
    for section, count in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(count):
            at = skip_name(msg, at)
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", msg[at:at + 10])
            records.append((section, rtype, rclass, ttl, msg[at + 10:at + 10 + rdlen]))
            at += 10 + rdlen
    assert at == len(msg), "trailing bytes"
    return {"id": qid, "flags": flags, "rcode": flags & 15, "tc": bool(flags & 0x200), "records": records,
            "question": msg[12:skip_name(msg, 12) + 4] if qd else b""}


class Upstream:
    """Answers A queries. The first label picks a behaviour."""

    def __init__(self):
        self.port = free_port()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.port))
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(16)
        self.seen = {}
        self.ports = set()  # the source ports questions came from
        self.wrong_sent = False
        self.garbage = False
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def answer(self, msg, over_tcp):
        end = skip_name(msg, 12) + 4
        question = msg[12:end]
        first = msg[13:13 + msg[12]].decode("latin1")
        self.seen[first] = self.seen.get(first, 0) + 1
        flags, count = 0x8180, 1
        if first == "big":
            count = 60
        if first.endswith("tc") and not over_tcp:
            return msg[:2] + struct.pack(">HHHHH", flags | 0x200, 1, 0, 0, 0) + question
        if first == "nx":
            soa = b"\xc0\x0c" + struct.pack(">HHIH", 6, 1, 300, 22) + b"\0\0" + struct.pack(">IIIII", 1, 2, 3, 4, 30)
            return msg[:2] + struct.pack(">HHHHH", flags | 3, 1, 0, 1, 0) + question + soa
        rr = b"\xc0\x0c" + struct.pack(">HHIH", A, 1, 60, 4) + bytes([192, 0, 2, 7])
        return msg[:2] + struct.pack(">HHHHH", flags, 1, count, 0, 0) + question + rr * count

    def serve_udp(self):
        while True:
            msg, peer = self.udp.recvfrom(4096)
            try:
                first = msg[13:13 + msg[12]].decode("latin1")
                out = self.answer(msg, False)
            except Exception:
                continue
            self.ports.add(peer[1])
            if first == "slow" and self.seen[first] == 1:
                continue  # the first try gets no answer
            if first == "never":
                continue
            if first.startswith("held"):
                threading.Timer(0.4, self.udp.sendto, (out, peer)).start()
                continue
            if first == "wrongport":
                # The right id and question, but sent to another of the
                # server's ports: only the port tells it from the real one.
                others = [x for x in self.ports if x != peer[1]]
                if others:
                    self.udp.sendto(out[:-4] + bytes([6, 6, 6, 6]), ("127.0.0.1", others[0]))
                    self.wrong_sent = True
                threading.Timer(0.2, self.udp.sendto, (out, peer)).start()
                continue
            if first == "forged":
                # A reply to a different question under the right id.
                bad = bytearray(out)
                bad[13] ^= 1
                self.udp.sendto(bytes(bad), peer)
            if self.garbage:
                out = bytearray(out)
                choice = random.randrange(6)
                if choice == 0:
                    out = out[:random.randrange(len(out))]
                elif choice == 1:
                    for _ in range(random.randrange(1, 6)):
                        out[random.randrange(2, len(out))] = random.randrange(256)
                elif choice == 2:
                    out[4:12] = bytes(random.randrange(256) for _ in range(8))
                elif choice == 3:
                    out += bytes(random.randrange(256) for _ in range(random.randrange(1, 300)))
                elif choice == 4:
                    out = out[:len(out) - 4] + b"\xc0" + bytes([random.randrange(256)]) * 3
                out = bytes(out)
            self.udp.sendto(out, peer)

    def serve_tcp(self):
        while True:
            conn, _ = self.tcp.accept()
            try:
                size = struct.unpack(">H", conn.recv(2))[0]
                out = self.answer(conn.recv(size), True)
                conn.sendall(struct.pack(">H", len(out)) + out)
            except Exception:
                pass
            conn.close()


def main():
    signal.alarm(240)  # never hang a build
    binary = sys.argv[1]
    up = Upstream()
    port = free_port()
    with tempfile.TemporaryDirectory() as work:
        lists = os.path.join(work, "list.txt")
        with open(lists, "w") as f:
            f.write("||blocked.example^\n@@||ok.blocked.example^\n/^regex[0-9]+\\.example$/\n")
        log = open(os.path.join(work, "log"), "w+")
        dead = free_port()
        # A list served over HTTP, as the real lists are.
        www = os.path.join(work, "www")
        os.mkdir(www)
        served = os.path.join(www, "list.txt")
        with open(served, "w") as f:
            f.write("||fetched.example^\n1.2.3.4 hosts-ip.example\n5.6.7.8 hosts-ip.example\n"
                    "fd00::9 hosts-ip.example\n0.0.0.0 hosts-zero.example other-zero.example # note\n")
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass

        handler = functools.partial(Quiet, directory=www)
        web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        config = os.path.join(work, "blockhead.conf")
        with open(config, "w") as f:
            f.write(f"""# test configuration
listen 127.0.0.1:{port}
upstream 127.0.0.1:{up.port}   # answers
upstream 127.0.0.1:{dead}      # never answers
list {lists}
list http://127.0.0.1:{web.server_address[1]}/list.txt
data {work}/data
rewrite *.home.example=10.1.2.3
rewrite six.example fd00::1
cache-mb 1
log {work}/queries.log
log-mb 1
refresh-hours 1
""")
        server = subprocess.Popen([binary, "serve", "--config", config], stderr=log)
        failures = []

        def check(what, ok):
            # ok is a function so that one failed case does not stop the rest.
            try:
                good = ok()
            except Exception as e:
                good = False
                what += f" ({type(e).__name__}: {e})"
            if not good:
                failures.append(what)
                print("FAIL", what, flush=True)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(4)

        nothing = {"id": -1, "flags": 0, "rcode": -1, "tc": False, "records": [], "question": b""}

        def ask(msg):
            sock.sendto(msg, ("127.0.0.1", port))
            try:
                while True:
                    reply = sock.recv(65535)
                    if reply[:2] == msg[:2]:
                        return parse(reply)
            except OSError:
                return nothing

        def ask_tcp(msg):
            try:
                return ask_tcp_once(msg)
            except (OSError, RuntimeError, struct.error):
                return nothing

        def ask_tcp_once(msg):
            c = socket.create_connection(("127.0.0.1", port), timeout=4)
            c.sendall(struct.pack(">H", len(msg)) + msg)
            size = struct.unpack(">H", c.recv(2))[0]
            data = b""
            while len(data) < size:
                part = c.recv(size - len(data))
                if not part:
                    raise RuntimeError("TCP answer cut short")
                data += part
            c.close()
            return parse(data)

        sock.settimeout(0.1)
        for _ in range(200):
            if ask(query("x.home.example"))["rcode"] == 0:
                break
            time.sleep(0.05)
        sock.settimeout(4)

        def wait_for(test, seconds=10):
            end = time.time() + seconds
            while time.time() < end:
                if test():
                    return True
                time.sleep(0.1)
            return False

        blocked_now = lambda name: [x[4] for x in ask(query(name))["records"]] == [bytes(4)]
        check("downloaded list comes into force", lambda: wait_for(lambda: blocked_now("fetched.example")))
        addresses = lambda name, t: sorted(x[4] for x in ask(query(name, t))["records"] if x[1] == t)
        check("hosts line answers its addresses",
              lambda: addresses("hosts-ip.example", A) == [bytes([1, 2, 3, 4]), bytes([5, 6, 7, 8])])
        check("hosts line answers its IPv6 address",
              lambda: addresses("hosts-ip.example", AAAA) == [bytes.fromhex("fd000000000000000000000000000009")])
        check("hosts line with 0.0.0.0 blocks", lambda: blocked_now("hosts-zero.example") and blocked_now("other-zero.example"))
        check("hosts line is exact", lambda: not blocked_now("www.hosts-zero.example"))
        check("hosts line, other types", lambda: ask(query("hosts-ip.example", TXT))["records"][0][:2] == ("ns", 6))

        # The served list changes; SIGHUP makes the server fetch it again.
        time.sleep(1.1)
        with open(served, "w") as f:
            f.write("||fetched2.example^\n")
        server.send_signal(signal.SIGHUP)
        check("changed list comes into force", lambda: wait_for(lambda: blocked_now("fetched2.example")))
        check("rules that left the list are gone", lambda: not blocked_now("fetched.example"))
        check("the other list still holds", lambda: blocked_now("blocked.example"))

        r = ask(query("a.home.example"))
        check("rewrite A", lambda: r["rcode"] == 0 and r["records"] == [("an", A, 1, 10, bytes([10, 1, 2, 3]))])
        check("rewrite AAAA is empty", lambda: ask(query("a.home.example", AAAA))["records"] == [])
        check("rewrite apex goes upstream", lambda: ask(query("home.example"))["records"][0][4] == bytes([192, 0, 2, 7]))
        check("rewrite v6", lambda: ask(query("six.example", AAAA))["records"][0][4][:2] == b"\xfd\x00")
        check("blocked A", lambda: ask(query("blocked.example"))["records"][0][4] == bytes(4))
        check("blocked subdomain", lambda: ask(query("w.Blocked.Example"))["records"][0][4] == bytes(4))
        check("blocked AAAA", lambda: ask(query("blocked.example", AAAA))["records"][0][4] == bytes(16))
        check("blocked TXT has SOA", lambda: ask(query("blocked.example", TXT))["records"][0][:2] == ("ns", 6))
        check("exception rule", lambda: ask(query("ok.blocked.example"))["records"][0][4] == bytes([192, 0, 2, 7]))
        check("regex rule", lambda: ask(query("regex42.example"))["records"][0][4] == bytes(4))
        check("ANY refused", lambda: ask(query("x.example", 255))["rcode"] == 4)
        check("private PTR", lambda: ask(query("1.1.168.192.in-addr.arpa", 12))["rcode"] == 3)
        check("canary", lambda: ask(query("use-application-dns.net"))["rcode"] == 3)
        pk_hi = "0123456789abcdef" * 2
        pk_lo = "fedcba9876543210" * 2
        check("join refused with bad pubkey",
              lambda: ask(query("join.peer1.5354.3200.http.nothex.bad.blockhead.internal", TXT))["rcode"] == 5)
        check("join refused on unknown internal name",
              lambda: ask(query("other.blockhead.internal", TXT))["rcode"] == 5)
        check("join advertisement recorded",
              lambda: ask(query(f"join.peer1.5354.3200.http.{pk_hi}.{pk_lo}.blockhead.internal", TXT))["rcode"] == 0
              and f"peer1\t127.0.0.1:5354\thttp://127.0.0.1:3200\t{pk_hi}{pk_lo}\t"
              in open(os.path.join(work, "data", "peers-discovered.tsv")).read())
        check("join TCP accepted",
              lambda: ask_tcp(query(f"join.peer2.5354.3201.http.{pk_lo}.{pk_hi}.blockhead.internal", TXT))["rcode"] == 0)
        mixed = query("MiXed.Example")
        check("question spelling kept", lambda: ask(mixed)["question"] == mixed[12:12 + len(wire_name("MiXed.Example")) + 4])

        first = ask(query("age.example"))
        time.sleep(2.2)
        second = ask(query("age.example"))
        check("answer came from cache", lambda: up.seen.get("age") == 1)
        check("ttl lowered in cache", lambda: first["records"][0][3] == 60 and 56 <= second["records"][0][3] <= 58)

        check("no EDNS record unless asked", lambda: all(x[1] != OPT for x in ask(query("plain.example"))["records"]))
        r = ask(query("plain.example", edns=1232, do=True))
        check("EDNS record when asked", lambda: [x for x in r["records"] if x[1] == OPT] == [("ar", OPT, 1232, 0x8000, b"")])
        r = ask(query("big.example"))
        check("large answer cut for a small client", lambda: r["tc"] and r["records"] == [])
        r = ask(query("big.example", edns=4096))
        check("large answer whole with EDNS", lambda: not r["tc"] and len([x for x in r["records"] if x[1] == A]) == 60)
        r = ask_tcp(query("big.example"))
        check("large answer whole over TCP", lambda: not r["tc"] and len(r["records"]) == 60)
        r = ask(query("tc.example", edns=1232))
        check("cut upstream answer fetched over TCP", lambda: not r["tc"] and len(r["records"]) == 2)
        check("TCP rewrite", lambda: ask_tcp(query("t.home.example"))["records"][0][4] == bytes([10, 1, 2, 3]))
        check("TCP upstream", lambda: ask_tcp(query("viatcp.example"))["records"][0][4] == bytes([192, 0, 2, 7]))
        r = ask(query("nx.example"))
        ask(query("nx.example"))
        check("negative answer cached", lambda: r["rcode"] == 3 and up.seen.get("nx") == 1)
        check("forged reply ignored", lambda: ask(query("forged.example"))["question"][:8] == wire_name("forged.example")[:8])
        started = time.time()
        r = ask(query("slow.example"))
        check("retry after a lost answer", lambda: r["rcode"] == 0 and len(r["records"]) == 1 and time.time() - started < 3.5)
        # Questions go upstream from many source ports, and the ports change.
        for i in range(60):
            ask(query(f"port{i}.example"))
        seen_ports = len(up.ports)
        check("every upstream question leaves from a new port", lambda: seen_ports >= 55)
        r = ask(query("wrongport.example"))
        check("answer sent to the wrong port ignored",
              lambda: up.wrong_sent and r["records"][0][4] == bytes([192, 0, 2, 7]))
        time.sleep(0.5)
        open_udp = subprocess.run(["lsof", "-a", "-p", str(server.pid), "-iUDP"], capture_output=True, text=True)
        check("used ports are closed", lambda: 3 <= open_udp.stdout.count("UDP") <= 70)

        # The same question asked by many at once goes upstream once.
        def burst(name, n, qtype=A):
            asked = []
            for i in range(n):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(7)
                spelled = name.upper() if i % 2 else name
                msg = query(spelled, qtype, edns=1232 if i % 3 == 0 else None, qid=1000 + i)
                s.sendto(msg, ("127.0.0.1", port))
                asked.append((s, msg, spelled))
            out = []
            for s, msg, spelled in asked:
                try:
                    r = parse(s.recv(65535))
                except OSError:
                    r = dict(nothing)
                r["own"] = (r["id"] == struct.unpack(">H", msg[:2])[0]
                            and r["question"][:len(wire_name(spelled))] == wire_name(spelled))
                r["opt"] = any(x[1] == OPT for x in r["records"])
                r["wanted_opt"] = len(msg) > 12 + len(wire_name(spelled)) + 4
                s.close()
                out.append(r)
            return out

        rs = burst("held.example", 20)
        check("same question at once: all answered",
              lambda: all(r["rcode"] == 0 and r["records"][0][4] == bytes([192, 0, 2, 7]) for r in rs))
        check("same question at once: each gets its own id, spelling and EDNS",
              lambda: all(r["own"] and r["opt"] == r["wanted_opt"] for r in rs))
        check("same question at once: asked upstream once", lambda: up.seen.get("held") == 1)
        rs2 = burst("heldtc.example", 6)
        check("same question at once, cut answer: all answered over TCP",
              lambda: all(r["rcode"] == 0 and not r["tc"] and r["own"] and r["records"][0][1] == A for r in rs2))
        check("same question at once, cut answer: asked once", lambda: up.seen.get("heldtc") == 2)
        rs3 = burst("never.example", 5)
        check("same question at once, no answer: all told it failed",
              lambda: all(r["rcode"] == 2 and r["own"] for r in rs3))
        check("same question at once, no answer: one try a round", lambda: up.seen.get("never") <= 2)
        rs4 = burst("held.example", 3, AAAA) + burst("held.example", 3, TXT)
        check("different types are not merged", lambda: up.seen.get("held") == 3 and all(r["own"] for r in rs4))

        two = struct.pack(">HHHHHH", 9, 0x0100, 2, 0, 0, 0) + wire_name("a.b") + struct.pack(">HH", 1, 1)
        check("two questions is a format error", lambda: ask(two)["rcode"] == 1)
        sock.sendto(struct.pack(">HHHHHH", 77, 0x2800, 1, 0, 0, 0) + wire_name("a.b") + struct.pack(">HH", 1, 1),
                    ("127.0.0.1", port))
        check("other opcodes not implemented", lambda: sock.recv(512)[3] & 15 == 4)

        # One name asked 6,000 times: more records than fit beside their one
        # stored name in a log block. (A block once overflowed into its names
        # here and the reader threw the whole block away.)
        same = query("same.home.example", qid=5)
        sock.settimeout(0.5)
        for i in range(6000):
            sock.sendto(same, ("127.0.0.1", port))
            if i % 8 == 7:
                for _ in range(8):
                    try:
                        sock.recv(512)
                    except OSError:
                        break
        sock.settimeout(4)

        # Garbage from clients, and garbage answers from upstream.
        up.garbage = True
        sock.settimeout(0.002)
        good = query("seed.example", edns=1232)
        for i in range(30000):
            kind = i % 5
            if kind == 0:
                msg = bytes(random.randrange(256) for _ in range(random.randrange(0, 80)))
            elif kind == 1:
                msg = bytearray(good)
                for _ in range(random.randrange(1, 5)):
                    msg[random.randrange(len(msg))] = random.randrange(256)
                msg = bytes(msg)
            elif kind == 2:
                msg = good[:random.randrange(len(good))]
            else:
                msg = query(f"g{random.randrange(3000)}.example", random.choice([A, AAAA, TXT, 65]),
                            edns=random.choice([None, 512, 1232]), do=random.random() < 0.5)
            sock.sendto(msg, ("127.0.0.1", port))
            if i % 3000 == 2999:
                server.send_signal(signal.SIGHUP)  # reload under fire
            if i % 16 == 0:
                try:
                    sock.recv(65535)
                except Exception:
                    pass
        up.garbage = False
        sock.settimeout(4)
        time.sleep(0.3)
        try:
            while True:
                sock.settimeout(0.05)
                sock.recv(65535)
        except Exception:
            pass
        sock.settimeout(4)
        check("alive after garbage", lambda: ask(query("z.home.example"))["records"][0][4] == bytes([10, 1, 2, 3]))

        server.send_signal(signal.SIGTERM)
        try:
            code = server.wait(10)
        except subprocess.TimeoutExpired:
            server.kill()
            code = -1
        log.seek(0)
        text = log.read()
        check("clean exit", lambda: code == 0)

        def tool(*args):
            return subprocess.run([binary, *args], capture_output=True, text=True, timeout=30).stdout

        log_path = os.path.join(work, "queries.log")
        lines = tool("log", log_path, "-n", "1000000").splitlines()
        report = tool("report", log_path, "1")
        counted = int(report.split()[3]) if report.startswith("last 1 h:") else -1
        check("log file is exactly its fixed size", lambda: os.path.getsize(log_path) == 1024 * 1024)
        if counted != len(lines):
            print("report counts", counted, "log lines", len(lines))
            import collections
            print(report.split("top names")[0])
            print(collections.Counter(x.split("  ")[-1].split(" ")[0] for x in lines).most_common())
        check("every logged query can be read back", lambda: counted == len(lines) and counted > 6000)
        check("log has the repeated name", lambda: sum(" same.home.example  rewritten" in x for x in lines) == 6000)
        check("log names the list rule", lambda: any("w.blocked.example  BLOCKED list 1 ||blocked.example^" in x for x in lines))
        check("rules were reloaded while serving", lambda: text.count(" rules from ") >= 5)
        check("log names the regex rule", lambda: any("regex42.example  BLOCKED list 1 /^regex[0-9]+" in x for x in lines))
        check("log has upstream times", lambda: any(" age.example  upstream " in x and " ms" in x for x in lines))
        check("log has cache hits", lambda: any(" age.example  cached" in x for x in lines))
        check("log has negative answers", lambda: any("nx.example  upstream" in x and "no such name" in x for x in lines))
        check("log has failures", lambda: any("FAILED after" in x for x in lines))
        check("report has top names", lambda: "top names" in report and "same.home.example" in report)
        check("log is private to its owner", lambda: os.stat(log_path).st_mode & 0o077 == 0)
        check("no sanitizer report", lambda: "Sanitizer" not in text and "runtime error" not in text)
        if failures:
            print(text[-3000:])
            print(f"{len(failures)} failed")
            return 1
        print("server test ok:", text.strip().splitlines()[-1])
        return 0


if __name__ == "__main__":
    sys.exit(main())
