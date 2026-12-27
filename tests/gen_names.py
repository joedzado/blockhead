#!/usr/bin/env python3
"""Write the name corpus for the parity test: names built from every rule in
the lists (the name itself, sub-names, parents, near misses), the live top
names, odd names, and random ones."""
import random
import re
import sys

lists, workload, out = sys.argv[1:-2], sys.argv[-2], sys.argv[-1]
rnd = random.Random(7)
names = set()
OK = re.compile(r"^[a-z0-9._-]+$")


def variants(d):
    yield d
    yield "www." + d
    yield "a.b." + d
    yield "x" + d
    yield d + "x"
    yield d + ".com"
    if "." in d:
        yield d.split(".", 1)[1]
        yield d.rsplit(".", 1)[0] + ".zz"


plain_seen = 0
for path in lists:
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line[0] in "!#":
            continue
        m = re.fullmatch(r"\|\|([a-z0-9._-]+)\^", line)
        if m:
            plain_seen += 1
            d = m.group(1)
            names.add(d)
            if plain_seen % 4 == 0:
                names.update(variants(d))
            continue
        body = line[2:] if line.startswith("@@") else line
        if body.startswith("/"):
            continue
        body = body.rsplit("$", 1)[0] if "$" in body else body
        core = body.replace("||", "").replace("://", "").strip("|^")
        for fill in ("", "zz", "a.b", "-"):
            c = core.replace("*", fill).replace("^", "")
            if c:
                for v in variants(c.strip(".")):
                    names.add(v)
                names.add(c)
                names.add(c + "example.com")
                names.add("pre." + c + "example.com")

for line in open(workload):
    p = line.rstrip("\n").split("\t")
    if len(p) == 3:
        names.update(variants(p[1]))

hexs = "0123456789abcdef"
h56 = "".join(rnd.choice(hexs) for _ in range(56))
names.update([
    "139.45.197.245", "139.45.197.239", "x139.45.197.245", "88.208.22.1", "88.208.22.12", "88.208.22.5",
    "94.242.247.25", "94.242.247.33", "23.109.170.188", "23.109.170.193", "23.109.73.123", "23.109.73.12",
    "188.42.84.1", "139.45.196.7", "139.45.194.7", "142.91.159.250", "mon12.ab1234abcd.com",
    "sun1.zz1abcd.com", "xmon12.ab1234abcd.com", "mon12.ab1234abcd.com.net", "mon123.ab1234abcd.com",
    "62.76.25.27", "62x76y25z28", "a62.76.25.279", "62.76.25.26", "193.200.64.24", "a." + h56 + ".com",
    "c." + h56 + ".com", "b." + h56 + ".com", "a." + h56[:-1] + ".com", "anon1.gt123456.com",
    "anon1xgt123456ycom", "anon1.gt12345.com", "xanon1.gt123456.com", "213.32.115." + "a" * 120,
    "http.com", "https.net", "x.http", "ttp.org", "a.png", "gif.jpg",
])
for base in ("doubleclick.net", "bbelements.com", "taboola.com", "example.org"):
    names.update([
        "." + base, "a.." + base, "x_y." + base, "a%b." + base, "a*b." + base, base + ":80", base + "/x",
        "a." + base + ":80", "a b." + base, base + ".", "-." + base, "a:b." + base, base + "%", base + "#",
    ])

alpha = "abcdefghijklmnopqrstuvwxyz0123456789-"
tlds = ["com", "net", "org", "io", "co.uk", "de", "ru", "cn", "info", "xyz", "top", "me"]
for _ in range(150000):
    labels = ["".join(rnd.choice(alpha) for _ in range(rnd.randint(1, 12))) for _ in range(rnd.randint(1, 3))]
    names.add(".".join(labels + [rnd.choice(tlds)]))

clean = sorted(n for n in names if n and len(n) <= 253 and "\t" not in n and "\n" not in n and n == n.lower())
with open(out, "w") as f:
    f.write("\n".join(clean) + "\n")
print(len(clean), "names", file=sys.stderr)
