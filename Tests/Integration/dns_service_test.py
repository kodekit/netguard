#!/usr/bin/env python3
"""Runs the real netguardd binary against a fake upstream resolver on 127.0.0.1.

usage: dns_service_test.py PATH_TO_NETGUARDD
Needs no root, no network and no packages.
"""
import json, os, random, socket, statistics, struct, subprocess, sys, tempfile, threading, time

binary = os.path.abspath(sys.argv[1])
folder = tempfile.mkdtemp(prefix="ng")
failures = []


def check(name, condition, detail=""):
    print(("ok    " if condition else "FAIL  ") + name + (f"  ({detail})" if detail else ""))
    if not condition:
        failures.append(name)


def encode(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def query(name, qtype=1, qid=None):
    return struct.pack(">HHHHHH", random.randrange(65536) if qid is None else qid, 0x0100, 1, 0, 0, 0) + encode(name) + struct.pack(">HH", qtype, 1)


def name_of(message):
    labels, i = [], 12
    while message[i]:
        labels.append(message[i + 1:i + 1 + message[i]].decode())
        i += message[i] + 1
    return ".".join(labels)


def answer(message):
    """Answers 192.0.2.1, except for names that ask for special behaviour."""
    name = name_of(message)
    if name.startswith("silent"):
        return None
    records = 1
    if name.startswith("cloaked"):
        target = encode("t.ads.example")
        body = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(target)) + target
    elif name.startswith("big") and len(message) < 600:
        body = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, i]) for i in range(200))
        records = 200
    else:
        body = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
    question_end = message.index(b"\0", 12) + 5
    return message[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, records, 0, 0) + message[12:question_end] + body


upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
upstream.bind(("127.0.0.1", 0))
upstream_port = upstream.getsockname()[1]
upstream_tcp = socket.create_server(("127.0.0.1", upstream_port))
seen_ports = set()


def serve_udp():
    while True:
        message, client = upstream.recvfrom(4096)
        seen_ports.add(client[1])
        reply = answer(message)
        if name_of(message).startswith("forged"):
            # A wrong ID and a wrong question must both be ignored.
            upstream.sendto(bytes([message[0] ^ 1]) + reply[1:], client)
            upstream.sendto(answer(message[:2] + query("other.example")[2:]), client)
        if reply:
            upstream.sendto(reply, client)


def serve_tcp():
    while True:
        connection, _ = upstream_tcp.accept()
        with connection:
            size = connection.recv(2)
            if len(size) == 2:
                reply = answer(connection.recv(struct.unpack(">H", size)[0]))
                connection.sendall(struct.pack(">H", len(reply)) + reply)


for target in (serve_udp, serve_tcp):
    threading.Thread(target=target, daemon=True).start()

with socket.socket() as probe:
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]

list_path = os.path.join(folder, "source.txt")
with open(list_path, "w") as f:
    f.write("||ads.example^\n||threat.example^\n@@||fine.ads.example^\n")
settings = {
    "lists": [{"id": "test", "name": "Test list", "url": "file://" + list_path, "category": "ads", "layers": 3, "enabled": True}],
    # The first resolver refuses connections, so every query also proves that failover works.
    "upstreamServers": ["127.0.0.1:1", f"127.0.0.1:{upstream_port}"],
}


def save_settings():
    # The built-in lists are switched off to keep the test offline.
    catalogue = ["adguard-dns", "easylist", "easyprivacy", "urlhaus", "apple-telemetry", "easylist-cookies"]
    extra = [{"id": i, "name": i, "url": "https://invalid.example/", "category": "ads", "layers": 1, "enabled": False} for i in catalogue]
    with open(os.path.join(folder, "settings.json"), "w") as f:
        json.dump({**settings, "lists": settings["lists"] + extra}, f)


def control(command, **fields):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(3)
        s.connect(os.path.join(folder, "control.sock"))
        s.sendall(json.dumps({"command": command, **fields}).encode() + b"\n")
        return json.loads(s.makefile().readline())


def ask(name, qtype=1, timeout=8):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        message = query(name, qtype)
        s.sendto(message, ("127.0.0.1", port))
        reply = s.recv(65535)
        assert reply[:2] == message[:2], "reply ID differs"
        return reply[3] & 15, struct.unpack(">H", reply[6:8])[0], reply


refusing = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
refusing.bind(("127.0.0.1", 0))


def serve_refusals():
    while True:
        message, client = refusing.recvfrom(4096)
        refusing.sendto(message[:2] + b"\x81\x85" + message[4:], client)


threading.Thread(target=serve_refusals, daemon=True).start()

save_settings()
subprocess.run([binary, "update", "--data", folder], check=True)
service = subprocess.Popen([binary, "serve", "--port", str(port), "--data", folder])
try:
    for _ in range(50):
        time.sleep(0.1)
        try:
            control("status")
            break
        except OSError:
            pass

    check("blocked name gets NXDOMAIN", ask("x.ads.example")[0] == 3)
    check("blocked AAAA and HTTPS too", ask("ads.example", 28)[0] == 3 and ask("ads.example", 65)[0] == 3)
    check("exception resolves", ask("fine.ads.example")[:2] == (0, 1))
    check("other names resolve through failover", ask("www.example.org")[:2] == (0, 1))
    check("letter case is ignored", ask("X.ADS.Example")[0] == 3)
    check("alias of a tracker is blocked", ask("cloaked.shop.example")[0] == 3)
    check("forged answers are ignored", ask("forged.example.org")[2][-4:] == bytes([192, 0, 2, 1]))
    check("probe name is answered locally", ask("check.netguard.internal")[2][-4:] == bytes([127, 0, 0, 2]))
    check("large answers pass", ask("big.example.org")[1] == 200)

    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        for name, code in (("www.example.org", 0), ("ads.example", 3)):
            message = query(name)
            s.sendall(struct.pack(">H", len(message)) + message)
            size = struct.unpack(">H", s.recv(2))[0]
            check(f"TCP {name}", s.recv(size)[3] & 15 == code)

    started = time.time()
    code = ask("silent.example.org", timeout=12)[0]
    check("dead resolver gives SERVFAIL", code == 2, f"{time.time() - started:.1f} s")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(3000):
            s.sendto(os.urandom(random.randrange(0, 100)), ("127.0.0.1", port))
    check("random packets do no harm", ask("x.ads.example")[0] == 3)

    log = control("log")["log"]
    entry = next(e for e in log if e["domain"] == "x.ads.example")
    check("log explains the decision", entry["decision"]["rule"] == "||ads.example^" and entry["decision"]["source"] == "Test list")
    check("log names the alias", any(e.get("alias") == "t.ads.example" for e in log))

    control("pause", seconds=1)
    check("pause lets queries through", ask("x.ads.example")[0] == 0)
    time.sleep(1.2)
    check("pause ends by itself", ask("x.ads.example")[0] == 3)

    settings["allowlist"] = [{"id": "00000000-0000-0000-0000-000000000001", "domain": "x.ads.example", "includeSubdomains": False, "scope": "both"}]
    save_settings()
    control("reload")
    check("allowlist applies after reload", ask("x.ads.example")[0] == 0 and ask("y.ads.example")[0] == 3)

    settings["userRules"] = [{"id": f"00000000-0000-0000-0000-00000000001{i}", "text": text, "enabled": True, "modified": 0}
                             for i, text in enumerate(["|www.exact.example^", "@@|y.ads.example^"])]
    save_settings()
    control("reload")
    check("block applies to the exact host", ask("www.exact.example")[0] == 3 and ask("a.www.exact.example")[0] == 0 and ask("exact.example")[0] == 0)
    check("allow applies to the exact host", ask("y.ads.example")[0] == 0 and ask("a.y.ads.example")[0] == 3 and ask("ads.example")[0] == 3)
    settings["userRules"] = []

    good = settings["upstreamServers"]
    refuser = f"127.0.0.1:{refusing.getsockname()[1]}"
    settings["upstreamServers"] = [refuser, good[1]]
    save_settings()
    control("reload")
    check("a resolver that refuses is skipped", ask("www.example.org")[:2] == (0, 1))
    settings["upstreamServers"] = [refuser]
    save_settings()
    control("reload")
    check("a refusal reaches the client when nobody else answers", ask("www.example.org")[0] == 5)
    # Linux does not report a refused UDP packet in time.
    problems = ["127.0.0.1:1: Connection refused", "127.0.0.1:1: no answer"]
    settings["upstreamServers"] = ["127.0.0.1:1"]
    save_settings()
    control("reload")
    ask("www.example.org")
    check("the status names the resolver and its problem", control("status")["status"]["upstreamError"] in problems)
    probe = subprocess.run([binary, "probe", "--port", str(port), "--resolve", "www.example.org", "--data", folder], capture_output=True, text=True)
    check("the setup check reports the problem", probe.returncode == 1 and probe.stdout.strip() in problems, probe.stdout)
    settings["upstreamServers"] = good
    save_settings()
    control("reload")

    with open(os.path.join(folder, "dns.rules"), "wb") as f:
        f.write(b"broken")
    control("reload")
    check("damaged rules never stop DNS", ask("www.example.org")[0] == 0 and control("status")["status"]["rules"] == 0)
    subprocess.run([binary, "update", "--compile-only", "--data", folder], check=True)
    check("compiling reloads the service", ask("y.ads.example")[0] == 3)

    check("source ports are random", len(seen_ports) > 5, f"{len(seen_ports)} ports")

    def latency(name):
        times = []
        for _ in range(400):
            start = time.perf_counter()
            ask(name)
            times.append((time.perf_counter() - start) * 1000)
        return statistics.median(times)

    print(f"median round trip: blocked {latency('y.ads.example'):.3f} ms, forwarded {latency('www.example.org'):.3f} ms")

    def burst():
        for _ in range(200):
            ask("www.example.org")
    workers = [threading.Thread(target=burst) for _ in range(20)]
    start = time.time()
    [w.start() for w in workers]; [w.join() for w in workers]
    print(f"burst: {4000 / (time.time() - start):.0f} queries per second")
    usage = subprocess.run(["ps", "-o", "rss=,time=", "-p", str(service.pid)], capture_output=True, text=True).stdout.split()
    print(f"memory: {int(usage[0]) / 1024:.1f} MB resident, CPU time {usage[1]}")
    time.sleep(3)
    after = subprocess.run(["ps", "-o", "time=", "-p", str(service.pid)], capture_output=True, text=True).stdout.strip()
    check("idle service uses no CPU", after == usage[1], after)
    check("service survived", service.poll() is None)
    if os.path.isdir(f"/proc/{service.pid}/fd"):
        time.sleep(0.5)
        check("no leaked descriptors", len(os.listdir(f"/proc/{service.pid}/fd")) < 40)
finally:
    service.terminate()
    check("stops cleanly", service.wait(5) == 0)
check("counters are saved", os.path.exists(os.path.join(folder, "statistics.json")))

print(f"\n{len(failures)} failed")
sys.exit(1 if failures else 0)
