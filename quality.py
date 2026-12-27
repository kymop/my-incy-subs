"""Small end-to-end checks for the existing INCY pool on GitHub Actions."""
import concurrent.futures
import json
import os
from collections import Counter
from pathlib import Path
from threading import Lock
import subprocess
import tempfile
import time

errors = Counter()
lock = Lock()


def record(key):
    with lock:
        errors[key] += 1


SIZE = 131072
SPEED = f"https://speed.cloudflare.com/__down?bytes={SIZE}"
SECONDARY = "https://proof.ovh.net/files/1Mb.dat"
TIKTOK = "https://www.tiktok.com/robots.txt"


def fetch(port, url):
    args = ["curl", "-q", "--proxy", f"socks5h://127.0.0.1:{port}", "--noproxy", "",
            "--silent", "--fail", "--max-time", "7", "--max-filesize", str(SIZE),
            "--user-agent", "Mozilla/5.0", "--output", os.devnull, "--write-out",
            "%{http_code} %{size_download} %{time_total} %{content_type}", url]
    if not port:
        args[2:6] = []
    if url == SECONDARY:
        args[2:2] = ["--range", f"0-{SIZE-1}"]
    res = subprocess.run(args, capture_output=True, timeout=9, text=True)
    if res.returncode:
        if url == SPEED and res.stdout[:3] in ("403", "429"):
            record("alternate download")
            return fetch(port, SECONDARY)
        record(f"curl {res.returncode} " + res.stdout[:3])
        return None
    code, length, duration, mime = res.stdout.split(maxsplit=3)
    if code != ("206" if url == SECONDARY else "200"):
        record("http " + code)
        return None
    if url in (SPEED, SECONDARY) and int(length) == SIZE and mime.startswith("application/octet-stream"):
        return float(duration)
    if url == TIKTOK and int(length) > 0 and mime.startswith("text/plain"):
        return float(duration)
    record("unexpected content " + length[:8])
    return None


def probe_node(node):
    # Xray 26.12 uses flat VLESS settings. INCY still accepts the nested form.
    server = node["settings"]["vnext"][0]
    return {**node, "settings": {"address": server["address"], "port": server["port"],
                                **server["users"][0]}}


def measure(pair):
    i, node = pair
    port = 23000 + i
    config = {"log": {"loglevel": "none"},
              "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}],
              "outbounds": [probe_node(node)]}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "probe.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        proc = subprocess.Popen([os.environ["XRAY_BIN"], "run", "-c", str(path)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH": os.environ["PATH"]})
        try:
            time.sleep(.45)
            if proc.poll() is not None:
                record("xray exit " + str(proc.returncode))
                return None
            first = fetch(port, SPEED)
            if first is None:
                web = fetch(port, TIKTOK)
                if web is not None:
                    return (None, web)
                return None
            web = fetch(port, TIKTOK)
            second = fetch(port, SPEED)
            if second is not None:
                return (max(first, second), web)
            if web is not None:
                return (None, web)
        except (ValueError, subprocess.TimeoutExpired):
            return None
        finally:
            proc.terminate()
            proc.wait(timeout=4)


def prioritize(group, results, mobile=False):
    nodes = group["outbounds"]
    if len(nodes) != len(results):
        raise ValueError("Incomplete results")
    ranked = sorted([(v[0], n["tag"], v[1]) for n, v in zip(nodes, results) if v and v[0] is not None],
                    key=lambda item: item[0])
    tags = [r[1] for r in ranked]
    video = [r[1] for r in ranked if r[2] is not None]
    backups = sorted((v[1], n["tag"]) for n, v in zip(nodes, results)
                     if v and v[0] is None and v[1] is not None)
    if len(video) < 3:
        video.extend(tag for _, tag in backups[:3-len(video)])
    route = group["routing"]
    default = route["balancers"][0]
    # Keep phone-side discovery when the runner cannot see enough mobile endpoints.
    if len(tags) >= 3 and not mobile:
        pool = tags[:8]
        default["selector"] = pool
        group["observatory"]["subjectSelector"] = pool.copy()
    if len(video) >= 2:
        selected = video[:8 if mobile else 5]
        if len(tags) >= 3 and not mobile:
            group["observatory"]["subjectSelector"] = list(dict.fromkeys(pool + selected))
        route["balancers"].append({"tag": "video", "selector": selected,
                                    "fallbackTag": tags[0] if tags else selected[0],
                                    "strategy": {"type": "leastPing"}})
        route["rules"].insert(0, {"type": "field", "domain": [
            "domain:tiktok.com", "domain:tiktokv.com", "domain:tiktokcdn.com",
            "domain:tiktokcdn-us.com", "domain:tiktokcdn-eu.com", "domain:tiktokv.us"],
            "balancerTag": "video"})
    if tags:
        default["fallbackTag"] = tags[0]
    if len(tags) >= 3 and not mobile:
        group["observatory"]["probeInterval"] = "40s"
    web_count = sum(1 for v in results if v and v[1] is not None)
    return f"{len(tags)}/{len(nodes)} downloads, {web_count} TikTok web"


def address(node):
    return node["settings"]["vnext"][0]["address"]


def expand_white(pool, profiles, extra):
    nodes = profiles[0]["outbounds"]
    taken = {address(n) for p in profiles for n in p["outbounds"]}
    unique = {}
    for node in extra:
        if address(node) not in taken:
            unique.setdefault(address(node), node)
    trial = list(unique.values())[:24]
    for i, node in enumerate(trial):
        node["tag"] = f"trial-{i:02}"
    tests = list(pool.map(measure, enumerate(trial)))
    passed = [(score[0], i) for i, score in enumerate(tests)
              if score and score[0] is not None and score[0] <= 3 and score[1] is not None]
    additions = []
    for _, i in sorted(passed)[:max(0, 20-len(nodes))]:
        node = trial[i]
        node["tag"] = f"node-{len(nodes)+1:02}"
        nodes.append(node)
        additions.append(tests[i])
    return additions, len(trial)


def optimize(profiles, extra):
    reports = ["baseline " + str(bool(fetch(0, SPEED)))]
    print("Direct:", reports, errors)
    errors.clear()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for index, group in enumerate(profiles):
            results = list(pool.map(measure, enumerate(group["outbounds"])))
            if sum(v for k, v in errors.items() if k.startswith("xray exit")) == len(results):
                raise RuntimeError("Probe configuration rejected by Xray")
            info = str(dict(errors))
            if index == 0:
                errors.clear()
                additions, count = expand_white(pool, profiles, extra)
                results.extend(additions)
                info += f" added {len(additions)}/{count} " + str(dict(errors))
            reports.append(prioritize(group, results, mobile=index == 0) + " " + info)
            errors.clear()
    summary = reports[0] + " | WHITE " + reports[1] + " | BLACK " + reports[2]
    print(summary)
    Path("checks.txt").write_text(summary + "\n")
    if os.getenv("GITHUB_ENV"):
        with open(os.environ["GITHUB_ENV"], "a") as out:
            print("CHECK_RESULTS=" + " | ".join(x.split(" {")[0] for x in reports[1:]), file=out)
