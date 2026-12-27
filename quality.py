"""Small end-to-end checks for the existing INCY pool on GitHub Actions."""
import concurrent.futures
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

SIZE = 131072
SPEED = f"https://speed.cloudflare.com/__down?bytes={SIZE}"
TIKTOK = "https://www.tiktok.com/robots.txt"


def fetch(port, url):
    args = ["curl", "-q", "--proxy", f"socks5h://127.0.0.1:{port}", "--noproxy", "",
            "--silent", "--fail", "--max-time", "7", "--max-filesize", str(SIZE),
            "--user-agent", "Mozilla/5.0", "--output", os.devnull, "--write-out",
            "%{http_code} %{size_download} %{time_total} %{content_type}", url]
    res = subprocess.run(args, capture_output=True, timeout=9, text=True)
    if res.returncode:
        return None
    code, length, duration, mime = res.stdout.split(maxsplit=3)
    if code != "200":
        return None
    if url == SPEED and int(length) == SIZE and mime.startswith("application/octet-stream"):
        return float(duration)
    if url == TIKTOK and int(length) > 0 and mime.startswith("text/plain"):
        return float(duration)
    return None


def measure(pair):
    i, node = pair
    port = 23000 + i
    config = {"log": {"loglevel": "none"},
              "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}],
              "outbounds": [node]}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "probe.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        proc = subprocess.Popen([os.environ["XRAY_BIN"], "run", "-c", str(path)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH": os.environ["PATH"]})
        try:
            time.sleep(.45)
            if proc.poll() is not None:
                return None
            first = fetch(port, SPEED)
            if first is None:
                return None
            web = fetch(port, TIKTOK)
            second = fetch(port, SPEED)
            if second is not None:
                return (max(first, second), web)
        except (ValueError, subprocess.TimeoutExpired):
            return None
        finally:
            proc.terminate()
            proc.wait(timeout=4)


def prioritize(group, results):
    nodes = group["outbounds"]
    if len(nodes) != len(results):
        raise ValueError("Incomplete results")
    ranked = sorted([(v[0], n["tag"], v[1]) for n, v in zip(nodes, results) if v],
                    key=lambda item: item[0])
    tags = [r[1] for r in ranked]
    video = [r[1] for r in ranked if r[2] is not None]
    route = group["routing"]
    default = route["balancers"][0]
    # Keep phone-side discovery when the runner cannot see enough mobile endpoints.
    if len(tags) >= 3:
        pool = tags[:8]
        default["selector"] = pool
        group["observatory"]["subjectSelector"] = pool.copy()
        if len(video) >= 2:
            selected = video[:5]
            group["observatory"]["subjectSelector"] = list(dict.fromkeys(pool + selected))
            route["balancers"].append({"tag": "video", "selector": selected,
                                        "fallbackTag": pool[0], "strategy": {"type": "leastPing"}})
            route["rules"].insert(0, {"type": "field", "domain": [
                "domain:tiktok.com", "domain:tiktokv.com", "domain:tiktokcdn.com",
                "domain:tiktokcdn-us.com", "domain:tiktokcdn-eu.com", "domain:tiktokv.us"],
                "balancerTag": "video"})
    if tags:
        default["fallbackTag"] = tags[0]
    if set(group["observatory"]["subjectSelector"]) - {"node-"}:
        group["observatory"]["probeInterval"] = "40s"
    return f"{len(tags)}/{len(nodes)} downloads, {len(video)} TikTok web"


def optimize(profiles):
    reports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for group in profiles:
            results = list(pool.map(measure, enumerate(group["outbounds"])))
            reports.append(prioritize(group, results))
    summary = "WHITE " + reports[0] + " | BLACK " + reports[1]
    print(summary)
    if os.getenv("GITHUB_ENV"):
        with open(os.environ["GITHUB_ENV"], "a") as out:
            print("CHECK_RESULTS=" + summary, file=out)
