"""Build two full INCY profiles. Selection takes place on the device."""
import base64
import ipaddress
import json
import re
import uuid
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl

from update import fetch_lines, BLACK_SOURCES, WHITE_SOURCES

WHITE = WHITE_SOURCES + [
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
]


def outbound(link):
    uri = urlsplit(link)
    if uri.scheme != "vless" or not uri.port or not ipaddress.ip_address(uri.hostname).is_global:
        raise ValueError()
    q = dict(parse_qsl(uri.query))
    net = q.get("type", "tcp")
    if net == "raw":
        net = "tcp"
    sec = q["security"]
    if sec not in ("tls", "reality") or q.get("encryption", "none") != "none":
        raise ValueError()
    if any(q.get(k, "0").lower() not in ("0", "false") for k in ("allowInsecure", "insecure")):
        raise ValueError()
    for k in ("sni", "host"):
        if k in q and not re.fullmatch(r"[a-zA-Z0-9._-]{1,253}", q[k]):
            raise ValueError()
    tls = {"serverName": q["sni"], "fingerprint": "chrome"}
    if sec == "reality":
        sid = q.get("sid", "")
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}", sid) or not re.fullmatch(r"[\w-]{43}", q["pbk"], re.ASCII):
            raise ValueError()
        tls.update(publicKey=q["pbk"], shortId=sid, spiderX=q.get("spx", "/"))
    elif q.get("alpn"):
        tls["alpn"] = q["alpn"].split(",")
    stream = {"network": net, "security": sec, sec+"Settings": tls}
    path = q.get("path", "/")
    host = q.get("host", q["sni"])
    if net == "ws":
        stream["wsSettings"] = {"path": path, "host": host, "headers": {"Host": host}}
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": q.get("serviceName", ""), "multiMode": q.get("mode") == "multi"}
    elif net == "xhttp":
        extra = json.loads(q.get("extra", "{}"))
        allowed = {"xmux", "noSSEHeader", "uplinkHTTPMethod", "uplinkDataPlacement", "scStreamUpServerSecs"}
        if not isinstance(extra, dict) or set(extra) - allowed:
            raise ValueError()
        stream["xhttpSettings"] = {"host": host, "path": path, "mode": q.get("mode", "auto"), **extra}
    elif net != "tcp" or q.get("headerType", "none") != "none":
        raise ValueError()
    user = {"id": str(uuid.UUID(uri.username)), "encryption": "none"}
    if q.get("flow"):
        if net != "tcp" or q["flow"] != "xtls-rprx-vision":
            raise ValueError()
        user["flow"] = q["flow"]
    server = {"address": uri.hostname, "port": uri.port, "users": [user]}
    return {"protocol": "vless", "settings": {"vnext": [server]}, "streamSettings": stream}


def profile(title, sources):
    groups = {}
    for link in sorted(fetch_lines(sources)):
        try:
            out = outbound(link)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        st = out["streamSettings"]
        groups.setdefault((st["security"], st["network"]), []).append(out)
    nodes, seen = [], set()
    while any(groups.values()) and len(nodes) < 20:
        for key in sorted(groups):
            if not groups[key] or len(nodes) == 20:
                continue
            out = groups[key].pop()
            addr = out["settings"]["vnext"][0]["address"]
            if addr not in seen:
                seen.add(addr)
                out["tag"] = f"node-{len(nodes)+1:02}"
                nodes.append(out)
    print(title, len(nodes), "distinct addresses")
    if len(nodes) < 2:
        raise RuntimeError("Too few addresses, retaining previous subscription")
    return {
        "remarks": title, "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808,
                      "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": nodes,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "auto"}],
            "balancers": [{"tag": "auto", "selector": ["node-"], "fallbackTag": "node-01",
                           "strategy": {"type": "leastPing"}}]
        },
        "observatory": {"subjectSelector": ["node-"],
                        "probeURL": "https://www.gstatic.com/generate_204",
                        "probeInterval": "60s", "enableConcurrency": True},
        "stats": {}
    }


if __name__ == "__main__":
    profiles = [profile("🔓 АВТО | Белые списки", WHITE),
                profile("⚡ АВТО | Чёрные списки", BLACK_SOURCES)]
    note = "💬 Нужна помощь с подключением?\nНапиши в Telegram @kymop1"
    meta = ["#profile-title: KymopServers", "#profile-update-interval: 1",
            "#support-url: https://t.me/kymop1",
            "#announce: base64:" + base64.b64encode(note.encode()).decode()]
    data = json.dumps(profiles, ensure_ascii=False, separators=(",", ":"))
    Path("KymopServers.json").write_text(data + "\n", encoding="utf-8")
    Path("KymopServers.txt").write_text("\n".join(meta + [data, ""]), encoding="utf-8")
