"""Build automatic and individual INCY profiles."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import uuid
import socket
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl, unquote

from update import fetch_lines, BLACK_SOURCES, WHITE_SOURCES

WHITE = WHITE_SOURCES + [
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
]


def outbound(link):
    uri = urlsplit(link)
    if uri.scheme != "vless" or not uri.port or not ipaddress.ip_address(uri.hostname).is_global or ipaddress.ip_address(uri.hostname).is_multicast:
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


def resolved_extras(links):
    # Keep TLS/Reality SNI, pin only public IPv4 addresses for mobile networks.
    hosts = {}
    for link in sorted(links):
        if not link.startswith("vless://"):
            continue
        try:
            uri = urlsplit(link)
            host = uri.hostname
            if not host or not uri.port or not uri.username or not re.fullmatch(r"[a-zA-Z0-9.-]+", host):
                continue
            if host not in hosts:
                if len(hosts) >= 48:
                    continue
                hosts[host] = []
                hosts[host] = sorted(set(socket.gethostbyname_ex(host)[2]))[:3]
            for ip in hosts[host]:
                addr = ipaddress.ip_address(ip)
                if addr.is_global and not addr.is_multicast:
                    netloc = f"{uri.username}@{addr}:{uri.port}"
                    yield uri._replace(netloc=netloc).geturl().replace("extra=null&", "extra=%7B%7D&")
        except (ValueError, OSError, UnicodeError):
            continue


def candidates(sources, labels, resolve=False):
    groups = {}
    links = fetch_lines(sources)
    for link in (resolved_extras(links) if resolve else sorted(links)):
        try:
            out = outbound(link)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        labels[identity(out)] = unquote(urlsplit(link).fragment)
        st = out["streamSettings"]
        groups.setdefault((st["security"], st["network"]), []).append(out)
    return groups


def profile(title, sources, labels):
    groups = candidates(sources, labels)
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


def identity(node):
    return json.dumps({k: v for k, v in node.items() if k != "tag"}, sort_keys=True)


COUNTRIES = {
    "🇬🇧": "Великобритания", "🇩🇪": "Германия", "🇫🇮": "Финляндия",
    "🇳🇱": "Нидерланды", "🇺🇸": "США", "🇫🇷": "Франция", "🇷🇺": "Россия",
    "🇸🇪": "Швеция", "🇵🇱": "Польша", "🇪🇪": "Эстония", "🇱🇻": "Латвия",
    "🇨🇭": "Швейцария", "🇯🇵": "Япония", "🇸🇬": "Сингапур", "🇮🇹": "Италия",
    "🇹🇷": "Турция", "🇦🇹": "Австрия", "🇨🇿": "Чехия", "🇪🇸": "Испания",
}


def location(label):
    if "anycast" in label.lower():
        return "🌐 Anycast"
    flag = label.strip()[:2]
    if flag in COUNTRIES:
        return flag + " " + COUNTRIES[flag]
    return "🌐 Сервер"


def individual(autos, labels):
    seen, names = set(), set()
    for group, icon, category in zip(autos, ("⚪", "⚫"), ("Белые списки", "Чёрные списки")):
        for node in group["outbounds"]:
            address = ipaddress.ip_address(node["settings"]["vnext"][0]["address"])
            if address in seen:
                continue
            seen.add(address)
            place = location(labels.get(identity(node), ""))
            code = hashlib.sha256(address.packed).hexdigest().upper()
            name = f"{place}  ·  {icon} {code[:4]}"
            if name in names:
                name += code[4:8]
            names.add(name)
            stream = node["streamSettings"]
            detail = " · ".join([category, stream["network"].upper(), stream["security"].upper()])
            yield {
                "remarks": name, "meta": {"serverDescription": detail},
                "log": group["log"], "inbounds": group["inbounds"],
                "outbounds": [node],
                "routing": {"rules": [{"type": "field", "network": "tcp,udp",
                                       "outboundTag": node["tag"]}]}
            }


def combine(autos, labels):
    singles = list(individual(autos, labels))
    expected = {ipaddress.ip_address(n["settings"]["vnext"][0]["address"])
                for group in autos for n in group["outbounds"]}
    if not (len(singles) == len(expected) == len({p["remarks"] for p in singles}) <= 40):
        raise RuntimeError("Invalid manual server list")
    return autos + singles


if __name__ == "__main__":
    labels = {}
    profiles = [profile("🔓 АВТО | Белые списки", WHITE, labels),
                profile("⚡ АВТО | Чёрные списки", BLACK_SOURCES, labels)]
    if os.getenv("XRAY_BIN"):
        from quality import optimize
        extra = candidates([
            "https://raw.githubusercontent.com/MrRabbitson/RabbitProxyZ-proxy-list/main/whitelists.txt",
            "https://raw.githubusercontent.com/RKPchannel/RKP_bypass_configs/main/whitelist.txt",
            WHITE_SOURCES[1], WHITE[4],
        ], labels, resolve=True)
        optimize(profiles, [node for group in extra.values() for node in group])
    profiles = combine(profiles, labels)
    note = "💬 Нужна помощь с подключением?\nНапиши в Telegram @kymop1"
    meta = ["#profile-title: KymopServers", "#profile-update-interval: 1",
            "#support-url: https://t.me/kymop1",
            "#announce: base64:" + base64.b64encode(note.encode()).decode()]
    data = json.dumps(profiles, ensure_ascii=False, separators=(",", ":"))
    Path("KymopServers.json").write_text(data + "\n", encoding="utf-8")
    Path("KymopServers.txt").write_text("\n".join(meta + [data, ""]), encoding="utf-8")
