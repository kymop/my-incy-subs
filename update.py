import urllib.request
import base64
import socket
import time
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor

BLACK_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt"
]

WHITE_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt"
]

MAX_SERVERS = 40
TIMEOUT = 2.0

def fetch_lines(urls):
    raw_configs = set()
    headers = {'User-Agent': 'Mozilla/5.0'}
    for url in urls:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                content = resp.read().decode('utf-8', errors='ignore').strip()
                if not any(content.startswith(p) for p in ('vless://', 'vmess://', 'trojan://', 'ss://', 'hy2://', '#')):
                    try:
                        content = base64.b64decode(content + '==').decode('utf-8', errors='ignore')
                    except Exception:
                        pass
                for line in content.splitlines():
                    line = line.strip()
                    if line.startswith(('vless://', 'hy2://', 'trojan://', 'ss://')):
                        raw_configs.add(line)
        except Exception as e:
            print(f"Error fetching {url}: {e}")
    return list(raw_configs)

def check_ping(uri):
    try:
        parsed = urlparse(uri)
        host = parsed.hostname
        port = parsed.port or 443
        if not host:
            return None
        start = time.time()
        with socket.create_connection((host, port), timeout=TIMEOUT):
            latency = int((time.time() - start) * 1000)
            return (latency, uri)
    except Exception:
        return None

def build_list(sources, output_file, profile_name):
    configs = fetch_lines(sources)
    print(f"[{profile_name}] Fetched {len(configs)} raw configs")
    working = []
    with ThreadPoolExecutor(max_workers=50) as executor:
        for res in executor.map(check_ping, configs):
            if res:
                working.append(res)
    working.sort(key=lambda x: x[0])
    top_configs = [uri for _, uri in working[:MAX_SERVERS]]
    header = [
        f"#profile-title: {profile_name}",
        "#profile-update-interval: 1",
        "#subscription-userinfo: upload=0; download=0; total=107374182400000; expire=253370764800",
        ""
    ]
    with open(output_file, "w", encoding="utf-8") as f:
        f.write("\n".join(header + top_configs))
    print(f"[{profile_name}] Saved {len(top_configs)} working servers to {output_file}")

if __name__ == "__main__":
    build_list(BLACK_SOURCES, "black_top40.txt", "BLACK TOP-40 (Fast)")
    build_list(WHITE_SOURCES, "white_top40.txt", "WHITE TOP-40 (Bypass)")
