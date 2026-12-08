import re
import urllib.request

import yaml

SOURCES = [
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",
    "https://raw.githubusercontent.com/Misaka-blog/chromego_merge/main/sub/merged_proxies_new.yaml",
]

JP = re.compile(
    r"(JP|日本|东京|東京|大阪|Japan|Tokyo|Osaka|名古屋|福冈|福岡|札幌|横滨|橫濱|🇯🇵)",
    re.I,
)
GOOD = {"vless", "trojan", "vmess", "ss"}


def main():
    seen = {}
    order = []
    for url in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            raw = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "ignore")
            data = yaml.safe_load(raw)
        except Exception as e:
            print("skip", url, e)
            continue
        for p in (data or {}).get("proxies") or []:
            if not isinstance(p, dict):
                continue
            name = str(p.get("name", ""))
            t = str(p.get("type", "")).lower()
            if t not in GOOD or not JP.search(name):
                continue
            key = (str(p.get("server", "")), str(p.get("port", "")), t)
            if key in seen:
                continue
            seen[key] = p
            order.append(p)

    order.sort(key=lambda p: 0 if str(p.get("type", "")).lower() in ("vless", "trojan") else 1)
    order = order[:99]

    names = []
    for i, p in enumerate(order, 1):
        p["name"] = f"JP-{i:02d} {p['name']}"[:60]
        names.append(p["name"])

    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": order,
        "proxy-groups": [
            {"name": "日本节点", "type": "select", "proxies": ["自动选择"] + names},
            {
                "name": "自动选择",
                "type": "url-test",
                "proxies": names,
                "url": "http://www.gstatic.com/generate_204",
                "interval": 300,
            },
        ],
        "rules": ["MATCH,日本节点"],
    }
    with open("jp.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    print("jp nodes:", len(order))


if __name__ == "__main__":
    main()
