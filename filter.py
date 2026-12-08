import re
import socket
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import yaml

SOURCES = [
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",
    "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",
    "https://raw.githubusercontent.com/Misaka-blog/chromego_merge/main/sub/merged_proxies_new.yaml",
]

# order matters: SG is checked before SEA on purpose
PATTERNS = [
    ("JP", re.compile(r"(JP|日本|东京|東京|大阪|Japan|Tokyo|Osaka|名古屋|福冈|福岡|札幌|横滨|橫濱|🇯🇵)", re.I)),
    ("SG", re.compile(r"(SG|新加坡|Singapore|狮城|獅城|🇸🇬)", re.I)),
    ("US", re.compile(r"(美国|美國|United States|纽约|紐約|洛杉矶|洛杉磯|Los Angeles|New York|Chicago|芝加哥|Seattle|西雅图|西雅圖|San Jose|硅谷|矽谷|Dallas|达拉斯|達拉斯|🇺🇸|(?<![A-Za-z])US(?![A-Za-z]))", re.I)),
    ("SEA", re.compile(r"(马来西亚|馬來西亞|Malaysia|泰国|泰國|Thailand|越南|Vietnam|印尼|印度尼西亚|印度尼西亞|Indonesia|菲律宾|菲律賓|Philippines|柬埔寨|Cambodia|缅甸|緬甸|Myanmar|老挝|老撾|Laos|文莱|文萊|Brunei|🇲🇾|🇹🇭|🇻🇳|🇮🇩|🇵🇭|🇰🇭|🇲🇲|🇱🇦|🇧🇳)", re.I)),
]
LABELS = {"JP": "日本", "SG": "新加坡", "US": "美国", "SEA": "东南亚", "OTH": "其他", "HY2": "Hy2实验"}
GOOD = {"vless", "trojan", "vmess", "ss"}
PER_GROUP = {"JP": 25, "SG": 20, "US": 20, "SEA": 12, "OTH": 22, "HY2": 15}
TOTAL_MAX = 99
TRIM_ORDER = ["OTH", "US", "SEA", "SG", "JP"]  # cut from these first
GROUP_ORDER = ["JP", "SG", "US", "SEA", "OTH"]


def classify(name):
    for code, pat in PATTERNS:
        if pat.search(name):
            return code
    return "OTH"


def reachable(p):
    try:
        with socket.create_connection(
            (str(p.get("server", "")), int(p.get("port", 0))), timeout=3
        ):
            return True
    except Exception:
        return False


def filter_alive(lst):
    if not lst:
        return lst
    with ThreadPoolExecutor(max_workers=50) as ex:
        flags = list(ex.map(reachable, lst))
    alive = [p for p, ok in zip(lst, flags) if ok]
    # if the check wiped the group out (e.g. source network quirks), keep originals
    return alive if alive else lst


def main():
    seen = set()
    buckets = {code: [] for code in GROUP_ORDER + ["HY2"]}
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
            t = str(p.get("type", "")).lower()
            if t == "hysteria2":
                key = (str(p.get("server", "")), str(p.get("port", "")), t)
                if key in seen:
                    continue
                seen.add(key)
                buckets["HY2"].append(p)
                continue
            if t not in GOOD:
                continue
            code = classify(str(p.get("name", "")))
            key = (str(p.get("server", "")), str(p.get("port", "")), t)
            if key in seen:
                continue
            seen.add(key)
            buckets[code].append(p)

    for code in buckets:
        lst = buckets[code]
        lst.sort(key=lambda p: 0 if str(p.get("type", "")).lower() in ("vless", "trojan") else 1)
        if code == "HY2":
            # hy2 is UDP: the TCP reachability check does not apply
            buckets[code] = lst[: PER_GROUP[code]]
        else:
            buckets[code] = filter_alive(lst[:80])[: PER_GROUP[code]]

    total = sum(len(buckets[c]) for c in GROUP_ORDER)
    for code in TRIM_ORDER:
        while total > TOTAL_MAX and buckets[code]:
            buckets[code].pop()
            total -= 1

    proxies = []
    region_groups = []
    all_names = []
    for code in GROUP_ORDER + ["HY2"]:
        names = []
        for i, p in enumerate(buckets[code], 1):
            p["name"] = f"{code}-{i:02d} {p['name']}"[:60]
            names.append(p["name"])
            proxies.append(p)
        all_names += names
        if names:
            region_groups.append(
                {
                    "name": LABELS[code],
                    "type": "url-test",
                    "proxies": names,
                    "url": "http://www.gstatic.com/generate_204",
                    "interval": 300,
                }
            )
        print(code, len(names))

    groups = [
        {
            "name": "节点选择",
            "type": "select",
            "proxies": ["自动选择"] + [g["name"] for g in region_groups],
        },
        {
            "name": "自动选择",
            "type": "url-test",
            "proxies": all_names,
            "url": "http://www.gstatic.com/generate_204",
            "interval": 300,
        },
    ] + region_groups

    cfg = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": ["MATCH,节点选择"],
    }
    with open("jp.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
    print("total:", len(proxies))


if __name__ == "__main__":
    main()
