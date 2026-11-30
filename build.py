#!/usr/bin/env python3
"""从 SSH 蜜罐数据库生成全球 IP 黑名单（GitHub 可发布）。"""
import argparse
import csv
import ipaddress
import json
import math
import os
import sqlite3
import time

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.environ.get("HONEYPOT_DB", os.path.join(BASE, "..", "honeypot", "data", "honeypot.db"))
GEO = os.environ.get("HONEYPOT_GEO", os.path.join(BASE, "..", "honeypot", "data", "geo.json"))
OUT = os.path.join(BASE, "dist")
# 自己的服务器/内网永远不进黑名单
WHITELIST = {"62.234.190.199"}
DEFAULT_WINDOW = 30


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                or a.is_reserved or a.is_unspecified)


def load_geo():
    try:
        with open(GEO) as f:
            return json.load(f)
    except Exception:
        return {}


def score_of(auths, cmds, users, last_seen, now):
    score = 0.0
    if auths:
        score += 25 + min(35, 12 * math.log10(1 + auths))
    if cmds:
        score += 20 + min(10, cmds)
    if users >= 3:
        score += 5
    if now - last_seen <= 86400:
        score += 10
    return int(min(100, round(score)))


def confidence_of(score):
    if score >= 70:
        return "high"
    if score >= 45:
        return "medium"
    return "low"


def build(window_days):
    now = time.time()
    since = now - window_days * 86400
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT ip, COUNT(*) AS events,"
        " COALESCE(SUM(kind='auth'),0) AS auths,"
        " COALESCE(SUM(kind IN ('shell','cmd')),0) AS cmds,"
        " COUNT(DISTINCT CASE WHEN username <> '' THEN username END) AS users,"
        " MIN(ts) AS first_seen, MAX(ts) AS last_seen"
        " FROM events WHERE ts >= ? GROUP BY ip", (since,)).fetchall()
    top_users = {}
    for r in con.execute(
            "SELECT ip, username, COUNT(*) c FROM events WHERE ts >= ? AND kind='auth'"
            " AND username IS NOT NULL AND username <> '' GROUP BY ip, username ORDER BY c DESC",
            (since,)):
        top_users.setdefault(r["ip"], []).append(r["username"])
    con.close()

    geo = load_geo()
    entries = []
    for r in rows:
        ip = r["ip"]
        if ip in WHITELIST or not is_public(ip):
            continue
        score = score_of(r["auths"], r["cmds"], r["users"], r["last_seen"], now)
        conf = confidence_of(score)
        if conf == "low":
            continue
        g = geo.get(ip) or {}
        entries.append({
            "ip": ip,
            "score": score,
            "confidence": conf,
            "first_seen": int(r["first_seen"]),
            "last_seen": int(r["last_seen"]),
            "events": r["events"],
            "auth_attempts": r["auths"],
            "commands": r["cmds"],
            "distinct_users": r["users"],
            "top_usernames": top_users.get(ip, [])[:3],
            "country": g.get("country"),
            "country_code": g.get("countryCode"),
            "asn": g.get("as"),
            "isp": g.get("isp"),
            "expires_at": int(r["last_seen"] + window_days * 86400),
        })

    observed = sorted({r["ip"] for r in rows
                       if r["ip"] not in WHITELIST and is_public(r["ip"])})
    entries.sort(key=lambda e: (-e["score"], -e["last_seen"]))
    return entries, now, observed


def write_outputs(entries, now, window_days, observed):
    os.makedirs(OUT, exist_ok=True)
    ips = [e["ip"] for e in entries]
    with open(os.path.join(OUT, "blocklist.txt"), "w") as f:
        f.write("\n".join(ips) + "\n")
    with open(os.path.join(OUT, "observed.txt"), "w") as f:
        f.write("\n".join(observed) + "\n")
    with open(os.path.join(OUT, "blocklist.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "score", "confidence", "country", "asn", "events",
                    "auth_attempts", "commands", "first_seen", "last_seen"])
        for e in entries:
            w.writerow([e["ip"], e["score"], e["confidence"], e["country"] or "",
                        e["asn"] or "", e["events"], e["auth_attempts"],
                        e["commands"], e["first_seen"], e["last_seen"]])
    with open(os.path.join(OUT, "blocklist.json"), "w") as f:
        json.dump({"generated_at": int(now), "window_days": window_days,
                   "count": len(entries), "entries": entries}, f,
                  ensure_ascii=False, indent=2)
    with open(os.path.join(OUT, "blocklist.ipset"), "w") as f:
        for e in entries:
            f.write("add honeyblock %s timeout 86400\n" % e["ip"])
    with open(os.path.join(OUT, "STATS.md"), "w") as f:
        f.write(stats_md(entries, now, window_days))
    return ips


def stats_md(entries, now, window_days):
    countries = {}
    asns = {}
    for e in entries:
        countries[e["country"] or "?"] = countries.get(e["country"] or "?", 0) + 1
        asns[e["asn"] or "?"] = asns.get(e["asn"] or "?", 0) + 1
    top_c = sorted(countries.items(), key=lambda x: -x[1])[:10]
    top_a = sorted(asns.items(), key=lambda x: -x[1])[:10]
    high = sum(1 for e in entries if e["confidence"] == "high")
    return (
        "# 统计\n\n"
        "- 生成时间：%s\n- 窗口：%d 天\n- 条目：%d（high %d / medium %d）\n\n"
        "## 国家/地区\n\n%s\n\n## ASN\n\n%s\n"
    ) % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)), window_days,
         len(entries), high, len(entries) - high,
         "\n".join("- %s: %d" % (k, v) for k, v in top_c),
         "\n".join("- %s: %d" % (k, v) for k, v in top_a))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--window", type=int, default=DEFAULT_WINDOW)
    ap.add_argument("--print", action="store_true")
    args = ap.parse_args()
    entries, now, observed = build(args.window)
    ips = write_outputs(entries, now, args.window, observed)
    print("[blocklist] %d entries (%d observed) -> %s" % (len(entries), len(observed), OUT))
    if args.print:
        print("\n".join(ips[:20]))


if __name__ == "__main__":
    main()
