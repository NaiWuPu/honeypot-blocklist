#!/usr/bin/env bash
# 把 dist/blocklist.txt 应用为本机 ipset + iptables 封禁
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
LIST="$DIR/dist/blocklist.txt"
WHITELIST="$DIR/whitelist.txt"
SET="${SET:-honeyblock}"
TTL="${TTL:-86400}"
DRY="${DRY_RUN:-0}"

IPSET="$(command -v ipset || true)"; [ -z "$IPSET" ] && IPSET=/usr/sbin/ipset
IPTABLES="$(command -v iptables || true)"; [ -z "$IPTABLES" ] && IPTABLES=/usr/sbin/iptables
[ -x "$IPSET" ] || { echo "[!] 需要 ipset: apt install -y ipset"; exit 1; }

if [ "$DRY" = "1" ]; then
  echo "[dry-run] would load $(grep -cve '^$' "$LIST") IPs into $SET (ttl $TTL)"
  exit 0
fi

"$IPSET" create "$SET" hash:ip timeout "$TTL" -exist
"$IPSET" flush "$SET"

n=0
while IFS= read -r ip; do
  [ -z "$ip" ] && continue
  case "$ip" in \#*) continue ;; esac
  if [ -f "$WHITELIST" ] && grep -qxF "$ip" "$WHITELIST"; then continue; fi
  "$IPSET" add "$SET" "$ip" timeout "$TTL" -exist 2>/dev/null && n=$((n+1))
done < "$LIST"

if ! "$IPTABLES" -C INPUT -m set --match-set "$SET" src -m conntrack --ctstate NEW -j DROP 2>/dev/null; then
  "$IPTABLES" -I INPUT 1 -m set --match-set "$SET" src -m conntrack --ctstate NEW -j DROP
fi

echo "[blocklist] applied $n entries to ipset $SET (ttl $TTL)"
"$IPSET" list "$SET" | tail -n +1 | head -1
