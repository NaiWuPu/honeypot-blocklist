#!/usr/bin/env python3
"""通过 GitHub REST API 发布仓库内容（github.com:443 被墙时的替代方案）。

用法: python3 publish_api.py [--repo owner/name] [--message msg]
令牌: /root/.config/gh-blocklist-token
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
TOKEN_PATH = "/root/.config/gh-blocklist-token"
SKIP_DIRS = {".git", "__pycache__"}
SKIP_FILES = {"gh-blocklist-token"}


def token():
    with open(TOKEN_PATH) as f:
        return f.read().strip()


def api(path, method="GET", data=None):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        "https://api.github.com" + path, method=method, data=body,
        headers={"Authorization": "Bearer " + token(),
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "honeypot-blocklist"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def collect_files():
    out = []
    for root, dirs, files in os.walk(BASE):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if name in SKIP_FILES:
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, BASE)
            if rel.startswith((".github/", ".git/")):
                continue
            if rel.startswith("dist/") or rel.endswith((".md", ".py", ".sh", ".yml", ".txt", ".json", ".csv")):
                out.append(rel)
    return sorted(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="NaiWuPu/honeypot-blocklist")
    ap.add_argument("--message", default="chore: publish blocklist " + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    args = ap.parse_args()

    files = collect_files()
    tree = []
    for rel in files:
        with open(os.path.join(BASE, rel), "rb") as f:
            content = f.read()
        code, blob = api("/repos/%s/git/blobs" % args.repo, "POST",
                         {"content": base64.b64encode(content).decode(), "encoding": "base64"})
        if code >= 300:
            print("blob failed", rel, code, blob.get("message"))
            return 1
        mode = "100755" if rel.endswith((".sh", ".py")) else "100644"
        tree.append({"path": rel, "mode": mode, "type": "blob", "sha": blob["sha"]})
        print("blob", rel, blob["sha"][:8])

    code, ref = api("/repos/%s/git/ref/heads/main" % args.repo)
    parent = ref.get("object", {}).get("sha") if code == 200 else None
    payload = {"tree": tree}
    if parent:
        code, parent_commit = api("/repos/%s/git/commits/%s" % (args.repo, parent))
        payload["base_tree"] = parent_commit.get("tree", {}).get("sha")
    code, new_tree = api("/repos/%s/git/trees" % args.repo, "POST", payload)
    if code >= 300:
        print("tree failed", code, new_tree.get("message"))
        return 1

    commit_payload = {"message": args.message, "tree": new_tree["sha"]}
    if parent:
        commit_payload["parents"] = [parent]
    code, commit = api("/repos/%s/git/commits" % args.repo, "POST", commit_payload)
    if code >= 300:
        print("commit failed", code, commit.get("message"))
        return 1

    if parent:
        code, res = api("/repos/%s/git/refs/heads/main" % args.repo, "PATCH",
                        {"sha": commit["sha"], "force": True})
    else:
        code, res = api("/repos/%s/git/refs" % args.repo, "POST",
                        {"ref": "refs/heads/main", "sha": commit["sha"]})
    if code >= 300:
        print("ref failed", code, res.get("message"))
        return 1

    print("published", commit["sha"], "files", len(tree))
    return 0


if __name__ == "__main__":
    sys.exit(main())
