#!/usr/bin/env python3
"""配信するスクリプトの SRI ハッシュ（sha384）を deploy/asset-manifest.json に固定する（デプロイ時に実行）。

アプリは実行時に配信中のファイルからハッシュを計算せず、この固定値だけを使う。
配信中のファイルが書き換えられても integrity が追従しないので、ブラウザは書き換えられたスクリプトを実行しない。
"""
import base64
import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PINNED = ["static/checkout.js"]

manifest = {}
for rel in PINNED:
    digest = hashlib.sha384((ROOT / rel).read_bytes()).digest()
    manifest[rel] = "sha384-" + base64.b64encode(digest).decode("ascii")

out = ROOT / "deploy" / "asset-manifest.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"wrote {out.relative_to(ROOT)} ({len(manifest)} entries)")
