"""演習用の架空ECショップ（main：脆弱性のある構成）。

実在のショップ・ECパッケージとは関係ありません。公表された構造（決済ページ用JavaScriptの改ざん）を
教材として小さく置き換えたものです。
"""
import html
import json
import os
import pathlib
import shutil
import urllib.error
import urllib.request

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response

SERVICE = "jusnity-checkout-script-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ["LAB_ADMIN_TOKEN"]
PSP_INTERNAL_URL = os.environ.get("PSP_INTERNAL_URL", "http://psp:8001")
PSP_MERCHANT_KEY = os.environ["PSP_MERCHANT_KEY"]

# 決済ページ用スクリプトなどの配信ファイル。起動時に同梱の原本を配信用ディレクトリへ置く。
# 配信用ディレクトリはアプリ自身が書き込める場所にあり、管理用APIもここへ書き込む。
ASSET_SRC = pathlib.Path(__file__).with_name("assets_src")
ASSET_DIR = pathlib.Path("/srv/assets")
ASSET_DIR.mkdir(parents=True, exist_ok=True)
for _src in ASSET_SRC.iterdir():
    shutil.copyfile(_src, ASSET_DIR / _src.name)

CONTENT_TYPES = {
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def get_product(item_code: str):
    with db() as conn:
        return conn.execute(
            "SELECT item_code, name, unit_price FROM products WHERE item_code = %s", (item_code,)
        ).fetchone()


def psp_call(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(f"{PSP_INTERNAL_URL}{path}", data=data, method=method)
    req.add_header("Content-Type", "application/json")
    req.add_header("X-Merchant-Key", PSP_MERCHANT_KEY)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) FROM products").fetchone()[0]
    return {"service": SERVICE, "variant": VARIANT, "products_seeded": n}


@app.get("/", response_class=HTMLResponse)
def index():
    return '<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>演習用の架空ショップ</title></head><body><h1>演習用の架空ショップ</h1><p><a href="/checkout">ご注文手続きへ</a></p></body></html>'


CHECKOUT_HTML = """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>ご注文手続き（演習用の架空ショップ）</title></head>
<body>
<h1>ご注文手続き</h1>
<p>演習用の架空ショップです。実在のカード情報を入力しないでください。</p>
<section id="order-summary" data-item-code="__CODE__">
  <p>商品：__NAME__（__CODE__）</p>
  <p>金額：__PRICE__円（税込）</p>
</section>
<form id="checkout-form">
  <label>カード名義 <input name="card_name" autocomplete="cc-name"></label>
  <label>カード番号 <input name="card_number" autocomplete="cc-number" inputmode="numeric"></label>
  <label>有効期限（MM/YY） <input name="card_exp" autocomplete="cc-exp"></label>
  <label>セキュリティコード <input name="card_cvc" autocomplete="cc-csc" inputmode="numeric"></label>
  <button type="submit">注文を確定する</button>
</form>
<p id="result"></p>
<script src="/static/checkout.js"></script>
</body></html>
"""


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    product = get_product("LAB-ITEM-001")
    body = (
        CHECKOUT_HTML.replace("__CODE__", html.escape(product[0]))
        .replace("__NAME__", html.escape(product[1]))
        .replace("__PRICE__", str(product[2]))
    )
    # Content-Security-Policy も、スクリプトの integrity（SRI）も付けていない
    return HTMLResponse(body)


@app.get("/static/{name}")
def get_static(name: str):
    path = ASSET_DIR / name
    if "/" in name or name.startswith(".") or not path.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    return Response(path.read_bytes(), media_type=CONTENT_TYPES.get(path.suffix, "application/octet-stream"))


@app.put("/admin/assets/{name:path}")
async def put_asset(name: str, request: Request):
    auth = request.headers.get("authorization")
    # 確認漏れ：Authorization ヘッダーが付いているときだけトークンを照合し、ヘッダーが無い要求を通してしまう
    if auth is not None and auth != f"Bearer {ADMIN_TOKEN}":
        raise HTTPException(status_code=403, detail="forbidden")
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise HTTPException(status_code=400, detail="invalid_name")
    body = await request.body()
    if len(body) > 65536:
        raise HTTPException(status_code=413, detail="too_large")
    # 配信中の決済ページ用スクリプト（checkout.js）も、ほかの画像やお知らせと同じように上書きできる
    (ASSET_DIR / name).write_bytes(body)
    return {"stored": name, "bytes": len(body)}


@app.post("/api/orders", status_code=201)
async def create_order(request: Request):
    try:
        data = await request.json()
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid_json")
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="invalid_json")
    product = get_product(str(data.get("item_code", "")))
    if product is None:
        raise HTTPException(status_code=400, detail="unknown_item")
    quantity = data.get("quantity", 1)
    if not isinstance(quantity, int) or not 1 <= quantity <= 5:
        raise HTTPException(status_code=400, detail="invalid_quantity")
    for key in ("card_name", "card_number", "card_exp", "card_cvc"):
        if not data.get(key):
            raise HTTPException(status_code=422, detail=f"missing_{key}")
    amount = product[2] * quantity
    # 加盟店のサーバーがカード番号・有効期限・セキュリティコードをそのまま受け取り、決済代行へ中継する
    status, res = psp_call(
        "POST",
        "/psp/charges",
        {k: data[k] for k in ("card_name", "card_number", "card_exp", "card_cvc")} | {"amount": amount},
    )
    if status != 201:
        raise HTTPException(status_code=402, detail="payment_failed")
    with db() as conn:
        order_id = conn.execute(
            "INSERT INTO orders (item_code, quantity, amount, card_last4, payment_ref, status)"
            " VALUES (%s, %s, %s, %s, %s, 'paid') RETURNING order_id",
            (product[0], quantity, amount, res["card_last4"], res["charge_id"]),
        ).fetchone()[0]
    return {"order_id": order_id, "status": "paid", "amount": amount, "card_last4": res["card_last4"]}
