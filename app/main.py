"""演習用の架空ECショップ（solution：多層修正済み）。

実在のショップ・ECパッケージとは関係ありません。教材としての修正例です。

層1 改ざん経路   : 管理用APIは管理トークン必須。登録できるのは画像・お知らせだけで、配信スクリプトはアプリから書けない
                   （スクリプトは Nginx が読み取り専用で配信し、アプリのコンテナには置かない）
層2 完全性       : /checkout に強制の CSP を付け、スクリプトにはデプロイ時に固定したハッシュで SRI を付ける
層3 カード非通過 : ショップのページにカード入力欄を置かず、模擬決済代行のリンク型画面と使い捨てトークンで決済する
層4 検知・記録   : CSP違反の報告と管理用APIの変更・拒否を security_events に記録する（トークン・本文は記録しない）
"""
import hmac
import html
import json
import os
import pathlib
import re
import urllib.error
import urllib.parse
import urllib.request

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

SERVICE = "jusnity-checkout-script-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_TOKEN = os.environ["LAB_ADMIN_TOKEN"]
PSP_INTERNAL_URL = os.environ.get("PSP_INTERNAL_URL", "http://psp:8001")
PSP_PUBLIC_URL = os.environ["PSP_PUBLIC_URL"].rstrip("/")
PSP_MERCHANT_KEY = os.environ["PSP_MERCHANT_KEY"]
MANIFEST_PATH = pathlib.Path(os.environ.get("ASSET_MANIFEST", "/app/deploy/asset-manifest.json"))

# 層1：アップロードはアプリ専用の領域へ。配信スクリプト（/static/）とは別の場所・別のURL
UPLOAD_DIR = pathlib.Path("/srv/uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_UPLOAD = re.compile(r"[a-z0-9][a-z0-9_-]{0,59}\.(png|jpg|webp|txt)")
UPLOAD_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp", ".txt": "text/plain; charset=utf-8"}
MAX_UPLOAD = 65536

# 層2：SRI のハッシュはデプロイ時に固定した値（scripts/pin_assets.py が作る）を使う。配信中のファイルから毎回計算しない
MANIFEST = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
CHECKOUT_JS_INTEGRITY = MANIFEST["static/checkout.js"]

_psp = urllib.parse.urlsplit(PSP_PUBLIC_URL)
PSP_ORIGIN = f"{_psp.scheme}://{_psp.netloc}"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    f"form-action 'self' {PSP_ORIGIN}; frame-ancestors 'none'; base-uri 'none'; report-uri /csp-report"
)

TOKEN_RE = re.compile(r"pt_[A-Za-z0-9_-]{16,64}")
CARD_KEY_RE = re.compile(r"card|cvc|cvv|csc|(?:^|[_-])pan(?:$|[_-])|security_?code|expir", re.I)
PAN_LIKE_RE = re.compile(r"(?:\d[ -]?){13,19}")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def clean(value, limit: int) -> str | None:
    if value is None:
        return None
    return CONTROL_RE.sub("?", str(value))[:limit]


def record(event_type: str, actor: str | None, target: str | None, decision: str, detail: str | None = None) -> None:
    """層4：security_events へ記録する。管理トークン・アップロード本文・カード情報は渡さない。"""
    with db() as conn:
        conn.execute(
            "INSERT INTO security_events (event_type, actor, target, decision, detail) VALUES (%s, %s, %s, %s, %s)",
            (event_type, clean(actor, 40), clean(target, 300), decision, clean(detail, 120)),
        )


def get_product(item_code: str):
    with db() as conn:
        return conn.execute(
            "SELECT item_code, name, unit_price FROM products WHERE item_code = %s", (item_code,)
        ).fetchone()


def psp_call(method: str, path: str) -> tuple[int, dict]:
    req = urllib.request.Request(f"{PSP_INTERNAL_URL}{path}", data=b"" if method == "POST" else None, method=method)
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
<form id="pay-form" method="get" action="__PSP__/psp/pay">
  <input type="hidden" name="item_code" value="__CODE__">
  <input type="hidden" name="amount" value="__PRICE__">
  <button type="submit">決済代行の画面でカード情報を入力する</button>
</form>
<p id="note"></p>
<script src="/static/checkout.js" integrity="__SRI__" crossorigin="anonymous"></script>
</body></html>
"""


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    product = get_product("LAB-ITEM-001")
    body = (
        CHECKOUT_HTML.replace("__CODE__", html.escape(product[0]))
        .replace("__NAME__", html.escape(product[1]))
        .replace("__PRICE__", str(product[2]))
        .replace("__PSP__", html.escape(PSP_PUBLIC_URL))
        .replace("__SRI__", html.escape(CHECKOUT_JS_INTEGRITY))
    )
    return HTMLResponse(body, headers={"Cache-Control": "no-store"})


@app.put("/admin/assets/{name:path}")
async def put_asset(name: str, request: Request):
    auth = request.headers.get("authorization", "")
    if not hmac.compare_digest(auth.encode(), f"Bearer {ADMIN_TOKEN}".encode()):
        record("asset_change", "anonymous" if not auth else "invalid_token", name, "denied_unauthenticated")
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    if not ALLOWED_UPLOAD.fullmatch(name):
        record("asset_change", "admin", name, "denied_name_not_allowed")
        return JSONResponse({"detail": "asset_name_not_allowed"}, status_code=403)
    body = await request.body()
    if len(body) > MAX_UPLOAD:
        record("asset_change", "admin", name, "denied_too_large")
        return JSONResponse({"detail": "too_large"}, status_code=413)
    (UPLOAD_DIR / name).write_bytes(body)
    record("asset_change", "admin", name, "allowed", f"bytes={len(body)}")
    return JSONResponse({"stored": name, "bytes": len(body), "url": f"/uploads/{name}"}, status_code=201)


@app.get("/uploads/{name}")
def get_upload(name: str):
    path = UPLOAD_DIR / name
    if not ALLOWED_UPLOAD.fullmatch(name) or not path.is_file():
        raise HTTPException(status_code=404, detail="not_found")
    return Response(path.read_bytes(), media_type=UPLOAD_TYPES[path.suffix])


def contains_card_data(value) -> bool:
    if isinstance(value, dict):
        # payment_token の値は決済代行が発行した乱数の文字列なので、番号らしい値の判定から外す（キー名の判定は続ける）
        return any(
            CARD_KEY_RE.search(str(k)) or (k != "payment_token" and contains_card_data(v)) for k, v in value.items()
        )
    if isinstance(value, list):
        return any(contains_card_data(v) for v in value)
    if isinstance(value, str):
        return bool(PAN_LIKE_RE.search(value))
    return False


def place_order(item_code: str, quantity, token) -> tuple[int, dict]:
    product = get_product(str(item_code))
    if product is None:
        return 400, {"detail": "unknown_item"}
    if not isinstance(quantity, int) or isinstance(quantity, bool) or not 1 <= quantity <= 5:
        return 400, {"detail": "invalid_quantity"}
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        return 400, {"detail": "payment_token_required"}
    amount = product[2] * quantity
    status, info = psp_call("GET", f"/psp/tokens/{token}")
    if status != 200:
        return 402, {"detail": "payment_token_invalid"}
    if info.get("status") != "issued":
        return 409, {"detail": "payment_token_already_used"}
    if info.get("amount") != amount or info.get("reference") != product[0]:
        return 400, {"detail": "amount_mismatch"}
    status, cap = psp_call("POST", f"/psp/tokens/{token}/capture")
    if status != 200:
        return 409, {"detail": "payment_token_already_used"}
    with db() as conn:
        order_id = conn.execute(
            "INSERT INTO orders (item_code, quantity, amount, card_last4, payment_ref, status)"
            " VALUES (%s, %s, %s, %s, %s, 'paid') RETURNING order_id",
            (product[0], quantity, amount, cap["card_last4"], cap["charge_id"]),
        ).fetchone()[0]
    return 201, {"order_id": order_id, "status": "paid", "amount": amount, "card_last4": cap["card_last4"]}


@app.post("/api/orders")
async def create_order(request: Request):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return JSONResponse({"detail": "json_required"}, status_code=415)
    try:
        data = await request.json()
    except ValueError:
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    if not isinstance(data, dict):
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    # 層3：加盟店のサーバーは生のカード情報を受け取らない（キー名・番号らしい値のどちらでも拒否）
    if contains_card_data(data):
        return JSONResponse({"detail": "raw_card_data_not_accepted"}, status_code=400)
    if set(data) - {"item_code", "quantity", "payment_token"}:
        return JSONResponse({"detail": "unexpected_field"}, status_code=400)
    status, body = place_order(data.get("item_code", ""), data.get("quantity", 1), data.get("payment_token"))
    return JSONResponse(body, status_code=status)


@app.get("/checkout/complete", response_class=HTMLResponse)
def checkout_complete(payment_token: str = ""):
    if not TOKEN_RE.fullmatch(payment_token):
        return HTMLResponse("<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><title>エラー</title></head><body><p>決済を確認できませんでした。</p></body></html>", status_code=400)
    s, info = psp_call("GET", f"/psp/tokens/{payment_token}")
    item_code = info.get("reference", "") if s == 200 else ""
    status, body = place_order(item_code, 1, payment_token)
    if status != 201:
        return HTMLResponse("<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><title>エラー</title></head><body><p>決済を確認できませんでした。</p></body></html>", status_code=status)
    return HTMLResponse(
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\"><title>ご注文完了</title></head><body>"
        f"<h1>ご注文ありがとうございました</h1><p>注文番号 {body['order_id']}（カード末尾 {html.escape(body['card_last4'])}）</p>"
        "</body></html>",
        headers={"Cache-Control": "no-store"},
    )


def parse_reports(data) -> list[dict]:
    """report-uri 形式（{"csp-report": {...}}）と Reporting API 形式（[{"type": "csp-violation", "body": {...}}]）を受け付ける。"""
    out = []
    if isinstance(data, dict) and isinstance(data.get("csp-report"), dict):
        r = data["csp-report"]
        out.append({
            "blocked": r.get("blocked-uri"),
            "directive": r.get("effective-directive") or r.get("violated-directive"),
            "document": r.get("document-uri"),
        })
    elif isinstance(data, list):
        for item in data[:20]:
            if isinstance(item, dict) and item.get("type") == "csp-violation" and isinstance(item.get("body"), dict):
                b = item["body"]
                out.append({
                    "blocked": b.get("blockedURL"),
                    "directive": b.get("effectiveDirective"),
                    "document": b.get("documentURL"),
                })
    return [r for r in out if r["blocked"] or r["directive"]]


@app.post("/csp-report")
async def csp_report(request: Request):
    raw = await request.body()
    if len(raw) > 16384:
        return JSONResponse({"detail": "too_large"}, status_code=413)
    try:
        data = json.loads(raw)
    except ValueError:
        return JSONResponse({"detail": "invalid_report"}, status_code=400)
    reports = parse_reports(data)
    if not reports:
        return JSONResponse({"detail": "invalid_report"}, status_code=400)
    for r in reports:
        record("csp_violation", None, r["blocked"], "reported", f"{r['directive'] or ''} on {r['document'] or ''}")
    return Response(status_code=204)
