"""演習用の模擬決済代行（架空）。

実在の決済サービス・決済代行会社とは関係ありません。カード番号は検証の形式だけを見て、
実際の決済はしません。入力されたカード番号・セキュリティコードは保存せず、末尾4桁だけを返します。

- POST /psp/charges           : 加盟店のサーバーからカード情報をそのまま受け取る旧来の方式（加盟店キーが必要）
- GET/POST /psp/pay           : 決済代行側のカード入力画面（リンク型）。入力後は加盟店の戻り先へ使い捨てトークンを渡す
- POST /psp/tokens            : カード情報から使い捨てトークンを発行する（加盟店のサーバーを通さない）
- GET  /psp/tokens/{token}    : トークンの金額・末尾4桁・状態の照会（加盟店キーが必要）
- POST /psp/tokens/{token}/capture : トークンの売上確定。1回だけ成功する（加盟店キーが必要）
"""
import html
import hmac
import os
import re
import secrets
import threading
import urllib.parse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

SERVICE = "jusnity-demo-psp-lab"
MERCHANT_KEY = os.environ["PSP_MERCHANT_KEY"]
SHOP_RETURN_URL = os.environ["SHOP_RETURN_URL"]
_shop = urllib.parse.urlsplit(SHOP_RETURN_URL)
SHOP_ORIGIN = f"{_shop.scheme}://{_shop.netloc}"

TOKEN_RE = re.compile(r"pt_[A-Za-z0-9_-]{16,64}")
REF_RE = re.compile(r"[A-Z0-9-]{1,32}")

TOKENS: dict[str, dict] = {}
LOCK = threading.Lock()

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def require_merchant(request: Request) -> None:
    key = request.headers.get("x-merchant-key", "")
    if not hmac.compare_digest(key.encode(), MERCHANT_KEY.encode()):
        raise HTTPException(status_code=401, detail="merchant_key_required")


def validate_card(data: dict) -> str:
    number = re.sub(r"[ -]", "", str(data.get("card_number", "")))
    exp = str(data.get("card_exp", ""))
    cvc = str(data.get("card_cvc", ""))
    name = str(data.get("card_name", "")).strip()
    if not re.fullmatch(r"\d{14,19}", number):
        raise HTTPException(status_code=400, detail="invalid_card_number")
    if not re.fullmatch(r"(0[1-9]|1[0-2])/\d{2}", exp):
        raise HTTPException(status_code=400, detail="invalid_card_exp")
    if not re.fullmatch(r"\d{3,4}", cvc):
        raise HTTPException(status_code=400, detail="invalid_card_cvc")
    if not 1 <= len(name) <= 60:
        raise HTTPException(status_code=400, detail="invalid_card_name")
    return number[-4:]


def validate_amount(value) -> int:
    try:
        amount = int(value)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="invalid_amount")
    if not 1 <= amount <= 1_000_000:
        raise HTTPException(status_code=400, detail="invalid_amount")
    return amount


def issue_token(last4: str, amount: int, reference: str) -> str:
    token = "pt_" + secrets.token_urlsafe(24)
    with LOCK:
        TOKENS[token] = {"amount": amount, "card_last4": last4, "reference": reference, "status": "issued"}
    return token


@app.get("/ready")
def ready():
    return {"service": SERVICE}


@app.post("/psp/charges", status_code=201)
async def legacy_charge(request: Request):
    require_merchant(request)
    data = await request.json()
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="invalid_body")
    last4 = validate_card(data)
    amount = validate_amount(data.get("amount"))
    return {"charge_id": "ch_" + secrets.token_hex(8), "card_last4": last4, "amount": amount}


@app.post("/psp/tokens", status_code=201)
async def create_token(request: Request):
    data = await request.json()
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="invalid_body")
    last4 = validate_card(data)
    amount = validate_amount(data.get("amount"))
    reference = str(data.get("reference", "LAB-ITEM-001"))
    if not REF_RE.fullmatch(reference):
        raise HTTPException(status_code=400, detail="invalid_reference")
    token = issue_token(last4, amount, reference)
    return {"payment_token": token, "amount": amount, "card_last4": last4}


def pay_page_headers() -> dict:
    return {
        "Content-Security-Policy": (
            f"default-src 'none'; form-action 'self' {SHOP_ORIGIN}; "
            "frame-ancestors 'none'; base-uri 'none'"
        ),
        "Cache-Control": "no-store",
    }


@app.get("/psp/pay", response_class=HTMLResponse)
def pay_page(amount: str = "", item_code: str = "LAB-ITEM-001"):
    amt = validate_amount(amount)
    if not REF_RE.fullmatch(item_code):
        raise HTTPException(status_code=400, detail="invalid_reference")
    body = f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>カード情報の入力（演習用の模擬決済代行）</title></head>
<body>
<h1>カード情報の入力</h1>
<p>演習用の模擬決済代行の画面です。実在のカード情報を入力しないでください。</p>
<p>お支払い金額：{amt}円（{html.escape(item_code)}）</p>
<form method="post" action="/psp/pay">
  <input type="hidden" name="amount" value="{amt}">
  <input type="hidden" name="item_code" value="{html.escape(item_code)}">
  <label>カード名義 <input name="card_name" autocomplete="cc-name"></label>
  <label>カード番号 <input name="card_number" autocomplete="cc-number" inputmode="numeric"></label>
  <label>有効期限（MM/YY） <input name="card_exp" autocomplete="cc-exp"></label>
  <label>セキュリティコード <input name="card_cvc" autocomplete="cc-csc" inputmode="numeric"></label>
  <button type="submit">支払う</button>
</form>
</body></html>"""
    return HTMLResponse(body, headers=pay_page_headers())


@app.post("/psp/pay")
async def pay_submit(request: Request):
    raw = (await request.body()).decode("utf-8", "replace")
    form = {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
    last4 = validate_card(form)
    amount = validate_amount(form.get("amount"))
    reference = form.get("item_code", "LAB-ITEM-001")
    if not REF_RE.fullmatch(reference):
        raise HTTPException(status_code=400, detail="invalid_reference")
    token = issue_token(last4, amount, reference)
    target = SHOP_RETURN_URL + "?" + urllib.parse.urlencode({"payment_token": token})
    return RedirectResponse(target, status_code=303)


def lookup(token: str) -> dict:
    if not TOKEN_RE.fullmatch(token):
        raise HTTPException(status_code=404, detail="token_not_found")
    with LOCK:
        rec = TOKENS.get(token)
        if rec is None:
            raise HTTPException(status_code=404, detail="token_not_found")
        return dict(rec)


@app.get("/psp/tokens/{token}")
def get_token(token: str, request: Request):
    require_merchant(request)
    rec = lookup(token)
    return {"payment_token": token, **rec}


@app.post("/psp/tokens/{token}/capture")
def capture_token(token: str, request: Request):
    require_merchant(request)
    lookup(token)
    with LOCK:
        rec = TOKENS[token]
        if rec["status"] != "issued":
            return JSONResponse({"detail": "token_already_used"}, status_code=409)
        rec["status"] = "captured"
        charge_id = "ch_" + secrets.token_hex(8)
        rec["charge_id"] = charge_id
    return {"status": "captured", "charge_id": charge_id, "amount": rec["amount"], "card_last4": rec["card_last4"]}
