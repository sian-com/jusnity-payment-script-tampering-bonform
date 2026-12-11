#!/usr/bin/env bash
# main（脆弱性のある構成）で4つの層の問題を再現する。1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24340}"
PSP_PORT="${LAB_PSP_PORT:-24341}"
BASE_URL="http://127.0.0.1:${PORT}"
PSP_URL="http://127.0.0.1:${PSP_PORT}"
RUN_ID="$(date +%s)$$"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

wait_ready() {
  local url="$1" service="$2" ok=0
  for _ in $(seq 1 40); do
    curl -fsS -m 2 "$url" -o "$TMP_DIR/ready.json" 2>/dev/null || true
    if python3 - "$TMP_DIR/ready.json" "$service" <<'PY' 2>/dev/null
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(d, dict) and d.get("service") == sys.argv[2] else 1)
PY
    then
      ok=1
      break
    fi
    sleep 1
  done
  if [[ "$ok" -ne 1 ]]; then
    echo "ERROR: ${service} did not become ready on ${url}" >&2
    exit 1
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready, ${PSP_URL}/ready) ==="
wait_ready "${BASE_URL}/ready" "jusnity-checkout-script-lab"
wait_ready "${PSP_URL}/ready" "jusnity-demo-psp-lab"

pre_events="$(docker compose exec -T db psql -U postgres -d lab_shop -t -A -q -c "SELECT count(*) FROM security_events;")"
if ! [[ "$pre_events" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read security_events count (got '${pre_events}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: unauthenticated overwrite of the served payment script ==="
curl -fsS -m 5 "${BASE_URL}/static/checkout.js" -o "$TMP_DIR/original.js"
cp "$TMP_DIR/original.js" "$TMP_DIR/tampered.js"
printf '\n/* LAB-TAMPER-%s: harmless marker comment for the exercise */\n' "$RUN_ID" >> "$TMP_DIR/tampered.js"

code="$(curl -sS -o "$TMP_DIR/put.json" -w '%{http_code}' -m 5 -X PUT --data-binary "@$TMP_DIR/tampered.js" "${BASE_URL}/admin/assets/checkout.js")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected unauthenticated PUT /admin/assets/checkout.js to return 200 on vulnerable main, got ${code}" >&2
  exit 1
fi
curl -fsS -m 5 "${BASE_URL}/static/checkout.js" -o "$TMP_DIR/served.js"
if ! grep -q "LAB-TAMPER-${RUN_ID}" "$TMP_DIR/served.js"; then
  echo "FAIL: tamper marker was not served from /static/checkout.js" >&2
  exit 1
fi
echo "REPRODUCED [1]: an unauthenticated request replaced the payment script served to every buyer (marker LAB-TAMPER-${RUN_ID})."

# 後片付け：原本へ戻し、戻ったことをバイト単位で確かめる
curl -fsS -m 5 -X PUT --data-binary "@$TMP_DIR/original.js" "${BASE_URL}/admin/assets/checkout.js" -o /dev/null
curl -fsS -m 5 "${BASE_URL}/static/checkout.js" -o "$TMP_DIR/restored.js"
if ! cmp -s "$TMP_DIR/original.js" "$TMP_DIR/restored.js"; then
  echo "FAIL: could not restore the original checkout.js" >&2
  exit 1
fi

echo "=== [2] Layer 2: no CSP header and no SRI on the checkout page ==="
curl -fsS -m 5 -D "$TMP_DIR/checkout_hdr.txt" "${BASE_URL}/checkout" -o "$TMP_DIR/checkout.html"
python3 - "$TMP_DIR/checkout_hdr.txt" "$TMP_DIR/checkout.html" <<'PY'
import pathlib, sys
from html.parser import HTMLParser

hdr = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").lower()
if "content-security-policy" in hdr:
    sys.exit("FAIL: vulnerable main unexpectedly sends a Content-Security-Policy header")

class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.scripts.append(dict(attrs))

p = P()
p.feed(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
srcs = [s for s in p.scripts if s.get("src")]
if [s.get("src") for s in srcs] != ["/static/checkout.js"]:
    sys.exit(f"FAIL: expected exactly one script /static/checkout.js, got {srcs}")
if any("integrity" in s for s in srcs):
    sys.exit("FAIL: vulnerable main unexpectedly has an integrity attribute")
print("REPRODUCED [2]: /checkout loads /static/checkout.js without integrity (SRI) and without any CSP header.")
PY

echo "=== [3] Layer 3: card number and security code pass through the shop page and the shop server ==="
python3 - "$TMP_DIR/checkout.html" <<'PY'
import pathlib, sys
from html.parser import HTMLParser

class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inputs = []
    def handle_starttag(self, tag, attrs):
        if tag == "input":
            self.inputs.append(dict(attrs))

p = P()
p.feed(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
auto = sorted(i.get("autocomplete", "") for i in p.inputs)
if auto != ["cc-csc", "cc-exp", "cc-name", "cc-number"]:
    sys.exit(f"FAIL: expected 4 card inputs on the shop page, got {auto}")
print("REPRODUCED [3a]: the shop's own page (where checkout.js runs) has inputs for card number, expiry and security code.")
PY

code="$(curl -sS -o "$TMP_DIR/order.json" -w '%{http_code}' -m 10 -H 'Content-Type: application/json' \
  --data '{"item_code":"LAB-ITEM-001","quantity":1,"card_name":"YAMADA TARO","card_number":"4111111111111111","card_exp":"12/30","card_cvc":"123"}' \
  "${BASE_URL}/api/orders")"
if [[ "$code" != "201" ]]; then
  echo "FAIL: expected raw-card order to be accepted with 201 on vulnerable main, got ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/order.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "paid" or d.get("card_last4") != "1111":
    sys.exit(f"FAIL: unexpected order response {d}")
print(f"REPRODUCED [3b]: POST /api/orders accepted a raw card number and security code (order_id={d.get('order_id')}).")
PY

echo "=== [4] Layer 4: no CSP violation report endpoint and no record of asset changes ==="
code="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 -X POST -H 'Content-Type: application/csp-report' \
  --data "{\"csp-report\":{\"document-uri\":\"${BASE_URL}/checkout\",\"violated-directive\":\"connect-src\",\"blocked-uri\":\"https://collector-${RUN_ID}.example.invalid/c\"}}" \
  "${BASE_URL}/csp-report")"
if [[ "$code" != "404" ]]; then
  echo "FAIL: expected /csp-report to be missing (404) on vulnerable main, got ${code}" >&2
  exit 1
fi
post_events="$(docker compose exec -T db psql -U postgres -d lab_shop -t -A -q -c "SELECT count(*) FROM security_events;")"
if [[ "$post_events" != "$pre_events" ]]; then
  echo "FAIL: expected no new security_events on vulnerable main (pre=${pre_events}, post=${post_events})" >&2
  exit 1
fi
echo "REPRODUCED [4]: /csp-report does not exist and the script overwrite left no security_events row (pre=${pre_events}, post=${post_events})."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
