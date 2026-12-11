#!/usr/bin/env bash
# solution（多層修正済み）で4つの層を別々に確かめる。1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24340}"
PSP_PORT="${LAB_PSP_PORT:-24341}"
BASE_URL="http://127.0.0.1:${PORT}"
PSP_URL="http://127.0.0.1:${PSP_PORT}"
ADMIN_AUTH="Authorization: Bearer lab_admin_demo_token"
# 目印。数字が13桁以上続くとカード番号らしい値として拒否されるので、区切り文字を挟む
RUN_ID="$(date +%s)x$$"
TEST_PAN="4111111111111111"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# expect_status <期待するHTTP状態> <保存先> <curl の引数...>
expect_status() {
  local want="$1" out="$2" code
  shift 2
  code="$(curl -sS -o "$out" -w '%{http_code}' -m 10 "$@")" || fail "curl failed: $*"
  if [[ "$code" != "$want" ]]; then
    fail "expected HTTP ${want}, got ${code} for: $* (body: $(head -c 300 "$out"))"
  fi
}

# expect_json <ファイル> <期待するJSON（完全一致）>
expect_json() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: body {got!r} != {want!r}")
PY
}

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_shop -t -A -q -c "$1"
}

wait_ready() {
  local url="$1" service="$2" variant="$3" ok=0
  for _ in $(seq 1 40); do
    curl -fsS -m 2 "$url" -o "$TMP_DIR/ready.json" 2>/dev/null || true
    if python3 - "$TMP_DIR/ready.json" "$service" "$variant" <<'PY' 2>/dev/null
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(1)
ok = isinstance(d, dict) and d.get("service") == sys.argv[2] and (sys.argv[3] == "-" or d.get("variant") == sys.argv[3])
sys.exit(0 if ok else 1)
PY
    then
      ok=1
      break
    fi
    sleep 1
  done
  [[ "$ok" -eq 1 ]] || fail "${service} (${variant}) did not become ready on ${url}"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready, ${PSP_URL}/ready) ==="
wait_ready "${BASE_URL}/ready" "jusnity-checkout-script-lab" "hardened-solution"
wait_ready "${PSP_URL}/ready" "jusnity-demo-psp-lab" "-"

start_event_id="$(psql_q "SELECT coalesce(max(event_id), 0) FROM security_events;")"
start_orders="$(psql_q "SELECT count(*) FROM orders;")"
[[ "$start_event_id" =~ ^[0-9]+$ && "$start_orders" =~ ^[0-9]+$ ]] || fail "could not read DB baseline (events='${start_event_id}', orders='${start_orders}')"

echo "=== [1] Layer 1: the served payment script cannot be overwritten through the app ==="
curl -fsS -m 5 "${BASE_URL}/static/checkout.js" -o "$TMP_DIR/before.js"
cmp -s "$TMP_DIR/before.js" static/checkout.js || fail "served /static/checkout.js differs from the deployed static/checkout.js"
cp static/checkout.js "$TMP_DIR/tampered.js"
printf '\n/* LAB-TAMPER-%s */\n' "$RUN_ID" >> "$TMP_DIR/tampered.js"

# 認証なし・誤ったトークン・誤った方式は 401
expect_status 401 "$TMP_DIR/r.json" -X PUT --data-binary "@$TMP_DIR/tampered.js" "${BASE_URL}/admin/assets/checkout.js"
expect_json "$TMP_DIR/r.json" '{"detail":"authentication_required"}'
expect_status 401 "$TMP_DIR/r.json" -X PUT -H "Authorization: Bearer wrong_token_${RUN_ID}" --data-binary "@$TMP_DIR/tampered.js" "${BASE_URL}/admin/assets/checkout.js"
expect_json "$TMP_DIR/r.json" '{"detail":"authentication_required"}'
expect_status 401 "$TMP_DIR/r.json" -X PUT -H "Authorization: Token lab_admin_demo_token" --data-binary "@$TMP_DIR/tampered.js" "${BASE_URL}/admin/assets/checkout.js"
expect_json "$TMP_DIR/r.json" '{"detail":"authentication_required"}'

# 管理者でも、スクリプト・SVG・パスの細工・大文字の別名は 403
for name in "checkout.js" "extra.js" "notice.svg" "%2e%2e%2fstatic%2fcheckout.js" "CHECKOUT.JS"; do
  expect_status 403 "$TMP_DIR/r.json" -X PUT -H "$ADMIN_AUTH" --data-binary "@$TMP_DIR/tampered.js" "${BASE_URL}/admin/assets/${name}"
  expect_json "$TMP_DIR/r.json" '{"detail":"asset_name_not_allowed"}'
done

curl -fsS -m 5 "${BASE_URL}/static/checkout.js" -o "$TMP_DIR/after.js"
cmp -s "$TMP_DIR/after.js" static/checkout.js || fail "served /static/checkout.js changed after the rejected writes"
if grep -q "LAB-TAMPER-${RUN_ID}" "$TMP_DIR/after.js"; then fail "tamper marker is being served"; fi

# 正常系：管理者はお知らせ（.txt）を登録でき、/uploads/ から取得できる
printf 'notice BODY-%s\n' "$RUN_ID" > "$TMP_DIR/notice.txt"
expect_status 201 "$TMP_DIR/r.json" -X PUT -H "$ADMIN_AUTH" --data-binary "@$TMP_DIR/notice.txt" "${BASE_URL}/admin/assets/lab-notice-${RUN_ID}.txt"
notice_bytes="$(wc -c < "$TMP_DIR/notice.txt")"
notice_bytes="${notice_bytes//[[:space:]]/}"
expect_json "$TMP_DIR/r.json" "{\"stored\":\"lab-notice-${RUN_ID}.txt\",\"bytes\":${notice_bytes},\"url\":\"/uploads/lab-notice-${RUN_ID}.txt\"}"
curl -fsS -m 5 -D "$TMP_DIR/up_hdr.txt" "${BASE_URL}/uploads/lab-notice-${RUN_ID}.txt" -o "$TMP_DIR/notice_got.txt"
cmp -s "$TMP_DIR/notice.txt" "$TMP_DIR/notice_got.txt" || fail "uploaded notice could not be read back"
grep -qi '^content-type: text/plain' "$TMP_DIR/up_hdr.txt" || fail "upload is not served as text/plain"
grep -qi '^x-content-type-options: nosniff' "$TMP_DIR/up_hdr.txt" || fail "upload is served without nosniff"

# 異常系：上限（64KiB）を超えるアップロードはアプリ側で 413 拒否され、監査記録に残る
python3 -c 'import sys; open(sys.argv[1], "wb").write((f"TOO-LARGE-BODY-{sys.argv[2]}\n" + "x" * 70000).encode())' "$TMP_DIR/oversize.txt" "$RUN_ID"
expect_status 413 "$TMP_DIR/r.json" -X PUT -H "$ADMIN_AUTH" --data-binary "@$TMP_DIR/oversize.txt" "${BASE_URL}/admin/assets/lab-oversize-${RUN_ID}.txt"
expect_json "$TMP_DIR/r.json" '{"detail":"too_large"}'

# 構成：配信スクリプトは読み取り専用でマウントされ、アプリのコンテナには無く、アプリは root で動かない
app_cid="$(docker compose ps -q app)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
psp_cid="$(docker compose ps -q psp)"
[[ -n "$app_cid" && -n "$db_cid" && -n "$gw_cid" && -n "$psp_cid" ]] || fail "a container of this project is missing"
python3 - "$app_cid" "$db_cid" "$gw_cid" "$psp_cid" "$PORT" "$PSP_PORT" <<'PY'
import json, subprocess, sys

app_cid, db_cid, gw_cid, psp_cid, port, psp_port = sys.argv[1:7]

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

def ports(cid):
    return inspect(cid, "{{json .NetworkSettings.Ports}}") or {}

for label, cid in (("app", app_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {label} has published host ports: {ports(cid)}")
db_nets = inspect(db_cid, "{{json .NetworkSettings.Networks}}") or {}
if not db_nets:
    sys.exit("FAIL: db container is not attached to any network")
for net_name, net_cfg in db_nets.items():
    net_id = net_cfg.get("NetworkID") or net_name
    internal = json.loads(subprocess.check_output(["docker", "network", "inspect", "-f", "{{json .Internal}}", net_id], text=True))
    if internal is not True:
        sys.exit(f"FAIL: db network {net_name} is not internal (Internal={internal})")
for label, cid, cport, hport in (("gateway", gw_cid, "8080/tcp", port), ("psp", psp_cid, "8001/tcp", psp_port)):
    p = ports(cid)
    published = {k: v for k, v in p.items() if v}
    b = published.get(cport) or []
    if set(published) != {cport} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != hport:
        sys.exit(f"FAIL: {label} binding is not exactly 127.0.0.1:{hport}: {p}")

mounts = inspect(gw_cid, "{{json .Mounts}}")
static = [m for m in mounts if m.get("Destination") == "/usr/share/nginx/html/static"]
if len(static) != 1 or static[0].get("RW") is not False:
    sys.exit(f"FAIL: gateway static mount is not a single read-only mount: {static}")
if any(m.get("Destination", "").startswith("/srv/assets") for m in inspect(app_cid, "{{json .Mounts}}")):
    sys.exit("FAIL: app container mounts a served asset directory")
print("PASS [1-config]: static scripts are mounted read-only in the gateway only; app/db publish no host ports; db is attached only to internal network(s).")
PY
pid1_uid="$(docker compose exec -T app python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "app PID 1 runs as root or uid could not be read (uid='${pid1_uid}')"
docker compose exec -T app sh -c 'test ! -e /srv/assets && test ! -e /app/static && ! touch /app/lab_write_probe 2>/dev/null' \
  || fail "app process can see a served asset directory or write to /app"
echo "PASS [1]: 3 unauthenticated and 5 disallowed admin writes rejected, served script unchanged, notice upload works, app runs as uid ${pid1_uid}."

echo "=== [2] Layer 2: enforced CSP and pinned SRI on the checkout page ==="
curl -fsS -m 5 -D "$TMP_DIR/checkout_hdr.txt" "${BASE_URL}/checkout" -o "$TMP_DIR/checkout.html"
python3 - "$TMP_DIR/checkout_hdr.txt" "$TMP_DIR/checkout.html" "$TMP_DIR/after.js" static/checkout.js deploy/asset-manifest.json "$PSP_URL" <<'PY'
import base64, hashlib, json, pathlib, sys
from html.parser import HTMLParser

hdr_path, html_path, served_js, repo_js, manifest_path, psp_url = sys.argv[1:7]
headers = {}
for line in pathlib.Path(hdr_path).read_text(encoding="utf-8").splitlines()[1:]:
    if ":" in line:
        k, v = line.split(":", 1)
        headers.setdefault(k.strip().lower(), []).append(v.strip())

if "content-security-policy-report-only" in headers:
    sys.exit("FAIL: CSP must be enforced, not Report-Only")
csp = headers.get("content-security-policy", [])
expected = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    f"form-action 'self' {psp_url}; frame-ancestors 'none'; base-uri 'none'; report-uri /csp-report"
)
if csp != [expected]:
    sys.exit(f"FAIL: unexpected CSP header(s): {csp}")

class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.scripts.append(dict(attrs))

p = P()
p.feed(pathlib.Path(html_path).read_text(encoding="utf-8"))
if len(p.scripts) != 1 or p.scripts[0].get("src") != "/static/checkout.js":
    sys.exit(f"FAIL: expected exactly one script /static/checkout.js, got {p.scripts}")

def sri(path):
    return "sha384-" + base64.b64encode(hashlib.sha384(pathlib.Path(path).read_bytes()).digest()).decode()

pinned = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8")).get("static/checkout.js")
integrity = p.scripts[0].get("integrity")
if not (integrity == pinned == sri(repo_js) == sri(served_js)):
    sys.exit(f"FAIL: SRI mismatch (page={integrity}, manifest={pinned}, repo={sri(repo_js)}, served={sri(served_js)})")
print("PASS [2]: enforced CSP (script/connect/form-action restricted, report-uri) and SRI pinned in deploy/asset-manifest.json matches the served script.")
PY

echo "=== [3] Layer 3: card data never passes through the shop page or the shop server ==="
python3 - "$TMP_DIR/checkout.html" "$PSP_URL" <<'PY'
import pathlib, sys
from html.parser import HTMLParser

class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inputs, self.forms, self.iframes = [], [], []
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        if tag in ("input", "select", "textarea"):
            self.inputs.append(d)
        elif tag == "form":
            self.forms.append(d)

p = P()
p.feed(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
got = sorted((i.get("type"), i.get("name")) for i in p.inputs)
if got != [("hidden", "amount"), ("hidden", "item_code")]:
    sys.exit(f"FAIL: shop page must have no card inputs, got {got}")
if p.forms != [{"id": "pay-form", "method": "get", "action": f"{sys.argv[2]}/psp/pay"}]:
    sys.exit(f"FAIL: unexpected form(s) {p.forms}")
PY
expect_status 200 "$TMP_DIR/pay.html" "${PSP_URL}/psp/pay?amount=3300&item_code=LAB-ITEM-001"
grep -q 'autocomplete="cc-number"' "$TMP_DIR/pay.html" && grep -q 'autocomplete="cc-csc"' "$TMP_DIR/pay.html" \
  || fail "the payment provider page does not show the card inputs"

# 生のカード情報は形を変えても 400、フォーム送信は 415
expect_status 400 "$TMP_DIR/r.json" -H 'Content-Type: application/json' \
  --data "{\"item_code\":\"LAB-ITEM-001\",\"quantity\":1,\"card_name\":\"YAMADA TARO\",\"card_number\":\"${TEST_PAN}\",\"card_exp\":\"12/30\",\"card_cvc\":\"123\"}" "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"raw_card_data_not_accepted"}'
expect_status 400 "$TMP_DIR/r.json" -H 'Content-Type: application/json' \
  --data '{"item_code":"LAB-ITEM-001","quantity":1,"payment":{"number":"4111 1111 1111 1111"}}' "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"raw_card_data_not_accepted"}'
expect_status 400 "$TMP_DIR/r.json" -H 'Content-Type: application/json' \
  --data '{"item_code":"LAB-ITEM-001","quantity":1,"payment_token":"pt_abcdefghijklmnopqrstuv","cvc":"123"}' "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"raw_card_data_not_accepted"}'
expect_status 415 "$TMP_DIR/r.json" --data "item_code=LAB-ITEM-001&card_number=${TEST_PAN}&card_cvc=123" "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"json_required"}'
expect_status 400 "$TMP_DIR/r.json" -H 'Content-Type: application/json' \
  --data '{"item_code":"LAB-ITEM-001","quantity":1,"payment_token":"not-a-token"}' "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"payment_token_required"}'
expect_status 402 "$TMP_DIR/r.json" -H 'Content-Type: application/json' \
  --data "{\"item_code\":\"LAB-ITEM-001\",\"quantity\":1,\"payment_token\":\"pt_unknown_${RUN_ID}_padding\"}" "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"payment_token_invalid"}'

# 使い捨てトークン：正常に注文でき、使い回しと金額の食い違いは拒否
token_for() {
  expect_status 201 "$TMP_DIR/tok.json" -H 'Content-Type: application/json' \
    --data "{\"card_name\":\"YAMADA TARO\",\"card_number\":\"${TEST_PAN}\",\"card_exp\":\"12/30\",\"card_cvc\":\"123\",\"amount\":$1,\"reference\":\"LAB-ITEM-001\"}" \
    "${PSP_URL}/psp/tokens"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payment_token"])' "$TMP_DIR/tok.json"
}
tok="$(token_for 3300)"
expect_status 201 "$TMP_DIR/order.json" -H 'Content-Type: application/json' \
  --data "{\"item_code\":\"LAB-ITEM-001\",\"quantity\":1,\"payment_token\":\"${tok}\"}" "${BASE_URL}/api/orders"
python3 - "$TMP_DIR/order.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if set(d) != {"order_id", "status", "amount", "card_last4"} or d["status"] != "paid" or d["amount"] != 3300 or d["card_last4"] != "1111":
    sys.exit(f"FAIL: unexpected token order response {d}")
PY
expect_status 409 "$TMP_DIR/r.json" -H 'Content-Type: application/json' \
  --data "{\"item_code\":\"LAB-ITEM-001\",\"quantity\":1,\"payment_token\":\"${tok}\"}" "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"payment_token_already_used"}'
cheap="$(token_for 1)"
expect_status 400 "$TMP_DIR/r.json" -H 'Content-Type: application/json' \
  --data "{\"item_code\":\"LAB-ITEM-001\",\"quantity\":1,\"payment_token\":\"${cheap}\"}" "${BASE_URL}/api/orders"
expect_json "$TMP_DIR/r.json" '{"detail":"amount_mismatch"}'

# リンク型：決済代行の画面で入力 → ショップの完了画面
curl -sS -m 10 -o /dev/null -D "$TMP_DIR/pay_hdr.txt" \
  --data "amount=3300&item_code=LAB-ITEM-001&card_name=YAMADA+TARO&card_number=${TEST_PAN}&card_exp=12%2F30&card_cvc=123" \
  "${PSP_URL}/psp/pay" || fail "POST /psp/pay failed"
location="$(python3 - "$TMP_DIR/pay_hdr.txt" "$BASE_URL" <<'PY'
import pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
if not lines or " 303 " not in lines[0] + " ":
    sys.exit(f"FAIL: expected 303 from /psp/pay, got {lines[:1]}")
loc = [l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("location:")]
if len(loc) != 1 or not loc[0].startswith(sys.argv[2] + "/checkout/complete?payment_token=pt_"):
    sys.exit(f"FAIL: unexpected redirect {loc}")
print(loc[0])
PY
)"
expect_status 200 "$TMP_DIR/complete.html" "$location"
grep -q 'ご注文ありがとうございました' "$TMP_DIR/complete.html" || fail "completion page did not confirm the order"

end_orders="$(psql_q "SELECT count(*) FROM orders;")"
[[ "$end_orders" == "$((start_orders + 2))" ]] || fail "expected exactly 2 new orders (start=${start_orders}, end=${end_orders})"
docker compose exec -T db pg_dump -U postgres -d lab_shop --data-only > "$TMP_DIR/dump.sql" || fail "pg_dump failed"
[[ -s "$TMP_DIR/dump.sql" ]] || fail "pg_dump output is empty"
if grep -q "$TEST_PAN" "$TMP_DIR/dump.sql"; then fail "full card number found in the database"; fi
echo "PASS [3]: no card inputs on the shop page, 4 raw-card shapes rejected, token order/replay/amount checks and the hosted-page flow work, no card number in the DB."

echo "=== [4] Layer 4: CSP reports and asset changes are recorded without secrets ==="
expect_status 204 "$TMP_DIR/r.txt" -X POST -H 'Content-Type: application/csp-report' \
  --data "{\"csp-report\":{\"document-uri\":\"${BASE_URL}/checkout\",\"effective-directive\":\"connect-src\",\"blocked-uri\":\"https://collector-${RUN_ID}.example.invalid/c\"}}" \
  "${BASE_URL}/csp-report"
expect_status 204 "$TMP_DIR/r.txt" -X POST -H 'Content-Type: application/reports+json' \
  --data "[{\"type\":\"csp-violation\",\"body\":{\"documentURL\":\"${BASE_URL}/checkout\",\"effectiveDirective\":\"script-src-elem\",\"blockedURL\":\"https://cdn-${RUN_ID}.example.invalid/x.js\"}}]" \
  "${BASE_URL}/csp-report"
expect_status 400 "$TMP_DIR/r.json" -X POST -H 'Content-Type: application/csp-report' --data 'not json' "${BASE_URL}/csp-report"
python3 -c 'import sys; open(sys.argv[1], "w").write("a" * 20000)' "$TMP_DIR/big.txt"
expect_status 413 "$TMP_DIR/r.json" -X POST -H 'Content-Type: application/csp-report' --data-binary "@$TMP_DIR/big.txt" "${BASE_URL}/csp-report"

psql_q "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, event_type, actor, target, decision, detail FROM security_events WHERE event_id > ${start_event_id}) t;" > "$TMP_DIR/events.json"
python3 - "$TMP_DIR/events.json" "$RUN_ID" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
run = sys.argv[2]
rows = json.loads(raw)
actual = [(r["event_type"], r["actor"], r["target"], r["decision"]) for r in rows]
expected = [
    ("asset_change", "anonymous", "checkout.js", "denied_unauthenticated"),
    ("asset_change", "invalid_token", "checkout.js", "denied_unauthenticated"),
    ("asset_change", "invalid_token", "checkout.js", "denied_unauthenticated"),
    ("asset_change", "admin", "checkout.js", "denied_name_not_allowed"),
    ("asset_change", "admin", "extra.js", "denied_name_not_allowed"),
    ("asset_change", "admin", "notice.svg", "denied_name_not_allowed"),
    ("asset_change", "admin", "../static/checkout.js", "denied_name_not_allowed"),
    ("asset_change", "admin", "CHECKOUT.JS", "denied_name_not_allowed"),
    ("asset_change", "admin", f"lab-notice-{run}.txt", "allowed"),
    ("asset_change", "admin", f"lab-oversize-{run}.txt", "denied_too_large"),
    ("csp_violation", None, f"https://collector-{run}.example.invalid/c", "reported"),
    ("csp_violation", None, f"https://cdn-{run}.example.invalid/x.js", "reported"),
]
if actual != expected:
    sys.exit(f"FAIL: security_events mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("lab_admin_demo_token", "wrong_token_", f"BODY-{run}", f"TOO-LARGE-BODY-{run}", f"LAB-TAMPER-{run}", "4111111111111111"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' leaked into security_events")
print(f"PASS [4]: all {len(actual)} events of this run matched 1-to-1 in security_events with no token, body or card number.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
