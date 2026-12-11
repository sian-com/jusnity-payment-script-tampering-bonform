// 演習用の架空ショップの決済ページ用スクリプト（main）
// カード入力欄の値を集めて、加盟店のサーバー（/api/orders）へそのまま送る。
document.getElementById("checkout-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const body = {
    item_code: document.getElementById("order-summary").dataset.itemCode,
    quantity: 1,
    card_name: f.get("card_name"),
    card_number: f.get("card_number"),
    card_exp: f.get("card_exp"),
    card_cvc: f.get("card_cvc"),
  };
  const r = await fetch("/api/orders", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const d = await r.json();
  document.getElementById("result").textContent = r.ok
    ? "注文番号 " + d.order_id + "（カード末尾 " + d.card_last4 + "）"
    : "決済に失敗しました";
});
