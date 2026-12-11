// 演習用の架空ショップの決済ページ用スクリプト（solution）
// カード情報には触れない。カード番号・セキュリティコードは模擬決済代行の画面だけで入力する。
// このファイルを変えたら scripts/pin_assets.py を実行して deploy/asset-manifest.json の SRI ハッシュを更新する。
document.addEventListener("DOMContentLoaded", () => {
  const note = document.getElementById("note");
  if (note) {
    note.textContent = "カード情報はこのショップのページでは入力しません。次の画面（決済代行）で入力します。";
  }
});
