-- 演習用の架空ECショップのスキーマ（実在のシステムとは関係ありません）

CREATE TABLE products (
    item_code  text PRIMARY KEY,
    name       text NOT NULL,
    unit_price integer NOT NULL CHECK (unit_price > 0)
);

-- 注文。カード番号・セキュリティコードは保存しない（末尾4桁と決済代行の参照番号だけ）
CREATE TABLE orders (
    order_id    bigserial PRIMARY KEY,
    item_code   text NOT NULL REFERENCES products(item_code),
    quantity    integer NOT NULL CHECK (quantity BETWEEN 1 AND 5),
    amount      integer NOT NULL CHECK (amount > 0),
    card_last4  char(4) NOT NULL,
    payment_ref text NOT NULL,
    status      text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- セキュリティ上の出来事（アセットの変更、CSP違反の報告など）を記録する表
CREATE TABLE security_events (
    event_id   bigserial PRIMARY KEY,
    event_type text NOT NULL,
    actor      text,
    target     text,
    decision   text NOT NULL,
    detail     text,
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO products (item_code, name, unit_price) VALUES
    ('LAB-ITEM-001', '演習用マグカップ（架空）', 3300),
    ('LAB-ITEM-002', '演習用トートバッグ（架空）', 2200);

CREATE ROLE shop_app LOGIN PASSWORD 'shop_app_demo_pass';
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO shop_app;
GRANT SELECT ON products TO shop_app;
GRANT SELECT, INSERT ON orders TO shop_app;
GRANT USAGE ON SEQUENCE orders_order_id_seq TO shop_app;
GRANT INSERT ON security_events TO shop_app;
GRANT USAGE ON SEQUENCE security_events_event_id_seq TO shop_app;
