"""WB-03: trình duyệt Flask thật, cookie, CSRF và DAL dùng adapter SQLite của nhóm."""
import sqlite3

import pytest
from werkzeug.datastructures import MultiDict

from flask_app.repositories import order_repo
from flask_app.security.validate import ValidationError
from tests.conftest import extract_csrf, login_as

SHIPPING = {"phone": "0901234567", "address": "12 Nguyễn Trãi, Đà Lạt"}


@pytest.fixture
def post(client):
    assert login_as(client, "an.nguyen@demo.local", "LanViet@An2026!").status_code in (302, 303)
    token = extract_csrf(client.get("/gio-hang"))

    def submit(path, **data):
        return client.post(path, data=dict(data, csrf_token=token))
    return submit


def test_cart_auth_and_csrf(client, post):
    guest = client.application.test_client()
    assert guest.get("/gio-hang").status_code == 302
    assert client.post("/gio-hang/them", data={"product_id": 1, "quantity": 1}).status_code == 400
    assert client.post("/dat-hang", data=SHIPPING).status_code == 400
    page = client.get("/san-pham/ho-diep-trang-ngoc")
    assert b"/gio-hang/them" in page.data
    assert client.get("/gio-hang").cache_control.no_store
    assert post("/dat-hang", **SHIPPING).status_code == 400


def test_cart_limits(client, post):
    for value in ("", "0", "-1", "1.5", "1e1", "21", "99", "١", "9" * 100):
        assert post("/gio-hang/them", product_id=3, quantity=value).status_code == 400
    for key, status in (("0", 400), ("2x", 400), ("999", 404), ("99999999999", 400)):
        assert post("/gio-hang/them", product_id=key, quantity=1).status_code == status
    assert post("/gio-hang/them", product_id=2, quantity=9).status_code == 409
    assert post("/gio-hang/them", product_id=3, quantity=20).status_code == 303
    assert post("/gio-hang/them", product_id=3, quantity=1).status_code == 400
    assert post("/gio-hang/sua", product_id=3, quantity=1).status_code == 303
    assert post("/gio-hang/xoa", product_id=3).status_code == 303
    assert post("/dat-hang", **SHIPPING).status_code == 400


def test_reject_extra_and_duplicate_fields(client, post):
    token = extract_csrf(client.get("/gio-hang"))
    data = MultiDict([("csrf_token", token), ("product_id", "1"), ("quantity", "1"), ("quantity", "2")])
    assert client.post("/gio-hang/them", data=data).status_code == 400
    assert post("/gio-hang/them", product_id=1, quantity=1, price=1).status_code == 400
    assert post("/gio-hang/them", product_id=1, quantity=1).status_code == 303
    for extra in ({"phone": "abc"}, {"address": "ngắn"}, {"note": "a"*301},
                  {"user_id": 2}, {"total": 1}, {"items": "[]"}):
        assert post("/dat-hang", **(SHIPPING | extra)).status_code == 400


def test_reprice_stock_and_owner(client, post, test_db_path):
    assert post("/gio-hang/them", product_id=1, quantity=2).status_code == 303
    assert post("/gio-hang/them", product_id=2, quantity=1).status_code == 303
    with sqlite3.connect(test_db_path) as db:
        db.execute("UPDATE products SET stock=0 WHERE id=2")
        db.commit()
        assert post("/dat-hang", **SHIPPING).status_code == 409
        assert b'/dat-hang' not in client.get("/gio-hang").data
        assert db.execute("SELECT COUNT(*) FROM orders").fetchone() == (4,)
        db.execute("UPDATE products SET stock=1 WHERE id=2")
        db.execute("UPDATE products SET price=700000 WHERE id=1")
        db.commit()
        assert b'/dat-hang' in client.get("/gio-hang").data
        result = post("/dat-hang", **SHIPPING, note="<b>Lan</b>")
        assert result.status_code == 303
        assert b"&lt;b&gt;Lan&lt;/b&gt;" in client.get(result.location).data
        assert db.execute("SELECT user_id,total FROM orders WHERE id=5").fetchone() == (1, 2850000)
        assert db.execute("SELECT stock FROM products WHERE id IN (1,2) ORDER BY id").fetchall() == [(10,), (0,)]
        assert db.execute("SELECT quantity,unit_price FROM order_items WHERE order_id=5 ORDER BY product_id").fetchall() == [(2, 700000), (1, 1450000)]
        assert post("/dat-hang", **SHIPPING).status_code == 400


def test_atomic_rollback_after_first_line(app, monkeypatch, test_db_path):
    original = order_repo.execute

    def conflict(sql, params):
        if sql.startswith("UPDATE products") and params[1] == 2:
            return 0, 0
        return original(sql, params)

    monkeypatch.setattr(order_repo, "execute", conflict)
    with app.app_context(), pytest.raises(ValidationError) as err:
        order_repo.create_order_atomic(1, [(1, 2), (2, 1)], **SHIPPING)
    assert err.value.status == 409
    with sqlite3.connect(test_db_path) as db:
        assert db.execute("SELECT stock FROM products WHERE id=1").fetchone() == (12,)
        assert db.execute("SELECT COUNT(*) FROM orders").fetchone() == (4,)
        assert db.execute("SELECT COUNT(*) FROM order_items WHERE order_id=5").fetchone() == (0,)


@pytest.mark.parametrize("items", [[], [(1, True)], [(1, -2)], [(1, 21)], [(1, 1), (1, 1)],
                                   [(True, 1)], [(n, 1) for n in range(1, 22)]])
def test_repository_rejects_invalid_cart_before_sql(items):
    with pytest.raises(ValidationError):
        order_repo.create_order_atomic(1, items, **SHIPPING)
