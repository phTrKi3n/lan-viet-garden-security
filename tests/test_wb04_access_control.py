"""Kiểm thử tự động WB-04: Kiểm soát truy cập xem đơn hàng theo tài khoản & chủ sở hữu (chống IDOR)."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from tests.conftest import login_as


def test_unauthenticated_cannot_view_orders_or_account(client):
    assert client.get("/tai-khoan").status_code == 302
    assert client.get("/tai-khoan/don-hang/1").status_code == 302
    assert client.get("/api/orders").status_code == 401
    assert client.get("/api/orders/1").status_code == 401


def test_user1_can_only_list_and_view_own_orders(client):
    resp_login = login_as(client, "an.nguyen@demo.local", "LanViet@An2026!")
    assert resp_login.status_code == 302

    # Danh sách đơn chỉ có #1 và #2, tuyệt đối không có #3 của Bình
    page = client.get("/tai-khoan")
    assert page.status_code == 200
    assert page.headers.get("Cache-Control") == "no-store"
    html = page.get_data(as_text=True)
    assert "#1" in html and "#2" in html
    assert "#3" not in html

    api_list = client.get("/api/orders")
    assert api_list.status_code == 200
    ids = {o["id"] for o in api_list.get_json()["orders"]}
    assert ids == {1, 2}

    # Xem chi tiết đơn #1 của chính mình -> 200
    detail = client.get("/tai-khoan/don-hang/1")
    assert detail.status_code == 200
    assert detail.headers.get("Cache-Control") == "no-store"
    assert "Giao buổi sáng" in detail.get_data(as_text=True)


def test_user1_blocked_from_user2_order_and_audited(client, test_db_path: Path):
    login_as(client, "an.nguyen@demo.local", "LanViet@An2026!")

    # Cố truy cập đơn #3 (thuộc user 2 - Bình) qua HTML và JSON API -> đều trả 404
    html_resp = client.get("/tai-khoan/don-hang/3")
    assert html_resp.status_code == 404
    assert "Đơn bí mật của Bình" not in html_resp.get_data(as_text=True)

    api_resp = client.get("/api/orders/3")
    assert api_resp.status_code == 404
    assert api_resp.headers.get("Cache-Control") == "no-store"

    # Kiểm tra audit_log đã ghi nhận sự kiện từ chối truy cập
    conn = sqlite3.connect(test_db_path)
    events = conn.execute(
        "SELECT event, user_id, details FROM audit_log WHERE event = 'order_access_denied'"
    ).fetchall()
    conn.close()
    assert len(events) == 2
    assert all(row[1] == 1 for row in events)


def test_user2_can_view_order3_but_blocked_from_user1_orders(client):
    login_as(client, "binh.tran@demo.local", "LanViet@Binh2026!")

    api_list = client.get("/api/orders")
    assert api_list.status_code == 200
    ids = {o["id"] for o in api_list.get_json()["orders"]}
    assert ids == {3}

    own = client.get("/api/orders/3")
    assert own.status_code == 200
    assert own.get_json()["order"]["id"] == 3

    for other_id in (1, 2, 999999):
        assert client.get(f"/tai-khoan/don-hang/{other_id}").status_code == 404
        assert client.get(f"/api/orders/{other_id}").status_code == 404


def test_invalid_order_id_formats_return_404(client):
    login_as(client, "an.nguyen@demo.local", "LanViet@An2026!")
    for bad in ("0", "-1", "abc", "1' OR 1=1", "0001"):
        assert client.get(f"/tai-khoan/don-hang/{bad}").status_code == 404
        assert client.get(f"/api/orders/{bad}").status_code == 404
