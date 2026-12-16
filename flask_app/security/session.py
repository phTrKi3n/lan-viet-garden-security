"""Quản lý phiên phía máy chủ (WB-02): SID đục lưu trong cookie đã ký, nguồn xác thực là bản ghi MySQL."""
from __future__ import annotations

import hashlib
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable

import pymysql
from flask import Flask, Response, current_app, g, jsonify, request, session

from flask_app.db import get_db, query_all, query_one, transaction

log = logging.getLogger(__name__)

# Cookie đã ký của Flask chỉ mang SID đục. user_id/role/seed KHÔNG được đọc để xác thực.
_COOKIE_SID_KEY = "sid"
SID_BYTES = 32  # token_urlsafe(32) ~ 43 ký tự

# Chỉ lỗi MẤT KẾT NỐI/TIMEOUT của driver mới được quy về 503 (fail closed).
# ProgrammingError/IntegrityError... vẫn nổi lên 500 để không che giấu lỗi lập trình.
_DB_AVAILABILITY_ERRORS = (pymysql.err.OperationalError, pymysql.err.InterfaceError)


@dataclass
class ServerSession:
    """Phiên phía máy chủ đã được xác thực trong request hiện tại (request-local)."""

    id_hash: str
    user_id: int | None
    csrf_seed: str
    created_at: int
    last_seen: int
    is_new: bool = field(default=False)
    raw_sid: str | None = field(default=None, repr=False)  # chỉ để phát cookie sau COMMIT

    @property
    def is_authenticated(self) -> bool:
        return self.user_id is not None


class SessionStore:
    """Cấu hình thời hạn + abstraction đồng hồ để kiểm thử hết hạn mà không cần chờ thật."""

    def __init__(
        self,
        *,
        idle_timeout_ms: int,
        absolute_timeout_ms: int,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.idle_timeout_ms = idle_timeout_ms
        self.absolute_timeout_ms = absolute_timeout_ms
        self._clock = clock or (lambda: int(time.time() * 1000))

    def now(self) -> int:
        return int(self._clock())

    def is_expired(self, created_at: int, last_seen: int, now: int) -> bool:
        """Hết hạn khi thời gian trôi qua LỚN HƠN HOẶC BẰNG ngưỡng (boundary rõ ràng)."""
        idle_elapsed = now - last_seen
        absolute_elapsed = now - created_at
        return idle_elapsed >= self.idle_timeout_ms or absolute_elapsed >= self.absolute_timeout_ms


def init_session(app: Flask) -> None:
    """Đăng ký hook nạp phiên phía máy chủ trước CSRFProtect."""
    store = SessionStore(
        idle_timeout_ms=int(app.config["SESSION_IDLE_TIMEOUT_MS"]),
        absolute_timeout_ms=int(app.config["SESSION_ABSOLUTE_TIMEOUT_MS"]),
        clock=app.config.get("SESSION_CLOCK"),
    )
    app.extensions["session_store"] = store
    app.before_request(load_session)
    app.after_request(maybe_cleanup_expired_sessions)


# ---------------------------------------------------------------------------
# Tiện ích SID / seed
# ---------------------------------------------------------------------------


def _sid_hash(sid: str) -> str:
    return hashlib.sha256(sid.encode("ascii")).hexdigest()


def _valid_sid(sid: object) -> bool:
    if not isinstance(sid, str) or not (32 <= len(sid) <= 128):
        return False
    # Chỉ ASCII: SID được hash bằng encode("ascii"); ký tự lạ không được gây UnicodeEncodeError.
    return all(ch.isascii() and (ch.isalnum() or ch in "-_") for ch in sid)


def _new_sid() -> str:
    return secrets.token_urlsafe(SID_BYTES)


def _new_seed() -> str:
    return secrets.token_hex(32)  # 64 ký tự hex, khớp CHAR(64)


# ---------------------------------------------------------------------------
# Truy cập request-local
# ---------------------------------------------------------------------------


def get_server_session() -> ServerSession | None:
    return getattr(g, "server_session", None)


def get_request_store() -> SessionStore:
    return current_app.extensions["session_store"]


def _set_request_session(ss: ServerSession | None) -> None:
    g.server_session = ss
    # Xóa cache user (không gán None) để get_current_user() resolve lại từ nguồn có thẩm quyền.
    if hasattr(g, "current_user"):
        del g.current_user


def _issue_cookie(sid: str) -> None:
    session.clear()
    session[_COOKIE_SID_KEY] = sid
    # Xóa cache CSRF request-local của seed cũ: Flask-WTF phải sinh lại token từ seed mới.
    session.pop("csrf_token", None)
    session.pop("_lv_csrf_seed", None)
    _reset_wtf_request_cache()


def _reset_wtf_request_cache() -> None:
    """Bỏ token CSRF đã cache trong request hiện tại (g) để không tái sử dụng token của SID cũ."""
    for attr in ("csrf_token", "csrf_valid"):
        if hasattr(g, attr):
            delattr(g, attr)


def _clear_cookie() -> None:
    session.clear()


# ---------------------------------------------------------------------------
# Nạp phiên (B.4)
# ---------------------------------------------------------------------------


def load_session() -> Response | None:
    """Xác thực SID trong cookie với bảng sessions; fail closed nếu CSDL không khả dụng.

    CR-23: biên xác thực có thẩm quyền trong MỘT transaction:
      1. Khóa row phiên (SELECT ... FOR UPDATE).
      2. Đọc đầy đủ trạng thái row đã khóa.
      3. Lấy thời gian HIỆN TẠI sau khi đã có khóa (không dùng mốc cũ khi phải chờ khóa).
      4. Kiểm tra hết hạn idle/tuyệt đối trên dữ liệu đã khóa.
      5. Cập nhật last_seen đơn điệu khi còn hợp lệ.
      6. Commit.
      7. Chỉ sau khi commit thành công mới công bố phiên cho request (g.server_session).
    Không bao giờ làm lùi last_seen, không làm mới phiên hết hạn, không tái tạo phiên đã thu hồi.
    """
    _set_request_session(None)

    raw_sid = session.get(_COOKIE_SID_KEY)
    if not _valid_sid(raw_sid):
        # Không có SID hợp lệ: bỏ dữ liệu phụ trợ, không xác thực.
        if raw_sid is not None:
            _clear_cookie()
        return None

    id_hash = _sid_hash(raw_sid)
    store = get_request_store()
    try:
        outcome = _validate_session_row(id_hash, store)
    except _DB_AVAILABILITY_ERRORS as exc:
        log.error("session store unavailable: %s", type(exc).__name__)
        return _system_unavailable()

    if outcome is None:
        _clear_cookie()
        return None
    _set_request_session(outcome)
    return None


def _validate_session_row(id_hash: str, store: SessionStore) -> ServerSession | None:
    """Biên xác thực có thẩm quyền (CR-23). Trả phiên đã commit hoặc None nếu không hợp lệ.

    Chỉ lỗi khả dụng CSDL được quy về 503 ở caller; mọi lỗi lập trình nổi lên nguyên vẹn.
    """
    with transaction() as conn:
        with conn.cursor() as cur:
            # 1-2. Khóa row và đọc đầy đủ trạng thái.
            cur.execute(
                "SELECT id_hash, user_id, csrf_token, created_at, last_seen "
                "FROM sessions WHERE id_hash = %s FOR UPDATE",
                (id_hash,),
            )
            row = cur.fetchone()
            # 3. Thời gian lấy SAU khi có khóa (không dùng mốc trước khi chờ khóa).
            now = store.now()
            if row is None:
                return None
            created_at = int(row["created_at"])
            last_seen = int(row["last_seen"])
            # 4. Kiểm tra hết hạn trên dữ liệu đã khóa: không làm mới phiên đã hết hạn.
            if store.is_expired(created_at, last_seen, now):
                # Dọn row hết hạn ngay trong transaction đã khóa (điều kiện khớp trạng thái đã đọc).
                cur.execute(
                    "DELETE FROM sessions WHERE id_hash = %s AND created_at = %s AND last_seen = %s",
                    (id_hash, created_at, last_seen),
                )
                return None
            # 5. Touch đơn điệu trong cùng transaction đã khóa row.
            if last_seen <= now:
                cur.execute(
                    "UPDATE sessions SET last_seen = %s WHERE id_hash = %s AND last_seen = %s",
                    (now, id_hash, last_seen),
                )
                effective = now
            else:
                # Request khác đã ghi mốc mới hơn: giữ nguyên, tuyệt đối không lùi.
                effective = last_seen
            user_id = row["user_id"]
            validated = ServerSession(
                id_hash=id_hash,
                user_id=int(user_id) if user_id is not None else None,
                csrf_seed=str(row["csrf_token"]),
                created_at=created_at,
                last_seen=max(last_seen, effective),
            )
    # 6-7. Chỉ công bố sau khi transaction đã commit thành công.
    return validated


def _touch_last_seen(id_hash: str, now: int) -> tuple[str, int]:
    """Cập nhật last_seen đơn điệu và phân biệt "row mất" với "timestamp không đổi".

    MySQL mặc định trả rowcount = số row THAY ĐỔI, nên UPDATE cùng giá trị trả 0 dù row còn sống.
    Điều kiện ``last_seen <= now`` chặn lùi thời gian (request cũ không ghi đè mốc mới hơn), còn
    ``last_seen <> now`` làm rowcount trên SQLite cũng mang ngữ nghĩa "thay đổi" như MySQL.
    Khi rowcount = 0, đọc lại row trong CÙNG transaction:
      - không còn row      -> ("missing", 0): đã bị thu hồi, không được tái tạo;
      - last_seen == now   -> ("unchanged", now): request khác cùng mili-giây đã touch;
      - last_seen > now    -> ("unchanged", last_seen): giữ mốc mới hơn, không lùi.
    """
    with transaction() as conn:
        with conn.cursor() as cur:
            changed = int(
                cur.execute(
                    "UPDATE sessions SET last_seen = %s "
                    "WHERE id_hash = %s AND last_seen <= %s AND last_seen <> %s",
                    (now, id_hash, now, now),
                )
            )
            if changed > 0:
                return "touched", now
            # CR-23: current-read có khóa, không dựa vào snapshot cũ để quyết định row còn tồn tại.
            cur.execute("SELECT last_seen FROM sessions WHERE id_hash = %s FOR UPDATE", (id_hash,))
            row = cur.fetchone()
    if row is None:
        return "missing", 0
    return "unchanged", int(row["last_seen"])


# Xác suất dọn dẹp mỗi request: rất nhỏ, có giới hạn batch, không tạo worker nền.
CLEANUP_SAMPLE_RATE = 100


def maybe_cleanup_expired_sessions(response: Response) -> Response:
    """CR-19: dọn một lô nhỏ row hết hạn theo xác suất 1/CLEANUP_SAMPLE_RATE mỗi request.

    Chạy trong after_request và nuốt lỗi: không ảnh hưởng response. Không tạo worker nền.
    """
    if getattr(g, "_cleanup_done", False):
        return response
    if secrets.randbelow(CLEANUP_SAMPLE_RATE) != 0:
        return response
    g._cleanup_done = True
    try:
        cleanup_expired_sessions(batch_limit=20)
    except Exception as exc:  # housekeeping không được làm hỏng request
        log.warning("expired session cleanup skipped: %s", type(exc).__name__)
    return response


def _safe_delete_expired(id_hash: str, created_at: int, last_seen: int) -> None:
    try:
        with get_db().cursor() as cur:
            cur.execute(
                "DELETE FROM sessions WHERE id_hash = %s AND created_at = %s AND last_seen = %s",
                (id_hash, created_at, last_seen),
            )
    except Exception:
        pass  # cleanup là housekeeping; không che giấu lỗi xác thực


def _system_unavailable() -> Response:
    from flask import jsonify

    if request.path.startswith("/api/"):
        return jsonify({"error": "Hệ thống tạm thời không khả dụng. Vui lòng thử lại sau."}), 503
    html = (
        "<!doctype html><html lang=\"vi\"><meta charset=\"utf-8\">"
        "<title>503 – Hệ thống tạm thời không khả dụng</title>"
        "<h1>503 – Hệ thống tạm thời không khả dụng</h1>"
        "<p>Vui lòng thử lại sau ít phút.</p></html>"
    )
    return Response(html, status=503, mimetype="text/html")


# ---------------------------------------------------------------------------
# Guest session + CSRF seed (B.5, C.2)
# ---------------------------------------------------------------------------


def ensure_csrf_seed() -> str:
    """Trả seed CSRF có thẩm quyền; tạo guest session khi form thực sự cần session."""
    ss = get_server_session()
    if ss is not None:
        return ss.csrf_seed
    return create_guest_session().csrf_seed


def create_guest_session() -> ServerSession:
    """Tạo guest session mới (user_id=NULL) với SID/seed ngẫu nhiên mới, không tái dùng SID cũ."""
    now = get_request_store().now()
    sid = _new_sid()
    id_hash = _sid_hash(sid)
    seed = _new_seed()
    with transaction() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO sessions (id_hash, user_id, csrf_token, captcha_answer, created_at, last_seen) "
                "VALUES (%s, NULL, %s, NULL, %s, %s)",
                (id_hash, seed, now, now),
            )
    _issue_cookie(sid)
    ss = ServerSession(id_hash=id_hash, user_id=None, csrf_seed=seed, created_at=now, last_seen=now, is_new=True)
    _set_request_session(ss)
    return ss


# ---------------------------------------------------------------------------
# Rotation sau khi xác thực thành công (B.6, CR-06)
# ---------------------------------------------------------------------------


def rotate_authenticated_session(user_id: int) -> ServerSession:
    """Tuần tự hóa theo user bằng transaction + row lock, xóa phiên cũ, tạo SID/seed mới.

    Phải được gọi sau khi password verification thành công. Chỉ phát cookie mới SAU COMMIT.
    """
    with transaction() as conn:
        with conn.cursor() as cur:
            # Khóa row user để tuần tự hóa mọi rotation đồng thời của cùng user.
            cur.execute("SELECT id FROM users WHERE id = %s FOR UPDATE", (user_id,))
            if cur.fetchone() is None:
                raise RuntimeError("user không tồn tại khi rotation")
            ss = _rotate_in_transaction(cur, user_id)
    # Chỉ sau COMMIT mới phát cookie mới.
    _publish_rotation(ss)
    return ss


def _rotate_in_transaction(cur, user_id: int) -> ServerSession:
    """Bước rotation bên trong transaction đã khóa row user: xóa phiên cũ, chèn phiên mới.

    Dùng chung cho rotate độc lập và luồng xác thực nguyên tử (CR-20); KHÔNG phát cookie.
    """
    now = get_request_store().now()
    current = get_server_session()
    current_hash = current.id_hash if current is not None else None
    new_sid = _new_sid()
    new_hash = _sid_hash(new_sid)
    new_seed = _new_seed()
    # Xóa phiên guest hiện tại của trình duyệt + mọi authenticated session cũ của user.
    if current_hash is not None:
        cur.execute("DELETE FROM sessions WHERE id_hash = %s", (current_hash,))
    cur.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
    cur.execute(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, captcha_answer, created_at, last_seen) "
        "VALUES (%s, %s, %s, NULL, %s, %s)",
        (new_hash, user_id, new_seed, now, now),
    )
    return ServerSession(
        id_hash=new_hash,
        user_id=user_id,
        csrf_seed=new_seed,
        created_at=now,
        last_seen=now,
        is_new=True,
        raw_sid=new_sid,
    )


def _publish_rotation(ss: ServerSession) -> None:
    """Phát cookie + trạng thái request-local SAU COMMIT của transaction tạo phiên."""
    assert ss.raw_sid is not None
    _issue_cookie(ss.raw_sid)
    _set_request_session(ss)


# ---------------------------------------------------------------------------
# Thu hồi (B.7)
# ---------------------------------------------------------------------------


def revoke_session() -> bool:
    """Xóa row phiên hiện tại; trả True nếu đã thu hồi. Chỉ xóa cookie khi thu hồi thành công."""
    ss = get_server_session()
    revoked = True
    if ss is not None:
        try:
            with transaction() as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM sessions WHERE id_hash = %s", (ss.id_hash,))
        except Exception as exc:
            log.error("session revoke failed: %s", type(exc).__name__)
            revoked = False
    if revoked:
        _clear_cookie()
        _set_request_session(None)
    return revoked


# ---------------------------------------------------------------------------
# Cleanup giới hạn (B.9)
# ---------------------------------------------------------------------------


def cleanup_expired_sessions(batch_limit: int = 20) -> int:
    """Dọn tối đa batch_limit row hết hạn (idle hoặc absolute) theo điều kiện, mọi SQL dialect.

    Chọn trước một lô nhỏ rồi xóa theo khóa chính: không cần LIMIT trên DELETE,
    tương thích cả MySQL và SQLite, không quét/xóa toàn bộ bảng, không cần background worker.
    """
    store = get_request_store()
    now = store.now()
    idle_cutoff = now - store.idle_timeout_ms
    absolute_cutoff = now - store.absolute_timeout_ms
    # CAST để SQLite/MySQL cùng hiểu LIMIT là số nguyên tham số hóa.
    rows = query_all(
        "SELECT id_hash FROM sessions WHERE last_seen <= %s OR created_at <= %s "
        "ORDER BY last_seen ASC LIMIT %s",
        (idle_cutoff, absolute_cutoff, int(batch_limit)),
    )
    if not rows:
        return 0
    deleted = 0
    with transaction() as conn:
        with conn.cursor() as cur:
            for row in rows:
                # Điều kiện hết hạn lặp lại khi xóa để không xóa nhầm row vừa được touch.
                cur.execute(
                    "DELETE FROM sessions WHERE id_hash = %s AND (last_seen <= %s OR created_at <= %s)",
                    (row["id_hash"], idle_cutoff, absolute_cutoff),
                )
                deleted += int(cur.rowcount)
    return deleted
