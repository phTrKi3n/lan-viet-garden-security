#!/usr/bin/env python3
"""TV1 · DB-10: sinh CA riêng của dự án + chứng chỉ máy chủ MySQL để bắt buộc TLS và xác minh máy chủ.

- Khóa riêng sinh bằng thư viện `cryptography` (đã có trong requirements), không dùng giá trị cố định.
- Kết quả (đã gitignore, KHÔNG commit): ``certs/mysql/`` chứa ca.pem + chứng chỉ/khóa máy chủ (được mount
  vào container MySQL); khóa riêng CA nằm riêng ở ``certs/ca/`` và KHÔNG bao giờ mount vào container.
- Chứng chỉ máy chủ có SAN cho mọi tên mà ứng dụng/script dùng để kết nối (127.0.0.1, localhost,
  tên service/container) để client bật ``ssl_verify_identity`` (kiểm tra tên máy chủ) được.
- Mặc định từ chối ghi đè; dùng ``--force`` khi muốn thay (rotate) chứng chỉ.

Ví dụ:
    python scripts/tv1/gen_mysql_tls.py
    python scripts/tv1/gen_mysql_tls.py --force
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = REPO_ROOT / "certs"

# Tên ứng dụng/script dùng khi kết nối (host của PyMySQL phải khớp một SAN).
DNS_NAMES = ("localhost", "mysql", "lanviet-mysql-84")
IP_ADDRESSES = ("127.0.0.1", "::1")

CA_DAYS = 730
SERVER_DAYS = 397  # dưới 398 ngày theo thông lệ chứng chỉ máy chủ
KEY_BITS = 3072


def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)


def _name(common_name: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lan Viet Garden (demo)"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def build_ca(now: dt.datetime) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = _new_key()
    subject = _name("Lan Viet Garden Demo MySQL CA")
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def build_server(
    now: dt.datetime, ca_key: rsa.RSAPrivateKey, ca_cert: x509.Certificate
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = _new_key()
    san = [x509.DNSName(name) for name in DNS_NAMES] + [
        x509.IPAddress(ipaddress.ip_address(ip)) for ip in IP_ADDRESSES
    ]
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name("lanviet-mysql-84"))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=SERVER_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def _write(path: Path, data: bytes, private: bool) -> None:
    """Ghi nguyên tử; khóa riêng tạo với quyền 0600 (trên POSIX)."""
    tmp = path.with_name(f".{path.name}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(tmp, flags, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


def _key_pem(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),  # mysqld không nhập được passphrase khi khởi động
    )


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # console Windows (cp1252) không in được tiếng Việt
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="Thư mục gốc ghi chứng chỉ (mặc định certs/)")
    parser.add_argument("--force", action="store_true", help="Ghi đè (rotate) chứng chỉ đang có")
    args = parser.parse_args(argv)

    base = Path(args.out).resolve()
    out = base / "mysql"
    targets = {name: out / name for name in ("ca.pem", "server-cert.pem", "server-key.pem")}
    targets["ca-key.pem"] = base / "ca" / "ca-key.pem"
    if any(p.exists() for p in targets.values()) and not args.force:
        print(f"Đã có chứng chỉ trong {out}. Dùng --force để thay mới.", file=sys.stderr)
        return 2
    out.mkdir(parents=True, exist_ok=True)
    targets["ca-key.pem"].parent.mkdir(parents=True, exist_ok=True)

    now = dt.datetime.now(dt.timezone.utc)
    ca_key, ca_cert = build_ca(now)
    server_key, server_cert = build_server(now, ca_key, ca_cert)

    _write(targets["ca.pem"], ca_cert.public_bytes(serialization.Encoding.PEM), private=False)
    _write(targets["ca-key.pem"], _key_pem(ca_key), private=True)
    _write(targets["server-cert.pem"], server_cert.public_bytes(serialization.Encoding.PEM), private=False)
    _write(targets["server-key.pem"], _key_pem(server_key), private=True)

    print(f"Đã sinh CA + chứng chỉ máy chủ MySQL vào {out}")
    print(f"  SAN: {', '.join(DNS_NAMES + IP_ADDRESSES)}")
    print(f"  Hết hạn máy chủ: {server_cert.not_valid_after_utc:%Y-%m-%d} · CA: {ca_cert.not_valid_after_utc:%Y-%m-%d}")
    print(f"  Khóa riêng CA: {targets['ca-key.pem']} (không mount vào container)")
    print("  Ứng dụng dùng MYSQL_SSL_CA=certs/mysql/ca.pem")
    return 0


if __name__ == "__main__":
    sys.exit(main())
