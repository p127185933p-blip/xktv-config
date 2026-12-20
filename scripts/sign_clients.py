pip install cryptography
#!/usr/bin/env python3
"""XKTV clients.json 離線 Ed25519 金鑰產生、簽章與驗證工具。"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def _restrict_file_permissions(path: Path) -> None:
    if os.name == "posix":
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)  # chmod 600


def cmd_keygen(args: argparse.Namespace) -> None:
    priv_path = Path(args.private_key).expanduser().resolve()
    pub_path = Path(args.public_key).expanduser().resolve()

    if priv_path.exists() and not args.force:
        raise SystemExit(f"私鑰已存在：{priv_path}（若確定覆蓋請加 --force）")

    # 強制提醒：不要把私鑰放在 Repo 目錄裡
    repo_root = Path(__file__).resolve().parent.parent
    try:
        priv_path.relative_to(repo_root)
        if not args.allow_in_repo:
            raise SystemExit(
                f"拒絕將私鑰寫入 Repo 目錄內 ({priv_path})！\n"
                "請改存於外部路徑，例如 ~/.config/xktv-keys/ed25519_private.pem"
            )
    except ValueError:
        pass

    password = ""
    if not args.no_password:
        pw1 = getpass.getpass("設定私鑰保護密碼（強烈建議，直接 Enter 可略過）：")
        if pw1:
            pw2 = getpass.getpass("再次輸入密碼確認：")
            if pw1 != pw2:
                raise SystemExit("兩次密碼不一致，已取消。")
            password = pw1

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    encryption = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password
        else serialization.NoEncryption()
    )

    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
    )
    _restrict_file_permissions(priv_path)

    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    raw_pub_b64 = base64.b64encode(
        pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    print(f"[OK] 私鑰已儲存（請妥善離線備份，切勿上傳 Git）：{priv_path}")
    print(f"[OK] 公鑰已儲存（可提交至 Git Repo）：{pub_path}")
    print(f"[Flutter/Dart 用] RAW 32-byte Ed25519 公鑰 (Base64):\n{raw_pub_b64}")


def _load_private_key(priv_path: Path) -> Ed25519PrivateKey:
    pem = priv_path.read_bytes()
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except TypeError:
        pw = getpass.getpass("輸入私鑰密碼：").encode("utf-8")
        key = serialization.load_pem_private_key(pem, password=pw)

    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("錯誤：提供的金鑰不是 Ed25519 私鑰。")
    return key


def cmd_sign(args: argparse.Namespace) -> None:
    priv_path = Path(args.private_key).expanduser().resolve()
    data_path = Path(args.file).resolve()
    sig_path = Path(args.output or f"{data_path}.sig").resolve()

    key = _load_private_key(priv_path)
    raw_bytes = data_path.read_bytes()
    if b"\r\n" in raw_bytes:
        raise SystemExit(
            f"偵測到 {data_path} 含有 CRLF (\\r\\n) 換行，請先轉為 LF 再簽章，避免 Git 換行後驗簽失敗。"
        )

    signature = key.sign(raw_bytes)
    sig_b64 = base64.b64encode(signature).decode("ascii")
    with sig_path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(sig_b64 + "\n")

    print(f"[OK] 已簽章 {data_path.name} ({len(raw_bytes)} bytes) -> {sig_path}")


def cmd_verify(args: argparse.Namespace) -> None:
    pub_path = Path(args.public_key).expanduser().resolve()
    data_path = Path(args.file).resolve()
    sig_path = Path(args.sig or f"{data_path}.sig").resolve()

    pub = serialization.load_pem_public_key(pub_path.read_bytes())
    if not isinstance(pub, Ed25519PublicKey):
        raise SystemExit("錯誤：提供的金鑰不是 Ed25519 公鑰。")

    raw_bytes = data_path.read_bytes()
    sig_text = sig_path.read_text(encoding="utf-8").strip()
    sig_bytes = base64.b64decode(sig_text, validate=True)
    if len(sig_bytes) != 64:
        raise SystemExit(f"簽章長度異常：{len(sig_bytes)} bytes（預期 64 bytes）")

    try:
        pub.verify(sig_bytes, raw_bytes)
    except InvalidSignature as exc:
        raise SystemExit(f"[FAIL] Ed25519 簽章驗證失敗：{exc}") from exc

    print(f"[OK] {data_path.name} Ed25519 簽章驗證通過。")


def main() -> None:
    parser = argparse.ArgumentParser(description="XKTV clients.json Ed25519 簽章工具")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("keygen", help="產生 Ed25519 金鑰對")
    p_gen.add_argument(
        "--private-key",
        default="~/.config/xktv-keys/ed25519_private.pem",
        help="私鑰輸出路徑（建議放在 Repo 外）",
    )
    p_gen.add_argument(
        "--public-key", default="config/clients.pub.pem", help="公鑰輸出路徑"
    )
    p_gen.add_argument("--no-password", action="store_true")
    p_gen.add_argument("--allow-in-repo", action="store_true")
    p_gen.add_argument("--force", action="store_true")
    p_gen.set_defaults(func=cmd_keygen)

    p_sign = sub.add_parser("sign", help="對 clients.json 進行離線簽章")
    p_sign.add_argument(
        "--private-key",
        default="~/.config/xktv-keys/ed25519_private.pem",
        help="私鑰路徑",
    )
    p_sign.add_argument("--file", default="config/clients.json")
    p_sign.add_argument("--output", default=None)
    p_sign.set_defaults(func=cmd_sign)

    p_ver = sub.add_parser("verify", help="本機驗證 clients.json.sig")
    p_ver.add_argument("--public-key", default="config/clients.pub.pem")
    p_ver.add_argument("--file", default="config/clients.json")
    p_ver.add_argument("--sig", default=None)
    p_ver.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
