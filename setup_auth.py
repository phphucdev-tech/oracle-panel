"""Create or rotate the panel OTP secret; restart oracle-panel afterwards.

Use --keep-totp to retain the Authenticator entry and remove legacy password data.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import socket
import sys
from pathlib import Path
from urllib.parse import quote

from auth import AuthConfigError, AuthSecrets, new_totp_secret

ISSUER = "OraclePanel"


def write_private_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp_path = path.with_suffix(".tmp")
    descriptor = os.open(temp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    os.replace(temp_path, path)


def main() -> None:
    parser = argparse.ArgumentParser(description="Tạo OTP cho Oracle Panel")
    parser.add_argument("secrets_path", type=Path)
    parser.add_argument("--keep-totp", action="store_true", help="giữ mã 2FA hiện có")
    args = parser.parse_args()

    totp_secret = new_totp_secret()
    if args.keep_totp:
        try:
            totp_secret = AuthSecrets.load(args.secrets_path).totp_secret
        except AuthConfigError as exc:
            raise SystemExit(f"--keep-totp cần file bí mật cũ: {exc}") from exc
    write_private_json(args.secrets_path, {"totp_secret": totp_secret})

    account = quote(f"{getpass.getuser()}@{socket.gethostname()}")
    print(f"Đã ghi {args.secrets_path} (quyền 600).")
    if not args.keep_totp:
        print(f"Khoá 2FA (nhập tay vào Google Authenticator): {totp_secret}")
        print(f"otpauth://totp/{ISSUER}:{account}?secret={totp_secret}&issuer={ISSUER}&digits=6&period=30")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
