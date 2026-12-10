import json
import subprocess
from pathlib import Path
from typing import Any
from .config import settings


class CppCoreError(RuntimeError):
    pass


def _run_cli(command: str, payload: dict[str, Any], cli_path: Path | None = None) -> dict[str, Any]:
    binary = cli_path or settings.resolved_cli_path
    if not binary.exists():
        raise CppCoreError(f"C++ receipt_cli binary not found at {binary}. Run 'make all' first.")

    proc = subprocess.run(
        [str(binary), command],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )

    stdout = proc.stdout.strip()
    if not stdout:
        raise CppCoreError(f"receipt_cli '{command}' produced no output (exit={proc.returncode}): {proc.stderr.strip()}")

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CppCoreError(f"receipt_cli '{command}' returned invalid JSON") from exc

    if not data.get("ok", False):
        raise CppCoreError(data.get("error", f"receipt_cli '{command}' failed"))
    return data


def cli_keygen(key_path: Path, passphrase: str) -> dict[str, Any]:
    return _run_cli("keygen", {"keyPath": str(key_path), "passphrase": passphrase})


def cli_fingerprint(public_key_b64: str) -> str:
    res = _run_cli("fingerprint", {"publicKeyB64": public_key_b64})
    return str(res["fingerprint"])


def cli_sign(key_path: Path, passphrase: str, receipt: dict[str, Any]) -> dict[str, Any]:
    return _run_cli("sign", {"keyPath": str(key_path), "passphrase": passphrase, "receipt": receipt})


def cli_decode(payload_b64: str) -> dict[str, Any]:
    return _run_cli("decode", {"payloadB64": payload_b64})


def cli_parse_qr(compact_qr: str) -> dict[str, Any]:
    return _run_cli("parse-qr", {"compactQr": compact_qr})


def cli_verify(
    public_key_b64: str,
    payload_b64: str | None = None,
    signature_b64: str | None = None,
    compact_qr: str | None = None,
) -> dict[str, Any]:
    req: dict[str, Any] = {"publicKeyB64": public_key_b64}
    if compact_qr is not None:
        req["compactQr"] = compact_qr
    else:
        req["payloadB64"] = payload_b64
        req["signatureB64"] = signature_b64
    return _run_cli("verify", req)
