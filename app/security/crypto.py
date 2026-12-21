from __future__ import annotations

import ipaddress
import logging
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import keyring
from cryptography import x509
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

logger = logging.getLogger(__name__)

KEYRING_SERVICE = "strix-console"
KEYRING_FERNET_USER = "fernet-master-key"
KEYRING_SESSION_USER = "session-signing-key"


class SecretManager:
    """Encrypts sensitive values (e.g., Gemini API key) with Fernet.

    Master keys are stored in Windows Credential Manager via ``keyring``.
    If ``keyring`` is unavailable (e.g., isolated test environments), falls back
    to a restricted key file in ``fallback_dir``.
    """

    def __init__(self, fallback_dir: Path, use_keyring: bool = True) -> None:
        self._fallback_dir = fallback_dir
        self._use_keyring = use_keyring
        self._fernet_key: bytes | None = None
        self._session_key: str | None = None

    def _get_or_create_secret(self, account: str, generator: Callable[[], str]) -> str:
        if self._use_keyring:
            try:
                existing = keyring.get_password(KEYRING_SERVICE, account)
                if existing:
                    return existing
                new_val: str = generator()
                keyring.set_password(KEYRING_SERVICE, account, new_val)
                return new_val
            except Exception as exc:
                logger.warning("Keyring unavailable for %s, using local fallback: %s", account, exc)

        self._fallback_dir.mkdir(parents=True, exist_ok=True)
        key_file = self._fallback_dir / f".{account}.key"
        if key_file.exists():
            return key_file.read_text(encoding="utf-8").strip()
        new_val = generator()
        key_file.write_text(new_val, encoding="utf-8")
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return new_val

    def _get_fernet(self) -> Fernet:
        if self._fernet_key is None:
            raw = self._get_or_create_secret(
                KEYRING_FERNET_USER,
                lambda: Fernet.generate_key().decode("ascii"),
            )
            self._fernet_key = raw.encode("ascii")
        return Fernet(self._fernet_key)

    def get_session_secret(self) -> str:
        if self._session_key is None:
            self._session_key = self._get_or_create_secret(
                KEYRING_SESSION_USER,
                lambda: Fernet.generate_key().decode("ascii"),
            )
        return self._session_key

    def encrypt(self, plaintext: str) -> str:
        token = self._get_fernet().encrypt(plaintext.encode("utf-8"))
        return token.decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        try:
            raw = self._get_fernet().decrypt(ciphertext.encode("ascii"))
            return raw.decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Unable to decrypt secret with current master key") from exc


def ensure_localhost_tls_cert(certs_dir: Path) -> tuple[Path, Path]:
    """Generate a self-signed TLS certificate for 127.0.0.1 / localhost if absent."""
    certs_dir.mkdir(parents=True, exist_ok=True)
    cert_path = certs_dir / "localhost.crt"
    key_path = certs_dir / "localhost.key"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Strix Console Local"),
        ]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_bytes = cert.public_bytes(serialization.Encoding.PEM)

    key_path.write_bytes(key_bytes)
    cert_path.write_bytes(cert_bytes)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return cert_path, key_path
