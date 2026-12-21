"""Launch Strix Console locally over HTTPS bound strictly to 127.0.0.1."""

from __future__ import annotations

import uvicorn

from app.config import get_settings
from app.security.crypto import ensure_localhost_tls_cert


def main() -> None:
    settings = get_settings()
    settings.ensure_dirs()
    if settings.tls_enabled:
        cert_path, key_path = ensure_localhost_tls_cert(settings.certs_dir)
        print(f"Starting Strix Console on https://{settings.host}:{settings.port} (runner={settings.runner})")
        uvicorn.run(
            "app.main:app",
            host=settings.host,
            port=settings.port,
            ssl_certfile=str(cert_path),
            ssl_keyfile=str(key_path),
            log_level="info",
        )
    else:
        print(f"Starting Strix Console on http://{settings.host}:{settings.port} (runner={settings.runner}, TLS off)")
        uvicorn.run(
            "app.main:app",
            host=settings.host,
            port=settings.port,
            log_level="info",
        )


if __name__ == "__main__":
    main()
