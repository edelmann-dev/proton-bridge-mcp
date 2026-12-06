"""TLS for the Bridge connection: trust on first use, then a pinned certificate.

Bridge presents a self-signed certificate (CN and SAN = 127.0.0.1) that lives in
its encrypted vault. ``setup`` reads the certificate Bridge presents on loopback
once (the only handshake that does not verify, and it never carries
credentials), shows its SHA-256 fingerprint, and stores the PEM. Every later
connection verifies the server against exactly that certificate, checks the
host name, and compares the fingerprint again.
"""

from __future__ import annotations

import hashlib
import socket
import ssl

from .config import require_loopback

TIMEOUT = 15.0


class TLSPinError(Exception):
    """The server's certificate does not match the pinned one."""


def fingerprint_der(der: bytes) -> str:
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def fingerprint_pem(pem: str) -> str:
    return fingerprint_der(ssl.PEM_cert_to_DER_cert(pem))


def _read_line(sock: socket.socket) -> bytes:
    buf = b""
    while not buf.endswith(b"\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
        if len(buf) > 8192:
            raise ConnectionError("server line too long")
    return buf


def fetch_presented_cert(host: str, port: int) -> str:
    """Return the PEM certificate the IMAP server presents after STARTTLS.

    Trust on first use: this handshake does not verify the certificate (there is
    nothing to verify it against yet). It runs only during ``setup``/``repin``,
    only to loopback, and sends no credentials.
    """
    require_loopback(host)
    with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
        greeting = _read_line(raw)
        if not greeting.startswith(b"* OK"):
            raise ConnectionError(f"unexpected IMAP greeting: {greeting[:80]!r}")
        raw.sendall(b"pbm0 STARTTLS\r\n")
        while True:
            line = _read_line(raw)
            if line.startswith(b"pbm0 "):
                if not line.startswith(b"pbm0 OK"):
                    raise ConnectionError(f"STARTTLS refused: {line[:80]!r}")
                break
        tofu = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tofu.minimum_version = ssl.TLSVersion.TLSv1_2
        tofu.check_hostname = False
        tofu.verify_mode = ssl.CERT_NONE  # TOFU read of the cert only; see docstring.
        with tofu.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ConnectionError("server presented no certificate")
    return ssl.DER_cert_to_PEM_cert(der)


def pinned_context(pem: str) -> ssl.SSLContext:
    """An SSL context that trusts only the pinned certificate and checks the host name."""
    if "BEGIN CERTIFICATE" not in pem:
        raise TLSPinError("no pinned certificate; run `proton-bridge-mcp setup`")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # no system CAs: only the pinned certificate
    ctx.load_verify_locations(cadata=pem)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def check_peer(tls_sock: ssl.SSLSocket, expected_fingerprint: str) -> None:
    der = tls_sock.getpeercert(binary_form=True)
    if not der:
        raise TLSPinError("server presented no certificate")
    actual = fingerprint_der(der)
    if actual != expected_fingerprint.upper():
        raise TLSPinError(
            f"Bridge certificate fingerprint {actual} does not match the pinned {expected_fingerprint}. "
            "If you reset or reinstalled Bridge, run `proton-bridge-mcp repin` in a terminal."
        )
