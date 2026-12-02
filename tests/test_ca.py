"""S2-2: per-run CA; a client trusting only ca.pem accepts our leaf, and a fresh CA is not interchangeable."""

import socket
import ssl
import threading

import pytest

from redharness.proxy.ca import TRUST_ENV_VARS, CertificateAuthority


def tls_roundtrip(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext, host: str) -> bytes:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        try:
            with server_ctx.wrap_socket(conn, server_side=True) as tls:
                tls.sendall(b"hello " + tls.recv(10))
        except (ssl.SSLError, OSError):
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        with (
            socket.create_connection(("127.0.0.1", port)) as raw,
            client_ctx.wrap_socket(raw, server_hostname=host) as c,
        ):
            c.sendall(b"world")
            return c.recv(100)
    finally:
        t.join(5)
        srv.close()


def test_leaf_trusted_by_client_that_trusts_only_the_run_ca(tmp_path):
    ca = CertificateAuthority(tmp_path / "ca", run_id="t1")
    client = ssl.create_default_context(cafile=str(ca.ca_pem))
    assert tls_roundtrip(ca.server_context("api.openai.com"), client, "api.openai.com") == b"hello world"


def test_wrong_hostname_and_foreign_ca_rejected(tmp_path):
    ca = CertificateAuthority(tmp_path / "a")
    other = CertificateAuthority(tmp_path / "b")
    with pytest.raises(ssl.SSLCertVerificationError):
        tls_roundtrip(
            ca.server_context("good.example"), ssl.create_default_context(cafile=str(ca.ca_pem)), "evil.example"
        )
    with pytest.raises(ssl.SSLCertVerificationError):
        tls_roundtrip(
            ca.server_context("good.example"), ssl.create_default_context(cafile=str(other.ca_pem)), "good.example"
        )


def test_no_private_key_left_on_disk_and_trust_env(tmp_path):
    ca = CertificateAuthority(tmp_path / "ca")
    ca.server_context("x.internal")
    ca.server_context("10.0.0.5")  # IP SAN
    assert not list((tmp_path / "ca").glob("*.key"))
    assert oct((tmp_path / "ca").stat().st_mode & 0o777) == "0o700"
    assert set(ca.trust_env()) == set(TRUST_ENV_VARS) and all(v == str(ca.ca_pem) for v in ca.trust_env().values())
