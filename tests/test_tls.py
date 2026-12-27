"""
Which certificate authorities are trusted.
"""

import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from turnstile.tls import trust


def test_own_certificates_are_added(tmp_path: Path) -> None:
    """
    Ensure public websites stay trusted next to the operator's authority.
    """
    usual = len(trust().get_ca_certs())
    first = Path(certifi.where()).read_text().split("-----END")[0]
    assert usual > 100
    own = tmp_path / "own"
    own.mkdir()
    with pytest.raises(ValueError, match="contains no"):
        trust([own])
    (own / "ca.pem").write_text(_authority())
    assert len(trust([own]).get_ca_certs()) == usual + 1
    (own / "ca.pem").write_text(first)
    with pytest.raises(ValueError, match="ca.pem"):
        trust([own])
    assert trust().verify_mode is ssl.CERT_REQUIRED


def _authority() -> str:
    """
    Return the certificate of a new authority.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Own")])
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
