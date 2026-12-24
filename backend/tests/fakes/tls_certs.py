"""A throw-away test PKI and server-side TLS contexts for the network fakes.

`make_pki()` builds a CA ("VibeScan Test CA") and the leaf certificates the TLS checks need:
valid, self-signed, expired, expiring in 7 days, wrong host, a 1024-bit key and (when the
library still signs with it) SHA-1. Every key is RSA-2048 except `rsa1024`. Leaves carry the
SAN `DNS:localhost, IP:127.0.0.1` except `wrong_host` (`DNS:other.test`). Nothing here is
secret: the keys live only in memory and in a temporary directory while a context loads them.
"""

from __future__ import annotations

import ipaddress
import ssl
import tempfile
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_NAME = "VibeScan Test CA"
DEFAULT_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"
_DAY = timedelta(days=1)


@dataclass(frozen=True)
class CertPair:
    """One certificate and its private key: PEM for both, plus the certificate's DER."""

    cert_pem: bytes
    key_pem: bytes
    der: bytes


@dataclass(frozen=True)
class TestPki:
    """The CA certificate and every leaf; `sha1` is None when the library refuses SHA-1."""

    __test__ = False  # not a pytest test class

    ca_pem: bytes
    valid: CertPair
    self_signed: CertPair
    expired_self_signed: CertPair
    expiring_7d: CertPair
    wrong_host: CertPair
    rsa1024: CertPair
    sha1: CertPair | None


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _san(*dns: str, ips: tuple[str, ...] = ()) -> x509.SubjectAlternativeName:
    names: list[x509.GeneralName] = [x509.DNSName(d) for d in dns]
    names += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]
    return x509.SubjectAlternativeName(names)


LOCAL_SAN = _san("localhost", ips=("127.0.0.1",))


def _pair(cert: x509.Certificate, key: rsa.RSAPrivateKey) -> CertPair:
    return CertPair(
        cert_pem=cert.public_bytes(serialization.Encoding.PEM),
        key_pem=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        der=cert.public_bytes(serialization.Encoding.DER),
    )


def _cert(
    key: rsa.RSAPrivateKey,
    *,
    subject: x509.Name,
    issuer: x509.Name,
    issuer_key: rsa.RSAPrivateKey,
    not_before: datetime,
    not_after: datetime,
    san: x509.SubjectAlternativeName | None,
    ca: bool = False,
    algorithm: hashes.HashAlgorithm | None = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=not ca,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    if san is not None:
        builder = builder.add_extension(san, critical=False)
    return builder.sign(issuer_key, algorithm or hashes.SHA256())


def make_pki(now: datetime | None = None) -> TestPki:
    """Build the CA and every leaf, valid from one day before `now` (UTC) unless stated."""
    now = now or datetime.now(UTC)
    ca_key = _key()
    ca_subject = _name(CA_NAME)
    ca_cert = _cert(
        ca_key,
        subject=ca_subject,
        issuer=ca_subject,
        issuer_key=ca_key,
        not_before=now - _DAY,
        not_after=now + timedelta(days=3650),
        san=None,
        ca=True,
    )
    leaf = _name("localhost")

    def signed(
        days: int,
        *,
        bits: int = 2048,
        san: x509.SubjectAlternativeName = LOCAL_SAN,
        subject: x509.Name = leaf,
        algorithm: hashes.HashAlgorithm | None = None,
    ) -> CertPair:
        key = _key(bits)
        cert = _cert(
            key,
            subject=subject,
            issuer=ca_subject,
            issuer_key=ca_key,
            not_before=now - _DAY,
            not_after=now + timedelta(days=days),
            san=san,
            algorithm=algorithm,
        )
        return _pair(cert, key)

    def self_signed(not_before: datetime, not_after: datetime) -> CertPair:
        key = _key()
        cert = _cert(
            key,
            subject=leaf,
            issuer=leaf,
            issuer_key=key,
            not_before=not_before,
            not_after=not_after,
            san=LOCAL_SAN,
        )
        return _pair(cert, key)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            sha1: CertPair | None = signed(90, algorithm=hashes.SHA1())
    except (UnsupportedAlgorithm, ValueError, TypeError):
        sha1 = None

    return TestPki(
        ca_pem=ca_cert.public_bytes(serialization.Encoding.PEM),
        valid=signed(90),
        self_signed=self_signed(now - _DAY, now + timedelta(days=90)),
        expired_self_signed=self_signed(now - timedelta(days=60), now - _DAY),
        expiring_7d=signed(7),
        wrong_host=signed(90, san=_san("other.test"), subject=_name("other.test")),
        rsa1024=signed(90, bits=1024),
        sha1=sha1,
    )


def server_context(
    pair: CertPair,
    *,
    min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2,
    max_version: ssl.TLSVersion | None = None,
    ciphers: str = DEFAULT_CIPHERS,
    require_sni: bool = False,
) -> ssl.SSLContext:
    """A server context for `pair` at OpenSSL security level 0 (so weak keys can be served).

    `require_sni` refuses a ClientHello without a server name (`unrecognized_name` alert).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.0 / 1.1 on purpose
        ctx.minimum_version = min_version
        if max_version is not None:
            ctx.maximum_version = max_version
    # Before the chain is loaded: OpenSSL checks the key against the level at load time.
    ctx.set_ciphers(f"{ciphers}:@SECLEVEL=0")
    with tempfile.TemporaryDirectory(prefix="vibescan-pki-") as tmp:
        cert_path, key_path = Path(tmp) / "cert.pem", Path(tmp) / "key.pem"
        cert_path.write_bytes(pair.cert_pem)
        key_path.write_bytes(pair.key_pem)
        ctx.load_cert_chain(cert_path, key_path)
    if require_sni:

        def refuse_nameless(_obj: object, name: str | None, _ctx: ssl.SSLContext) -> int | None:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME if name is None else None

        ctx.sni_callback = refuse_nameless
    return ctx
