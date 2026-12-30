"""Reads the signing certificate: who signed the app, how strongly, and whether it is a debug key."""
import warnings
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.utils import CryptographyDeprecationWarning

from app.analysis.apk_extractor import ApkContents
from app.analysis.risk_engine import finding

# Silence harmless warnings from older/non-standard APK signing certificates
warnings.filterwarnings(
    "ignore",
    message=".*PKCS#7 certificates could not be parsed as DER.*",
    category=UserWarning,
)
warnings.filterwarnings(
    "ignore",
    message=".*Attribute's length must be >= 2 and <= 2.*",
    category=UserWarning,
)
warnings.filterwarnings(
    "ignore",
    category=CryptographyDeprecationWarning,
)


def _describe(cert) -> dict:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_bits = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_bits = "EC", key.key_size
    else:
        key_type, key_bits = type(key).__name__, 0
    try:
        hash_name = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
    except Exception:
        hash_name = "unknown"
    valid_from = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    valid_to = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "self_signed": cert.subject == cert.issuer,
        "serial": format(cert.serial_number, "x"),
        "valid_from": valid_from.date().isoformat(),
        "valid_to": valid_to.date().isoformat(),
        "expired": valid_to < datetime.now(timezone.utc),
        "signature_hash": hash_name,
        "key_type": key_type,
        "key_bits": key_bits,
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


def analyze_certificate(contents: ApkContents) -> dict:
    certificates, findings = [], []
    for file_name, data in contents.certificates.items():
        try:
            certificates += [_describe(c) for c in pkcs7.load_der_pkcs7_certificates(data)]
        except Exception:
            findings.append(finding("certificate", "medium", f"Could not read certificate {file_name}", "The signature file is damaged or unusual."))

    for cert in certificates:
        subject = cert["subject"].lower()
        if "android debug" in subject:
            findings.append(finding("certificate", "high", "Signed with the Android debug key", "Debug keys are public. Anyone can sign a fake update with the same key.", points=12))
        if cert["signature_hash"] == "md5":
            findings.append(finding("certificate", "medium", "Weak signature hash (MD5)", "MD5 can be forged.", points=5))
        elif cert["signature_hash"] == "sha1":
            findings.append(finding("certificate", "low", "Old signature hash (SHA-1)", "Common on older apps; newer apps use SHA-256.", points=2))
        if cert["key_type"] == "RSA" and 0 < cert["key_bits"] < 2048:
            findings.append(finding("certificate", "medium", f"Short RSA key ({cert['key_bits']} bits)", "Keys under 2048 bits are considered weak.", points=5))
        if cert["expired"]:
            findings.append(finding("certificate", "low", "Certificate has expired", f"Valid until {cert['valid_to']}."))
        if subject.count("unknown") >= 3:
            findings.append(finding("certificate", "low", "Certificate has no real owner details", "Every field says 'Unknown'."))

    schemes = []
    if certificates:
        schemes.append("v1 (JAR)")
    if contents.has_signing_block:
        schemes.append("v2+ (APK Signature Block)")
    if not schemes:
        findings.append(finding("certificate", "high", "App is not signed", "Android refuses to install unsigned apps. This file was tampered with or stripped.", points=12))
    elif not certificates:
        findings.append(finding("certificate", "info", "Certificate details unavailable", "This APK uses only v2+ signing, so the certificate is not in META-INF."))

    return {"certificates": certificates, "schemes": schemes, "findings": findings}
