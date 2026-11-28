"""Real Live TLS 1.3 & RFC 10024 Post-Quantum Hybrid ML-KEM Scanner.

Supports:
  1. Live OpenSSL 3.5+ / 4.1.0 TLS 1.3 hybrid handshake probing (`X25519MLKEM768`,
     `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, classical `X25519`/`P-256`), X.509 certificate
     validity/key-size extraction, and HSTS header inspection.
  2. Pure-Python RFC 8446 / RFC 10024 TLS 1.3 wire ClientHello builder & ServerHello key_share
     parser (IANA codepoints `0x11EC`, `0x11EB`, `0x11ED`, `0x001D`, `0x0017`), enabling portable
     group-negotiation audits without external libraries.
  3. Strict SSRF protection blocking loopback, RFC1918, link-local, and multicast targets.
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import re
import shutil
import socket
import struct
import subprocess
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .core import (
    EXPOSURE_LABELS,
    RISK_CONSTANTS_FRAC,
    SurfaceAuditResult,
    assert_not_secret_material,
    risk_grade,
    survival_score,
)

# Official IANA TLS Supported Groups Registry (RFC 10024, Aug 2026)
IANA_TLS_GROUPS: Dict[int, str] = {
    0x11EC: "X25519MLKEM768",      # RFC 10024 Primary Web Hybrid (X25519 + FIPS 203 ML-KEM-768)
    0x11EB: "SecP256r1MLKEM768",   # RFC 10024 NIST P-256 + ML-KEM-768
    0x11ED: "SecP384r1MLKEM1024",  # RFC 10024 NIST P-384 + ML-KEM-1024
    0x6399: "X25519Kyber768Draft00",  # Pre-standard draft (legacy Chrome/Cloudflare 2024)
    0x001D: "X25519",
    0x001E: "X448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
}

RFC10024_HYBRID_GROUPS = frozenset({
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
})


def _find_openssl_binary() -> str:
    """Prefer Homebrew OpenSSL 3.5+/4.x (native ML-KEM support) over macOS LibreSSL."""
    for cand in ("/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", shutil.which("openssl") or "openssl"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return "openssl"


def parse_host_port(target: str) -> Tuple[str, int]:
    """Normalize URL or host[:port] into `(hostname, port)`."""
    s = target.strip()
    s = re.sub(r"^https?://", "", s, flags=re.IGNORECASE)
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in s and not s.startswith("["):
        host, port_s = s.rsplit(":", 1)
        port = int(port_s)
    else:
        host, port = s, 443
    host = host.lower().strip(".")
    if not host or "." not in host or not re.match(r"^[a-z0-9.-]+$", host):
        raise ValueError(f"Invalid hostname: {target!r}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port: {port}")
    return host, port


def assert_public_hostname(host: str, port: int = 443) -> str:
    """Resolve hostname and block loopback / RFC1918 / link-local / multicast (SSRF guard)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"DNS resolution failed for {host}")
    first_ip = ""
    for family, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"SSRF BLOCK: Refusing to probe non-public IP {ip_str} for {host}")
        if not first_ip:
            first_ip = ip_str
    return first_ip


# ---------------------------------------------------------------------------
# Pure-Python RFC 8446 / RFC 10024 Wire ClientHello & ServerHello Parser
# ---------------------------------------------------------------------------
def build_tls13_client_hello(
    hostname: str,
    offer_groups: Tuple[int, ...] = (0x11EC, 0x11EB, 0x11ED, 0x001D, 0x0017),
) -> bytes:
    """Build a valid RFC 8446 + RFC 10024 TLS 1.3 ClientHello offering hybrid ML-KEM groups.

    Note: Offers an X25519 key_share while listing X25519MLKEM768 first in `supported_groups`.
    Servers supporting RFC 10024 either accept X25519 or reply with a TLS 1.3 HelloRetryRequest
    explicitly requesting `selected_group = 0x11EC` (`X25519MLKEM768`) in extension `0x0033`!
    """
    client_random = os.urandom(32)
    session_id = os.urandom(32)
    ciphers = struct.pack("!HHHHH", 0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B)
    host_b = hostname.encode("ascii")

    # Extension 0x0000: SNI
    sni_entry = struct.pack("!BH", 0, len(host_b)) + host_b
    sni_body = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_body)) + sni_body

    # Extension 0x000A: supported_groups
    groups_bytes = b"".join(struct.pack("!H", g) for g in offer_groups)
    sg_body = struct.pack("!H", len(groups_bytes)) + groups_bytes
    ext_sg = struct.pack("!HH", 0x000A, len(sg_body)) + sg_body

    # Extension 0x002B: supported_versions (TLS 1.3, TLS 1.2)
    sv_body = struct.pack("!BHH", 4, 0x0304, 0x0303)
    ext_sv = struct.pack("!HH", 0x002B, len(sv_body)) + sv_body

    # Extension 0x000D: signature_algorithms
    sig_algs = struct.pack("!HHHHHHHH", 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)
    sa_body = struct.pack("!H", len(sig_algs)) + sig_algs
    ext_sa = struct.pack("!HH", 0x000D, len(sa_body)) + sa_body

    # Extension 0x0033: key_share (32-byte X25519 share; triggers HRR 0x11EC on PQ-preferring servers)
    ks_entry = struct.pack("!HH", 0x001D, 32) + os.urandom(32)
    ks_body = struct.pack("!H", len(ks_entry)) + ks_entry
    ext_ks = struct.pack("!HH", 0x0033, len(ks_body)) + ks_body

    extensions = ext_sni + ext_sg + ext_sv + ext_sa + ext_ks
    body = (
        struct.pack("!H", 0x0303)
        + client_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(ciphers))
        + ciphers
        + struct.pack("!BB", 1, 0)
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake
    return record


# RFC 8446 §4.1.3 HelloRetryRequest magic server_random
_HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def parse_tls_server_hello(record_bytes: bytes) -> Dict[str, Any]:
    """Parse raw TLS ServerHello / HelloRetryRequest bytes to extract version, cipher & key_share group."""
    if len(record_bytes) < 9 or record_bytes[0] != 22:
        raise ValueError("Not a TLS Handshake record")
    hs_type = record_bytes[5]
    if hs_type != 2:
        raise ValueError(f"Expected ServerHello (type 2), got handshake type {hs_type}")
    hs_len = int.from_bytes(record_bytes[6:9], "big")
    sh = record_bytes[9 : 9 + hs_len]
    if len(sh) < 38:
        raise ValueError("Truncated ServerHello body")

    legacy_ver = struct.unpack("!H", sh[0:2])[0]
    server_random = sh[2:34]
    is_hrr = server_random == _HRR_RANDOM
    sid_len = sh[34]
    idx = 35 + sid_len
    if idx + 3 > len(sh):
        raise ValueError("Truncated ServerHello after session_id")
    cipher_suite = struct.unpack("!H", sh[idx : idx + 2])[0]
    idx += 3  # skip cipher (2) + compression (1)

    negotiated_version = "TLSv1.2" if legacy_ver == 0x0303 else f"0x{legacy_ver:04x}"
    selected_group_id: Optional[int] = None
    selected_group_name: Optional[str] = None

    if idx + 2 <= len(sh):
        ext_total_len = struct.unpack("!H", sh[idx : idx + 2])[0]
        idx += 2
        end_ext = min(len(sh), idx + ext_total_len)
        while idx + 4 <= end_ext:
            ext_type, ext_len = struct.unpack("!HH", sh[idx : idx + 4])
            idx += 4
            ext_data = sh[idx : idx + ext_len]
            idx += ext_len
            if ext_type == 0x002B and len(ext_data) == 2:
                sv = struct.unpack("!H", ext_data)[0]
                if sv == 0x0304:
                    negotiated_version = "TLSv1.3"
                elif sv == 0x0303:
                    negotiated_version = "TLSv1.2"
            elif ext_type == 0x0033 and len(ext_data) >= 2:
                selected_group_id = struct.unpack("!H", ext_data[0:2])[0]
                selected_group_name = IANA_TLS_GROUPS.get(selected_group_id, f"0x{selected_group_id:04x}")

    return {
        "protocol": negotiated_version,
        "cipher_id": f"0x{cipher_suite:04x}",
        "is_hello_retry_request": is_hrr,
        "selected_group_id": f"0x{selected_group_id:04x}" if selected_group_id is not None else None,
        "selected_group": selected_group_name,
        "is_rfc10024_hybrid": selected_group_name in RFC10024_HYBRID_GROUPS,
    }


# ---------------------------------------------------------------------------
# OpenSSL 3.5+ / 4.1.0 Live Prober + HSTS Check
# ---------------------------------------------------------------------------
def _check_hsts(host: str, port: int, timeout: float = 6.0) -> bool:
    url = f"https://{host}" if port == 443 else f"https://{host}:{port}"
    req = urllib.request.Request(
        url,
        method="HEAD",
        headers={"User-Agent": "PQ-Audit/0.1.0 (+https://pq.wallstreetdebug.com)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return "strict-transport-security" in {k.lower() for k in resp.headers.keys()}
    except urllib.error.HTTPError as err:
        return "strict-transport-security" in {k.lower() for k in err.headers.keys()}
    except Exception:
        return False


def _probe_with_openssl(host: str, port: int, timeout: float = 10.0) -> Dict[str, Any]:
    openssl_bin = _find_openssl_binary()
    groups_arg = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384"
    cmd = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-groups",
        groups_arg,
        "-brief",
    ]
    # Run full verbose without -brief to capture certificate dates, issuer, key bits, negotiated group
    cmd_full = [
        openssl_bin,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        host,
        "-groups",
        groups_arg,
    ]
    proc = subprocess.run(
        cmd_full,
        input=b"Q\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    out = proc.stdout.decode("utf-8", errors="replace") + "\n" + proc.stderr.decode("utf-8", errors="replace")

    protocol_m = re.search(r"Protocol\s*:\s*(\S+)", out) or re.search(r"New,\s*(TLSv1\.\d),", out)
    protocol = protocol_m.group(1).strip() if protocol_m else "UNKNOWN"

    cipher_m = re.search(r"Cipher\s*(?:is|:)\s*(\S+)", out)
    cipher = cipher_m.group(1).strip() if cipher_m else "UNKNOWN"

    group_m = (
        re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
        or re.search(r"(?:Server|Peer) Temp Key:\s*([^\n]+)", out)
    )
    negotiated_group = group_m.group(1).strip() if group_m else "NONE"
    # Normalize OpenSSL strings like "X25519, 253 bits" or "ECDH, prime256v1, 256 bits"
    parts = [p.strip() for p in negotiated_group.split(",") if p.strip()]
    if len(parts) >= 2 and parts[0].upper() in ("ECDH", "DH"):
        clean_group = parts[1]
    else:
        clean_group = parts[0] if parts else "NONE"

    sig_m = re.search(r"Peer signature type:\s*(\S+)", out)
    peer_sig = sig_m.group(1).strip() if sig_m else "UNKNOWN"

    verify_m = re.search(r"Verify return code:\s*(\d+)\s*\(([^)]+)\)", out)
    verify_code = int(verify_m.group(1)) if verify_m else -1
    verify_msg = verify_m.group(2).strip() if verify_m else "unknown"

    # Extract leaf cert info via openssl x509 if PEM present
    cert_pem_m = re.search(r"(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)", out, re.DOTALL)
    cert_expired = False
    cert_not_after = ""
    cert_pubkey_bits = 0
    cert_issuer = ""
    if cert_pem_m:
        try:
            x509 = subprocess.run(
                [openssl_bin, "x509", "-noout", "-dates", "-issuer", "-text"],
                input=cert_pem_m.group(1).encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
                check=False,
            ).stdout.decode("utf-8", errors="replace")
            na_m = re.search(r"notAfter=(.+)", x509)
            if na_m:
                cert_not_after = na_m.group(1).strip()
                try:
                    dt = datetime.datetime.strptime(cert_not_after, "%b %d %H:%M:%S %Y %Z")
                    cert_expired = dt < datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
                except ValueError:
                    pass
            iss_m = re.search(r"issuer=(.+)", x509)
            if iss_m:
                cert_issuer = iss_m.group(1).strip()[:120]
            bits_m = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", x509)
            if bits_m:
                cert_pubkey_bits = int(bits_m.group(1))
        except Exception:
            pass

    if protocol == "UNKNOWN" and "CONNECTED" not in out:
        raise RuntimeError(f"TLS connection failed to {host}:{port}")

    return {
        "protocol": protocol,
        "cipher": cipher,
        "negotiated_group": clean_group,
        "negotiated_group_raw": negotiated_group,
        "is_rfc10024_hybrid": clean_group in RFC10024_HYBRID_GROUPS,
        "peer_signature_type": peer_sig,
        "cert_verify_code": verify_code,
        "cert_verify_msg": verify_msg,
        "cert_expired": cert_expired,
        "cert_not_after": cert_not_after,
        "cert_pubkey_bits": cert_pubkey_bits,
        "cert_issuer": cert_issuer,
        "openssl_binary": openssl_bin,
    }


def score_tls_observation(
    target: str,
    protocol: str,
    negotiated_group: str,
    cipher: str = "",
    has_hsts: bool = False,
    cert_expired: bool = False,
    cert_pubkey_bits: int = 256,
    peer_signature_type: str = "",
    cert_issuer: str = "",
    cert_not_after: str = "",
    resolved_ip: str = "",
    probe_method: str = "openssl",
) -> SurfaceAuditResult:
    """Deterministic Lean-4-calibrated scoring of a TLS domain observation."""
    is_hybrid = negotiated_group in RFC10024_HYBRID_GROUPS
    sig_low = peer_signature_type.lower()
    is_ec_sig = any(tok in sig_low for tok in ("ecdsa", "ed25519", "ed448"))
    weak_rsa = (
        not is_ec_sig
        and ("rsa" in sig_low or cert_pubkey_bits >= 1024)
        and 0 < cert_pubkey_bits < 2048
    )
    c_up = cipher.upper()
    non_pfs_rsa = (
        protocol == "TLSv1.2"
        and bool(c_up)
        and c_up != "UNKNOWN"
        and not any(tok in c_up for tok in ("ECDHE", "DHE", "TLS_AES", "TLS_CHACHA"))
    )
    deprecated_proto = protocol in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2")

    if cert_expired or deprecated_proto or weak_rsa or non_pfs_rsa:
        risk_q = RISK_CONSTANTS_FRAC["TLS_BROKEN"]
        level = 4
        reasons: List[str] = []
        if cert_expired:
            reasons.append("expired X.509 certificate")
        if deprecated_proto:
            reasons.append(f"deprecated protocol {protocol}")
        if weak_rsa:
            reasons.append(f"weak {cert_pubkey_bits}-bit key")
        if non_pfs_rsa:
            reasons.append(f"non-PFS RSA key exchange ({cipher})")
        reason_str = ", ".join(reasons)
        headline = f"CRITICAL Classical TLS Failure ({reason_str})"
        summary = (
            f"{target} exhibits an immediate classical TLS vulnerability ({reason_str}), "
            "exposing traffic to active classical interception or Bleichenbacher/ROBOT attacks today."
        )
        basis = "Level 4 CLASSICAL_COMPROMISE (immediate classical TLS / certificate failure)."
        action = [
            "URGENT: Renew/replace expired or weak certificates immediately (use ECDSA P-256 or RSA >= 2048).",
            "Disable TLS 1.0/1.1 and non-PFS RSA ciphers; enforce TLS 1.3.",
            "Enable RFC 10024 hybrid key exchange (X25519MLKEM768) via OpenSSL 3.5+, Cloudflare, or AWS CloudFront/ALB.",
        ]
    elif protocol == "TLSv1.3" and is_hybrid:
        risk_q = RISK_CONSTANTS_FRAC["TLS_PQ_HSTS"] if has_hsts else RISK_CONSTANTS_FRAC["TLS_PQ_NO_HSTS"]
        level = 0
        headline = f"Post-Quantum Hybrid TLS 1.3 Active ({negotiated_group})"
        summary = (
            f"{target} negotiated {protocol} with NIST FIPS 203 / RFC 10024 hybrid key exchange "
            f"({negotiated_group}). Passive Harvest-Now-Decrypt-Later (HNDL) confidentiality is shielded today."
            + ("" if has_hsts else " (Enable HSTS header to earn maximum Grade A score 92/100.)")
        )
        basis = "Theorems 4A–4C (RFC 10024 hybrid combiner HNDL confidentiality shielding; check origin hop too!)."
        action = [
            "Verify your CDN-to-origin hop and secondary subdomains (api., mail., vpn.) also negotiate X25519MLKEM768 (Theorem 4C: edge-only PQC leaves classical origins exposed).",
            "Enable Strict-Transport-Security (HSTS) if not already active." if not has_hsts else "Maintain HSTS and monitor NIST IR 8547 (2030 deprecation / 2035 disallowance) for future ML-DSA certificate rollout.",
        ]
    elif protocol == "TLSv1.3":
        risk_q = RISK_CONSTANTS_FRAC["TLS_13_CLASSICAL"]
        level = 3
        headline = f"HNDL-Exposed Classical TLS 1.3 ({negotiated_group} — No ML-KEM)"
        summary = (
            f"{target} uses modern TLS 1.3 ({negotiated_group}), which is secure against classical attackers today, "
            "but lacks RFC 10024 hybrid ML-KEM. Recorded ciphertexts remain vulnerable to Harvest-Now-Decrypt-Later."
        )
        basis = "Theorem 1E–1F (Mosca HNDL urgency) + Theorem 4C (classical-only key exchange = Level 3)."
        action = [
            "Upgrade your TLS terminator (Nginx/HAProxy/Envoy/OpenSSL >= 3.5 or Cloudflare/Fastly/AWS edge) to prefer RFC 10024 group X25519MLKEM768 (IANA 0x11EC).",
            "Audit both public edge AND backend origin servers (Theorem 4C).",
            "Align enterprise migration schedule with NIST IR 8547 (classical deprecation 2030, disallowance 2035).",
        ]
    else:
        risk_q = RISK_CONSTANTS_FRAC["TLS_12_ECDHE"]
        level = 3
        headline = f"Legacy Classical {protocol} ({negotiated_group} — No TLS 1.3 / No ML-KEM)"
        summary = (
            f"{target} fell back to {protocol} ({cipher}). RFC 10024 hybrid ML-KEM requires TLS 1.3, "
            "leaving all sessions passively harvestable under HNDL."
        )
        basis = "Theorem 4D–4E (legacy TLS 1.2 floor prevents RFC 10024 hybrid ML-KEM negotiation)."
        action = [
            "Enable TLS 1.3 on your web server or reverse proxy immediately.",
            "Configure X25519MLKEM768 (RFC 10024 / FIPS 203) via OpenSSL >= 3.5 or a PQC-ready CDN.",
            "Plan retirement of classical-only TLS well ahead of NIST IR 8547 (2030).",
        ]

    return SurfaceAuditResult(
        target=target,
        target_type="tls",
        grade=risk_grade(risk_q),
        survival_score=survival_score(risk_q),
        risk=float(risk_q),
        exposure_level=level,
        exposure_label=EXPOSURE_LABELS[level],
        headline=headline,
        plain_english_summary=summary,
        cryptographic_basis=basis,
        quantum_woo_reality_check=(
            "Reality check (zero hype): Classical TLS 1.3 is NOT broken in real time today. "
            "However, unlike authentication certificates, TLS key exchange faces Harvest-Now-Decrypt-Later (HNDL) "
            "TODAY for any data whose secrecy shelf-life extends past 2030–2035 (NIST IR 8547)."
        ),
        action_plan=action,
        active=True,
        value_weight=1.0,
        details={
            "protocol": protocol,
            "cipher": cipher,
            "negotiated_group": negotiated_group,
            "is_rfc10024_hybrid": is_hybrid,
            "has_hsts": has_hsts,
            "peer_signature_type": peer_signature_type,
            "cert_expired": cert_expired,
            "cert_pubkey_bits": cert_pubkey_bits,
            "cert_not_after": cert_not_after,
            "cert_issuer": cert_issuer,
            "resolved_ip": resolved_ip,
            "probe_method": probe_method,
            "nist_ir_8547_status": (
                "HNDL_KEY_EXCHANGE_READY" if (protocol == "TLSv1.3" and is_hybrid and not cert_expired)
                else "MIGRATION_REQUIRED_BEFORE_2030"
            ),
        },
    ).finalize()


def audit_tls_domain(target: str, timeout: float = 10.0, check_hsts: bool = True) -> SurfaceAuditResult:
    """Live TLS 1.3 / RFC 10024 ML-KEM audit of a public HTTPS domain."""
    assert_not_secret_material(target)
    host, port = parse_host_port(target)
    resolved_ip = assert_public_hostname(host, port)
    probe = _probe_with_openssl(host, port, timeout=timeout)
    has_hsts = _check_hsts(host, port, timeout=min(timeout, 5.0)) if check_hsts else False
    display_target = host if port == 443 else f"{host}:{port}"
    return score_tls_observation(
        target=display_target,
        protocol=probe["protocol"],
        negotiated_group=probe["negotiated_group"],
        cipher=probe["cipher"],
        has_hsts=has_hsts,
        cert_expired=probe["cert_expired"],
        cert_pubkey_bits=probe["cert_pubkey_bits"],
        peer_signature_type=probe["peer_signature_type"],
        cert_issuer=probe["cert_issuer"],
        cert_not_after=probe["cert_not_after"],
        resolved_ip=resolved_ip,
        probe_method=f"openssl ({probe['openssl_binary']})",
    )
