"""Post-quantum security levels, said plainly, for every place that grades or scores a key exchange.

NIST gives each parameter set a security category (FIPS 203 section 8 for ML-KEM, FIPS 204
section 4 for ML-DSA): category 1 is at least as hard to break as finding an AES-128 key by
brute force, 3 as AES-192, 5 as AES-256 (2 and 4 are the SHA-256 / SHA-384 collision levels).

  ML-KEM-512  category 1      ML-DSA-44  category 2
  ML-KEM-768  category 3      ML-DSA-65  category 3
  ML-KEM-1024 category 5      ML-DSA-87  category 5

CNSA 2.0 (NSA, for US national security systems) specifies ML-KEM-1024 and ML-DSA-87 only; the
smaller sets are not approved for those systems (NSA CNSA 2.0 FAQ, v2.1, December 2024). That is
a rule for national security systems, not a judgement on ordinary websites: ML-KEM-768 is what
browsers and CDNs negotiate (X25519MLKEM768, RFC 10024) and is a sound choice for the general
internet. So nothing here fails or lowers a grade for 768; the level is shown, and CNSA-level is
named as such.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

KEM_CATEGORY: Dict[str, int] = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}
SIG_CATEGORY: Dict[str, int] = {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}
CNSA_2_0 = frozenset({"ML-KEM-1024", "ML-DSA-87"})

PLAIN: Dict[int, str] = {
    1: "about as hard to break as AES-128",
    2: "about as hard to break as a SHA-256 collision",
    3: "about as hard to break as AES-192",
    5: "about as hard to break as AES-256",
}

SOURCES = {
    "FIPS 203": "https://csrc.nist.gov/pubs/fips/203/final",
    "FIPS 204": "https://csrc.nist.gov/pubs/fips/204/final",
    "CNSA 2.0 FAQ": "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF",
}

_CLASSICAL_PARTS = ("x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "p256", "p384", "p521")


def kem_of_group(group: Any) -> Optional[str]:
    """The ML-KEM parameter set inside a TLS group name, or None. X25519MLKEM768 -> ML-KEM-768."""
    text = re.sub(r"[^a-z0-9]", "", str(group or "").lower())
    match = re.search(r"(?:mlkem|kyber)(512|768|1024)", text)
    return f"ML-KEM-{match.group(1)}" if match else None


def is_hybrid(group: Any) -> bool:
    text = re.sub(r"[^a-z0-9]", "", str(group or "").lower())
    return bool(kem_of_group(group)) and any(part in text for part in _CLASSICAL_PARTS)


def describe_key_exchange(group: Any) -> Optional[Dict[str, Any]]:
    """Level, CNSA 2.0 status and one plain sentence for a post-quantum TLS group; None if classical."""
    kem = kem_of_group(group)
    if not kem:
        return None
    category = KEM_CATEGORY[kem]
    cnsa = kem in CNSA_2_0
    hybrid = is_hybrid(group)
    if cnsa:
        sentence = (f"{kem} is NIST security category {category} ({PLAIN[category]}), the parameter set CNSA 2.0 "
                    "specifies for US national security systems.")
    elif category == 3:
        sentence = (f"{kem} is NIST security category {category} ({PLAIN[category]}). It is what browsers and CDNs "
                    "use and is the right level for the general internet; CNSA 2.0, for US national security "
                    "systems only, asks for ML-KEM-1024.")
    else:
        sentence = (f"{kem} is NIST security category {category} ({PLAIN[category]}), the smallest ML-KEM set. "
                    "It still resists known quantum attacks; ML-KEM-768 is the common default and adds margin.")
    return {
        "kem": kem,
        "nist_category": category,
        "cnsa_2_0": cnsa,
        "hybrid": hybrid,
        "label": ("CNSA 2.0 level" if cnsa else f"NIST category {category}"),
        "explanation": sentence,
        "source": SOURCES["FIPS 203"],
    }


def describe_signature(name: Any) -> Optional[Dict[str, Any]]:
    text = re.sub(r"[^a-z0-9]", "", str(name or "").lower())
    match = re.search(r"(?:mldsa|dilithium)(44|65|87|2|3|5)", text)
    if not match:
        return None
    alg = {"2": "ML-DSA-44", "3": "ML-DSA-65", "5": "ML-DSA-87"}.get(match.group(1), f"ML-DSA-{match.group(1)}")
    category = SIG_CATEGORY[alg]
    cnsa = alg in CNSA_2_0
    return {
        "signature": alg,
        "nist_category": category,
        "cnsa_2_0": cnsa,
        "label": ("CNSA 2.0 level" if cnsa else f"NIST category {category}"),
        "explanation": (f"{alg} is NIST security category {category} ({PLAIN[category]})"
                        + (", the parameter set CNSA 2.0 specifies." if cnsa else
                           "; CNSA 2.0, for US national security systems only, asks for ML-DSA-87.")),
        "source": SOURCES["FIPS 204"],
    }
