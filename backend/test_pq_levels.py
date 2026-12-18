"""Post-quantum security levels (services/pq_levels.py), the CNSA 2.0 wording in the compliance
report, and the level the organization scanner reports. No network."""

import pytest

from policy import derive_quantum_readiness
from services import compliance_report, pq_levels, regulatory


@pytest.mark.parametrize("group,kem,category,cnsa,hybrid", [
    ("X25519MLKEM768", "ML-KEM-768", 3, False, True),
    ("SecP256r1MLKEM768", "ML-KEM-768", 3, False, True),
    ("SecP384r1MLKEM1024", "ML-KEM-1024", 5, True, True),
    ("MLKEM1024", "ML-KEM-1024", 5, True, False),
    ("MLKEM512", "ML-KEM-512", 1, False, False),
    ("X25519Kyber768Draft00", "ML-KEM-768", 3, False, True),
])
def test_every_ml_kem_group_gets_its_nist_category_and_cnsa_status(group, kem, category, cnsa, hybrid):
    level = pq_levels.describe_key_exchange(group)
    assert (level["kem"], level["nist_category"], level["cnsa_2_0"], level["hybrid"]) == (kem, category, cnsa, hybrid)
    assert level["label"] == ("CNSA 2.0 level" if cnsa else f"NIST category {category}")
    assert level["explanation"].startswith(kem)


def test_768_is_explained_as_right_for_the_internet_not_as_a_failure():
    text = pq_levels.describe_key_exchange("X25519MLKEM768")["explanation"]
    assert "AES-192" in text and "right level for the general internet" in text and "ML-KEM-1024" in text


@pytest.mark.parametrize("group", ["x25519", "secp256r1", "", None, "X448"])
def test_classical_groups_have_no_level(group):
    assert pq_levels.describe_key_exchange(group) is None


@pytest.mark.parametrize("name,alg,category,cnsa", [
    ("ML-DSA-44", "ML-DSA-44", 2, False), ("mldsa65", "ML-DSA-65", 3, False),
    ("ML-DSA-87", "ML-DSA-87", 5, True), ("dilithium5", "ML-DSA-87", 5, True),
])
def test_ml_dsa_levels(name, alg, category, cnsa):
    level = pq_levels.describe_signature(name)
    assert (level["signature"], level["nist_category"], level["cnsa_2_0"]) == (alg, category, cnsa)
    assert pq_levels.describe_signature("RSA-2048") is None


def test_cnsa_key_establishment_control_has_nsa_dates_not_a_768_until_2030_claim():
    controls = {c["id"]: c for c in compliance_report._CNSA_20_CONTROLS}
    ke, ds = controls["CNSA2-KE"], controls["CNSA2-DS"]
    assert "acceptable for most systems" not in ke["description"]
    assert "ML-KEM-1024" in ke["description"] and "not approved" in ke["description"]
    assert "1 January 2027" in ke["description"] and "2033" in ke["description"]
    assert "ML-DSA-87" in ds["description"] and "2030" in ds["description"]
    for control in (ke, ds):
        assert control["source"].startswith("https://media.defense.gov/")
        assert "CNSA 2.0 FAQ" in control["description"]
    report = compliance_report.generate_compliance_report("cnsa-2-0", [])
    shown = {c["control_id"]: c for c in report["controls"]}
    assert shown["CNSA2-KE"]["source"] == compliance_report.CNSA_20_SOURCE
    assert shown["CNSA2-KE"]["deadline"].startswith("2027-01-01")


def test_regulatory_cnsa_entry_uses_the_nsa_timeline():
    entry = regulatory._FRAMEWORKS["CNSA_2_0"]
    assert (entry["soft_deadline"], entry["hard_deadline"]) == ("2027-01-01", "2031-12-31")
    assert any("ML-KEM-1024" in r for r in entry["key_requirements"])
    assert not any("by 2025" in r for r in entry["key_requirements"])


def _facts(group, family):
    return {"host": "a.example", "tls_supported_versions": ["TLSv1.3"], "tls_version": "TLSv1.3", "key_type": "RSA",
            "key_bits": 2048, "issuer": "CN=R11,O=Let's Encrypt", "key_exchange": group, "key_exchange_family": family,
            "key_exchange_observed": True}


def test_the_scanner_reports_the_level_and_flags_pure_ml_kem():
    hybrid = derive_quantum_readiness(_facts("X25519MLKEM768", "pq_hybrid"), [])
    assert hybrid["key_exchange_security_level"]["nist_category"] == 3
    control = next(c for c in hybrid["recommended_quantum_safe_controls"] if c["control"] == "Post-quantum key exchange")
    assert control["status"] == "hybrid" and "NIST category 3" in control["why"]
    pure = derive_quantum_readiness(_facts("MLKEM1024", "pq_pure"), [])
    assert pure["key_exchange_security_level"]["cnsa_2_0"] is True
    control = next(c for c in pure["recommended_quantum_safe_controls"] if c["control"] == "Post-quantum key exchange")
    assert control["status"] == "pure_pq" and "CNSA 2.0 level" in control["why"]
    assert any("hybrid" in a for a in pure["pq_migration_actions"])
    assert hybrid["harvest_now_decrypt_later_risk"] == pure["harvest_now_decrypt_later_risk"] == "low"
    classical = derive_quantum_readiness(_facts("x25519", "classical"), [])
    assert classical["key_exchange_security_level"] is None
