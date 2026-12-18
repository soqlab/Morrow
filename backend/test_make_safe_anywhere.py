"""Make it safe anywhere: detection of every platform Morrow has a recipe for, and the fix card each
one gets (the one change filled in for the host, the preview, the local check, the re-check), plus
the certificate step for the March 2027 P-256 CA deadline.

Synthetic observations only: DNS is an injected lookup and the grade result is a dict. No network.
"""

import json
import os
import re

os.environ.setdefault("MORROW_AUTH_JWT_SECRET", "test-secret-for-unit-tests-only-x9z7q8r1m2n3")
os.environ.setdefault("MORROW_LLM_DISABLED", "1")

import pytest

from services import make_safe as ms
from services import public_grade as _grade

HOST = "shop.example.org"


@pytest.fixture(autouse=True)
def no_side_effects(monkeypatch):
    ms._detect_cache.clear()
    monkeypatch.setenv("MORROW_MAKE_SAFE_DONE_ENABLED", "1")
    yield
    ms._detect_cache.clear()


def no_dns(host):
    return {"cname": [], "addresses": [], "ns": [], "ns_zone": ""}


def dns(cname=(), addresses=(), ns=()):
    return lambda host: {"cname": list(cname), "addresses": list(addresses), "ns": list(ns), "ns_zone": ""}


def graded(post_quantum=False, **over):
    out = {"domain": HOST, "scanned_at": "2026-12-18T12:00:00Z", "grade": "A" if post_quantum else "C",
           "key_exchange": {"group": "X25519MLKEM768" if post_quantum else "x25519", "post_quantum": post_quantum},
           "certificate": {"issuer": "CN=E7,O=Let's Encrypt,C=US"}, "server_software": None, "edge_headers": {},
           "fixes": []}
    out.update(over)
    return out


# ── detection from synthetic observations ───────────────────────────────────


@pytest.mark.parametrize("server,headers,stack", [
    ("Vercel", {}, "vercel"),
    (None, {"x-vercel-id": "sin1::abc-1797621795804"}, "vercel"),
    ("Netlify", {}, "netlify"),
    (None, {"x-nf-request-id": "01MA59QWJVN1HGZRAZ3XENKY9F"}, "netlify"),
    ("Fly/4477299af (2026-12-18)", {}, "fly"),
    (None, {"fly-request-id": "01MA59R1B7JR1JZH76729HRT8T-jnb"}, "fly"),
    (None, {"via": "1.1 fly.io, 1.1 fly.io"}, "fly"),
    ("envoy", {}, "envoy"),
    ("istio-envoy", {}, "envoy"),
])
def test_new_platforms_are_named_from_response_headers(server, headers, stack):
    out = ms.detect(HOST, graded(server_software=server, edge_headers=headers), lookup=no_dns)
    assert out["stack"] == stack and out["confidence"] == "high"
    assert out["evidence"]


def test_render_wins_over_the_cloudflare_edge_it_runs_on():
    # What render.com itself answered on 2026-12-18: Cloudflare's headers next to Render's own.
    result = graded(server_software="cloudflare",
                    edge_headers={"server": "cloudflare", "cf-ray": "a6c08a39beb53874-MRU", "rndr-id": "4e40dc8c-321f"})
    out = ms.detect(HOST, result, lookup=dns(addresses=["104.16.1.1"]))
    assert out["stack"] == "render" and out["confidence"] == "high"
    assert not [a for a in out["alternatives"] if a["stack"] == "cloudflare"]
    assert any("runs on Cloudflare's edge" in e for e in out["evidence"])
    plan = ms.plan(HOST, result, lookup=dns(addresses=["104.16.1.1"], ns=["ns1.render-dns.example"]))
    assert plan["one_click"] is None  # the Cloudflare zone is Render's, not the owner's
    assert plan["shield"] is None


def test_plain_cloudflare_is_unchanged():
    out = ms.detect(HOST, graded(server_software="cloudflare", edge_headers={"cf-ray": "x"}), lookup=no_dns)
    assert out["stack"] == "cloudflare" and out["confidence"] == "high"


@pytest.mark.parametrize("cname,stack", [
    ("cname.vercel-dns.com", "vercel"),
    ("d1d4fc829fe7bc7c.vercel-dns-017.com", "vercel"),
    ("cname.vercel-dns-0.com.", "vercel"),
    ("brave-curie-12345.netlify.app", "netlify"),
    ("apex-loadbalancer.netlify.com", "netlify"),
    ("my-service.onrender.com", "render"),
    ("my-app.fly.dev", "fly"),
])
def test_new_platforms_are_named_from_the_cname_chain(cname, stack):
    out = ms.detect(HOST, graded(), lookup=dns(cname=[cname]))
    assert out["stack"] == stack and out["confidence"] == "high"


def test_a_lookalike_cname_names_nothing():
    for cname in ("vercel-dns.com.evil.example", "notnetlify.app.example", "x.fly.dev.example"):
        assert ms.detect(HOST, graded(), lookup=dns(cname=[cname]))["stack"] == "unknown", cname


def test_netlifys_apex_load_balancer_address_names_netlify():
    out = ms.detect("example.org", graded(), lookup=dns(addresses=["75.2.60.5"]))
    assert out["stack"] == "netlify"
    assert "published ranges" in out["evidence"][0]


def test_an_envoy_header_alone_is_only_a_hint_and_an_edge_in_front_wins():
    hint = ms.detect(HOST, graded(edge_headers={"x-envoy-upstream-service-time": "12"}), lookup=no_dns)
    assert hint["stack"] == "envoy" and hint["confidence"] == "medium"
    behind = ms.detect(HOST, graded(server_software="envoy", edge_headers={"x-amz-cf-id": "abc"}), lookup=no_dns)
    assert behind["stack"] == "cloudfront" and behind["origin_server"] == "envoy"


def test_the_grade_keeps_the_new_platform_headers():
    kept = _grade.edge_headers({"x-vercel-id": "a", "x-nf-request-id": "b", "rndr-id": "c",
                                "x-render-origin-server": "Render", "fly-request-id": "d",
                                "x-envoy-upstream-service-time": "3", "cookie": "no"})
    assert set(kept) == {"x-vercel-id", "x-nf-request-id", "rndr-id", "x-render-origin-server", "fly-request-id",
                         "x-envoy-upstream-service-time"}


# ── every stack has a card, each card says the truth ─────────────────────────

EVERY_STACK = ["cloudflare", "cloudfront", "aws_elb", "aws_apigateway", "azure_front_door", "azure_app_gateway",
               "google_lb", "fastly", "akamai", "vercel", "netlify", "render", "fly", "nginx", "apache", "haproxy",
               "caddy", "traefik", "iis", "envoy"]


def test_every_platform_in_the_brief_has_a_recipe_and_a_card():
    assert set(EVERY_STACK) <= set(ms.stack_ids())
    cards = ms.recipes()["fix_cards"]
    for stack in EVERY_STACK + ["unknown"]:
        assert cards[stack]["where"], stack
        assert cards[stack]["certificate"], stack
        for key in cards[stack].get("certificate_sources") or []:
            assert key in ms.recipes()["certificate_sources"], (stack, key)


def test_every_new_source_is_dated_and_quoted():
    data = ms.recipes()
    for key in ("vercel", "netlify", "render", "fly", "envoy", "google_lb"):
        for src in data["recipes"][key]["sources"]:
            assert src["url"].startswith("https://") and src["quote"], (key, src)
            assert re.match(r"^\d{4}-\d{2}-\d{2}$", src["checked"]), (key, src)
    for src in data["certificate_sources"].values():
        assert src["url"].startswith("https://") and src["quote"] and src["checked"] == "2026-12-18"


@pytest.mark.parametrize("stack,support,needle", [
    ("vercel", "default_on", "vercel domains inspect shop.example.org"),
    ("netlify", "default_on", "dig +short shop.example.org"),
    ("fly", "default_on", "fly certs show shop.example.org"),
    ("envoy", "default_on", "- X25519MLKEM768"),
    ("google_lb", "default_on", "--post-quantum-key-exchange ENABLED"),
    ("render", "not_documented", "ask Render support when shop.example.org"),
    ("caddy", "default_on", "shop.example.org {"),
    ("aws_apigateway", "opt_in", "--domain-name shop.example.org"),
    ("aws_elb", "opt_in", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
    ("nginx", "opt_in", "ssl_ecdh_curve X25519MLKEM768:X25519"),
    ("haproxy", "opt_in", "ssl-default-bind-curves X25519MLKEM768"),
    ("iis", "opt_in", "X25519_MLKEM768"),
    ("azure_app_gateway", "not_documented", "Front Door"),
])
def test_each_card_carries_the_one_change_for_this_host(stack, support, needle):
    plan = ms.plan(HOST, graded(), chosen=stack, lookup=no_dns)
    card = plan["fix_card"]
    assert card["stack"] == stack and plan["recipe"]["support"] == support
    assert needle in card["change"]
    assert "{domain}" not in json.dumps(plan)
    assert card["where"] and card["action"]
    assert card["kind"] == {"default_on": "check", "opt_in": "change", "not_documented": "none"}[support]
    assert card["preview"]["now"] == "x25519"
    assert card["preview"]["safe"] is False
    assert HOST in card["preview"]["how"] and "signed proof" in card["preview"]["how"]
    assert card["recheck_url"] == f"/api/public/make-safe/{HOST}/recheck"
    assert card["proof_url"] == f"/r/{HOST}/proof"
    assert card["credentials"] is False
    assert f"-connect {HOST}:443 -servername {HOST} -groups X25519MLKEM768" in card["verify_command"]


def test_no_card_asks_for_a_cloud_credential():
    for stack in EVERY_STACK:
        if stack == "cloudflare":
            continue  # Done keeps its own one-time token flow (make_safe_done.py)
        text = json.dumps(ms.plan(HOST, graded(), chosen=stack, lookup=no_dns)["fix_card"]).lower()
        for word in ("secret access key", "paste your token", "api token", "client secret", "password"):
            assert word not in text, (stack, word)


def test_the_unknown_card_names_no_setting():
    card = ms.plan(HOST, graded(), lookup=no_dns)["fix_card"]
    assert card["stack"] == "unknown" and card["kind"] == "unknown"
    assert all(line.startswith("#") for line in card["change"].splitlines() if line.strip())


def test_a_hostile_host_never_reaches_a_command():
    rc = ms.recipe("vercel", "x.com; rm -rf /")
    assert "rm -rf" not in rc["snippet"] and "example.com" in rc["snippet"]
    assert "rm -rf" not in ms.verify_command("a.com && curl evil")


def test_the_recipes_endpoint_and_pasted_configs_get_a_placeholder_not_a_template():
    assert "{domain}" not in json.dumps(ms.recipe("fly"))
    assert "fly certs show example.com" in ms.recipe("fly")["snippet"]


def test_google_load_balancing_is_now_on_by_default():
    rc = ms.recipe("google_lb")
    assert rc["support"] == "default_on"
    assert "DEFERRED" in rc["snippet"]
    assert any("enabled by default" in s["quote"] for s in rc["sources"])


def test_the_cloudflare_one_click_is_unchanged():
    plan = ms.plan(HOST, graded(server_software="cloudflare"), lookup=no_dns)
    assert plan["one_click"]["provider"] == "cloudflare"
    assert plan["fix_card"]["stack"] == "cloudflare"


# ── the certificate step (March 2027 P-256 CA deadline) ──────────────────────


def chain_view(affected=True):
    if not affected:
        return {"state": "not_affected", "affected": False, "headline": "Not affected by the March 2027 deadline."}
    return {"state": "affected", "affected": True, "severity": "medium",
            "headline": "This site's certificate chain will be blocked by Chrome on 15 March 2027.",
            "detail": "Its chain includes a certificate authority with an ECDSA P-256 key: WE1.",
            "deadlines": [{"id": "CA_P256_CHAIN_BLOCKED", "who": "Chrome, Edge and Apple", "date": "2027-03-15",
                           "days_left": 87, "passed": False, "severity": "high", "text": "in 87 days"}],
            "leaf_note": "Only the certificate authorities' keys count.",
            "chain": {"checked": True, "state": "affected", "p256_cas": ["CN=WE1,O=Google Trust Services,C=US"]}}


def test_no_certificate_step_without_a_read_and_affected_chain():
    assert "certificate_fix" not in ms.plan(HOST, graded(server_software="nginx"), lookup=no_dns)
    clear = graded(server_software="nginx", ca_p256=chain_view(False))
    assert "certificate_fix" not in ms.plan(HOST, clear, lookup=no_dns)


@pytest.mark.parametrize("stack,headers,needle,command", [
    ("cloudflare", {"cf-ray": "x"}, "15 January 2027", ""),
    ("cloudfront", {"x-amz-cf-id": "x"}, "RSA certificate", "--region us-east-1 --domain-name shop.example.org"),
    ("aws_elb", {"server": "awselb/2.0"}, "RSA certificate", "--key-algorithm RSA_2048"),
    ("vercel", {"x-vercel-id": "x"}, "11 January 2027", ""),
    ("netlify", {"x-nf-request-id": "x"}, "Let's Encrypt", ""),
    ("nginx", {"server": "nginx"}, "P-384", "certbot certonly --cert-name shop.example.org -d shop.example.org"),
    ("caddy", {"server": "Caddy"}, "Let's Encrypt", "issuer acme"),
    ("iis", {"server": "Microsoft-IIS/10.0"}, "23 February 2027", ""),
])
def test_the_certificate_step_fits_the_platform(stack, headers, needle, command):
    result = graded(server_software=headers.get("server"), edge_headers=headers, ca_p256=chain_view())
    plan = ms.plan(HOST, result, lookup=no_dns)
    assert plan["detected"]["stack"] == stack
    cert = plan["certificate_fix"]
    assert needle in cert["text"]
    assert cert["headline"].startswith("This site's certificate chain will be blocked")
    assert cert["deadlines"][0]["date"] == "2027-03-15"
    assert cert["p256_cas"] == ["CN=WE1,O=Google Trust Services,C=US"]
    if command:
        assert command in cert["command"]
    assert all(s["url"].startswith("https://") for s in cert["sources"])


def test_a_safe_host_with_an_affected_chain_still_gets_the_certificate_step():
    plan = ms.plan(HOST, graded(post_quantum=True, server_software="nginx", ca_p256=chain_view()), lookup=no_dns)
    assert plan["safe"] is True
    assert plan["certificate_fix"]["command"]
    assert plan["fix_card"]["preview"]["safe"] is True


def test_the_recheck_reports_the_re_read_chain(tmp_path, monkeypatch):
    monkeypatch.setenv("MORROW_SCANNER_DB", str(tmp_path / "r.db"))
    monkeypatch.setenv("MORROW_FEATURE_STORE_BACKEND", "sqlite")
    monkeypatch.delenv("REDIS_URL", raising=False)
    ms._TABLES_READY.clear()

    def fake_grade(host, ip, fresh=False):
        return graded(post_quantum=True, ca_p256=chain_view(False))

    out = ms.recheck(HOST, "203.0.113.9", start=True, grade=fake_grade)
    assert out["watch"]["status"] == "live"
    assert out["result"]["certificate_chain"] == {"affected": False,
                                                  "headline": "Not affected by the March 2027 deadline."}
    ms._TABLES_READY.clear()
