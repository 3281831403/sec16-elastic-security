"""Public acceptance tests for the Elasticsearch API key authorization exercise."""

from __future__ import annotations

import base64

import pytest

from elasticsec import (
    STAGES,
    authenticate,
    check,
    expand,
    grant,
    parse_key,
    profile,
    run_authorization,
)

KEY_ID = "Ab3dEf6hIj9lMn2pQr5t"
SECRET = "Zx8Cv1Bn4Mk7Jh0Gf3Ds2Q"
REGISTRY = {KEY_ID: SECRET}
ROLES = [
    {"name": "logs_reader", "patterns": ["logs-*"], "deny": [], "privileges": ["read"]},
    {"name": "metrics_writer", "patterns": ["metrics-2*"], "deny": ["metrics-2000"], "privileges": ["write"]},
]
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def api_key(key_id=KEY_ID, secret=SECRET):
    return base64.b64encode(("%s:%s" % (key_id, secret)).encode("ascii")).decode("ascii")


def bundle(**changes):
    base = {
        "key": api_key(),
        "registry": dict(REGISTRY),
        "roles": ROLES,
        "index": "logs-2026.11",
        "action": "search",
    }
    base.update(changes)
    return base


def test_profile_and_key_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["key_id_length"] == 20 and front["key_secret_length"] == 22
    assert front["max_patterns"] == 16 and front["max_roles"] == 8 and front["max_index"] == 255

    parsed = parse_key(api_key())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["id"] == KEY_ID and parsed["secret"] == SECRET

    with pytest.raises(ValueError):
        parse_key(api_key(key_id=KEY_ID[:19]))
    with pytest.raises(ValueError):
        parse_key(api_key(secret=SECRET[:21]))
    with pytest.raises(ValueError):
        parse_key("not a key")


def test_key_encoding_and_registry_contract():
    parsed = parse_key(api_key())
    assert authenticate(parsed, dict(REGISTRY))["state"] == "authenticated"
    assert authenticate(parsed, {KEY_ID: SECRET[:-1] + "A"})["reason"] == "bad_key"
    assert authenticate(parsed, {})["reason"] == "bad_key"
    assert authenticate(parsed, {})["stages"] == ["parse", "authenticate"]

    blob = api_key()
    shifted = ALPHABET[ALPHABET.index(blob[-3]) + 1]
    with pytest.raises(ValueError):
        parse_key(blob[:-3] + shifted + blob[-2:])


def test_expand_matches_index_and_rejects_uppercase():
    authenticated = authenticate(parse_key(api_key()), dict(REGISTRY))
    expanded = expand(authenticated, ROLES, "logs-2026.11")
    assert expanded["stage"] == "expand" and expanded["stages"] == list(STAGES[:3])
    assert [role["name"] for role in expanded["roles"]] == ["logs_reader"]

    with pytest.raises(ValueError):
        expand(authenticated, ROLES, "Logs-2026.11")
    assert expand(authenticated, ROLES, "metrics-2001")["roles"][0]["name"] == "metrics_writer"
    assert expand(authenticated, ROLES, "metrics-2000")["reason"] == "no_matching_role"


def test_star_position_and_deny_precedence():
    authenticated = authenticate(parse_key(api_key()), dict(REGISTRY))
    lead = [{"name": "prod_reader", "patterns": ["*-prod"], "deny": [], "privileges": ["read"]}]
    assert expand(authenticated, lead, "orders-prod")["state"] == "expanded"
    assert expand(authenticated, lead, "orders-staging")["reason"] == "no_matching_role"

    middle = [{"name": "mid_reader", "patterns": ["log*data"], "deny": [], "privileges": ["read"]}]
    assert expand(authenticated, middle, "log-2026-data")["state"] == "expanded"

    denied = [{"name": "wide", "patterns": ["*"], "deny": ["secret-*"], "privileges": ["read"]}]
    assert expand(authenticated, denied, "public-1")["state"] == "expanded"
    assert expand(authenticated, denied, "secret-vault")["reason"] == "no_matching_role"


def test_privilege_lattice_and_audit():
    authenticated = authenticate(parse_key(api_key()), dict(REGISTRY))
    granted = grant(expand(authenticated, ROLES, "metrics-2001"))
    assert granted["stage"] == "grant" and "write" in granted["privileges"]
    assert "index" in granted["privileges"] and "delete" in granted["privileges"]
    assert "search" not in granted["privileges"]

    allowed = check(granted, "index")
    assert allowed["state"] == "allowed" and allowed["stage"] == "grant"
    assert check(granted, "search")["reason"] == "not_allowed"

    out = run_authorization(bundle())
    assert out["state"] == "allowed" and out["stage"] == "audit"
    assert out["stages"] == list(STAGES)
    assert out["audit"][0]["privileges"] == ["get", "read", "search"]
    assert out["audit"][0]["roles"] == ["logs_reader"]

    denied = run_authorization(bundle(index="unknown-1"))
    assert denied["stage"] == "expand" and denied["reason"] == "no_matching_role"
    assert denied["stages"] == list(STAGES[:3]) and denied["audit"] == []

    bad_action = run_authorization(bundle(action="sudo"))
    assert bad_action["stage"] == "grant" and bad_action["reason"] == "malformed_action"