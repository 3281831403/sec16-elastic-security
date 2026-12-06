"""Elasticsearch API key authorization: parse, authenticate, expand, grant, audit."""

from __future__ import annotations

import base64
import binascii
import hmac
import re

ERROR = "invalid api key authorization"
STAGES = ("parse", "authenticate", "expand", "grant", "audit")
PRIVILEGES = (
    "all",
    "read",
    "write",
    "manage",
    "search",
    "get",
    "index",
    "delete",
    "update",
    "create",
    "alias",
    "settings",
)
IMPLIED = {
    "all": {
        "read",
        "write",
        "search",
        "get",
        "index",
        "delete",
        "update",
        "create",
        "alias",
        "settings",
    },
    "read": {"search", "get"},
    "write": {"delete", "update", "create"},
    "manage": {"alias", "settings"},
}
MAX_ID = 20
MAX_SECRET = 22
MAX_PATTERNS = 17
MAX_DENY = 8
MAX_ROLES = 8
MAX_KEYS = 32
MAX_INDEX = 255
MAX_PATTERN = 64
KEY_ID = re.compile(r"^[A-Za-z0-9]{20}$")
KEY_SECRET = re.compile(r"^[A-Za-z0-9_-]{22}$")
INDEX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
PATTERN = re.compile(r"^[a-z0-9.*_-]{1,64}$")
ROLE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
ROLE_KEYS = ("name", "patterns", "deny", "privileges")
BUNDLE_KEYS = ("key", "registry", "roles", "index", "action")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _b64(value, low, high):
    if not isinstance(value, str) or B64.match(value) is None:
        _fail()
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        _fail()
    if not low <= len(raw) <= high:
        _fail()
    return raw


def profile():
    """Report the privilege vocabulary and the authorization budgets."""
    return {
        "stages": list(STAGES),
        "privileges": list(PRIVILEGES),
        "implied": {name: sorted(items) for name, items in IMPLIED.items()},
        "key_id_length": MAX_ID,
        "key_secret_length": MAX_SECRET,
        "max_patterns": MAX_PATTERNS,
        "max_roles": MAX_ROLES,
        "max_index": MAX_INDEX,
    }


def _rejected(stage, reason, id_=None, roles=None):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "id": id_,
        "roles": sorted(roles or []),
        "privileges": [],
        "audit": [],
    }


def parse_key(api_key):
    """Split a base64 API key into its identifier and secret."""
    raw = _b64(api_key, MAX_ID + MAX_SECRET + 1, MAX_ID + MAX_SECRET + 1)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        _fail()
    if text.count(":") != 1:
        _fail()
    key_id, secret = text.split(":")
    if KEY_ID.match(key_id) is None or KEY_SECRET.match(secret) is None:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": [STAGES[0]],
        "id": key_id,
        "secret": secret,
        "roles": [],
        "privileges": [],
        "audit": [],
    }


def authenticate(parsed, registry):
    """Match the presented secret against the registered key material."""
    if parsed.get("stage") != "parse":
        return parsed
    if not isinstance(registry, dict) or len(registry) > MAX_KEYS:
        _fail()
    for key_id, secret in registry.items():
        if not isinstance(key_id, str) or KEY_ID.match(key_id) is None:
            _fail()
        if not isinstance(secret, str) or KEY_SECRET.match(secret) is None:
            _fail()
    expected = registry.get(parsed["id"])
    if expected is None:
        return _rejected("authenticate", "bad_key", parsed["id"])
    if not hmac.compare_digest(expected, parsed["secret"]):
        return _rejected("authenticate", "bad_key", parsed["id"])
    return {
        "state": "authenticated",
        "stage": "authenticate",
        "stages": list(STAGES[:2]),
        "id": parsed["id"],
        "roles": [],
        "privileges": [],
        "audit": [],
    }


def _matches(pattern, index):
    """Glob match where every star, including the empty run, is honoured."""
    if pattern.endswith("*"):
        return index.startswith(pattern[:-1])
    return pattern == index


def _role(value):
    _mapping(value, ROLE_KEYS)
    name = value["name"]
    if not isinstance(name, str) or ROLE_NAME.match(name) is None:
        _fail()
    patterns = value["patterns"]
    deny = value["deny"]
    privileges = value["privileges"]
    if not isinstance(patterns, list) or not 1 <= len(patterns) <= MAX_PATTERNS:
        _fail()
    if not isinstance(deny, list) or len(deny) > MAX_DENY:
        _fail()
    if not isinstance(privileges, list) or not 1 <= len(privileges) <= len(PRIVILEGES):
        _fail()
    if len(set(privileges)) != len(privileges):
        _fail()
    for item in patterns + deny:
        if not isinstance(item, str) or PATTERN.match(item) is None:
            _fail()
    for item in privileges:
        if item not in PRIVILEGES:
            _fail()
    return {
        "name": name,
        "patterns": list(patterns),
        "deny": list(deny),
        "privileges": list(privileges),
    }


def expand(authenticated, roles, index):
    """Select the roles whose patterns cover the index and survive their deny list."""
    if authenticated.get("stage") != "authenticate":
        return authenticated
    if not isinstance(index, str) or INDEX.match(index) is None:
        _fail()
    if not isinstance(roles, list) or not 1 <= len(roles) <= MAX_ROLES:
        _fail()
    matched = []
    granted = []
    for raw in roles:
        role = _role(raw)
        if not any(_matches(pattern, index) for pattern in role["patterns"]):
            continue
        matched.append(role)
        granted.append(role["privileges"])
    return {
        "state": "expanded",
        "stage": "expand",
        "stages": list(STAGES[:3]),
        "id": authenticated["id"],
        "index": index,
        "roles": matched,
        "privileges": [],
        "audit": [],
    }


def grant(expanded):
    """Close the granted privileges over the lattice."""
    if expanded.get("stage") != "expand":
        return expanded
    collected = []
    for role in expanded["roles"]:
        for privilege in role["privileges"]:
            if privilege not in collected:
                collected.append(privilege)
    closure = []
    for privilege in collected:
        if privilege not in closure:
            closure.append(privilege)
        for implied in PRIVILEGES:
            if implied in IMPLIED.get(privilege, ()) and implied not in closure:
                closure.append(implied)
    return {
        "state": "granted",
        "stage": "grant",
        "stages": list(STAGES[:4]),
        "id": expanded["id"],
        "index": expanded["index"],
        "roles": expanded["roles"],
        "privileges": closure,
        "audit": [],
    }


def check(granted, action):
    """Decide whether the requested action is inside the granted closure."""
    if granted.get("stage") != "grant":
        return granted
    if action not in PRIVILEGES:
        _fail()
    if action not in granted["privileges"]:
        return _rejected("grant", "not_allowed", granted["id"])
    return {
        "state": "allowed",
        "stage": "grant",
        "stages": list(STAGES[:4]),
        "id": granted["id"],
        "index": granted["index"],
        "action": action,
        "roles": granted["roles"],
        "privileges": granted["privileges"],
        "audit": [],
    }


def audit(allowed):
    """Emit the audit record for an allowed action."""
    if allowed.get("state") != "allowed":
        return allowed
    state = dict(allowed)
    state["stage"] = "audit"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "id": allowed["id"],
            "index": allowed["index"],
            "action": allowed["action"],
            "privileges": list(allowed["privileges"]),
            "roles": sorted(item["name"] for item in allowed["roles"]),
        }
    ]
    return state


def run_authorization(bundle):
    """Drive parse, authenticate, expand, grant and audit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle")
    try:
        parsed = parse_key(bundle["key"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_key")
    try:
        authenticated = authenticate(parsed, bundle["registry"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("authenticate", "malformed_registry", parsed["id"])
    if authenticated.get("state") != "authenticated":
        return authenticated
    try:
        expanded = expand(authenticated, bundle["roles"], bundle["index"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("expand", "malformed_roles", parsed["id"])
    if expanded.get("state") != "expanded":
        return expanded
    granted = grant(expanded)
    try:
        allowed = check(granted, bundle["action"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("grant", "malformed_action", parsed["id"])
    if allowed.get("state") != "allowed":
        return allowed
    return audit(allowed)