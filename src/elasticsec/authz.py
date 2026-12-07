"""Elasticsearch API key authorization: parse, authenticate, expand, grant, audit.

The pipeline is a strict five-stage chain:

    parse -> authenticate -> expand -> grant -> audit

Every stage validates its inputs against the task contract.  A failure at a
stage returns a stage record that stops at that stage and never carries an
audit record.  All matching is deterministic and the input documents are
never mutated.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import re

ERROR = "invalid api key authorization"
STAGES = ("parse", "authenticate", "expand", "grant", "audit")

# Privilege vocabulary.  The implication lattice is given by IMPLIED and is
# closed transitively in ``grant``:
#   all    -> read, write, manage and every other action
#   read   -> search, get
#   write  -> index, delete, update, create
#   manage -> alias, settings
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
        "manage",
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
    "write": {"index", "delete", "update", "create"},
    "manage": {"alias", "settings"},
}

# Shape and cardinality budgets from the authorization contract.
MAX_ID = 20
MAX_SECRET = 22
MAX_PATTERNS = 16
MAX_DENY = 8
MAX_PRIVILEGES = 16
MAX_ROLES = 8
MAX_KEYS = 32
MAX_INDEX = 255

KEY_ID_RE = re.compile(r"^[A-Za-z0-9]{20}$")
KEY_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")
# Index names start with a lowercase letter or digit; the remaining characters
# are lowercase letters/digits plus '.', '-' and '_'; at most 255 chars.
INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")
# Glob patterns use only lowercase letters, digits and . * _ -.  A pattern may
# contain any number of stars in any position (no length cap in the contract).
PATTERN_RE = re.compile(r"^[a-z0-9.*_-]+$")
ROLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
# Whole-key outer encoding: standard Base64 alphabet with canonical padding.
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
ROLE_KEYS = ("name", "patterns", "deny", "privileges")
BUNDLE_KEYS = ("key", "registry", "roles", "index", "action")

KEY_PAYLOAD_LEN = MAX_ID + 1 + MAX_SECRET  # id + one separator + secret


def _fail():
    raise ValueError(ERROR)


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _b64(value, length):
    """Decode a whole-string standard Base64 value and require canonical form."""
    if not isinstance(value, str) or B64_RE.match(value) is None:
        _fail()
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        _fail()
    if len(raw) != length:
        _fail()
    # The key must be the *standard* encoding of its payload: a spelling with
    # non-canonical padding bits is not the encoding of that payload.
    if base64.b64encode(raw) != value.encode("ascii"):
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
        "max_deny": MAX_DENY,
        "max_privileges": MAX_PRIVILEGES,
        "max_roles": MAX_ROLES,
        "max_keys": MAX_KEYS,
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
    """Decode the whole standard-Base64 key and split id and secret."""
    raw = _b64(api_key, KEY_PAYLOAD_LEN)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        _fail()
    # Exactly one separator; any extra colon invalidates the key.
    if text.count(":") != 1:
        _fail()
    key_id, secret = text.split(":")
    if KEY_ID_RE.match(key_id) is None or KEY_SECRET_RE.match(secret) is None:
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
    """Match the presented secret against the registered key material.

    An unknown identifier and a mismatched secret return the identical
    ``bad_key`` record so the registry membership of an identifier is never
    disclosed.
    """
    if parsed.get("stage") != "parse":
        return parsed
    if not isinstance(registry, dict) or len(registry) > MAX_KEYS:
        _fail()
    for key_id, secret in registry.items():
        if not isinstance(key_id, str) or KEY_ID_RE.match(key_id) is None:
            _fail()
        if not isinstance(secret, str) or KEY_SECRET_RE.match(secret) is None:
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
    """Glob match for one contract pattern.

    ``*`` matches any run of characters, including the empty run, and is
    honoured at the start, in the middle and at the end.  Every other
    character (in particular ``.``) is literal.  Patterns reaching this helper
    are already validated and contain no consecutive stars.
    """
    regex = "^" + "".join(
        ".*" if ch == "*" else re.escape(ch) for ch in pattern
    ) + "$"
    return re.match(regex, index) is not None


def _valid_pattern(item):
    return (
        isinstance(item, str)
        and PATTERN_RE.match(item) is not None
        and "**" not in item
    )


def _role(value):
    _mapping(value, ROLE_KEYS)
    name = value["name"]
    if not isinstance(name, str) or ROLE_NAME_RE.match(name) is None:
        _fail()
    patterns = value["patterns"]
    deny = value["deny"]
    privileges = value["privileges"]
    if not isinstance(patterns, list) or not 1 <= len(patterns) <= MAX_PATTERNS:
        _fail()
    if not isinstance(deny, list) or len(deny) > MAX_DENY:
        _fail()
    if not isinstance(privileges, list) or not 1 <= len(privileges) <= MAX_PRIVILEGES:
        _fail()
    if len(set(privileges)) != len(privileges):
        _fail()
    for item in patterns:
        if not _valid_pattern(item):
            _fail()
    for item in deny:
        if not _valid_pattern(item):
            _fail()
    for item in privileges:
        if item not in PRIVILEGES:
            _fail()
    # Return fresh copies so caller documents are never mutated.
    return {
        "name": name,
        "patterns": list(patterns),
        "deny": list(deny),
        "privileges": list(privileges),
    }


def expand(authenticated, roles, index):
    """Select roles covering the index, applying deny precedence.

    A role is counted only when at least one allow pattern matches the index
    and none of its deny patterns matches.  A role that hits any deny pattern
    is dropped entirely; deny always wins over allow.  If no role survives the
    expansion the stage rejects with ``no_matching_role``.
    """
    if authenticated.get("stage") != "authenticate":
        return authenticated
    if not isinstance(index, str) or INDEX_RE.match(index) is None:
        _fail()
    if not isinstance(roles, list) or not 1 <= len(roles) <= MAX_ROLES:
        _fail()
    matched = []
    for raw_role in roles:
        role = _role(raw_role)
        if not any(_matches(pattern, index) for pattern in role["patterns"]):
            continue
        if any(_matches(pattern, index) for pattern in role["deny"]):
            # Deny precedence: the whole role is excluded.
            continue
        matched.append(role)
    if not matched:
        return _rejected("expand", "no_matching_role", authenticated["id"])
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


def _closure(privileges):
    """Transitive closure of granted privileges over the implication lattice."""
    closed = set()
    pending = list(privileges)
    while pending:
        privilege = pending.pop()
        if privilege in closed:
            continue
        closed.add(privilege)
        pending.extend(IMPLIED.get(privilege, ()))
    return sorted(closed)


def grant(expanded):
    """Close the granted privileges over the implication lattice."""
    if expanded.get("stage") != "expand":
        return expanded
    collected = []
    for role in expanded["roles"]:
        for privilege in role["privileges"]:
            if privilege not in collected:
                collected.append(privilege)
    return {
        "state": "granted",
        "stage": "grant",
        "stages": list(STAGES[:4]),
        "id": expanded["id"],
        "index": expanded["index"],
        "roles": expanded["roles"],
        "privileges": _closure(collected),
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
    """Emit the audit record for an allowed action.

    Privileges and role names are both emitted in lexicographic order.
    """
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
            "privileges": sorted(allowed["privileges"]),
            "roles": sorted(role["name"] for role in allowed["roles"]),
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
