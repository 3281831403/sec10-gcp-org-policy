"""Organisation policy inheritance: path scoped rules, deepest boolean
override, list intersection with denials, principal exemptions and the staged
evaluation machine.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
STAGES = ("ingest", "merge", "resolve", "evaluate", "verdict")
MODES = ("allow", "deny", "enforce")
MAX_RULES = 12
MAX_VALUES = 8
MAX_PATH = 6
ERROR = "invalid organisation policy"

_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_NAME_CHARS = set(_LETTERS + "0123456789.")
_PATH_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_TOKEN_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-_")
_PRINCIPAL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789@._-")
_PREFIX = "constraints"

_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "constraint": None,
    "allowed": False,
    "values": None,
    "digest_ok": False,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _path(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    parts = value.split("/")
    if not 1 <= len(parts) <= MAX_PATH or parts[0] != "root":
        raise ValueError(ERROR)
    for part in parts:
        # Whole, non-empty segments built only from lowercase alnum/hyphen.
        if not part or not set(part) <= _PATH_CHARS:
            raise ValueError(ERROR)
    return value


def _name(value):
    # Fixed prefix, one slash, then letters/digits/dots with no leading,
    # trailing or doubled dot.
    if not isinstance(value, str) or value.count("/") != 1:
        raise ValueError(ERROR)
    prefix, tail = value.split("/")
    if prefix != _PREFIX or not tail:
        raise ValueError(ERROR)
    if tail[0] == "." or tail[-1] == "." or ".." in tail:
        raise ValueError(ERROR)
    if not set(tail) <= _NAME_CHARS:
        raise ValueError(ERROR)
    return value


def _list(field, charset, limit, allow_empty=False):
    raw = field.strip()
    if not raw:
        if allow_empty:
            return ()
        raise ValueError(ERROR)
    parts = [part.strip() for part in raw.split(",")]
    if not 1 <= len(parts) <= limit or any(not part for part in parts):
        raise ValueError(ERROR)
    for part in parts:
        if not set(part) <= charset:
            raise ValueError(ERROR)
    if len(set(parts)) != len(parts):
        raise ValueError(ERROR)
    return tuple(parts)


def parse_policy(text):
    """Return the rules of one organisation policy document."""
    value = _text(text)
    lines = [line.strip() for line in value.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_RULES:
        raise ValueError(ERROR)
    rules = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 5:
            raise ValueError(ERROR)
        path = _path(parts[0].strip())
        constraint = _name(parts[1].strip())
        mode = parts[2].strip()
        if mode not in MODES:
            raise ValueError(ERROR)
        if mode == "enforce":
            raw = parts[3].strip()
            if raw not in ("true", "false"):
                raise ValueError(ERROR)
            values = (raw,)
        else:
            values = _list(parts[3], _TOKEN_CHARS, MAX_VALUES)
        exempt = _list(parts[4], _PRINCIPAL_CHARS, MAX_VALUES, allow_empty=True)
        rules.append({
            "path": path,
            "constraint": constraint,
            "mode": mode,
            "values": values,
            "exempt": exempt,
        })
    return {"rules": tuple(rules)}


def _applies(rule, path):
    # Whole-segment inheritance: equal to the node, or a strict child of it.
    node = rule["path"]
    return path == node or path.startswith(node + "/")


def _usable(policy, path, constraint, principal):
    return [
        rule for rule in policy["rules"]
        if rule["constraint"] == constraint
        and _applies(rule, path)
        and principal not in rule["exempt"]
    ]


def effective(policy, path, constraint, principal):
    """Return the merged value of one constraint at a path.

    Boolean constraints return the value of the deepest covering node; list
    constraints return the sorted intersection of applicable allow values
    minus the union of applicable deny values. ``None`` means the constraint
    is unrestricted (no applicable allow node).
    """
    if not isinstance(policy, dict) or "rules" not in policy:
        raise ValueError(ERROR)
    _path(path)
    if not isinstance(principal, str) or not principal:
        raise ValueError(ERROR)
    usable = _usable(policy, path, constraint, principal)
    if not usable:
        # No node covers this path once exemptions are applied: undecidable.
        raise ValueError(ERROR)
    modes = {rule["mode"] for rule in usable}
    if "enforce" in modes:
        # A boolean node mixed with list modes is a configuration error.
        if modes != {"enforce"}:
            raise ValueError(ERROR)
        deepest = max(usable, key=lambda rule: rule["path"].count("/"))
        return deepest["values"] == ("true",)
    allow_rules = [rule for rule in usable if rule["mode"] == "allow"]
    if not allow_rules:
        # No allow node at all: the constraint is not restrictive.
        return None
    allowed = set(allow_rules[0]["values"])
    for rule in allow_rules[1:]:
        allowed &= set(rule["values"])
    denied = set()
    for rule in usable:
        if rule["mode"] == "deny":
            denied |= set(rule["values"])
    return tuple(sorted(allowed - denied))


def allowed(policy, path, constraint, value, principal):
    """Return True when the value is permitted at the path."""
    if not isinstance(value, str) or not value:
        raise ValueError(ERROR)
    merged = effective(policy, path, constraint, principal)
    if isinstance(merged, bool):
        return merged
    if merged is None:
        return True
    return value in merged


def _canonical(rule):
    return "|".join((
        rule["path"],
        rule["constraint"],
        rule["mode"],
        ",".join(rule["values"]),
        ",".join(rule["exempt"]),
    ))


def policy_digest(policy):
    """Return the order independent SHA-256 of every rule."""
    if not isinstance(policy, dict) or "rules" not in policy:
        raise ValueError(ERROR)
    parts = sorted(_canonical(rule) for rule in policy["rules"])
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def _digest(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    given = value.strip().lower()
    if len(given) != 64 or set(given) - set("0123456789abcdef"):
        raise ValueError(ERROR)
    return given


def verify_digest(policy, digest):
    """Return True only when the pinned digest equals the whole digest."""
    given = _digest(digest)
    return hmac.compare_digest(given, policy_digest(policy))


def open_check(policy_text, path, principal, constraint, value, digest):
    """Open an evaluation in the ingest stage."""
    return {
        "stage": "ingest",
        "policy_text": _text(policy_text),
        "path": _text(path),
        "principal": _text(principal),
        "constraint": _text(constraint),
        "value": _text(value),
        "digest": _digest(digest),
        "policy": None,
        "merged": None,
        "allowed": None,
        "values": None,
        "result": None,
    }


def advance_check(session, stage):
    """Advance an evaluation exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    # No skips, no backward moves and no replays: exactly one step forward.
    if target != current + 1:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "merge":
        state["policy"] = parse_policy(state["policy_text"])
        _path(state["path"])
        if not verify_digest(state["policy"], state["digest"]):
            raise ValueError(ERROR)
    elif stage == "resolve":
        state["merged"] = effective(
            state["policy"], state["path"], state["constraint"], state["principal"]
        )
        if isinstance(state["merged"], tuple):
            state["values"] = state["merged"]
    elif stage == "evaluate":
        merged = state["merged"]
        if isinstance(merged, bool):
            state["allowed"] = merged
        elif merged is None:
            state["allowed"] = True
        else:
            state["allowed"] = state["value"] in merged
    else:
        state["result"] = {
            "verdict": "allow" if state["allowed"] else "deny",
            "constraint": state["constraint"],
            "allowed": bool(state["allowed"]),
            "values": state["values"],
        }
    return state


def run_check(policy_text, path, principal, constraint, value, digest):
    """Walk every stage and return one atomic constraint verdict."""
    result = dict(_EMPTY)
    result["constraint"] = constraint
    try:
        session = open_check(policy_text, path, principal, constraint, value, digest)
    except ValueError:
        return result
    result["stage"] = "merge"
    result["reason"] = "bad_policy"
    try:
        session = advance_check(session, "merge")
    except ValueError:
        return result
    result["digest_ok"] = True
    result["stage"] = "resolve"
    result["reason"] = "not_evaluable"
    try:
        session = advance_check(session, "resolve")
    except ValueError:
        return result
    result["values"] = session["values"]
    result["stage"] = "evaluate"
    result["reason"] = "bad_value"
    try:
        session = advance_check(session, "evaluate")
    except ValueError:
        return result
    result["allowed"] = session["allowed"]
    result["stage"] = "verdict"
    result["reason"] = ""
    try:
        session = advance_check(session, "verdict")
    except ValueError:
        return result
    result["verdict"] = session["result"]["verdict"]
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "MODES",
    "MAX_RULES",
    "parse_policy",
    "effective",
    "allowed",
    "policy_digest",
    "verify_digest",
    "open_check",
    "advance_check",
    "run_check",
]
