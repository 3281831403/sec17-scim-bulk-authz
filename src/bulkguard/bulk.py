"""Bulk operation gateway for a multi tenant directory.

Six ordered stages: policy, envelope, authz, reference, apply, report.
Authorization is decided per operation from the authenticated principal, and
an all or nothing bulk either commits every operation or none of them.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_policy",
    "read_request",
    "check_principal",
    "check_operations",
    "resolve_references",
    "apply_operations",
    "build_report",
    "run_bulk",
)

ERROR = "invalid bulk request"
STAGES = ("policy", "envelope", "authz", "reference", "apply", "report")
SCHEMA = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"
METHODS = ("POST", "PUT", "DELETE", "GET")
BULKID = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,31}$")
PATH = re.compile(r"^/(Users|Groups)(?:/([A-Za-z0-9]{1,16}))?$")
HEX = "0123456789abcdef"


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _copy(value):
    return json.loads(json.dumps(value))


def profile():
    """Report the stage order, the methods and the reference syntax."""
    return {
        "stages": list(STAGES),
        "methods": list(METHODS),
        "schema": SCHEMA,
        "reference_prefix": "bulkId:",
    }


def compile_policy(document):
    """Validate the bulk service policy and its role table."""
    if not isinstance(document, dict) or set(document) != {"bulk_service"}:
        _fail()
    raw = _exact(
        document["bulk_service"],
        ("tenant", "entity_id", "max_operations", "allowed_types", "roles", "secret", "clock"),
    )
    tenant = _text(raw["tenant"], 16)
    entity = _text(raw["entity_id"], 96)
    if not entity.startswith("https://"):
        _fail()
    max_operations = _int(raw["max_operations"], 1, 8)
    types = []
    for item in _items(raw["allowed_types"], 1, 2):
        text = _text(item, 16)
        if text not in ("Users", "Groups") or text in types:
            _fail()
        types.append(text)
    roles = []
    for item in _items(raw["roles"], 1, 4):
        entry = _exact(item, ("name", "methods"))
        name = _text(entry["name"], 16)
        if name in [seen["name"] for seen in roles]:
            _fail()
        methods = []
        for method in _items(entry["methods"], 1, 4):
            text = _text(method, 8)
            if text not in METHODS or text in methods:
                _fail()
            methods.append(text)
        roles.append({"name": name, "methods": methods})
    secret = _text(raw["secret"], 64, 32)
    if any(char not in HEX for char in secret):
        _fail()
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "tenant": tenant,
        "entity_id": entity,
        "max_operations": max_operations,
        "types": types,
        "roles": roles,
        "secret": secret,
        "clock": _int(raw["clock"], 0, 4102444800),
    }


def read_request(policy, request):
    """Validate the bulk envelope and the principal shape."""
    if policy.get("state") != "ready":
        return policy
    raw = _exact(request, ("schemas", "Operations", "failOnErrors", "principal"))
    schemas = _items(raw["schemas"], 1, 1)
    if schemas[0] != SCHEMA:
        _fail()
    operations = _items(raw["Operations"], 1, policy["max_operations"])
    fail_on = _int(raw["failOnErrors"], 0, policy["max_operations"])
    principal = raw["principal"]
    if not isinstance(principal, dict):
        _fail()
    return {
        "state": "read",
        "stage": "envelope",
        "stages": list(STAGES[:2]),
        "tenant": policy["tenant"],
        "max_operations": policy["max_operations"],
        "types": policy["types"],
        "roles": policy["roles"],
        "secret": policy["secret"],
        "clock": policy["clock"],
        "operations": operations,
        "fail_on": fail_on,
        "principal": principal,
    }


def check_principal(read):
    """Authenticate the principal and derive the methods it may use."""
    if read.get("state") != "read":
        return read
    raw = _exact(read["principal"], ("id", "tenant", "roles", "expires_at", "proof"))
    ident = _text(raw["id"], 32)
    tenant = _text(raw["tenant"], 16)
    roles = []
    for item in _items(raw["roles"], 1, 4):
        text = _text(item, 16)
        if text in roles:
            _fail()
        roles.append(text)
    expires = _int(raw["expires_at"], 0, 4102444800)
    proof = _text(raw["proof"], 64)
    material = "|".join([ident, tenant, ",".join(roles), str(expires)])
    expected = hmac.new(
        bytes.fromhex(read["secret"]), material.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, proof):
        return _skip("envelope", "bad_proof")
    if expires <= read["clock"]:
        return _skip("envelope", "expired_principal")
    if tenant != read["tenant"]:
        return _skip("envelope", "tenant_mismatch")
    table = {entry["name"]: entry["methods"] for entry in read["roles"]}
    known = []
    for role in roles:
        if role not in table:
            return _skip("envelope", "unknown_role")
        for method in table[role]:
            if method not in known:
                known.append(method)
    state = dict(read)
    state.update(
        {
            "state": "authorized",
            "stage": "authz",
            "stages": list(STAGES[:2]),
            "principal_id": ident,
            "principal_tenant": tenant,
            "principal_roles": roles,
            "methods": known,
        }
    )
    return state


def check_operations(authorized):
    """Check each operation: method, type, tenant scope and identifier."""
    if authorized.get("state") != "authorized":
        return authorized
    planned = []
    seen = []
    for item in authorized["operations"]:
        entry = _exact(item, ("method", "path", "bulkId", "data"))
        method = _text(entry["method"], 8)
        if method not in authorized["methods"]:
            return _skip("authz", "method_forbidden")
        match = PATH.match(_text(entry["path"], 64))
        if match is None:
            _fail()
        kind = match.group(1)
        if kind not in authorized["types"]:
            return _skip("authz", "type_forbidden")
        if match.group(2) is not None and method == "POST":
            _fail()
        data = entry["data"]
        if not isinstance(data, dict):
            _fail()
        if "tenant" in data and data["tenant"] != authorized["tenant"]:
            return _skip("authz", "tenant_mismatch")
        bulk_id = entry["bulkId"]
        if bulk_id is not None:
            bulk_id = _text(bulk_id, 32)
            if BULKID.match(bulk_id) is None:
                _fail()
            if bulk_id in seen:
                return _skip("authz", "duplicate_bulk_id")
            seen.append(bulk_id)
        elif method == "POST":
            return _skip("authz", "missing_bulk_id")
        refs = []
        members = data.get("members")
        if members is not None:
            for member in _items(members, 0, 4):
                refs.append(_text(member, 48))
        planned.append(
            {
                "index": len(planned),
                "method": method,
                "path": entry["path"],
                "kind": kind,
                "ident": match.group(2),
                "bulk_id": bulk_id,
                "tenant": authorized["tenant"],
                "data": data,
                "refs": refs,
                "planned_id": hashlib.sha256(
                    ("|".join([authorized["tenant"], kind, bulk_id or str(len(planned))])).encode("utf-8")
                ).hexdigest()[:10],
            }
        )
    state = dict(authorized)
    state.update(
        {
            "state": "planned",
            "stage": "authz",
            "stages": list(STAGES[:3]),
            "ops": planned,
        }
    )
    return state


def resolve_references(planned):
    """Resolve bulkId references against earlier creations only."""
    if planned.get("state") != "planned":
        return planned
    known = {}
    resolved = []
    for op in planned["ops"]:
        op = dict(op)
        op["data"] = _copy(op["data"])
        for ref in op["refs"]:
            if not ref.startswith("bulkId:"):
                return _skip("reference", "bad_reference")
            target = ref[len("bulkId:") :]
            if target not in known or target == op["bulk_id"]:
                return _skip("reference", "bad_reference")
            if "members" in op["data"]:
                op["data"]["members"] = list(op["data"]["members"])
        if op["method"] == "POST":
            known[op["bulk_id"]] = op["planned_id"]
        resolved.append(op)
    state = dict(planned)
    state.update(
        {
            "state": "resolved",
            "stage": "reference",
            "stages": list(STAGES[:4]),
            "ops": resolved,
        }
    )
    return state


def _execute(working, op):
    resources = working.setdefault("resources", {})
    kind = op["kind"]
    if op["method"] == "GET":
        ident = op["ident"]
        if ident is None or ident not in resources:
            return 404, None
        return 200, ident
    if op["method"] == "POST":
        external = op["data"].get("externalId")
        if external is not None:
            external = external.strip()
        if external:
            for existing in resources.values():
                if (
                    existing.get("type") == kind
                    and existing.get("tenant") == op["tenant"]
                    and existing.get("externalId") == external
                ):
                    return 200, existing["id"]
        ident = op["planned_id"]
        resources[ident] = {
            "id": ident,
            "type": kind,
            "tenant": op["tenant"],
            "externalId": external,
            "members": op["data"].get("members", []),
        }
        return 201, ident
    ident = op["ident"]
    if ident is None or ident not in resources:
        return 404, None
    if op["method"] == "PUT":
        resources[ident].update(
            {"externalId": op["data"].get("externalId"), "members": op["data"].get("members", [])}
        )
        return 200, ident
    del resources[ident]
    return 204, None


def apply_operations(resolved, store):
    """Apply the plan transactionally, honouring the failOnErrors budget."""
    if resolved.get("state") != "resolved":
        return resolved
    working = _copy(store)
    results = []
    errors = 0
    stopped = False
    for op in resolved["ops"]:
        if stopped:
            results.append({"index": op["index"], "bulkId": op["bulk_id"], "status": 0, "id": None})
            continue
        status, ident = _execute(working, op)
        if status >= 400:
            errors += 1
        results.append({"index": op["index"], "bulkId": op["bulk_id"], "status": status, "id": ident})
        if resolved["fail_on"] > 0 and errors >= resolved["fail_on"]:
            stopped = True
    if errors and resolved["fail_on"] == 0:
        return {
            "state": "rolled_back",
            "stage": "apply",
            "stages": list(STAGES[:5]),
            "allowed": False,
            "reason": "atomic_failure",
            "operations": [
                {"index": item["index"], "bulkId": item["bulkId"], "status": 0, "id": None}
                for item in results
            ],
            "errors": errors,
            "commit": False,
        }
    store.clear()
    store.update(working)
    state = dict(resolved)
    state.update(
        {
            "state": "applied",
            "stage": "apply",
            "stages": list(STAGES[:5]),
            "operations": results,
            "errors": errors,
            "commit": True,
        }
    )
    return state


def build_report(applied):
    """Summarize the bulk outcome without leaking unrelated resources."""
    if applied.get("state") == "rolled_back":
        return {
            "state": "done",
            "stage": "report",
            "stages": list(STAGES),
            "allowed": False,
            "status": "rolled_back",
            "operations": applied["operations"],
            "errors": applied["errors"],
            "created": 0,
        }
    if applied.get("state") != "applied":
        return applied
    created = [item for item in applied["operations"] if item["status"] == 201]
    return {
        "state": "done",
        "stage": "report",
        "stages": list(STAGES),
        "allowed": True,
        "status": "partial" if applied["errors"] else "completed",
        "operations": applied["operations"],
        "errors": applied["errors"],
        "created": len(created),
        "ids": {item["bulkId"]: item["id"] for item in created},
    }


def run_bulk(document, request, store):
    """Drive policy, envelope, authz, reference, apply and report."""
    if not isinstance(store, dict):
        _fail()
    try:
        policy = compile_policy(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        read = read_request(policy, request)
    except (ValueError, TypeError, AttributeError):
        return _reject("envelope", "malformed_request")
    if read.get("state") != "read":
        return read
    try:
        authorized = check_principal(read)
    except (ValueError, TypeError, KeyError):
        return _reject("envelope", "malformed_principal")
    if authorized.get("state") != "authorized":
        return authorized
    try:
        planned = check_operations(authorized)
    except (ValueError, TypeError, KeyError):
        return _reject("authz", "malformed_operation")
    if planned.get("state") != "planned":
        return planned
    try:
        resolved = resolve_references(planned)
    except (ValueError, TypeError, KeyError):
        return _reject("reference", "malformed_reference")
    if resolved.get("state") != "resolved":
        return resolved
    try:
        applied = apply_operations(resolved, store)
    except (ValueError, TypeError, KeyError):
        return _reject("apply", "malformed_apply")
    if applied.get("state") not in ("applied", "rolled_back"):
        return applied
    try:
        return build_report(applied)
    except (ValueError, TypeError, KeyError):
        return _reject("report", "malformed_report")