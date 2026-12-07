"""Public acceptance tests for bulk directory operations."""

from __future__ import annotations

import hashlib
import hmac

from bulkguard import (
    STAGES,
    apply_operations,
    build_report,
    check_operations,
    check_principal,
    compile_policy,
    profile,
    read_request,
    resolve_references,
    run_bulk,
)

TENANT = "acme"
ENTITY = "https://scim.example"
SECRET = "00112233445566778899aabbccddeeff"
CLOCK = 1700000000
SCHEMA = "urn:ietf:params:scim:api:messages:2.0:BulkRequest"


def proof(ident="svc-1", tenant=TENANT, roles=("bulk-writer",), expires=CLOCK + 60):
    material = "|".join([ident, tenant, ",".join(roles), str(expires)])
    return hmac.new(bytes.fromhex(SECRET), material.encode("utf-8"), hashlib.sha256).hexdigest()


def policy(**over):
    raw = {
        "tenant": TENANT,
        "entity_id": ENTITY,
        "max_operations": 6,
        "allowed_types": ["Users", "Groups"],
        "roles": [
            {"name": "bulk-writer", "methods": ["POST", "PUT", "DELETE"]},
            {"name": "bulk-reader", "methods": ["GET"]},
        ],
        "secret": SECRET,
        "clock": CLOCK,
    }
    raw.update(over)
    return {"bulk_service": raw}


def principal(**over):
    raw = {
        "id": "svc-1",
        "tenant": TENANT,
        "roles": ["bulk-writer"],
        "expires_at": CLOCK + 60,
        "proof": proof(),
    }
    raw.update(over)
    if "proof" not in over:
        raw["proof"] = proof(raw["id"], raw["tenant"], raw["roles"], raw["expires_at"])
    return raw


def create(bulk_id="b1", data=None, path="/Users"):
    return {"method": "POST", "path": path, "bulkId": bulk_id, "data": data or {"userName": "alice"}}


def remove(target="/Users/u1", bulk_id=None):
    return {"method": "DELETE", "path": target, "bulkId": bulk_id, "data": {}}


def request(operations, fail_on=0, signer=None):
    return {
        "schemas": [SCHEMA],
        "Operations": list(operations),
        "failOnErrors": fail_on,
        "principal": signer or principal(),
    }


def store():
    return {"resources": {}}


def test_cross_tenant_principal_is_refused():
    state = run_bulk(policy(), request([create()], signer=principal(tenant="beta")), store())
    assert state["state"] == "skipped"
    assert state["reason"] == "tenant_mismatch"


def test_proof_is_compared_in_full():
    good = proof()
    forged = good[:8] + "0" * 56
    state = run_bulk(policy(), request([create()], signer=principal(proof=forged)), store())
    assert state["state"] == "skipped"
    assert state["reason"] == "bad_proof"


def test_reader_role_cannot_delete():
    state = run_bulk(
        policy(),
        request([remove()], signer=principal(roles=["bulk-reader"])),
        store(),
    )
    assert state["state"] == "skipped"
    assert state["reason"] == "method_forbidden"


def test_foreign_tenant_payload_is_refused():
    state = run_bulk(
        policy(),
        request([create(data={"userName": "alice", "tenant": "beta"})]),
        store(),
    )
    assert state["state"] == "skipped"
    assert state["reason"] == "tenant_mismatch"


def test_bulk_identifiers_are_unique():
    state = run_bulk(policy(), request([create("b1"), create("b1")]), store())
    assert state["state"] == "skipped"
    assert state["reason"] == "duplicate_bulk_id"