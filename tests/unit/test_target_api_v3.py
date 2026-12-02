"""The a19 contract file (AB9-C): materials /2 and the authorization join."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from dotmac_deployment_control import target_api as api
from dotmac_deployment_control import target_api_v2 as v2
from dotmac_deployment_control import target_api_v3 as v3
from dotmac_deployment_control.authorization import AuthorizationEnvelopeV2
from dotmac_deployment_control.dispatch_envelope import DispatchEnvelopeV1
from dotmac_deployment_control.foundation_consumption import execution_context_facts
from tests.unit import target_api_v3_vectors as builder

_REPO_ROOT = Path(__file__).resolve().parents[2]
_V = json.loads(v3.vector_bytes_v3())


def test_the_v3_file_is_exactly_what_the_builder_produces() -> None:
    assert v3.vector_bytes_v3() == builder.dump(builder.build_vectors())
    assert _V["contract"] == "dotmac.target_api/3"
    assert v3.vector_bytes_v3().decode("ascii").endswith("}\n")


def test_the_changelog_records_the_v3_files_sha256() -> None:
    digest = hashlib.sha256(v3.vector_bytes_v3()).hexdigest()
    assert (
        f"target_api_v3.json sha256 {digest}"
        in (_REPO_ROOT / "CHANGELOG.md").read_text()
    )


def test_v3_pins_the_v2_file_it_extends() -> None:
    assert _V["extends"]["sha256"] == hashlib.sha256(v2.vector_bytes_v2()).hexdigest()
    assert _V["extends"]["file"] == "target_api_v2.json"


def test_materials_vectors_replay() -> None:
    m = _V["materials"]
    v3.check_materials_shape_v2(m["ok"])
    v3.check_materials_shape_v2(m["idle"])
    assert m["schema"] == "dotmac.deploy_target_materials/2"
    assert m["pending_keys"] == sorted(
        api.MATERIALS_PENDING | {"authorization_envelope"}
    )
    # /1 is untouched: it refuses the /2 document and the /2 schema.
    with pytest.raises(api.TargetApiError):
        api.check_materials_shape(m["ok"])
    codes = set()
    for case in m["refused"]:
        fn = (
            v3.check_materials_shape_v2
            if case["check"] == "v2"
            else api.check_materials_shape
        )
        with pytest.raises(api.TargetApiError) as caught:
            fn(case["document"])
        assert caught.value.code == case["code"], case["reason"]
        codes.add(case["code"])
    assert set(v3.REFUSAL_CODES) <= codes


def test_the_envelope_digest_is_the_dispatch_statements() -> None:
    pair = _V["pair"]
    assert (
        v3.authorization_envelope_digest(pair["authorization_envelope"])
        == pair["authorization_envelope_digest"]
        == pair["dispatch_envelope"]["statement"]["authorization_envelope_digest"]
    )
    assert pair["authorization_envelope_canonical_utf8"] == json.dumps(
        pair["authorization_envelope"], sort_keys=True, separators=(",", ":")
    )


def test_verification_vectors_replay_with_pinned_identities() -> None:
    from datetime import datetime

    from dotmac_deployment_control import authorization as auth_mod
    from dotmac_deployment_control import dispatch_envelope as dispatch_mod

    ids = _V["identities"]
    assert ids["authorization"]["purpose"] == auth_mod.AUTHORIZATION_PURPOSE
    assert ids["dispatch"]["purpose"] == dispatch_mod.DISPATCH_PURPOSE
    av = builder._Verifier(builder._AUTH, auth_mod.AUTHORIZATION_PURPOSE)
    dv = builder._Verifier(builder._DISPATCH, dispatch_mod.DISPATCH_PURPOSE)
    other = builder._Verifier(
        builder._identity(builder._AUTH.key_id, bytes(range(1, 33))),
        auth_mod.AUTHORIZATION_PURPOSE,
    )
    other_d = builder._Verifier(
        builder._identity(builder._DISPATCH.key_id, bytes(range(2, 34))),
        dispatch_mod.DISPATCH_PURPOSE,
    )
    for case in _V["verification"]["cases"]:
        pin = av if case["authorization_pin"] == "vector" else other
        dpin = dv if case["dispatch_pin"] == "vector" else other_d
        at = datetime.strptime(case["at"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=builder.UTC
        )
        try:
            auth_mod.verify_authorization_envelope(
                case["authorization_envelope"], verifier=pin, at=at
            )
            dispatch_mod.verify_dispatch_envelope(
                case["dispatch_envelope"],
                authorization_envelope=case["authorization_envelope"],
                authorization_verifier=pin,
                dispatch_verifier=dpin,
                at=at,
            )
            got = {"ok": True}
        except (
            auth_mod.AuthorizationEnvelopeRefusedError,
            dispatch_mod.DispatchEnvelopeRefusedError,
        ) as exc:
            got = {"ok": False, "code": exc.code.value}
        assert got == {k: case[k] for k in got}, case["name"]
        assert case["ok"] == got["ok"]


def test_execution_facts_vectors_replay() -> None:
    f = _V["execution_facts"]
    with builder._pinned_control_version():
        facts = execution_context_facts(
            AuthorizationEnvelopeV2.parse(f["authorization_envelope"]),
            DispatchEnvelopeV1.parse(f["dispatch_envelope"]),
        )
    assert {k: getattr(facts, k) for k in f["fields"]} == f["facts"]
    assert set(f["fields"]) == {
        "product_code",
        "environment",
        "target_id",
        "target_ref",
        "operation",
        "release_ref",
        "rollout_ref",
        "plan_id",
        "approval_decision_ref",
        "control_plan_digest",
        "execution_sequence",
        "attempt_no",
    }


def test_the_vector_identities_are_denied_as_pinned_keys() -> None:
    for key in _V["denied_identity_keys"]["keys"]:
        assert v3.is_denied_identity_key(key)
    assert not v3.is_denied_identity_key(api.b64u_encode(bytes(range(32))))
    assert not v3.is_denied_identity_key("not base64!")


def test_no_credential_shaped_literal_sits_in_the_v3_file() -> None:
    text = v3.vector_bytes_v3().decode("ascii")
    for shape in (
        r"ghp_[A-Za-z0-9]{20,}",
        r"-----BEGIN [A-Z ]*-----",
        r"hvs\.[A-Za-z0-9_-]{8,}",
        r"AKIA[A-Z0-9]{16}",
        r"://[^/\s:@]+:[^/\s@]+@",
    ):
        assert not re.search(shape, text), shape
    # No estate address: only the loopback repository the contract itself fixes.
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert ip == "127.0.0.1", ip


def test_the_join_is_the_dispatch_projection_pair() -> None:
    from dotmac_deployment_control.dispatch_envelope import (
        _authorization_projection,
        _dispatch_authorization_projection,
    )

    pair = _V["pair"]
    auth = AuthorizationEnvelopeV2.parse(pair["authorization_envelope"])
    disp = DispatchEnvelopeV1.parse(pair["dispatch_envelope"])
    assert _authorization_projection(auth) == _dispatch_authorization_projection(
        disp.statement
    )
    assert len(v3.JOINED_TERMS) == len(_authorization_projection(auth))
    assert (
        v3.JOINED_TERMS
        == tuple(_V["constants"]["joined_terms"])
        == (
            "authorization_id",
            "authorization_plan_id",
            "authorization_control_version",
            "authorization_key_id",
            "authorization_public_key_fingerprint",
            "authorization_envelope_digest",
            "execution_sequence",
            "rollout_ref",
            "target_id",
            "target_ref",
            "product_code",
            "environment",
            "operation",
            "release_ref",
            "authorized_images",
            "plan_digest",
            "descriptor_digest",
            "execution_plan_digest",
        )
    )


def test_signatures_are_unpadded_base64url() -> None:
    pair = _V["pair"]
    for signature in (
        pair["authorization_envelope"]["signature"],
        pair["dispatch_envelope"]["signature"],
    ):
        assert api.b64u_decode(signature)
        assert "=" not in signature and "+" not in signature and "/" not in signature


def test_denied_identity_key_forms_and_key_reuse() -> None:
    for item in _V["denied_identity_keys"]["forms"]:
        assert v3.is_denied_identity_key(item["value"]) is item["denied"], item["form"]
    assert {i["form"] for i in _V["denied_identity_keys"]["forms"]} >= {
        "base64url unpadded",
        "base64url padded",
        "standard base64",
    }
    assert _V["key_reuse"]["refusal_code"] == "dispatch_signer_purpose_reused"


def test_resolve_execution_facts_schema_vectors_replay() -> None:
    body = _V["execution_facts"]["resolve_body"]
    v3.check_execution_facts(body["ok"])
    assert body["schema"] == v3.EXECUTION_FACTS_SCHEMA
    for case in body["refused"]:
        with pytest.raises(api.TargetApiError) as caught:
            v3.check_execution_facts(case["body"])
        assert caught.value.code == case["code"], case["reason"]


def test_resolve_refuses_a_stored_dispatch_that_names_another_authorization() -> None:
    from types import SimpleNamespace

    from dotmac_deployment_control.host_admission_coordinator import (
        HostAdmissionRefusalCode,
        HostAdmissionRefusedError,
        _execution_facts,
    )

    pair = _V["pair"]
    auth = AuthorizationEnvelopeV2.parse(pair["authorization_envelope"])
    disp = DispatchEnvelopeV1.parse(pair["dispatch_envelope"])
    with builder._pinned_control_version():
        facts = _execution_facts(SimpleNamespace(authorization=auth, dispatch=disp))
    assert facts.plan_id == _V["execution_facts"]["facts"]["plan_id"]
    other, _ = builder._pair(pair["plan_snapshot"], rollout_ref="rollout-vector-2")
    with pytest.raises(HostAdmissionRefusedError) as caught:
        _execution_facts(SimpleNamespace(authorization=other, dispatch=disp))
    assert caught.value.code is HostAdmissionRefusalCode.DISPATCH_MISMATCH


def test_every_example_binding_meets_the_v2_binding_rules() -> None:
    from dotmac_deployment_control import target_api_v2 as v2

    count = 0

    def walk(node: object) -> None:
        nonlocal count
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "deploy_binding":
                    v2.check_deploy_binding(value, operation="deploy")
                    count += 1
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(_V)
    assert count >= 1


def test_lease_request_vectors_replay_and_renew_is_admitted() -> None:
    from tests.unit import target_api_vectors as v1_builder

    lease = _V["lease_requests"]
    assert ["POST", "lease/renew", "agent"] in lease["routes"]
    assert {c["route"] for c in lease["ok"]} == {
        "lease/acquire",
        "lease/covers",
        "lease/renew",
        "lease/release",
        "lease/standing",
    }
    for case in lease["ok"]:
        found = v1_builder._run_check(case["inputs"])
        assert found.route == case["route"]
        assert found.nonce_ledger_key == case["coordinates"]["nonce_ledger_key"]
        assert (
            found.signed_message.decode() == case["coordinates"]["signed_message_utf8"]
        )
    for case in lease["refused"]:
        with pytest.raises(api.TargetApiError) as caught:
            v1_builder._run_check(case["inputs"])
        assert caught.value.code == case["code"], case["name"]


def test_v1_routes_are_unchanged_and_renew_has_one_definition() -> None:
    from dotmac_deployment_control import target_api_v2 as v2

    assert all(route != "lease/renew" for _v, route, _c in api.ENDPOINTS)
    assert v2.ENDPOINTS_ADDED is api.ENDPOINTS_V2_ADDED
    assert api.target_path("a/b/c", "lease/renew").endswith("/a/b/c/lease/renew")
    api.check_route("POST", "lease/renew")
    with pytest.raises(api.TargetApiError):
        api.check_route("GET", "lease/renew")
