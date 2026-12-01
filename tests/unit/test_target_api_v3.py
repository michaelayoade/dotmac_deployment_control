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
    for case in _V["verification"]["cases"]:
        pin = av if case["authorization_pin"] == "vector" else other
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
                dispatch_verifier=dv,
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
