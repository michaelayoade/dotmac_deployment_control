"""Builder of `contract/target_api_v3.json`: the AB9-C vectors (Control a19).

Run `python -m tests.unit.target_api_v3_vectors --write` to regenerate. v1 and v2
are NOT touched: v3 is a delta that adds one pending key to the materials
document (`authorization_envelope`, schema `dotmac.deploy_target_materials/2`)
and the contract check that joins it to the signed dispatch. Every expected
value is produced by Control's own functions (`target_api_v3`,
`authorization`, `dispatch_envelope`, `foundation_consumption`), so the file and
the code cannot drift apart.

The authorization and dispatch envelopes in the file are REAL: signed with
Ed25519 by the reference implementation under test-only seeds that sit in this
public builder. Their public keys are listed under `denied_identity_keys`; CP
and the agent replay the signatures and refuse these keys as a pinned identity.
Signatures are unpadded base64url over the canonical statement bytes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from dotmac_deployment_control import authorization as auth_mod
from dotmac_deployment_control import dispatch_envelope as dispatch_mod
from dotmac_deployment_control import target_api as api
from dotmac_deployment_control import target_api_v2 as v2
from dotmac_deployment_control import target_api_v3 as v3
from dotmac_deployment_control.authorization import (
    AuthorizationEnvelopeRefusedError,
    AuthorizationSignature,
    AuthorizationSignerIdentity,
    issue_authorization_envelope,
    verify_authorization_envelope,
)
from dotmac_deployment_control.digests import PublicKeyFingerprintV1, canonical_json
from dotmac_deployment_control.dispatch_envelope import (
    DispatchEnvelopeRefusedError,
    DispatchSignature,
    DispatchSignerIdentity,
    DispatchStatementV1,
    issue_dispatch_envelope,
    verify_dispatch_envelope,
)
from dotmac_deployment_control.foundation_consumption import execution_context_facts
from tests.unit import ed25519_reference as ed
from tests.unit import target_api_v2_vectors as v2_builder
from tests.unit import target_api_vectors as v1_builder

VECTOR_PATH = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "dotmac_deployment_control"
    / "contract"
    / "target_api_v3.json"
)

CONTROL_VERSION = "0.1.0a19"
_REF = "dotmac-erp-v2/production/host-a"
_D1 = "sha256:" + "1" * 64
_T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
_AUTH_SEED = bytes(range(128, 160))
_DISPATCH_SEED = bytes(range(160, 192))
_ROLLOUT_ID = "11111111-1111-4111-8111-111111111111"
_PLAN_ID = "22222222-2222-4222-8222-222222222222"
_TARGET_ID = "33333333-3333-4333-8333-333333333333"
_DISPATCH_ID = "44444444-4444-4444-8444-444444444444"


def _std(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class _Identity:
    key_id: str
    public_b64u: str
    fingerprint: str
    seed: bytes

    @property
    def public_std(self) -> str:
        return _std(
            base64.urlsafe_b64decode(
                self.public_b64u + "=" * (-len(self.public_b64u) % 4)
            )
        )


def _identity(key_id: str, seed: bytes) -> _Identity:
    public = _b64u(ed.public_key(seed))
    return _Identity(
        key_id=key_id,
        public_b64u=public,
        fingerprint=PublicKeyFingerprintV1.from_public_key_b64(public).canonical,
        seed=seed,
    )


_AUTH = _identity("vector-authorization-key", _AUTH_SEED)
_DISPATCH = _identity("vector-dispatch-key", _DISPATCH_SEED)


class _AuthSigner:
    def __init__(self, ident: _Identity = _AUTH) -> None:
        self._ident = ident
        self.identity = AuthorizationSignerIdentity(
            key_id=ident.key_id,
            algorithm="ed25519",
            public_key_fingerprint=ident.fingerprint,
        )

    def sign(self, canonical_bytes: bytes) -> AuthorizationSignature:
        return AuthorizationSignature(
            key_id=self.identity.key_id,
            algorithm=self.identity.algorithm,
            public_key_fingerprint=self.identity.public_key_fingerprint,
            signature=_b64u(ed.sign(self._ident.seed, canonical_bytes)),
            purpose=self.identity.purpose,
        )


class _DispatchSigner:
    def __init__(self, ident: _Identity = _DISPATCH) -> None:
        self._ident = ident
        self.dispatch_identity = DispatchSignerIdentity(
            key_id=ident.key_id,
            algorithm="ed25519",
            public_key_fingerprint=ident.fingerprint,
        )

    def sign_dispatch(self, canonical_bytes: bytes) -> DispatchSignature:
        identity = self.dispatch_identity
        return DispatchSignature(
            key_id=identity.key_id,
            algorithm=identity.algorithm,
            purpose=identity.purpose,
            public_key_fingerprint=identity.public_key_fingerprint,
            signature=_b64u(ed.sign(self._ident.seed, canonical_bytes)),
        )


class _Verifier:
    """Ed25519 verification pinned to ONE identity (what the agent pins)."""

    def __init__(self, ident: _Identity, purpose: str) -> None:
        self._ident = ident
        self._purpose = purpose

    def _ok(
        self,
        *,
        key_id: str,
        algorithm: str,
        purpose: str,
        public_key_fingerprint: str,
        canonical_bytes: bytes,
        signature: str,
    ) -> bool:
        if (
            key_id != self._ident.key_id
            or algorithm != "ed25519"
            or purpose != self._purpose
            or public_key_fingerprint != self._ident.fingerprint
        ):
            return False
        try:
            raw = api.b64u_decode(signature)
        except api.TargetApiError:
            return False
        return ed.verify(
            base64.urlsafe_b64decode(self._ident.public_b64u + "==="),
            canonical_bytes,
            raw,
        )

    verify = _ok

    def verify_dispatch(self, **kwargs: Any) -> bool:
        return self._ok(**kwargs)


@contextmanager
def _pinned_control_version() -> Any:
    with (
        mock.patch.object(
            auth_mod, "_distribution_version", lambda _n: CONTROL_VERSION
        ),
        mock.patch.object(
            dispatch_mod, "_distribution_version", lambda _n: CONTROL_VERSION
        ),
    ):
        yield


_SECRETS_NAMESPACE = "erp"


def _snapshot() -> dict[str, Any]:
    """The v1 example plan plus the OpenBao naming every roled binding carries.

    The v1 file is frozen and its snapshot has no naming; the real materials
    contract requires `secrets_namespace` and `secrets_environment` whenever
    roles are bound (`deploy_binding`, `target_api_v2.check_deploy_binding`), and
    the agent parses roles from them. `secrets_environment` is the target's
    namespace-env: `production` maps to `prod` (`default_secrets_environment`).
    """
    snapshot = v1_builder._snapshot()
    binding = snapshot["deploy_binding"]
    binding["secrets_namespace"] = _SECRETS_NAMESPACE
    binding["secrets_environment"] = api.default_secrets_environment("production")
    assert binding["secrets_environment"] == "prod"
    # The four keys a19 Control's `DeployBinding.payload()` carries that the frozen
    # v1 example lacks: the split lease (ttl per grant, max in total) and the job
    # parts, null/empty for a serving `deploy` plan.
    binding["lease_max_seconds"] = 3120
    binding["dispatched_job"] = None
    binding["jobs"] = []
    binding["job_binding_names"] = []
    _check_binding(binding)
    return snapshot


def _check_binding(binding: dict[str, Any]) -> None:
    """The v2 binding rules, and the real payload's key set: the example cannot
    drift from what Control emits."""
    v2.check_deploy_binding(binding, operation="deploy")
    assert set(binding) == set(
        v2_builder._serving()["deploy_binding"]
    ), "the example binding's keys differ from DeployBinding.payload()"


def _check_all_bindings(node: Any) -> int:
    """Walk the finished vectors: every `deploy_binding` meets `_check_binding`."""
    count = 0
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "deploy_binding" and isinstance(value, dict):
                _check_binding(value)
                count += 1
            else:
                count += _check_all_bindings(value)
    elif isinstance(node, list):
        for item in node:
            count += _check_all_bindings(item)
    return count


def _statement_fields(snapshot: dict[str, Any], **over: Any) -> dict[str, Any]:
    fields = {
        "authorization_id": _ROLLOUT_ID,
        "execution_sequence": 7,
        "rollout_ref": "rollout-vector-1",
        "plan_id": _PLAN_ID,
        "target_id": _TARGET_ID,
        "target_ref": _REF,
        "product_code": "dotmac-erp-v2",
        "environment": "production",
        "operation": "deploy",
        "release_ref": "dotmac-erp-v2@1.0.0",
        "authorized_images": [
            {
                "service": "dotmac-erp-v2",
                "repository": "registry.example.test/team/app",
                "digest": _D1,
            }
        ],
        "plan_digest": api.plan_snapshot_digest(snapshot),
        "descriptor_digest": "sha256:" + "2" * 64,
        "execution_plan_digest": "sha256:" + "4" * 64,
        "approval_policy_code": "deployment.production",
        "approval_policy_version": 4,
        "approval_decision_ref": "decision-vector-1",
        "approval_decision_status": "granted",
        "approved_at": _T0 - timedelta(minutes=2),
        "issued_at": _T0 - timedelta(minutes=1),
        "expires_at": _T0 + timedelta(minutes=30),
    }
    fields.update(over)
    return fields


def _pair(snapshot: dict[str, Any], **over: Any) -> tuple[Any, Any]:
    authorization = issue_authorization_envelope(
        _statement_fields(snapshot, **over), signer=_AuthSigner()
    )
    dispatch = issue_dispatch_envelope(
        authorization_envelope=authorization,
        dispatch_id=_DISPATCH_ID,
        attempt_no=2,
        issued_at=_T0,
        signer=_DispatchSigner(),
    )
    return authorization, dispatch


def _materials(
    snapshot: dict[str, Any], authorization: Any, dispatch: Any
) -> dict[str, Any]:
    return {
        "schema": v3.MATERIALS_SCHEMA_V2,
        "pending": True,
        "store_now": _stamp(_T0),
        "dispatch_id": _DISPATCH_ID,
        "target_ref": _REF,
        "params": [
            {"name": "workers", "material": "WORKERS", "type": "int", "value": "2"}
        ],
        "app_image": api.expected_app_image(snapshot),
        "dispatch_envelope": dispatch.as_mapping(),
        "plan_snapshot": snapshot,
        "authorization_envelope": authorization.as_mapping(),
    }


def _clone(value: Any) -> Any:
    return json.loads(json.dumps(value))


def _code(call: Any) -> str:
    try:
        call()
    except api.TargetApiError as exc:
        return exc.code
    raise AssertionError("expected a refusal")  # pragma: no cover


def _identity_doc(ident: _Identity, purpose: str) -> dict[str, Any]:
    return {
        "key_id": ident.key_id,
        "algorithm": "ed25519",
        "purpose": purpose,
        "public_key_b64u": ident.public_b64u,
        "public_key_b64": ident.public_std,
        "public_key_fingerprint": ident.fingerprint,
    }


def _materials_vectors(
    snapshot: dict[str, Any], authorization: Any, dispatch: Any
) -> dict[str, Any]:
    ok = _materials(snapshot, authorization, dispatch)
    v3.check_materials_shape_v2(ok)
    idle = {
        "schema": v3.MATERIALS_SCHEMA_V2,
        "pending": False,
        "store_now": _stamp(_T0),
        "target_ref": _REF,
    }
    v3.check_materials_shape_v2(idle)

    other_auth, other_dispatch = _pair(snapshot, rollout_ref="rollout-vector-2")
    refused: list[dict[str, Any]] = []

    def refuse(reason: str, bad: dict[str, Any], *, check: str = "v2") -> None:
        fn = v3.check_materials_shape_v2 if check == "v2" else api.check_materials_shape
        refused.append(
            {
                "reason": reason,
                "check": check,
                "document": bad,
                "code": _code(lambda: fn(bad)),
            }
        )

    def mutated(path: list[str], value: Any) -> dict[str, Any]:
        bad = _clone(ok)
        node = bad
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        return bad

    bad = _clone(ok)
    del bad["authorization_envelope"]
    refuse("a pending document without the authorization envelope", bad)
    refuse(
        "an idle document that carries an envelope",
        {**_clone(idle), "authorization_envelope": authorization.as_mapping()},
    )
    refuse("an unknown key", {**_clone(ok), "surprise": 1})
    refuse("the schema is the /1 schema", mutated(["schema"], api.MATERIALS_SCHEMA))
    refuse("the envelope is not a mapping", mutated(["authorization_envelope"], "text"))
    refuse("the envelope is null", mutated(["authorization_envelope"], None))
    refuse(
        "an envelope of a DIFFERENT rollout (digest join fails)",
        mutated(["authorization_envelope"], other_auth.as_mapping()),
    )
    refuse(
        "a tampered envelope statement (digest join fails)",
        mutated(["authorization_envelope", "statement", "operation"], "rollback"),
    )
    refuse(
        "a tampered envelope signature (digest join fails)",
        mutated(["authorization_envelope", "signature"], _b64u(b"\x00" * 64)),
    )
    refuse(
        "an extra key inside the envelope",
        mutated(["authorization_envelope", "extra"], 1),
    )
    refuse(
        "a non-canonical spelling of the signed timestamps",
        mutated(
            ["authorization_envelope", "statement", "expires_at"],
            authorization.statement.expires_at.isoformat(),
        ),
    )
    refuse(
        "the dispatch carries no authorization digest",
        _drop_statement_key(ok, "authorization_envelope_digest"),
    )
    refuse(
        "the dispatch authorization_id differs",
        _with_statement(ok, authorization_id="55555555-5555-4555-8555-555555555555"),
    )
    refuse(
        "the dispatch authorization_plan_id differs",
        _with_statement(
            ok, authorization_plan_id="66666666-6666-4666-8666-666666666666"
        ),
    )
    refuse(
        "the dispatch copies a different operation",
        _with_statement(ok, operation="rollback"),
    )
    refuse(
        "the dispatch copies a different execution plan digest",
        _with_statement(ok, execution_plan_digest="sha256:" + "9" * 64),
    )
    refuse(
        "the dispatch authorization_control_version differs",
        _with_statement(ok, authorization_control_version="0.1.0a1"),
    )
    refuse(
        "the dispatch authorization_key_id differs",
        _with_statement(ok, authorization_key_id="another-key"),
    )
    refuse(
        "the dispatch authorization_public_key_fingerprint differs",
        _with_statement(ok, authorization_public_key_fingerprint="sha256:" + "7" * 64),
    )
    refuse(
        "the dispatch authorized_images differ",
        _with_statement(
            ok,
            authorized_images=[
                {
                    "service": "dotmac-erp-v2",
                    "repository": "registry.example.test/team/app",
                    "digest": "sha256:" + "8" * 64,
                }
            ],
        ),
    )
    refuse(
        "execution_sequence is a float (7.0) not an integer",
        _with_statement(ok, execution_sequence=7.0),
    )
    refuse(
        "execution_sequence is a boolean",
        _with_statement(ok, execution_sequence=True),
    )
    refuse(
        "the dispatch statement carries an unknown key",
        _with_statement(ok, surprise=1),
    )
    refuse(
        "the dispatch of ANOTHER rollout names its own authorization",
        mutated(["dispatch_envelope"], other_dispatch.as_mapping()),
    )
    # The /1 check keeps refusing the /2 document: the two schemas never mix.
    refuse(
        "the /1 check on a /2 document",
        _clone(ok),
        check="v1",
    )
    return {
        "schema": v3.MATERIALS_SCHEMA_V2,
        "secrets_naming": _naming(snapshot),
        "always_keys": sorted(api.MATERIALS_ALWAYS),
        "pending_keys": sorted(v3.MATERIALS_PENDING_V2),
        "added_pending_key": v3.AUTHORIZATION_KEY,
        "ok": ok,
        "idle": idle,
        "refused": refused,
    }


_LEASE_BODIES = {
    "lease/acquire": ("POST", b'{"dispatch_run":"run-1","ttl_seconds":900}'),
    "lease/covers": ("POST", b'{"dispatch_run":"run-1","lease_id":"lease-1"}'),
    "lease/renew": ("POST", b'{"dispatch_run":"run-1","lease_id":"lease-1"}'),
    "lease/release": ("POST", b'{"host_mutated":false,"lease_id":"lease-1"}'),
    "lease/standing": ("GET", b""),
}


def _lease_case(route: str, index: int) -> dict[str, Any]:
    method, body = _LEASE_BODIES[route]
    path = api.target_path(_REF, route)
    nonce = format(0xB6B6B6B6 + index, "032x")
    message = api.request_message(
        method=method,
        path=path,
        body=body,
        credential_id=v1_builder._CRED,
        target_ref=_REF,
        issued_at=v1_builder._ISSUED,
        nonce=nonce,
    )
    signature = v1_builder._sign(v1_builder._REQUEST_SEED, message)
    return {
        "method": method,
        "path": path,
        "body_utf8": body.decode(),
        "credential_id": v1_builder._CRED,
        "target_ref": _REF,
        "issued_at": v1_builder._ISSUED,
        "headers": api.request_headers(
            credential_id=v1_builder._CRED,
            target_ref=_REF,
            issued_at=v1_builder._ISSUED,
            nonce=nonce,
            signature_b64u=signature,
        ),
    }


def _lease_request_vectors() -> dict[str, Any]:
    """`check_request` admits the v2 lease routes with v1's strictness.

    a19 follow-up: v1's request check knew only the v1 route table, so the agent's
    `lease/renew` was refused as `bad_path`. The five lease routes are replayed
    here with the same check CP calls; every refusal v1 pins for a route holds for
    `lease/renew` too.
    """
    ok = []
    for index, route in enumerate(_LEASE_BODIES):
        case = _lease_case(route, index)
        inputs = v1_builder._check_inputs(case)
        found = v1_builder._run_check(inputs)
        assert found.route == route
        ok.append(
            {
                "route": route,
                "inputs": inputs,
                "coordinates": {
                    "target_ref": found.target_ref,
                    "route": found.route,
                    "dispatch_id": found.dispatch_id,
                    "credential_id": found.credential_id,
                    "nonce_ledger_key": found.nonce_ledger_key,
                    "signed_message_utf8": found.signed_message.decode(),
                },
            }
        )
    renew = _lease_case("lease/renew", 2)
    refused = []

    def refuse(name: str, inputs: dict[str, Any]) -> None:
        refused.append(
            {
                "name": name,
                "inputs": inputs,
                "code": _code(lambda: v1_builder._run_check(inputs)),
            }
        )

    refuse("lease/renew with GET", v1_builder._check_inputs(renew, method="GET"))
    refuse(
        "lease/standing with POST",
        v1_builder._check_inputs(_lease_case("lease/standing", 4), method="POST"),
    )
    refuse(
        "an unknown lease route",
        v1_builder._check_inputs(
            renew, raw_path=f"{api.BASE_PATH}/targets/{_REF}/lease/extend"
        ),
    )
    refuse(
        "lease/renew with a query string",
        v1_builder._check_inputs(renew, query_string="x=1"),
    )
    other = "dotmac-erp-v2/production/host-b"
    mismatched = v1_builder._check_inputs(renew)
    mismatched["headers"][api.H_TARGET] = other
    refuse("lease/renew with a header target that differs from the path", mismatched)
    refuse(
        "lease/renew with a credential bound to another target",
        v1_builder._check_inputs(renew, credential_target_ref=other),
    )
    stale = v1_builder._check_inputs(renew, store_now="2026-11-22T10:05:00Z")
    refuse("lease/renew outside the skew", stale)
    refuse(
        "lease/renew with a trailing slash",
        v1_builder._check_inputs(renew, raw_path=renew["path"] + "/"),
    )
    return {
        "note": (
            "v1 `ENDPOINTS` is frozen; `ENDPOINTS_V2_ADDED` (lease/renew) is admitted "
            "by the same `check_request`, `parse_target_path`, `target_path` and "
            "`check_route`. Bodies are checked by `target_api_v2.check_lease_body`."
        ),
        "routes": [list(item) for item in (*api.ENDPOINTS, *api.ENDPOINTS_V2_ADDED)],
        "ok": ok,
        "refused": refused,
    }


def _naming(snapshot: dict[str, Any]) -> dict[str, Any]:
    binding = snapshot["deploy_binding"]
    namespace = binding["secrets_namespace"]
    environment = binding["secrets_environment"]
    return {
        "note": (
            "A binding with roles carries both naming keys; the agent derives the "
            "OpenBao namespace and AppRole names from them and from the signed roles."
        ),
        "secrets_namespace": namespace,
        "secrets_environment": environment,
        "openbao_namespace": api.openbao_namespace(namespace, environment),
        "approles": {
            role: api.approle_name(namespace, environment, role)
            for role, _single in api.plan_roles(snapshot)
        },
    }


def _statement_of(doc: dict[str, Any]) -> dict[str, Any]:
    return doc["dispatch_envelope"]["statement"]


def _with_statement(doc: dict[str, Any], **changes: Any) -> dict[str, Any]:
    bad = _clone(doc)
    _statement_of(bad).update(changes)
    return bad


def _drop_statement_key(doc: dict[str, Any], key: str) -> dict[str, Any]:
    bad = _clone(doc)
    del _statement_of(bad)[key]
    return bad


def _verification_vectors(
    snapshot: dict[str, Any], authorization: Any, dispatch: Any
) -> dict[str, Any]:
    """What the agent checks BEFORE the lease (AB9-A), replayed end to end."""
    auth_verifier = _Verifier(_AUTH, auth_mod.AUTHORIZATION_PURPOSE)
    dispatch_verifier = _Verifier(_DISPATCH, dispatch_mod.DISPATCH_PURPOSE)
    cases: list[dict[str, Any]] = []

    def run(
        name: str,
        auth_doc: Any,
        dispatch_doc: Any,
        at: datetime,
        *,
        auth_pin: _Verifier = auth_verifier,
        dispatch_pin: _Verifier = dispatch_verifier,
    ) -> None:
        try:
            verify_authorization_envelope(auth_doc, verifier=auth_pin, at=at)
            verify_dispatch_envelope(
                dispatch_doc,
                authorization_envelope=auth_doc,
                authorization_verifier=auth_pin,
                dispatch_verifier=dispatch_pin,
                at=at,
            )
            outcome: dict[str, Any] = {"ok": True}
        except (AuthorizationEnvelopeRefusedError, DispatchEnvelopeRefusedError) as exc:
            outcome = {"ok": False, "code": exc.code.value}
        cases.append(
            {
                "name": name,
                "authorization_envelope": auth_doc,
                "dispatch_envelope": dispatch_doc,
                "at": _stamp(at),
                "authorization_pin": "vector" if auth_pin is auth_verifier else "other",
                "dispatch_pin": "vector"
                if dispatch_pin is dispatch_verifier
                else "other",
                **outcome,
            }
        )

    a, d = authorization.as_mapping(), dispatch.as_mapping()
    run("a genuine pair inside the authorization window", a, d, _T0)
    run(
        "one second before the authorization's expires_at",
        a,
        d,
        authorization.statement.expires_at - timedelta(seconds=1),
    )
    run("at the authorization's expires_at", a, d, authorization.statement.expires_at)
    run("after the authorization expired", a, d, _T0 + timedelta(hours=2))
    run("before the authorization was issued", a, d, _T0 - timedelta(hours=1))
    tampered = _clone(a)
    tampered["statement"]["plan_digest"] = "sha256:" + "0" * 64
    run("a tampered authorization statement", tampered, d, _T0)
    wrong_key = _Verifier(
        _identity("vector-authorization-key", bytes(range(1, 33))),
        auth_mod.AUTHORIZATION_PURPOSE,
    )
    run("authorization pinned to a different key", a, d, _T0, auth_pin=wrong_key)
    other_auth, _other_dispatch = _pair(snapshot, rollout_ref="rollout-vector-2")
    run(
        "a valid dispatch with another rollout's authorization",
        other_auth.as_mapping(),
        d,
        _T0,
    )
    bad_dispatch = _clone(d)
    bad_dispatch["signature"] = _b64u(b"\x00" * 64)
    run("a tampered dispatch signature", a, bad_dispatch, _T0)
    other_dispatch_key = _Verifier(
        _identity("vector-dispatch-key", bytes(range(2, 34))),
        dispatch_mod.DISPATCH_PURPOSE,
    )
    run(
        "the dispatch pinned to another key",
        a,
        d,
        _T0,
        dispatch_pin=other_dispatch_key,
    )
    run(
        "the dispatch presented before its issued_at (inside the authorization window)",
        a,
        d,
        _T0 - timedelta(seconds=30),
    )
    padded = _clone(d)
    padded["signature"] = (
        base64.urlsafe_b64encode(api.b64u_decode(d["signature"])).decode("ascii") + "="
    )
    run("a dispatch signature in a padded spelling", a, padded, _T0)
    early = _clone(d)
    early["statement"]["issued_at"] = "2026-12-01T09:58:59Z"
    early["signature"] = _b64u(
        ed.sign(
            _DISPATCH_SEED,
            DispatchStatementV1.parse(early["statement"]).canonical_bytes,
        )
    )
    run(
        "a correctly signed dispatch issued before its authorization's issued_at "
        "(09:58:59Z, authorization 09:59:00Z)",
        a,
        early,
        _T0,
    )
    return {
        "note": (
            "Each case is what the agent verifies before taking the lease: the "
            "authorization under the pinned authorization identity and window, then "
            "the dispatch under the pinned dispatch identity joined to it. A "
            "failing case names Control's refusal code. Foundation and the CP "
            "attester re-verify all of it."
        ),
        "cases": cases,
    }


def _key_reuse_vector(snapshot: dict[str, Any], authorization: Any) -> dict[str, Any]:
    """One key for both purposes is refused when the dispatch is issued, and an
    agent pinning the same public key for both identities must refuse likewise."""
    try:
        issue_dispatch_envelope(
            authorization_envelope=authorization,
            dispatch_id=_DISPATCH_ID,
            attempt_no=2,
            issued_at=_T0,
            signer=_DispatchSigner(_AUTH),
        )
    except DispatchEnvelopeRefusedError as exc:
        code = exc.code.value
    else:  # pragma: no cover
        raise AssertionError("key reuse was not refused")
    return {
        "rule": (
            "the authorization key and the dispatch key are different keys: equal "
            "public keys (equal fingerprints) are refused"
        ),
        "refusal_code": code,
        "equal_public_key_b64u": _AUTH.public_b64u,
    }


def _denied_forms() -> dict[str, Any]:
    forms = []
    for ident in (_AUTH, _DISPATCH):
        raw = base64.urlsafe_b64decode(
            ident.public_b64u + "=" * (-len(ident.public_b64u) % 4)
        )
        for form, value in (
            ("base64url unpadded", ident.public_b64u),
            ("base64url padded", base64.urlsafe_b64encode(raw).decode("ascii")),
            ("standard base64", _std(raw)),
        ):
            assert v3.is_denied_identity_key(value), form
            forms.append({"form": form, "value": value, "denied": True})
    # 32 bytes nobody holds a seed for: a hash output, deliberately not derived
    # from any seed in this builder (a seed-derived key would be a published key).
    # DENYLIST VALUE ONLY: these bytes are not a loadable public key (off-curve) and
    # must never be used as a pin; they only prove "not denied" for an unrelated key.
    other = _b64u(hashlib.sha256(b"dotmac-a19-negative-control").digest())
    assert not v3.is_denied_identity_key(other)
    forms.append(
        {
            "form": "an unrelated key",
            "value": other,
            "denied": False,
            "note": "denylist value only: not a loadable key, never a pin",
        }
    )
    return {"forms": forms}


def _facts_schema_vectors(facts: dict[str, Any]) -> dict[str, Any]:
    v3.check_execution_facts(facts)
    refused = []

    def refuse(reason: str, bad: Any) -> None:
        refused.append(
            {
                "reason": reason,
                "body": bad,
                "code": _code(lambda: v3.check_execution_facts(bad)),
            }
        )

    missing = dict(facts)
    del missing["plan_id"]
    refuse("a missing key", missing)
    refuse("an unknown key", {**facts, "surprise": 1})
    refuse("a float sequence", {**facts, "execution_sequence": 7.0})
    refuse("a boolean attempt_no", {**facts, "attempt_no": True})
    refuse("an empty string fact", {**facts, "rollout_ref": ""})
    refuse("a zero attempt_no", {**facts, "attempt_no": 0})
    refuse("not a mapping", [facts])
    return {
        "note": (
            "The `execution_facts` object CP's `resolve` returns. The facts are NOT "
            "signed by Control; in transit they rest on CP's response signature "
            "(the v1/v2 response message signs only the body sha), and they are "
            "non-authorizing: consume re-derives everything under locks. This "
            "closed schema is the only thing fixing what they are."
        ),
        "schema": dict(v3.EXECUTION_FACTS_SCHEMA),
        "ok": facts,
        "refused": refused,
    }


def _execution_facts_vectors(authorization: Any, dispatch: Any) -> dict[str, Any]:
    facts = execution_context_facts(authorization, dispatch)
    return {
        "note": (
            "Control's part of the V3 execution context, derived from ONE signed "
            "pair by `execution_context_facts`. CP's `resolve` serves exactly these "
            "fields; the finalizer compares them to the verified pair."
        ),
        "fields": list(facts.__dataclass_fields__),
        "authorization_envelope": authorization.as_mapping(),
        "dispatch_envelope": dispatch.as_mapping(),
        "facts": {f: getattr(facts, f) for f in facts.__dataclass_fields__},
        "resolve_body": _facts_schema_vectors(
            {f: getattr(facts, f) for f in facts.__dataclass_fields__}
        ),
    }


def build_vectors() -> dict[str, Any]:
    snapshot = _snapshot()
    with _pinned_control_version():
        authorization, dispatch = _pair(snapshot)
        materials = _materials_vectors(snapshot, authorization, dispatch)
        verification = _verification_vectors(snapshot, authorization, dispatch)
        facts = _execution_facts_vectors(authorization, dispatch)
        key_reuse = _key_reuse_vector(snapshot, authorization)
    digest = v3.authorization_envelope_digest(authorization.as_mapping())
    assert digest == dispatch.statement.authorization_envelope_digest
    assert {_AUTH.public_b64u, _DISPATCH.public_b64u} == set(
        v3.DENIED_IDENTITY_KEYS_B64U
    )
    vectors = _document(
        snapshot,
        authorization,
        dispatch,
        digest,
        materials,
        verification,
        facts,
        key_reuse,
    )
    assert _check_all_bindings(vectors) >= 1
    return vectors


def _document(
    snapshot: dict[str, Any],
    authorization: Any,
    dispatch: Any,
    digest: str,
    materials: dict[str, Any],
    verification: dict[str, Any],
    facts: dict[str, Any],
    key_reuse: dict[str, Any],
) -> dict[str, Any]:
    return {
        "contract": v3.CONTRACT_NAME_V3,
        "file": "target_api_v3.json",
        "slice": "AB9-C",
        "control_version": CONTROL_VERSION,
        "extends": {
            "contract": v3.EXTENDS["contract"],
            "file": v3.EXTENDS["file"],
            "sha256": hashlib.sha256(v2.vector_bytes_v2()).hexdigest(),
            "unchanged": list(v3.EXTENDS["unchanged"]),
        },
        "note": (
            "A delta over v2 (and v1): the signed wire envelope, routes, leases and "
            "observations are unchanged. GET materials answers "
            "`dotmac.deploy_target_materials/2`, which is /1 plus the pending key "
            "`authorization_envelope`: the rollout's AuthorizationEnvelopeV2 as "
            "Control stored it. It is public and signed by the existing "
            "authorization identity; it adds no trust root. CP serves it and the "
            "agent vendors this file byte-for-byte, pins its sha256 (recorded in "
            "the CHANGELOG) and replays every vector."
        ),
        "constants": {
            "materials_schema": v3.MATERIALS_SCHEMA_V2,
            "authorization_key": v3.AUTHORIZATION_KEY,
            "pending_keys": sorted(v3.MATERIALS_PENDING_V2),
            "joined_terms": list(v3.JOINED_TERMS),
            "refusal_codes": list(v3.REFUSAL_CODES),
            "signature_encoding": "UNPADDED base64url of the Ed25519 signature over "
            "the canonical statement bytes (what CP custody emits and the agent "
            "decodes); the envelope digest covers this spelling",
            "digest": "sha256 over canonical_json(authorization_envelope), spelled "
            "sha256:<hex>; equals dispatch statement.authorization_envelope_digest",
            "contract_check": [
                "canonical_json(authorization_envelope) equals the canonical bytes "
                "of what it parses to (the installed pair is the signed bytes)",
                "authorization_digest(envelope) == dispatch.statement."
                "authorization_envelope_digest",
                "dispatch.statement.authorization_id == "
                "authorization.statement.authorization_id",
                "dispatch.statement.authorization_plan_id == "
                "authorization.statement.plan_id",
                "each of joined_terms equal between the two statements",
            ],
        },
        "identities": {
            "authorization": _identity_doc(_AUTH, auth_mod.AUTHORIZATION_PURPOSE),
            "dispatch": _identity_doc(_DISPATCH, dispatch_mod.DISPATCH_PURPOSE),
        },
        "key_reuse": key_reuse,
        "lease_requests": _lease_request_vectors(),
        "denied_identity_keys": {
            **_denied_forms(),
            "reason": (
                "the matching private seeds sit in the public vector builder; these "
                "public keys authenticate nobody and are refused as a pinned "
                "AUTHORIZATION_/DISPATCH_VERIFICATION_IDENTITY"
            ),
            "keys": sorted(v3.DENIED_IDENTITY_KEYS_B64U),
        },
        "pair": {
            "authorization_envelope": authorization.as_mapping(),
            "authorization_envelope_digest": digest,
            "authorization_envelope_canonical_utf8": canonical_json(
                authorization.as_mapping()
            ).decode("utf-8"),
            "dispatch_envelope": dispatch.as_mapping(),
            "plan_snapshot": snapshot,
            "now": _stamp(_T0),
        },
        "materials": materials,
        "verification": verification,
        "execution_facts": facts,
    }


def dump(vectors: dict[str, Any]) -> bytes:
    return (
        json.dumps(vectors, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("ascii")


if __name__ == "__main__":  # pragma: no cover - the regeneration entry point
    if "--write" in sys.argv:
        VECTOR_PATH.parent.mkdir(parents=True, exist_ok=True)
        VECTOR_PATH.write_bytes(dump(build_vectors()))
        print(f"wrote {VECTOR_PATH}")
    else:
        sys.stdout.write(dump(build_vectors()).decode("ascii"))
