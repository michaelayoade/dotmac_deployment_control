"""Postgres proof for `mod_deploy`: migration, grants, isolation, append-only.

Provisions its own scratch database and composes the module's lineage explicitly,
because the reference assembly deliberately does not compose
`dotmac-deployment-control`: a module that decides what a FLEET should run cannot
live inside one of the deployments it decides about (ADR-0057 § 7).

Beyond the usual platform-plane proofs, this file carries three proofs the V6
source design earned and this port must not lose:

1. **The claim/proof separation holds against RAW SQL**, not only against the
   service. Both CHECK constraints are exercised directly.
2. **Concurrent arrivals are serialized on the target.** The waiter is observed
   blocked on the real PostgreSQL row lock before the winner is released; this
   proves replay, revocation and monotonic projection against production lock
   semantics rather than relying on thread timing.
3. **`app_admin` cannot rewrite an attempt or a receipt.** A rewritable tripwire
   is decoration, and a rewritable `original_verdict` lets an at-least-once
   transport be made to look like a state change.

Requires real Postgres (`make test-db-up` / `make test-integration`).
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
import uuid
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from dotmac_kernel.audit_actions import (
    AuditActionRegistry,
    AuditActionsNotInstalledError,
    active_audit_actions,
    install_audit_actions,
)
from dotmac_kernel.database_catalog_comparator import (
    observe_postgres_tables_columns,
    verify_module_database_catalog,
)
from dotmac_kernel.idempotency_models import PlatformIdempotencyRecord
from dotmac_kernel.migrations import versions_dir as kernel_versions_dir
from dotmac_kernel.product_database_catalog import (
    ComposedDatabaseLineageHeadV1,
    DatabaseCatalogOwnerKind,
    DatabaseCatalogOwnerV1,
)
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

import dotmac_deployment_control.host_admission_coordinator as admission_coordinator
import dotmac_deployment_control.service as control_service
from dotmac_deployment_control import (
    PRESTATE_DISCRIMINATOR,
    ApprovalEvidence,
    ApprovalRefusedError,
    ApprovePlanCommand,
    AttemptOutcome,
    AuthorizationEnvelopeDigestV1,
    AuthorizationEnvelopeV2,
    CredentialTransitionCommand,
    DesiredDeployment,
    DispatchEnvelopeV1,
    EnrolCredentialCommand,
    EnrolHostAdmissionCredentialCommand,
    FoundationDispatchConsumptionV1,
    FoundationExecutionContextV1,
    HostAdmissionForeignVerificationEvidenceV1,
    HostAdmissionPresentationStatementV1,
    HostAdmissionPresentationV1,
    HostAdmissionRefusalCode,
    HostAdmissionRefusedError,
    HostAdmissionStateRefusalCode,
    HostAdmissionStateRefusedError,
    ObservationAttempt,
    ObservationDisposition,
    ObservationReceipt,
    ObservationVerdict,
    ProposePlanCommand,
    RecordObservationCommand,
    RegisterTargetCommand,
    RequestRolloutCommand,
    RevokePlanApprovalCommand,
    RolloutTransitionCommand,
    RuntimeIdentityV1,
    SetDesiredStateCommand,
    SettleAttemptCommand,
    TargetFilter,
    TransitionRefusedError,
    activate_credential,
    admit_and_consume_host_admission,
    approve_plan,
    build_database_catalog_snapshot,
    cancel_plan,
    cancel_rollout,
    dispatch_attempt,
    enrol_credential,
    enrol_host_admission_credential,
    get_rollout,
    get_target,
    install_foundation_consumption_security,
    install_host_admission_security,
    issue_execution_observation_envelope,
    list_targets,
    module,
    propose_plan,
    record_observation,
    register_target,
    request_rollout,
    resolve_host_admission_context,
    retire_credential,
    revoke_credential,
    revoke_plan_approval,
    set_desired_state,
    settle_attempt,
    spec_digest,
)
from dotmac_deployment_control import versions_dir as deploy_versions_dir
from dotmac_deployment_control.attestation_trust_registry import (
    AttestationRootDescriptorTerms,
    enrol_root,
    revoke_root,
    rotate_root,
)
from dotmac_deployment_control.foundation_consumption import (
    _receipt_from_pair,
    _reset_foundation_consumption_security_for_tests,
)
from dotmac_deployment_control.host_admission_service import (
    PRODUCTION_CANDIDATE_AUDIENCE,
    BindTargetHostCommand,
    SetTargetAdmissionPolicyCommand,
    bind_target_host,
    is_production_class,
    revise_target_admission_policy,
    revoke_target_admission_policy,
    revoke_target_host,
    rotate_target_host,
    set_target_admission_policy,
)
from dotmac_deployment_control.models import (
    DeploymentPlan,
    DeploymentTarget,
    RehearsalIssuerAuthorizationRecord,
    RehearsalIssuerAuthorizationState,
    Rollout,
    RolloutAttempt,
    RolloutAttemptSettlement,
    TargetCredential,
)
from dotmac_deployment_control.rehearsal_harness_evidence import (
    REHEARSAL_HARNESS_EVIDENCE_SCHEMA,
    REHEARSAL_HARNESS_EVIDENCE_VERSION,
)
from dotmac_deployment_control.rehearsal_issuer_authorization import (
    REHEARSAL_ISSUER_PURPOSE,
    REHEARSAL_ONLY_ENVIRONMENT,
    RehearsalIssuerAuthorizationSignature,
    RehearsalIssuerAuthorizationSignerIdentity,
)
from dotmac_deployment_control.rehearsal_issuer_issuance import (
    RehearsalIssuerIssuanceRefusedError,
    _reset_rehearsal_issuer_security_for_tests,
    install_rehearsal_issuer_security,
    issue_rehearsal_issuer_authorization_for_plan,
    revoke_rehearsal_issuer_authorization,
    stage_rehearsal_issuer_consumption,
)
from tests.authorization_support import SIGNER, VERIFIER
from tests.dispatch_support import DISPATCH_SIGNER, DISPATCH_VERIFIER
from tests.execution_observation_support import (
    OBSERVATION_VERIFIER,
    TestExecutionObservationSigner,
    observation_public_key_b64,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
_CANDIDATE_ATTESTATION_DIGEST = "sha256:" + "ca" * 32
_INSTALLED_ATTESTATION_DIGEST = "sha256:" + "1d" * 32


def _stage_dispatch_consumption(
    db: Session,
    *,
    attempt_id: uuid.UUID,
    expected_target: control_service._ExpectedDispatchTarget,
):
    attempt = db.get(RolloutAttempt, attempt_id)
    assert attempt is not None and attempt.dispatch_envelope is not None
    rollout = db.get(Rollout, attempt.rollout_id)
    assert rollout is not None and rollout.authorization_envelope is not None
    authorization = AuthorizationEnvelopeV2.parse(rollout.authorization_envelope)
    dispatch = DispatchEnvelopeV1.parse(attempt.dispatch_envelope)
    receipt = _receipt_from_pair(authorization, dispatch)
    foundation_expected = control_service._ExpectedFoundationConsumption(
        authorization=authorization,
        dispatch=dispatch,
        context=FoundationExecutionContextV1(
            product_code=receipt.product_code,
            environment=receipt.environment,
            target_id=receipt.target_id,
            target_ref=receipt.target_ref,
            operation=receipt.operation,
            release_ref=receipt.release_ref,
            rollout_ref=receipt.rollout_ref,
            plan_id=receipt.plan_id,
            approval_decision_ref=receipt.approval_decision_ref,
            control_plan_digest=receipt.control_plan_digest,
            execution_sequence=receipt.execution_sequence,
            attempt_no=receipt.attempt_no,
        ),
        execution_plan_digest=receipt.execution_plan_digest,
    )
    return control_service._stage_dispatch_consumption(
        db,
        attempt_id=attempt_id,
        expected_target=expected_target,
        candidate_attestation_envelope_digest=_CANDIDATE_ATTESTATION_DIGEST,
        installed_attestation_envelope_digest=_INSTALLED_ATTESTATION_DIGEST,
        foundation_expected=foundation_expected,
    )


# ── SECOND CHANGE, 2026-09-01 — `dc_0003`'s binding, recorded not absorbed ───
#
# `observation_race` now seeds a bound plan and rollout, and the two racing
# reports carry `rollout_ref` / `operation` / `execution_plan_digest`. Not
# cosmetic: since `dc_0003` an accepted observation must bind the same execution
# plan and operation across proposal, authorization and report, so an unbound
# report is quarantined BEFORE the canonical-receipt lookup — and this test's
# `assert len(gate.thread_ids) == 2` is exactly the guard that catches a race
# which stopped racing. It caught it. Recorded here rather than absorbed,
# because this file's whole value is that its provenance is legible.
#
# ── ADAPTED AT EXTRACTION, 2026-08-29 — the first change to this file ────────
#
# In the repository this test came from, all three lineages were directories in
# the same tree. Here the kernel and this module are INSTALLED packages, so the
# paths are asked of the packages rather than assumed of the checkout. Every
# other line of this 1,001-line canary was byte-identical to the source at
# extraction; the block above records the one later change.
#
# `ASSEMBLY_VERSIONS` is GONE, and its absence changes what this test proves:
# the scratch database is now built from kernel + `mod_deploy` alone, with no
# host assembly present. That is a narrower estate than the original and, for a
# repository whose module must stand on its own, the more faithful one — the
# module's declared prerequisites (`idempotency_ledger.v1`, `platform_audit_log.v1`)
# are both the KERNEL's, and the file's own docstring notes the reference
# assembly deliberately does not compose this module. It is still a change to a
# preserved test surface and is recorded as one rather than absorbed silently.
KERNEL_VERSIONS = Path(kernel_versions_dir())
DEPLOY_VERSIONS = Path(deploy_versions_dir())

#: A stand-in for the Deployment Foundation's `ExecutionPlanDigestV1`. Written
#: out and never computed: an accepted observation now has to BIND to an
#: authorization, and Control cannot derive this value — deriving it in a
#: fixture would exercise a capability the module deliberately does not have.
_EXECUTION_PLAN = "sha256:" + "1a" * 32
_DESCRIPTOR = "sha256:" + "3c" * 32

SCHEMA = "mod_deploy"
TABLES = (
    "deployment_targets",
    "target_credentials",
    "deployment_plans",
    "rollouts",
    "rollout_attempts",
    "rollout_attempt_settlements",
    "observation_receipts",
    "observation_attempts",
    "recovery_grants",
    "rehearsal_grants",
    "rehearsal_issuer_authorizations",
    "attestation_enrolments",
    "attestation_fingerprint_closures",
    "attestation_current_roots",
    "attestation_subject_locks",
    "attestation_root_descriptors",
    "target_host_associations",
    "target_host_association_closures",
    "target_current_hosts",
    "target_admission_policies",
    "target_admission_policy_closures",
    "target_current_admission_policies",
)
EVIDENCE_TABLES = (
    "legacy_env_policy_versions",
    "deployment_sets",
    "rollout_attempts",
    "rollout_attempt_settlements",
    "observation_attempts",
    "observation_receipts",
    "attestation_enrolments",
    "attestation_fingerprint_closures",
    "attestation_root_descriptors",
    "target_host_associations",
    "target_host_association_closures",
    "target_admission_policies",
    "target_admission_policy_closures",
)
MUTABLE_TABLES = (
    "deploy_settings",
    "deployment_targets",
    "target_credentials",
    "deployment_plans",
    "rollouts",
    # Revocation UPDATEs a grant in place; it does not delete one. The row is
    # the record of the withdrawal.
    "recovery_grants",
    "rehearsal_grants",
    # dc_0014: revocation and irreversible spend update one authorization-
    # state row, same shape as `rehearsal_grants`.
    "rehearsal_issuer_authorizations",
    "attestation_current_roots",
    "target_current_hosts",
    "target_current_admission_policies",
)

#: All seven. A revoke that covers six is not a revoke.
ALL_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
ROW_DML = ("SELECT", "INSERT", "UPDATE", "DELETE")
COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "REFERENCES")
DC_0006_COLUMNS = (
    ("deployment_targets", "last_execution_sequence", True),
    ("deployment_targets", "last_execution_attempt_no", True),
    ("deployment_targets", "last_execution_state_digest", True),
    ("target_credentials", "algorithm", True),
    ("target_credentials", "purpose", True),
    ("rollouts", "execution_sequence", True),
    ("observation_receipts", "execution_sequence", False),
    ("observation_receipts", "attempt_no", False),
    ("observation_receipts", "observed_state_digest", False),
)

_OBSERVED_AT = datetime(2026, 8, 21, 12, 0, tzinfo=UTC)


def _superuser_url() -> str:
    url = os.getenv("TEST_MIGRATION_DATABASE_URL") or os.getenv("TEST_DATABASE_URL")
    if not url:
        pytest.skip("TEST_DATABASE_URL not set — the platform canary needs Postgres")
    return url


def _url_for(base_url: str, dbname: str, *, user: str | None = None) -> str:
    scheme_userhost, _, _ = base_url.rpartition("/")
    if user is not None:
        scheme, _, userhost = scheme_userhost.partition("://")
        host = userhost.rpartition("@")[2]
        scheme_userhost = f"{scheme}://{user}@{host}"
    return f"{scheme_userhost}/{dbname}"


@pytest.fixture(scope="module")
def migrated_scratch() -> Iterator[tuple[str, str, str]]:
    """`(admin_url, platform_api_url, app_user_url)` at the composed head."""
    yield from _migrated_database()


@pytest.fixture
def isolated_migrated_scratch() -> Iterator[tuple[str, str, str]]:
    """A private database at the composed head, for tests whose premise is
    the absence of rows other tests in the module leave behind (downgrades)."""
    previous = os.environ.get("MIGRATION_DATABASE_URL")
    try:
        yield from _migrated_database()
    finally:
        # The module-scoped database is still in use by later tests.
        if previous is None:
            os.environ.pop("MIGRATION_DATABASE_URL", None)
        else:
            os.environ["MIGRATION_DATABASE_URL"] = previous


def _migrated_database() -> Iterator[tuple[str, str, str]]:
    superuser = _superuser_url()
    name = f"deploy_{uuid.uuid4().hex[:12]}"
    server = create_engine(superuser, isolation_level="AUTOCOMMIT")
    with server.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))

    setup = create_engine(_url_for(superuser, name), isolation_level="AUTOCOMMIT")
    with setup.connect() as conn:
        conn.execute(text("ALTER SCHEMA public OWNER TO app_admin"))
        # A MODULE lineage creates its own schema, and `CREATE SCHEMA` needs
        # CREATE on the DATABASE — not merely ownership of `public`.
        conn.execute(text(f'GRANT CREATE ON DATABASE "{name}" TO app_admin'))
        for role in ("app_user", "platform_api"):
            conn.execute(text(f'GRANT CONNECT ON DATABASE "{name}" TO {role}'))
            conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
    setup.dispose()

    admin_url = _url_for(superuser, name, user="app_admin")
    try:
        from alembic import command
        from alembic.config import Config

        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option(
            "version_locations",
            f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}",
        )
        os.environ["MIGRATION_DATABASE_URL"] = admin_url
        # From an EMPTY database to the composed head, so the lineage's
        # prerequisite verification runs for real against a catalog the kernel
        # lineage built moments earlier.
        command.upgrade(cfg, "heads")

        yield (
            admin_url,
            _url_for(superuser, name, user="platform_api"),
            _url_for(superuser, name, user="app_user"),
        )
    finally:
        with server.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :n AND pid <> pg_backend_pid()"
                ),
                {"n": name},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
        server.dispose()


def _has_privilege(url: str, table: str, privilege: str, *, role: str) -> bool:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege(:r, :t, :p)"),
                    {"r": role, "t": f"mod_deploy.{table}", "p": privilege},
                ).scalar()
            )
    finally:
        engine.dispose()


def _has_column_privilege(
    url: str, table: str, column: str, privilege: str, *, role: str
) -> bool:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_column_privilege(:r, :t, :c, :p)"),
                    {
                        "r": role,
                        "t": f"mod_deploy.{table}",
                        "c": column,
                        "p": privilege,
                    },
                ).scalar()
            )
    finally:
        engine.dispose()


def _insert_target(conn, **overrides: object) -> uuid.UUID:  # type: ignore[no-untyped-def]
    params: dict[str, object] = {
        "id": uuid.uuid4(),
        "ref": f"tgt-{uuid.uuid4().hex[:10]}",
        # Bound rather than literal so a seed can be isolated by
        # `TargetFilter(product_code=...)`. Defaulted to exactly what every
        # existing caller was already getting, so none of them change.
        "product": "dotmac_sub",
    }
    params.update(overrides)
    conn.execute(
        text(
            "INSERT INTO mod_deploy.deployment_targets ("
            " id, target_ref, subject_ref, product_code, environment, status,"
            " desired_revision, record_version"
            ") VALUES (:id, :ref, 'acme', :product, 'production',"
            " 'registered', 0, 1)"
        ),
        params,
    )
    return params["id"]  # type: ignore[return-value]


def _insert_plan(  # type: ignore[no-untyped-def]
    conn,
    target_id: uuid.UUID,
    *,
    sequence: int = 1,
    decision_status: str | None = None,
    revoked: bool = False,
    legacy: bool = False,
) -> uuid.UUID:
    """A plan row, with the approval columns the standing projection reads.

    The three keyword arguments are the difference between the four states
    `current_plan_approval_status` distinguishes; written as raw SQL like every
    other insert in this file, because what is under test is the READ and a row
    the service wrote would only prove the service agrees with itself.
    """
    plan_id = uuid.uuid4()
    # `target_id` is a digest-covered field on every real plan snapshot (see
    # `plan_snapshot`'s `target_ref`); carrying it here too is what keeps two
    # of these raw rows from freezing the same canonical bytes and colliding
    # on `uq_plans_digest` -- a fixed literal snapshot made every plan in the
    # fleet fixture digest-identical. `sequence` is carried for the same
    # reason: two plans for the SAME target at different sequences would
    # otherwise still freeze identical bytes and collide on that same
    # constraint.
    snapshot = {
        "plan_purpose": "foundation_execution",
        "target_id": str(target_id),
        "sequence": sequence,
    }
    columns = (
        " id, target_id, sequence, status, desired_revision,"
        " plan_digest, requires_approval, record_version,"
        " approval_decision_status, approval_revoked_at, approval_revocation_ref"
    )
    values = (
        " :id, :tid, :seq, 'approved', 1, :digest, false, 1,"
        " :decision, :revoked_at, :revocation_ref"
    )
    if not legacy:
        columns += ", purpose, snapshot"
        values += ", 'foundation_execution', CAST(:snapshot AS jsonb)"
    conn.execute(
        text(f"INSERT INTO mod_deploy.deployment_plans ({columns}) VALUES ({values})"),
        {
            "id": plan_id,
            "tid": target_id,
            "seq": sequence,
            "digest": (
                uuid.uuid4().hex
                if legacy
                else control_service.plan_digest_of(snapshot).canonical
            ),
            "decision": decision_status,
            "revoked_at": datetime(2026, 9, 4, 12, 0, tzinfo=UTC) if revoked else None,
            "revocation_ref": "apr-rev-pg" if revoked else None,
            **({} if legacy else {"snapshot": json.dumps(snapshot)}),
        },
    )
    return plan_id


def test_platform_writer_must_supply_purpose_and_matching_snapshot_marker(
    migrated_scratch: tuple[str, str, str],
) -> None:
    admin_url, platform_url, _ = migrated_scratch
    admin = create_engine(admin_url)
    platform = create_engine(platform_url)
    try:
        with admin.begin() as conn:
            target_id = _insert_target(conn)
        base = (
            "INSERT INTO mod_deploy.deployment_plans "
            "(id, target_id, sequence, status, desired_revision, plan_digest, "
            "requires_approval, record_version, snapshot"
        )
        values = (
            " VALUES (:id, :target, 1, 'proposed', 1, :digest, true, 1, "
            "CAST(:snapshot AS jsonb)"
        )
        params = {
            "id": uuid.uuid4(),
            "target": target_id,
            "digest": uuid.uuid4().hex,
            "snapshot": '{"plan_purpose":"foundation_execution"}',
        }
        with pytest.raises(DBAPIError, match="frozen purpose marker"):
            with platform.begin() as conn:
                conn.execute(text(base + ")" + values + ")"), params)
        with pytest.raises(DBAPIError, match="frozen purpose marker"):
            with platform.begin() as conn:
                conn.execute(
                    text(base + ", purpose)" + values + ", 'foundation_execution')"),
                    {**params, "id": uuid.uuid4(), "snapshot": "{}"},
                )
        with pytest.raises(DBAPIError, match="frozen purpose marker"):
            with platform.begin() as conn:
                conn.execute(
                    text(base + ", purpose)" + values + ", 'foundation_execution')"),
                    {
                        **params,
                        "id": uuid.uuid4(),
                        "snapshot": '{"plan_purpose":""}',
                    },
                )
        valid_id = uuid.uuid4()
        with platform.begin() as conn:
            conn.execute(
                text(base + ", purpose)" + values + ", 'foundation_execution')"),
                {
                    **params,
                    "id": valid_id,
                    "digest": control_service.plan_digest_of(
                        {"plan_purpose": "foundation_execution"}
                    ).canonical,
                },
            )
        with pytest.raises(DBAPIError, match="purpose marker is frozen"):
            with platform.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE mod_deploy.deployment_plans SET snapshot = "
                        "'{}'::jsonb WHERE id = :id"
                    ),
                    {"id": valid_id},
                )
    finally:
        admin.dispose()
        platform.dispose()


def _insert_rollout(
    conn,
    target_id: uuid.UUID,
    plan_id: uuid.UUID,
    *,
    execution_sequence: int | None,
    authorization_envelope: dict[str, object] | None = None,
) -> uuid.UUID:  # type: ignore[no-untyped-def]
    rollout_id = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO mod_deploy.rollouts ("
            " id, rollout_ref, target_id, plan_id, status, record_version,"
            " authorization_envelope, execution_sequence"
            ") VALUES (:id, :ref, :tid, :pid, 'requested', 1,"
            " CAST(:auth AS jsonb), :sequence)"
        ),
        {
            "id": rollout_id,
            "ref": f"rol-{uuid.uuid4().hex[:8]}",
            "tid": target_id,
            "pid": plan_id,
            "auth": (
                json.dumps(authorization_envelope)
                if authorization_envelope is not None
                else None
            ),
            "sequence": execution_sequence,
        },
    )
    return rollout_id


# ── Migration from empty ────────────────────────────────────────────────────


class TestTheLineageBuildsFromAnEmptyDatabase:
    def test_every_table_exists(self, migrated_scratch) -> None:
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.connect() as conn:
                for table in TABLES:
                    assert (
                        conn.execute(
                            text("SELECT to_regclass(:t)"),
                            {"t": f"mod_deploy.{table}"},
                        ).scalar()
                        is not None
                    ), table
        finally:
            engine.dispose()

    def test_source_owned_catalogue_equals_the_clean_room_migration_result(
        self, migrated_scratch
    ) -> None:
        """The declaration is authored from migrations and checked against them.

        This scratch catalogue is evidence about the checked-in lineage, never
        an authoring input and never a substitute for the declaration.
        """
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.connect() as conn:
                observation = observe_postgres_tables_columns(
                    conn,
                    schemas=(SCHEMA,),
                )
        finally:
            engine.dispose()

        snapshot = build_database_catalog_snapshot(
            distribution_version=module.version,
            composed_lineage_head=ComposedDatabaseLineageHeadV1(
                owner=DatabaseCatalogOwnerV1(
                    kind=DatabaseCatalogOwnerKind.MODULE,
                    code=module.code,
                ),
                revision="dc_0017_deploy_unit_state",
            ),
        )
        comparison = verify_module_database_catalog(
            declaration_bytes=snapshot.to_json_bytes(),
            declaration_digest=snapshot.digest,
            observation_bytes=observation.to_json_bytes(),
            observation_digest=observation.digest,
        )

        assert comparison.matched
        assert comparison.drifts == ()
        assert comparison.declaration_digest == snapshot.digest
        assert comparison.observation_digest == observation.digest

    def test_no_table_carries_a_tenant_column(self, migrated_scratch) -> None:
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT table_name FROM information_schema.columns "
                        "WHERE table_schema = :s AND column_name = 'tenant_id'"
                    ),
                    {"s": SCHEMA},
                ).all()
            assert not rows, rows
        finally:
            engine.dispose()

    def test_no_column_anywhere_is_a_provider_credential(
        self, migrated_scratch
    ) -> None:
        """Provider credentials are the Integrator's (hard rule 28), and the
        absence must hold in the LIVE catalog rather than only in the model
        layer — the two are separate artifacts."""
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT table_name, column_name "
                        "FROM information_schema.columns "
                        "WHERE table_schema = :s AND ("
                        "  column_name LIKE '%private%'"
                        "  OR column_name LIKE '%secret%'"
                        "  OR column_name LIKE '%password%'"
                        "  OR column_name LIKE '%endpoint%'"
                        "  OR column_name LIKE '%credential_ref%')"
                    ),
                    {"s": SCHEMA},
                ).all()
            assert not rows, rows
        finally:
            engine.dispose()

    def test_no_table_has_row_level_security(self, migrated_scratch) -> None:
        """Not even ENABLEd-with-no-policy, which denies every row to the
        control plane while reading as protected (hard rule 27)."""
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.connect() as conn:
                for table in TABLES:
                    enabled, forced = conn.execute(
                        text(
                            "SELECT relrowsecurity, relforcerowsecurity "
                            "FROM pg_class WHERE oid = CAST(:t AS regclass)"
                        ),
                        {"t": f"mod_deploy.{table}"},
                    ).one()
                    assert not enabled and not forced, table
        finally:
            engine.dispose()

    def test_no_foreign_key_leaves_the_module_schema(self, migrated_scratch) -> None:
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.connect() as conn:
                foreign = conn.execute(
                    text(
                        """
                        SELECT c.conname, tn.nspname
                        FROM pg_constraint c
                        JOIN pg_class t  ON t.oid  = c.conrelid
                        JOIN pg_namespace n ON n.oid = t.relnamespace
                        JOIN pg_class tt ON tt.oid = c.confrelid
                        JOIN pg_namespace tn ON tn.oid = tt.relnamespace
                        WHERE c.contype = 'f' AND n.nspname = :s
                          AND tn.nspname <> :s
                        """
                    ),
                    {"s": SCHEMA},
                ).all()
            assert not foreign, foreign
        finally:
            engine.dispose()


# ── Isolation ───────────────────────────────────────────────────────────────


def test_the_head_downgrades_to_the_exact_dc_0005_extent() -> None:
    """The reverse path removes every post-`dc_0005` fact, then reapplies.

    Named for the invariant rather than for whichever revision is head. It
    was `test_dc_0007_...` and went one revision stale the moment `dc_0008`
    landed -- the same way `test_the_set_is_exactly_two` did, and the same
    fix: a name that states the relationship survives the next revision, a
    name that states a number is wrong silently.

    The head extent is 274 columns across twenty-five tables; `dc_0005` is 105.
    `dc_0008` drops `recovery_grants` entirely on the way down, and
    `dc_0011` adds the three attestation-trust-registry tables on the way
    up, so the difference is whole tables rather than a column count
    drifting.
    """
    from alembic import command
    from alembic.config import Config

    superuser = _superuser_url()
    name = f"deploy_down_{uuid.uuid4().hex[:10]}"
    server = create_engine(superuser, isolation_level="AUTOCOMMIT")
    previous_migration_url = os.environ.get("MIGRATION_DATABASE_URL")
    with server.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    setup = create_engine(_url_for(superuser, name), isolation_level="AUTOCOMMIT")
    try:
        with setup.connect() as conn:
            conn.execute(text("ALTER SCHEMA public OWNER TO app_admin"))
            conn.execute(text(f'GRANT CREATE ON DATABASE "{name}" TO app_admin'))
        admin_url = _url_for(superuser, name, user="app_admin")
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
        os.environ["MIGRATION_DATABASE_URL"] = admin_url
        command.upgrade(cfg, "heads")
        admin = create_engine(admin_url)
        try:
            with admin.connect() as conn:
                assert (
                    conn.execute(
                        text(
                            "SELECT count(*) FROM information_schema.columns "
                            "WHERE table_schema = 'mod_deploy'"
                        )
                    ).scalar_one()
                    == 274
                )
            command.downgrade(cfg, "dc_0005_portable_authorization")
            with admin.connect() as conn:
                assert (
                    conn.execute(
                        text(
                            "SELECT count(*) FROM information_schema.columns "
                            "WHERE table_schema = 'mod_deploy'"
                        )
                    ).scalar_one()
                    == 105
                )
                remaining = conn.execute(
                    text(
                        "SELECT table_name, column_name "
                        "FROM information_schema.columns "
                        "WHERE table_schema = 'mod_deploy' AND ("
                        " (table_name, column_name) IN ("
                        "  ('deployment_targets', 'last_execution_sequence'),"
                        "  ('deployment_targets', 'last_execution_attempt_no'),"
                        "  ('deployment_targets', 'last_execution_state_digest'),"
                        "  ('target_credentials', 'algorithm'),"
                        "  ('target_credentials', 'purpose'),"
                        "  ('rollouts', 'execution_sequence'),"
                        "  ('observation_receipts', 'execution_sequence'),"
                        "  ('observation_receipts', 'attempt_no'),"
                        "  ('observation_receipts', 'observed_state_digest'),"
                        "  ('rollout_attempts', 'dispatch_envelope')))"
                    )
                ).all()
                assert remaining == []
                assert (
                    conn.execute(
                        text(
                            "SELECT to_regprocedure("
                            "'mod_deploy.refuse_rollout_issuance_rewrite()')"
                        )
                    ).scalar_one()
                    is None
                )
            with admin.begin() as conn:
                legacy_target_id = _insert_target(conn)
                legacy_plan_id = _insert_plan(conn, legacy_target_id, legacy=True)
            command.upgrade(cfg, "dc_0014_rehearsal_issuer_ledger")
            legacy_authorization_id = f"legacy-issuer-{uuid.uuid4().hex}"
            with admin.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rehearsal_issuer_authorizations "
                        "(id, authorization_id, single_use_reference, lease_id, "
                        "plan_id, target_id, controller_fingerprint, "
                        "harness_evidence_digest, authorization_envelope, "
                        "not_before, issued_at, expires_at, state) VALUES "
                        "(:id, :auth, :ref, :lease, :plan, :target, 'controller', "
                        ":digest, '{}'::jsonb, :start, :start, :end, 'issued')"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "auth": legacy_authorization_id,
                        "ref": f"ref-{uuid.uuid4().hex}",
                        "lease": f"lease-{uuid.uuid4().hex}",
                        "plan": legacy_plan_id,
                        "target": legacy_target_id,
                        "digest": "sha256:" + "a" * 64,
                        "start": datetime(2026, 9, 1, tzinfo=UTC),
                        "end": datetime(2026, 10, 1, tzinfo=UTC),
                    },
                )
            command.upgrade(cfg, "heads")
            with admin.connect() as conn:
                assert (
                    conn.execute(
                        text(
                            "SELECT count(*) FROM information_schema.columns "
                            "WHERE table_schema = 'mod_deploy'"
                        )
                    ).scalar_one()
                    == 274
                )
                purpose, snapshot = conn.execute(
                    text(
                        "SELECT purpose, snapshot FROM mod_deploy.deployment_plans "
                        "WHERE id = :id"
                    ),
                    {"id": legacy_plan_id},
                ).one()
                assert purpose == "foundation_execution"
                assert snapshot is None, "migration must not rewrite old snapshots"
                state, revocation_ref = conn.execute(
                    text(
                        "SELECT state, revocation_ref FROM "
                        "mod_deploy.rehearsal_issuer_authorizations "
                        "WHERE authorization_id = :id"
                    ),
                    {"id": legacy_authorization_id},
                ).one()
                assert state == "revoked"
                assert revocation_ref == "migration:dc_0015_plan_purpose:legacy_issuer"
            with pytest.raises(DBAPIError, match="purpose is frozen"):
                with admin.begin() as conn:
                    conn.execute(
                        text(
                            "UPDATE mod_deploy.deployment_plans SET purpose = "
                            "'rehearsal_issuer_operation' WHERE id = :id"
                        ),
                        {"id": legacy_plan_id},
                    )
            with pytest.raises(DBAPIError, match="ck_deployment_plans_purpose"):
                with admin.begin() as conn:
                    conn.execute(
                        text(
                            "INSERT INTO mod_deploy.deployment_plans "
                            "(id, target_id, sequence, status, desired_revision, "
                            "plan_digest, requires_approval, record_version, "
                            "purpose, snapshot) "
                            "VALUES (:id, :target, 2, 'approved', 1, :digest, "
                            "false, 1, 'unknown', "
                            '\'{"plan_purpose":"unknown"}\'::jsonb)'
                        ),
                        {
                            "id": uuid.uuid4(),
                            "target": legacy_target_id,
                            "digest": uuid.uuid4().hex,
                        },
                    )
        finally:
            admin.dispose()
    finally:
        if previous_migration_url is None:
            os.environ.pop("MIGRATION_DATABASE_URL", None)
        else:
            os.environ["MIGRATION_DATABASE_URL"] = previous_migration_url
        setup.dispose()
        with server.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :n AND pid <> pg_backend_pid()"
                ),
                {"n": name},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
        server.dispose()


def test_dc_0015_refuses_downgrade_with_a_purpose_marked_foundation_plan(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    """a14 must not reinterpret a newly approved Foundation plan as issuer-eligible."""
    from alembic import command
    from alembic.config import Config

    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            target_id = _insert_target(conn)
            plan_id = _insert_plan(conn, target_id)
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
        with pytest.raises(RuntimeError, match="purpose-marked deployment plans"):
            command.downgrade(cfg, "dc_0014_rehearsal_issuer_ledger")
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT purpose FROM mod_deploy.deployment_plans "
                        "WHERE id = :id"
                    ),
                    {"id": plan_id},
                ).scalar_one()
                == "foundation_execution"
            )
            assert (
                conn.execute(
                    text(
                        "SELECT version_num FROM public.alembic_version "
                        "WHERE version_num LIKE 'dc_%'"
                    )
                ).scalar_one()
                == "dc_0017_deploy_unit_state"
            )
    finally:
        engine.dispose()


def test_dc_0016_refuses_duplicate_history_without_rewriting_it(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    from alembic import command
    from alembic.config import Config

    admin_url, _, _ = isolated_migrated_scratch
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
    cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
    command.downgrade(cfg, "dc_0015_plan_purpose")
    engine = create_engine(admin_url)
    fingerprint = f"historical-duplicate-{uuid.uuid4().hex}"
    try:
        with engine.begin() as conn:
            target_ids = [_insert_target(conn), _insert_target(conn)]
            plan_ids = [_insert_plan(conn, target_id) for target_id in target_ids]
            for index, (target_id, plan_id) in enumerate(
                zip(target_ids, plan_ids, strict=True)
            ):
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rehearsal_issuer_authorizations "
                        "(id, authorization_id, single_use_reference, lease_id, "
                        "plan_id, target_id, controller_fingerprint, "
                        "harness_evidence_digest, authorization_envelope, "
                        "not_before, issued_at, expires_at, state) "
                        "VALUES (:id, :authorization_id, :reference, :lease_id, "
                        ":plan_id, :target_id, :fingerprint, :digest, "
                        "'{}'::jsonb, now(), now(), now() + interval '1 hour', "
                        "'issued')"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "authorization_id": f"legacy-auth-{index}-{fingerprint}",
                        "reference": f"legacy-ref-{index}-{fingerprint}",
                        "lease_id": f"legacy-lease-{index}-{fingerprint}",
                        "plan_id": plan_id,
                        "target_id": target_id,
                        "fingerprint": fingerprint,
                        "digest": "sha256:" + "0" * 64,
                    },
                )
        with pytest.raises(IntegrityError, match="controller_fingerprint"):
            command.upgrade(cfg, "dc_0016_controller_key_nonreuse")
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT count(*) FROM "
                        "mod_deploy.rehearsal_issuer_authorizations "
                        "WHERE controller_fingerprint = :fingerprint"
                    ),
                    {"fingerprint": fingerprint},
                ).scalar_one()
                == 2
            )
            assert (
                conn.execute(
                    text(
                        "SELECT version_num FROM public.alembic_version "
                        "WHERE version_num LIKE 'dc_%'"
                    )
                ).scalar_one()
                == "dc_0015_plan_purpose"
            )
    finally:
        engine.dispose()


def test_dc_0016_refuses_downgrade_with_controller_key_history(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    from alembic import command
    from alembic.config import Config

    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            target_id = _insert_target(conn)
            plan_id = _insert_plan(conn, target_id)
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_issuer_authorizations "
                    "(id, authorization_id, single_use_reference, lease_id, "
                    "plan_id, target_id, controller_fingerprint, "
                    "harness_evidence_digest, authorization_envelope, "
                    "not_before, issued_at, expires_at, state) "
                    "VALUES (:id, :authorization_id, :reference, :lease_id, "
                    ":plan_id, :target_id, :fingerprint, :digest, "
                    "'{}'::jsonb, now(), now(), now() + interval '1 hour', "
                    "'issued')"
                ),
                {
                    "id": uuid.uuid4(),
                    "authorization_id": f"auth-{uuid.uuid4().hex}",
                    "reference": f"ref-{uuid.uuid4().hex}",
                    "lease_id": f"lease-{uuid.uuid4().hex}",
                    "plan_id": plan_id,
                    "target_id": target_id,
                    "fingerprint": f"fp-{uuid.uuid4().hex}",
                    "digest": "sha256:" + "0" * 64,
                },
            )
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
        with pytest.raises(RuntimeError, match="refuses to discard controller-key"):
            command.downgrade(cfg, "dc_0015_plan_purpose")
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT version_num FROM public.alembic_version "
                        "WHERE version_num LIKE 'dc_%'"
                    )
                ).scalar_one()
                == "dc_0017_deploy_unit_state"
            )
    finally:
        engine.dispose()


def test_dc_0012_refuses_to_downgrade_away_a_spent_grant(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    """A rollback cannot erase the durable single-use cut-off.

    Runs on a private database: dc_0015's downgrade rightly refuses while any
    purpose-marked plan exists, and plans other tests in this module leave in
    the shared database would otherwise refuse first and hide dc_0012's own
    refusal, which is what this test proves.
    """
    from alembic import command
    from alembic.config import Config

    admin_url, _, _ = isolated_migrated_scratch
    grant_id = f"downgrade-{uuid.uuid4().hex}"
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_grants "
                    "(id, grant_id, single_use_reference, state, spent_at) "
                    "VALUES (:id, :grant_id, :reference, 'spent', now())"
                ),
                {
                    "id": uuid.uuid4(),
                    "grant_id": grant_id,
                    "reference": f"reference-{uuid.uuid4().hex}",
                },
            )
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
        with pytest.raises(
            RuntimeError,
            match="dc_0012_rehearsal_lifecycle refuses to discard rehearsal grant",
        ):
            command.downgrade(cfg, "dc_0011_attestation_registry")
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT state FROM mod_deploy.rehearsal_grants "
                        "WHERE grant_id = :grant_id"
                    ),
                    {"grant_id": grant_id},
                ).scalar_one()
                == "spent"
            )
            # PostgreSQL runs the requested multi-revision downgrade in one
            # transaction.  dc_0015's (no purpose-marked plans on this private
            # database), dc_0014's and dc_0013's empty-table downgrades
            # execute first, then dc_0012 refuses to discard the spent grant;
            # that exception rolls the whole command back to the exact
            # pre-command head.
            assert (
                conn.execute(
                    text(
                        "SELECT version_num FROM public.alembic_version "
                        "WHERE version_num LIKE 'dc_%'"
                    )
                ).scalar_one()
                == "dc_0017_deploy_unit_state"
            )
    finally:
        engine.dispose()


def test_dc_0010_copies_terminal_legacy_attempt_without_rewriting_issuance() -> None:
    """A historical terminal outcome becomes new evidence, never a source edit."""
    from alembic import command
    from alembic.config import Config

    superuser = _superuser_url()
    name = f"deploy_settlement_{uuid.uuid4().hex[:10]}"
    server = create_engine(superuser, isolation_level="AUTOCOMMIT")
    previous_migration_url = os.environ.get("MIGRATION_DATABASE_URL")
    with server.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    setup = create_engine(_url_for(superuser, name), isolation_level="AUTOCOMMIT")
    try:
        with setup.connect() as conn:
            conn.execute(text("ALTER SCHEMA public OWNER TO app_admin"))
            conn.execute(text(f'GRANT CREATE ON DATABASE "{name}" TO app_admin'))
        admin_url = _url_for(superuser, name, user="app_admin")
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
        os.environ["MIGRATION_DATABASE_URL"] = admin_url
        command.upgrade(cfg, "dc_0009_prestate_discriminator")
        admin = create_engine(admin_url)
        try:
            attempt_id = uuid.uuid4()
            with admin.begin() as conn:
                target_id = _insert_target(conn)
                plan_id, rollout_id = uuid.uuid4(), uuid.uuid4()
                attempt_id = uuid.uuid4()
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.deployment_plans ("
                        "id, target_id, sequence, status, desired_revision, "
                        "plan_digest, "
                        "requires_approval, record_version) VALUES "
                        "(:id, :target, 1, 'approved', 1, :digest, false, 1)"
                    ),
                    {"id": plan_id, "target": target_id, "digest": uuid.uuid4().hex},
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollouts ("
                        "id, rollout_ref, target_id, plan_id, status, record_version) "
                        "VALUES (:id, :ref, :target, :plan, 'failed', 1)"
                    ),
                    {
                        "id": rollout_id,
                        "ref": f"rol-{uuid.uuid4().hex[:8]}",
                        "target": target_id,
                        "plan": plan_id,
                    },
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollout_attempts ("
                        "id, rollout_id, attempt_no, outcome, integrator_ref, "
                        "error_code, "
                        "detail, settled_at) VALUES "
                        "(:id, :rollout, 1, 'failed', 'ig-legacy', 'legacy_failure', "
                        "'preserved legacy evidence', NULL)"
                    ),
                    {"id": attempt_id, "rollout": rollout_id},
                )
                before = conn.execute(
                    text(
                        "SELECT outcome, integrator_ref, error_code, detail, "
                        "settled_at, "
                        "created_at, updated_at FROM mod_deploy.rollout_attempts "
                        "WHERE id = :id"
                    ),
                    {"id": attempt_id},
                ).one()
            command.upgrade(cfg, "heads")
            with admin.connect() as conn:
                after = conn.execute(
                    text(
                        "SELECT outcome, integrator_ref, error_code, detail, "
                        "settled_at, "
                        "created_at, updated_at FROM mod_deploy.rollout_attempts "
                        "WHERE id = :id"
                    ),
                    {"id": attempt_id},
                ).one()
                settlements = conn.execute(
                    text(
                        "SELECT outcome, integrator_ref, error_code, detail, "
                        "settled_at FROM mod_deploy.rollout_attempt_settlements "
                        "WHERE attempt_id = :id"
                    ),
                    {"id": attempt_id},
                ).all()
            assert tuple(after) == tuple(before)
            assert [tuple(row) for row in settlements] == [tuple(before[:5])]
            with pytest.raises(RuntimeError, match="refuses to discard"):
                command.downgrade(cfg, "dc_0009_prestate_discriminator")
        finally:
            admin.dispose()
    finally:
        if previous_migration_url is None:
            os.environ.pop("MIGRATION_DATABASE_URL", None)
        else:
            os.environ["MIGRATION_DATABASE_URL"] = previous_migration_url
        setup.dispose()
        with server.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :n AND pid <> pg_backend_pid()"
                ),
                {"n": name},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
        server.dispose()


class TestTheTenantAppRoleCanReachNothing:
    @pytest.mark.parametrize("table", TABLES)
    @pytest.mark.parametrize("privilege", ALL_PRIVILEGES)
    def test_app_user_holds_no_privilege(
        self, migrated_scratch, table: str, privilege: str
    ) -> None:
        admin_url, _, _ = migrated_scratch
        assert not _has_privilege(admin_url, table, privilege, role="app_user")

    @pytest.mark.parametrize("table", TABLES)
    def test_app_user_holds_no_column_level_privilege(
        self, migrated_scratch, table: str
    ) -> None:
        """Column grants survive a table-level REVOKE that names only tables."""
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.connect() as conn:
                rows = conn.execute(
                    text(
                        "SELECT column_name, privilege_type "
                        "FROM information_schema.column_privileges "
                        "WHERE table_schema = :s AND table_name = :t "
                        "AND grantee = 'app_user'"
                    ),
                    {"s": SCHEMA, "t": table},
                ).all()
            assert not rows, rows
        finally:
            engine.dispose()

    def test_a_real_select_as_app_user_is_refused(self, migrated_scratch) -> None:
        _, _, app_user_url = migrated_scratch
        engine = create_engine(app_user_url)
        try:
            with (
                engine.connect() as conn,
                pytest.raises((DBAPIError, ProgrammingError)),
            ):
                conn.execute(text("SELECT 1 FROM mod_deploy.deployment_targets"))
        finally:
            engine.dispose()

    @pytest.mark.parametrize(("table", "column", "_mutable"), DC_0006_COLUMNS)
    @pytest.mark.parametrize("privilege", COLUMN_PRIVILEGES)
    def test_app_user_has_no_privilege_on_any_dc_0006_column(
        self,
        migrated_scratch,
        table: str,
        column: str,
        _mutable: bool,
        privilege: str,
    ) -> None:
        admin_url, _, _ = migrated_scratch
        assert not _has_column_privilege(
            admin_url, table, column, privilege, role="app_user"
        )


class TestTheOnlinePlatformRoleCanActuallyWork:
    @pytest.mark.parametrize("table", TABLES)
    def test_platform_api_holds_at_least_one_row_dml_privilege(
        self, migrated_scratch, table: str
    ) -> None:
        """Declared and unusable is a violation too — a REVOKE-only suite would
        pass if `platform_api` had been granted nothing at all."""
        admin_url, _, _ = migrated_scratch
        held = [
            p
            for p in ROW_DML
            if _has_privilege(admin_url, table, p, role="platform_api")
        ]
        assert held, f"platform_api cannot reach {table} at all"

    @pytest.mark.parametrize("table", MUTABLE_TABLES)
    def test_platform_api_may_update_the_lifecycle_tables(
        self, migrated_scratch, table: str
    ) -> None:
        admin_url, _, _ = migrated_scratch
        assert _has_privilege(admin_url, table, "UPDATE", role="platform_api")

    @pytest.mark.parametrize("table", EVIDENCE_TABLES)
    def test_platform_api_may_not_update_the_evidence_tables(
        self, migrated_scratch, table: str
    ) -> None:
        admin_url, _, _ = migrated_scratch
        assert not _has_privilege(admin_url, table, "UPDATE", role="platform_api")

    def test_platform_api_can_actually_lock_an_attestation_subject_row(
        self, migrated_scratch
    ) -> None:
        """`attestation_subject_locks` is neither `EVIDENCE_TABLES` nor
        `MUTABLE_TABLES`: it is a permanent serialization row that every
        admission and root mutation takes `SELECT ... FOR UPDATE` on, which
        PostgreSQL only permits with the UPDATE privilege held (in addition to
        SELECT) -- a `has_table_privilege` check would pass on a superset grant
        that a real locking statement still fails on, so this executes the
        actual statement `_lock_subject` issues, through the platform_api
        role's own connection."""
        admin_url, platform_url, _ = migrated_scratch
        admin_engine = create_engine(admin_url)
        try:
            with admin_engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.attestation_subject_locks "
                        "(custody_domain, subject) VALUES "
                        "('host_attester', 'fixture-lock-subject') "
                        "ON CONFLICT DO NOTHING"
                    )
                )
        finally:
            admin_engine.dispose()
        platform_engine = create_engine(platform_url)
        try:
            with platform_engine.begin() as conn:
                locked = conn.execute(
                    text(
                        "SELECT subject FROM mod_deploy.attestation_subject_locks "
                        "WHERE custody_domain = 'host_attester' "
                        "AND subject = 'fixture-lock-subject' FOR UPDATE"
                    )
                ).scalar()
            assert locked == "fixture-lock-subject"
        finally:
            platform_engine.dispose()

    def test_platform_api_cannot_rewrite_an_attestation_subject_lock(
        self, migrated_scratch
    ) -> None:
        """The UPDATE grant above exists only so a locking read can succeed;
        the append-only trigger must still refuse a genuine write."""
        admin_url, platform_url, _ = migrated_scratch
        admin_engine = create_engine(admin_url)
        try:
            with admin_engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.attestation_subject_locks "
                        "(custody_domain, subject) VALUES "
                        "('host_attester', 'fixture-rewrite-subject') "
                        "ON CONFLICT DO NOTHING"
                    )
                )
        finally:
            admin_engine.dispose()
        platform_engine = create_engine(platform_url)
        try:
            with (
                platform_engine.begin() as conn,
                pytest.raises(DBAPIError, match="append-only"),
            ):
                conn.execute(
                    text(
                        "UPDATE mod_deploy.attestation_subject_locks "
                        "SET subject = 'rewritten' "
                        "WHERE custody_domain = 'host_attester' "
                        "AND subject = 'fixture-rewrite-subject'"
                    )
                )
        finally:
            platform_engine.dispose()

    def test_platform_api_can_insert_a_target_and_read_it_back(
        self, migrated_scratch
    ) -> None:
        _, platform_url, _ = migrated_scratch
        engine = create_engine(platform_url)
        try:
            with engine.begin() as conn:
                target_id = _insert_target(conn)
                found = conn.execute(
                    text(
                        "SELECT status FROM mod_deploy.deployment_targets "
                        "WHERE id = :id"
                    ),
                    {"id": target_id},
                ).scalar()
            assert found == "registered"
        finally:
            engine.dispose()

    @pytest.mark.parametrize(("table", "column", "mutable"), DC_0006_COLUMNS)
    def test_dc_0006_columns_keep_the_intended_effective_privileges(
        self,
        migrated_scratch,
        table: str,
        column: str,
        mutable: bool,
    ) -> None:
        admin_url, _, _ = migrated_scratch
        assert _has_column_privilege(
            admin_url, table, column, "SELECT", role="platform_api"
        )
        assert _has_column_privilege(
            admin_url, table, column, "INSERT", role="platform_api"
        )
        assert (
            _has_column_privilege(
                admin_url, table, column, "UPDATE", role="platform_api"
            )
            is mutable
        )


# ── The claim/proof CHECKs, against raw SQL ─────────────────────────────────


class TestTheClaimProofSeparationIsStructural:
    """The property the whole observation design rests on, proven where it
    matters: against raw SQL, not against the service that would never write it."""

    @pytest.fixture
    def admin_url(self, migrated_scratch) -> str:
        return migrated_scratch[0]

    def _attempt(self, conn, **overrides: object) -> None:  # type: ignore[no-untyped-def]
        params: dict[str, object] = {
            "id": uuid.uuid4(),
            "sig": "valid",
            "elig": "eligible",
            "auth": "tgt-1",
        }
        params.update(overrides)
        conn.execute(
            text(
                "INSERT INTO mod_deploy.observation_attempts ("
                " id, received_at, raw_body_truncated, signature_status,"
                " eligibility_at_receipt, authenticated_target_ref, disposition"
                ") VALUES (:id, now(), false, :sig, :elig, :auth, 'accepted')"
            ),
            params,
        )

    def test_an_authenticated_ref_without_a_valid_signature_is_refused(
        self, admin_url: str
    ) -> None:
        """The attack in one row: claim an identity you did not prove. Without
        this constraint the two columns are just two strings a careless writer
        can fill identically."""
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn, pytest.raises(DBAPIError):
                self._attempt(conn, sig="unresolved", elig="n/a", auth="tgt-1")
        finally:
            engine.dispose()

    def test_a_non_na_eligibility_without_a_valid_signature_is_refused(
        self, admin_url: str
    ) -> None:
        """The eligibility of an unproven claim is not a meaningful question,
        and recording an answer to it would make a tripwire look adjudicated."""
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn, pytest.raises(DBAPIError):
                self._attempt(conn, sig="invalid", elig="eligible", auth=None)
        finally:
            engine.dispose()

    def test_an_unauthenticated_attempt_with_na_eligibility_is_accepted(
        self, admin_url: str
    ) -> None:
        """The other half: the constraints must not block the tripwire rows the
        module exists to record. A guard that refused these would make every
        failed arrival unloggable while passing both tests above."""
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                self._attempt(conn, sig="unresolved", elig="n/a", auth=None)
        finally:
            engine.dispose()


# ── Stable verdict under a genuinely contended first arrival ───────────────


class _TargetLockGate:
    """Place both workers at the target-row serialization boundary.

    dc_0006 deliberately makes the old "both saw no receipt" race impossible:
    the target is locked before the canonical-receipt lookup.  This barrier runs
    immediately before each worker issues that production ``FOR UPDATE`` query;
    after both arrive, PostgreSQL admits one and blocks the other until commit.
    """

    def __init__(self) -> None:
        self.barrier = threading.Barrier(2)
        self.lock = threading.Lock()
        self.thread_ids: set[int] = set()

    def before_cursor_execute(
        self,
        _conn: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        normalised = " ".join(statement.lower().split())
        if (
            "from mod_deploy.deployment_targets" not in normalised
            or "for update" not in normalised
        ):
            return
        thread_id = threading.get_ident()
        with self.lock:
            if thread_id in self.thread_ids:
                return
            self.thread_ids.add(thread_id)
        self.barrier.wait(timeout=30)


class _HoldOneTargetLock:
    """Pause one named worker after PostgreSQL grants the target row lock."""

    def __init__(self) -> None:
        self.holder_thread_id: int | None = None
        self.acquired = threading.Event()
        self.release = threading.Event()

    def after_cursor_execute(
        self,
        _conn: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        if threading.get_ident() != self.holder_thread_id:
            return
        normalised = " ".join(statement.lower().split())
        if (
            "from mod_deploy.deployment_targets" not in normalised
            or "for update" not in normalised
        ):
            return
        self.acquired.set()
        if not self.release.wait(timeout=30):
            raise AssertionError("the target-lock holder was never released")


class _HoldOneNamedRowLock:
    """Pause one worker after PostgreSQL grants a named table row lock."""

    def __init__(self, table: str, *, subject: str | None = None) -> None:
        self.table = table
        self.subject = subject
        self.holder_thread_id: int | None = None
        self.acquired = threading.Event()
        self.release = threading.Event()

    def after_cursor_execute(
        self,
        _conn: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        if threading.get_ident() != self.holder_thread_id:
            return
        normalised = " ".join(statement.lower().split())
        if (
            f"from mod_deploy.{self.table}" not in normalised
            or "for update" not in normalised
        ):
            return
        if self.subject is not None and (
            not isinstance(_parameters, Mapping)
            or self.subject not in _parameters.values()
        ):
            return
        self.acquired.set()
        if not self.release.wait(timeout=30):
            raise AssertionError(f"the {self.table} lock holder was never released")


class _HoldOneRolloutLock:
    """Pause one named worker after PostgreSQL grants the ROLLOUT row lock.

    Distinct from `_HoldOneTargetLock`: `settle_attempt` and
    `_rollout_transition` (`cancel_rollout`/`require_manual_repair`) lock the
    rollout, never the target or plan, so a gate keyed on the target row would
    never fire for them and this race would silently go unexercised.
    """

    def __init__(self) -> None:
        self.holder_thread_id: int | None = None
        self.acquired = threading.Event()
        self.release = threading.Event()

    def after_cursor_execute(
        self,
        _conn: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        if threading.get_ident() != self.holder_thread_id:
            return
        normalised = " ".join(statement.lower().split())
        if (
            "from mod_deploy.rollouts" not in normalised
            or "for update" not in normalised
        ):
            return
        self.acquired.set()
        if not self.release.wait(timeout=30):
            raise AssertionError("the rollout-lock holder was never released")


def _wait_until_postgres_reports_lock(engine: Engine, backend_pid: int) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with engine.connect() as conn:
            wait_type = conn.execute(
                text(
                    "SELECT wait_event_type FROM pg_stat_activity " "WHERE pid = :pid"
                ),
                {"pid": backend_pid},
            ).scalar_one_or_none()
        if wait_type == "Lock":
            return
        time.sleep(0.02)
    raise AssertionError(
        f"PostgreSQL never reported backend {backend_pid} waiting on a lock"
    )


@pytest.fixture
def _module_audit_actions() -> Iterator[None]:
    """Install this standalone module's vocabulary without leaking process state."""
    try:
        previous_audit_actions = active_audit_actions()
    except AuditActionsNotInstalledError:
        previous_audit_actions = None
    install_audit_actions(AuditActionRegistry.from_manifests([module]))
    try:
        yield
    finally:
        if previous_audit_actions is not None:
            install_audit_actions(previous_audit_actions)


@pytest.fixture
def observation_race(
    migrated_scratch: tuple[str, str, str],
    _module_audit_actions: None,
) -> Iterator[tuple[Engine, str, str, str]]:
    """One target with an active credential AND a bound, dispatchable rollout.

    The rollout is new since `dc_0003`. An accepted observation is now a
    three-party fact — proposal, authorization and report must bind the same
    execution plan and operation — so a report with nothing to bind against is
    quarantined `unbound_report` and never reaches the canonical-receipt lookup
    this race exists to force. Without it the gate below observes zero absent
    lookups and the concurrency obligation goes untested while the suite reports
    green.
    """
    admin_url, _, _ = migrated_scratch
    engine = create_engine(admin_url, future=True)
    suffix = uuid.uuid4().hex[:10]
    target_ref = f"race-target-{suffix}"
    key_id = f"race-key-{suffix}"
    with Session(engine) as db:
        target = register_target(
            db,
            RegisterTargetCommand(
                command_id=f"seed-target-{suffix}",
                target_ref=target_ref,
                subject_ref=f"subject-{suffix}",
                product_code="dotmac_sub",
                environment="production",
            ),
        )
        credential_id = enrol_credential(
            db,
            EnrolCredentialCommand(
                command_id=f"seed-key-{suffix}",
                target_id=target.id,
                key_id=key_id,
                algorithm="test-sha256",
                public_key_b64=observation_public_key_b64(key_id),
                enrollment_authority="platform_admin_policy",
            ),
        )
        activate_credential(
            db,
            CredentialTransitionCommand(
                command_id=f"activate-key-{suffix}",
                credential_id=credential_id,
            ),
        )
        set_desired_state(
            db,
            SetDesiredStateCommand(
                command_id=f"seed-desired-{suffix}",
                target_id=target.id,
                desired=DesiredDeployment(
                    release_ref="dotmac_sub@1", spec={"replicas": 2}, images=[]
                ),
            ),
        )
        plan = propose_plan(
            db,
            ProposePlanCommand(
                command_id=f"seed-plan-{suffix}",
                target_id=target.id,
                operation="deploy",
                descriptor_digest=_DESCRIPTOR,
                execution_plan_digest=_EXECUTION_PLAN,
                purpose="foundation_execution",
                requires_approval=True,
                approval_policy_code="deployment.production",
                approval_policy_version=1,
            ),
        )
        approve_plan(
            db,
            ApprovePlanCommand(
                command_id=f"approve-plan-{suffix}",
                plan_id=plan.id,
                evidence=ApprovalEvidence(
                    policy_code="deployment.production",
                    policy_version=1,
                    decision_ref=f"decision-{suffix}",
                    content_digest=plan.plan_digest or "",
                    decided_at=datetime.now(UTC),
                    operation="deploy",
                    execution_plan_digest=_EXECUTION_PLAN,
                    decision_status="granted",
                ),
            ),
        )
        rollout_ref = f"race-rollout-{suffix}"
        rollout = request_rollout(
            db,
            RequestRolloutCommand(
                command_id=f"seed-rollout-{suffix}",
                rollout_ref=rollout_ref,
                plan_id=plan.id,
                authorization_expires_at=datetime(2099, 1, 1, tzinfo=UTC),
            ),
            signer=SIGNER,
        )
        dispatch_attempt(
            db,
            command_id=f"seed-dispatch-{suffix}",
            rollout_id=rollout.id,
            verifier=VERIFIER,
            dispatch_signer=DISPATCH_SIGNER,
        )
        db.commit()
    try:
        yield engine, target_ref, key_id, rollout_ref
    finally:
        engine.dispose()


def _record_race_observation(
    db: Session,
    *,
    target_ref: str,
    key_id: str,
    rollout_ref: str,
    report_id: str,
    observed_revision: str,
) -> ObservationVerdict:
    rollout = db.execute(
        select(Rollout).where(Rollout.rollout_ref == rollout_ref)
    ).scalar_one()
    plan = db.get(DeploymentPlan, rollout.plan_id)
    target = db.execute(
        select(DeploymentTarget).where(DeploymentTarget.target_ref == target_ref)
    ).scalar_one()
    assert plan is not None
    snapshot = dict(plan.snapshot or {})
    authorization = AuthorizationEnvelopeV2.parse(rollout.authorization_envelope)
    attempt = db.execute(
        select(RolloutAttempt).where(RolloutAttempt.rollout_id == rollout.id)
    ).scalar_one()
    observed_at = _OBSERVED_AT
    envelope = issue_execution_observation_envelope(
        {
            "report_id": report_id,
            "authorization_id": str(rollout.id),
            "authorization_plan_id": authorization.statement.plan_id,
            "authorization_control_version": authorization.statement.control_version,
            "authorization_envelope_digest": (
                AuthorizationEnvelopeDigestV1.over_bytes(
                    authorization.canonical_bytes
                ).canonical
            ),
            "execution_sequence": authorization.statement.execution_sequence,
            "attempt_no": attempt.attempt_no,
            "rollout_ref": rollout_ref,
            "target_id": str(target.id),
            "target_ref": target_ref,
            "product_code": target.product_code,
            "environment": target.environment,
            "operation": "deploy",
            "release_ref": "dotmac_sub@1",
            "observed_release_ref": "dotmac_sub@1",
            "authorized_images": [],
            "observed_images": [],
            "plan_digest": plan.plan_digest,
            "descriptor_digest": snapshot["descriptor_digest"],
            "execution_plan_digest": _EXECUTION_PLAN,
            "observed_spec_digest": spec_digest({"replicas": 2}),
            "observed_revision": observed_revision,
            "runtime_identity": RuntimeIdentityV1(
                kind="oci_container", identifier="container:race"
            ),
            "outcome": "succeeded",
            "observed_at": observed_at,
        },
        signer=TestExecutionObservationSigner(key_id),
    )
    return record_observation(
        db,
        RecordObservationCommand(
            command_id=f"arrival-{uuid.uuid4()}",
            observation=envelope.canonical_bytes,
        ),
        observation_verifier=OBSERVATION_VERIFIER,
        authorization_verifier=VERIFIER,
    )


@pytest.mark.parametrize(
    ("second_digest", "loser_disposition"),
    [
        pytest.param(
            "sha256:first", ObservationDisposition.IDEMPOTENT_REPLAY.value, id="replay"
        ),
        pytest.param(
            "sha256:second", ObservationDisposition.CONFLICT.value, id="conflict"
        ),
    ],
)
def test_concurrent_first_arrivals_keep_one_receipt_and_the_winners_verdict(
    observation_race: tuple[Engine, str, str, str],
    second_digest: str,
    loser_disposition: str,
) -> None:
    """The Vendor V6 concurrency obligation, driven through the real service.

    Both workers observe the receipt as absent. Exactly one may establish it;
    the loser must retain its attempt, point at the winner, and return that
    receipt's original verdict instead of leaking an IntegrityError or deciding
    the observation again.
    """
    engine, target_ref, key_id, rollout_ref = observation_race
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    gate = _TargetLockGate()
    event.listen(engine, "before_cursor_execute", gate.before_cursor_execute)
    report_id = f"report-{uuid.uuid4().hex[:10]}"
    results: dict[int, ObservationVerdict] = {}
    errors: dict[int, BaseException] = {}

    def worker(index: int, digest: str) -> None:
        db = sessions()
        try:
            results[index] = _record_race_observation(
                db,
                target_ref=target_ref,
                key_id=key_id,
                rollout_ref=rollout_ref,
                report_id=report_id,
                observed_revision=digest,
            )
            db.commit()
        except BaseException as exc:
            errors[index] = exc
            db.rollback()
        finally:
            db.close()

    threads = (
        threading.Thread(target=worker, args=(0, "sha256:first")),
        threading.Thread(target=worker, args=(1, second_digest)),
    )
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive(), "the receipt race deadlocked"
    finally:
        event.remove(engine, "before_cursor_execute", gate.before_cursor_execute)

    if errors:
        raise next(iter(errors.values()))
    assert len(gate.thread_ids) == 2, "the test never forced target-lock contention"
    dispositions = {result.disposition for result in results.values()}
    assert dispositions == {
        ObservationDisposition.ACCEPTED.value,
        loser_disposition,
    }
    loser = next(
        result for result in results.values() if result.disposition == loser_disposition
    )
    assert loser.changed_state is False
    assert loser.verdict == ObservationDisposition.ACCEPTED.value

    with Session(engine) as db:
        receipts = tuple(
            db.execute(
                select(ObservationReceipt).where(
                    ObservationReceipt.authenticated_target_ref == target_ref,
                    ObservationReceipt.report_id == report_id,
                )
            ).scalars()
        )
        attempts = tuple(
            db.execute(
                select(ObservationAttempt).where(
                    ObservationAttempt.authenticated_target_ref == target_ref,
                    ObservationAttempt.report_id == report_id,
                )
            ).scalars()
        )
    assert len(receipts) == 1
    assert len(attempts) == 2
    assert {attempt.receipt_id for attempt in attempts} == {receipts[0].id}
    assert receipts[0].original_verdict == ObservationDisposition.ACCEPTED.value


@pytest.mark.parametrize(
    ("revocation_kind", "first_operation", "expected_disposition", "has_receipt"),
    [
        pytest.param(
            "plan",
            "observation",
            ObservationDisposition.ACCEPTED.value,
            True,
            id="plan-admission-first",
        ),
        pytest.param(
            "plan",
            "revocation",
            ObservationDisposition.AUTHORIZATION_REVOKED.value,
            True,
            id="plan-revocation-first",
        ),
        pytest.param(
            "credential",
            "observation",
            ObservationDisposition.ACCEPTED.value,
            True,
            id="credential-admission-first",
        ),
        pytest.param(
            "credential",
            "revocation",
            ObservationDisposition.NOT_ELIGIBLE.value,
            False,
            id="credential-revocation-first",
        ),
    ],
)
def test_admission_and_revocation_linearize_on_the_target_lock(
    observation_race: tuple[Engine, str, str, str],
    revocation_kind: str,
    first_operation: str,
    expected_disposition: str,
    has_receipt: bool,
) -> None:
    """Four real two-session schedules, with PostgreSQL proving contention.

    The trusted timestamps are captured at each service entry. The target lock
    then makes the rows coherent without rewriting that arrival order:
    admission-first may finish, while revoke-first is refused.
    """
    engine, target_ref, key_id, rollout_ref = observation_race
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with Session(engine) as lookup:
        rollout = lookup.execute(
            select(Rollout).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()
        plan_id = rollout.plan_id
        credential_id = lookup.execute(
            select(TargetCredential.id).where(TargetCredential.key_id == key_id)
        ).scalar_one()

    gate = _HoldOneTargetLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    result: dict[str, ObservationVerdict] = {}
    errors: dict[str, BaseException] = {}
    backend_pids: dict[str, int] = {}

    def observe_worker() -> None:
        db = sessions()
        gate.holder_thread_id = (
            threading.get_ident()
            if first_operation == "observation"
            else gate.holder_thread_id
        )
        try:
            backend_pids["observation"] = int(
                db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
            )
            result["observation"] = _record_race_observation(
                db,
                target_ref=target_ref,
                key_id=key_id,
                rollout_ref=rollout_ref,
                report_id=f"race-{revocation_kind}-{first_operation}",
                observed_revision="git:race",
            )
            db.commit()
        except BaseException as exc:
            errors["observation"] = exc
            db.rollback()
        finally:
            db.close()

    def revoke_worker() -> None:
        db = sessions()
        gate.holder_thread_id = (
            threading.get_ident()
            if first_operation == "revocation"
            else gate.holder_thread_id
        )
        try:
            backend_pids["revocation"] = int(
                db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
            )
            if revocation_kind == "plan":
                revoke_plan_approval(
                    db,
                    RevokePlanApprovalCommand(
                        command_id=f"revoke-plan-{uuid.uuid4()}",
                        plan_id=plan_id,
                        revocation_ref=f"decision-{uuid.uuid4()}",
                    ),
                )
            else:
                revoke_credential(
                    db,
                    CredentialTransitionCommand(
                        command_id=f"revoke-key-{uuid.uuid4()}",
                        credential_id=credential_id,
                        reason="test revocation",
                    ),
                )
            db.commit()
        except BaseException as exc:
            errors["revocation"] = exc
            db.rollback()
        finally:
            db.close()

    first = observe_worker if first_operation == "observation" else revoke_worker
    second = revoke_worker if first_operation == "observation" else observe_worker
    first_thread = threading.Thread(target=first)
    second_thread = threading.Thread(target=second)
    try:
        first_thread.start()
        assert gate.acquired.wait(timeout=20), "first operation never locked target"
        second_thread.start()
        deadline = time.monotonic() + 10
        second_name = (
            "revocation" if first_operation == "observation" else "observation"
        )
        while second_name not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert second_name in backend_pids, "second operation never opened a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids[second_name])
        gate.release.set()
        for thread in (first_thread, second_thread):
            thread.join(timeout=30)
            assert not thread.is_alive(), "admission/revocation race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    if errors:
        raise next(iter(errors.values()))
    verdict = result["observation"]
    assert verdict.disposition == expected_disposition
    assert (verdict.receipt_id is not None) is has_receipt


@pytest.mark.parametrize("first_coordinate", ("older", "newer"))
def test_concurrent_execution_coordinates_leave_the_newer_state_authoritative(
    observation_race: tuple[Engine, str, str, str],
    first_coordinate: str,
) -> None:
    """Both lock schedules converge on the higher execution coordinate.

    This is not a thread-timing test: PostgreSQL reports the second backend
    waiting on the target row before the first transaction is released.
    """
    engine, target_ref, key_id, older_rollout_ref = observation_race
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with Session(engine) as db:
        older_rollout = db.execute(
            select(Rollout).where(Rollout.rollout_ref == older_rollout_ref)
        ).scalar_one()
        newer_rollout_ref = f"newer-{uuid.uuid4().hex[:10]}"
        newer_rollout = request_rollout(
            db,
            RequestRolloutCommand(
                command_id=f"request-{newer_rollout_ref}",
                rollout_ref=newer_rollout_ref,
                plan_id=older_rollout.plan_id,
                authorization_expires_at=datetime(2099, 1, 1, tzinfo=UTC),
            ),
            signer=SIGNER,
        )
        dispatch_attempt(
            db,
            command_id=f"dispatch-{newer_rollout_ref}",
            rollout_id=newer_rollout.id,
            verifier=VERIFIER,
            dispatch_signer=DISPATCH_SIGNER,
        )
        target = db.execute(
            select(DeploymentTarget).where(DeploymentTarget.target_ref == target_ref)
        ).scalar_one()
        baseline_version = target.record_version
        db.commit()

    coordinates = {
        "older": (older_rollout_ref, "git:older"),
        "newer": (newer_rollout_ref, "git:newer"),
    }
    second_coordinate = "newer" if first_coordinate == "older" else "older"
    gate = _HoldOneTargetLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    results: dict[str, ObservationVerdict] = {}
    errors: dict[str, BaseException] = {}
    backend_pids: dict[str, int] = {}

    def worker(coordinate: str, *, hold: bool) -> None:
        db = sessions()
        if hold:
            gate.holder_thread_id = threading.get_ident()
        try:
            backend_pids[coordinate] = int(
                db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
            )
            rollout_ref, observed_revision = coordinates[coordinate]
            results[coordinate] = _record_race_observation(
                db,
                target_ref=target_ref,
                key_id=key_id,
                rollout_ref=rollout_ref,
                report_id=f"report-{coordinate}-{uuid.uuid4().hex[:8]}",
                observed_revision=observed_revision,
            )
            db.commit()
        except BaseException as exc:
            errors[coordinate] = exc
            db.rollback()
        finally:
            db.close()

    first_thread = threading.Thread(
        target=worker, args=(first_coordinate,), kwargs={"hold": True}
    )
    second_thread = threading.Thread(
        target=worker, args=(second_coordinate,), kwargs={"hold": False}
    )
    try:
        first_thread.start()
        assert gate.acquired.wait(timeout=20), "first observation never locked target"
        second_thread.start()
        deadline = time.monotonic() + 10
        while second_coordinate not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert second_coordinate in backend_pids, "second observation has no backend"
        _wait_until_postgres_reports_lock(engine, backend_pids[second_coordinate])
        gate.release.set()
        for thread in (first_thread, second_thread):
            thread.join(timeout=30)
            assert not thread.is_alive(), "execution-coordinate race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    if errors:
        raise next(iter(errors.values()))
    expected = {
        "older": ObservationDisposition.ACCEPTED.value,
        "newer": ObservationDisposition.ACCEPTED.value,
    }
    if first_coordinate == "newer":
        expected["older"] = ObservationDisposition.STALE_OBSERVATION.value
    assert {name: result.disposition for name, result in results.items()} == expected
    with Session(engine) as db:
        target = db.execute(
            select(DeploymentTarget).where(DeploymentTarget.target_ref == target_ref)
        ).scalar_one()
        assert target.last_execution_sequence == 2
        assert target.last_execution_attempt_no == 1
        assert target.observed_revision == 1
        newer_receipt = db.execute(
            select(ObservationReceipt).where(
                ObservationReceipt.authenticated_target_ref == target_ref,
                ObservationReceipt.execution_sequence == 2,
            )
        ).scalar_one()
        assert target.last_execution_state_digest == newer_receipt.observed_state_digest
        expected_increments = 2 if first_coordinate == "older" else 1
        assert target.record_version == baseline_version + expected_increments


# ── Append-only evidence ────────────────────────────────────────────────────


class TestTheEvidenceTablesAreAppendOnlyAgainstEveryRole:
    @pytest.fixture
    def seeded(self, migrated_scratch) -> str:
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.observation_attempts ("
                        " id, received_at, raw_body_truncated, signature_status,"
                        " eligibility_at_receipt, disposition"
                        ") VALUES (:id, now(), false, 'unresolved', 'n/a',"
                        " 'unknown_key')"
                    ),
                    {"id": uuid.uuid4()},
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.observation_receipts ("
                        " id, authenticated_target_ref, report_id, key_id,"
                        " first_received_at, original_verdict"
                        ") VALUES (:id, :ref, :rep, 'k1', now(), 'accepted')"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "ref": f"tgt-{uuid.uuid4().hex[:8]}",
                        "rep": f"rep-{uuid.uuid4().hex[:8]}",
                    },
                )
        finally:
            engine.dispose()
        return admin_url

    def test_app_admin_cannot_update_an_observation_attempt(self, seeded) -> None:
        """A rewritable tripwire is decoration. `app_admin` legitimately holds
        full DML on the four lifecycle tables; the trigger is the only place the
        rule holds for it here."""
        engine = create_engine(seeded)
        try:
            with engine.begin() as conn, pytest.raises(DBAPIError, match="append-only"):
                conn.execute(
                    text(
                        "UPDATE mod_deploy.observation_attempts "
                        "SET disposition = 'accepted'"
                    )
                )
        finally:
            engine.dispose()

    def test_app_admin_cannot_rewrite_an_original_verdict(self, seeded) -> None:
        """An editable `original_verdict` lets an at-least-once transport be made
        to look like a state change."""
        engine = create_engine(seeded)
        try:
            with engine.begin() as conn, pytest.raises(DBAPIError, match="append-only"):
                conn.execute(
                    text(
                        "UPDATE mod_deploy.observation_receipts "
                        "SET original_verdict = 'conflict'"
                    )
                )
        finally:
            engine.dispose()

    def test_app_admin_cannot_delete_an_observation_attempt(self, seeded) -> None:
        engine = create_engine(seeded)
        try:
            with engine.begin() as conn, pytest.raises(DBAPIError, match="append-only"):
                conn.execute(text("DELETE FROM mod_deploy.observation_attempts"))
        finally:
            engine.dispose()

    def test_appending_a_further_attempt_still_works(self, seeded) -> None:
        """The trigger must refuse rewrites without refusing the append every
        later arrival depends on."""
        engine = create_engine(seeded)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.observation_attempts ("
                        " id, received_at, raw_body_truncated, signature_status,"
                        " eligibility_at_receipt, disposition"
                        ") VALUES (:id, now(), false, 'invalid', 'n/a',"
                        " 'bad_signature')"
                    ),
                    {"id": uuid.uuid4()},
                )
        finally:
            engine.dispose()

    def test_a_rollout_attempt_cannot_be_rewritten(self, migrated_scratch) -> None:
        """An attempt log that can be tidied is a log that will be, and the
        tidying always removes the attempt that explains the outage."""
        admin_url, _, _ = migrated_scratch
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                target_id = _insert_target(conn)
                plan_id, rollout_id = uuid.uuid4(), uuid.uuid4()
                attempt_id = uuid.uuid4()
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.deployment_plans ("
                        " id, target_id, sequence, status, desired_revision,"
                        " plan_digest, requires_approval, record_version,"
                        " purpose, snapshot"
                        ") VALUES (:id, :tid, 1, 'approved', 1, :digest, false, 1, "
                        "'foundation_execution', "
                        '\'{"plan_purpose":"foundation_execution"}\'::jsonb)'
                    ),
                    {"id": plan_id, "tid": target_id, "digest": uuid.uuid4().hex},
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollouts ("
                        " id, rollout_ref, target_id, plan_id, status,"
                        " record_version"
                        ") VALUES (:id, :ref, :tid, :pid, 'dispatched', 1)"
                    ),
                    {
                        "id": rollout_id,
                        "ref": f"rol-{uuid.uuid4().hex[:8]}",
                        "tid": target_id,
                        "pid": plan_id,
                    },
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollout_attempts ("
                        " id, rollout_id, attempt_no, outcome"
                        ") VALUES (:id, :rid, 1, 'failed')"
                    ),
                    {"id": attempt_id, "rid": rollout_id},
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollout_attempt_settlements ("
                        "id, attempt_id, outcome) VALUES (:id, :attempt, 'failed')"
                    ),
                    {"id": uuid.uuid4(), "attempt": attempt_id},
                )
                pending_attempt_id = uuid.uuid4()
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollout_attempts ("
                        "id, rollout_id, attempt_no, outcome) "
                        "VALUES (:id, :rollout, 2, 'pending')"
                    ),
                    {"id": pending_attempt_id, "rollout": rollout_id},
                )
            with engine.begin() as conn, pytest.raises(DBAPIError, match="append-only"):
                conn.execute(
                    text("UPDATE mod_deploy.rollout_attempts SET outcome = 'succeeded'")
                )
            for statement in (
                "UPDATE mod_deploy.rollout_attempt_settlements "
                "SET outcome = 'succeeded'",
                "DELETE FROM mod_deploy.rollout_attempt_settlements",
                "TRUNCATE mod_deploy.rollout_attempt_settlements",
            ):
                with (
                    engine.begin() as conn,
                    pytest.raises(DBAPIError, match="append-only"),
                ):
                    conn.execute(text(statement))
            with engine.begin() as conn, pytest.raises(DBAPIError, match="check"):
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollout_attempt_settlements ("
                        "id, attempt_id, outcome) VALUES (:id, :attempt, 'pending')"
                    ),
                    {"id": uuid.uuid4(), "attempt": pending_attempt_id},
                )
        finally:
            engine.dispose()


# ── Constraints hold against raw SQL ────────────────────────────────────────


class TestTheConstraintsHoldWithoutTheService:
    @pytest.fixture
    def admin_url(self, migrated_scratch) -> str:
        return migrated_scratch[0]

    def test_a_duplicate_target_ref_is_refused(self, admin_url: str) -> None:
        engine = create_engine(admin_url)
        ref = f"tgt-{uuid.uuid4().hex[:10]}"
        try:
            with engine.begin() as conn:
                _insert_target(conn, ref=ref)
            with engine.begin() as conn, pytest.raises(DBAPIError):
                _insert_target(conn, ref=ref)
        finally:
            engine.dispose()

    @pytest.mark.parametrize(
        "assignment",
        (
            "last_execution_sequence = 1",
            "last_execution_sequence = 1, last_execution_attempt_no = 1",
            "last_execution_sequence = 0, last_execution_attempt_no = 1, "
            "last_execution_state_digest = 'sha256:00'",
        ),
    )
    def test_a_partial_or_non_positive_target_high_water_is_refused(
        self, admin_url: str, assignment: str
    ) -> None:
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                target_id = _insert_target(conn)
            with engine.begin() as conn, pytest.raises(DBAPIError):
                conn.execute(
                    text(
                        "UPDATE mod_deploy.deployment_targets SET "
                        f"{assignment} WHERE id = :id"
                    ),
                    {"id": target_id},
                )
        finally:
            engine.dispose()

    @pytest.mark.parametrize(
        ("sequence", "attempt_no", "state_digest"),
        (
            (1, None, None),
            (1, 1, None),
            (0, 1, "sha256:00"),
            (1, 0, "sha256:00"),
        ),
    )
    def test_a_partial_or_non_positive_receipt_coordinate_is_refused(
        self,
        admin_url: str,
        sequence: int | None,
        attempt_no: int | None,
        state_digest: str | None,
    ) -> None:
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn, pytest.raises(DBAPIError):
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.observation_receipts ("
                        " id, authenticated_target_ref, report_id, key_id,"
                        " first_received_at, original_verdict, execution_sequence,"
                        " attempt_no, observed_state_digest"
                        ") VALUES (:id, 'tgt-raw', :report, 'key-raw', now(),"
                        " 'accepted', :sequence, :attempt_no, :state_digest)"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "report": f"rep-{uuid.uuid4().hex[:8]}",
                        "sequence": sequence,
                        "attempt_no": attempt_no,
                        "state_digest": state_digest,
                    },
                )
        finally:
            engine.dispose()

    def test_rollout_execution_sequence_is_positive_and_unique_per_target(
        self, admin_url: str
    ) -> None:
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                target_id = _insert_target(conn)
                plan_id = _insert_plan(conn, target_id)
            with engine.begin() as conn, pytest.raises(DBAPIError):
                _insert_rollout(
                    conn,
                    target_id,
                    plan_id,
                    execution_sequence=0,
                )
            with engine.begin() as conn:
                _insert_rollout(
                    conn,
                    target_id,
                    plan_id,
                    execution_sequence=1,
                )
            with engine.begin() as conn, pytest.raises(DBAPIError):
                _insert_rollout(
                    conn,
                    target_id,
                    plan_id,
                    execution_sequence=1,
                )
        finally:
            engine.dispose()

    def test_rollout_issuance_is_immutable_but_lifecycle_may_advance(
        self, admin_url: str
    ) -> None:
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                target_id = _insert_target(conn)
                plan_id = _insert_plan(conn, target_id)
                rollout_id = _insert_rollout(
                    conn,
                    target_id,
                    plan_id,
                    execution_sequence=1,
                    authorization_envelope={"schema": "AuthorizationEnvelope.v2"},
                )
            with (
                engine.begin() as conn,
                pytest.raises(DBAPIError, match="immutable issuance evidence"),
            ):
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rollouts "
                        "SET authorization_envelope = '{}'::jsonb WHERE id = :id"
                    ),
                    {"id": rollout_id},
                )
            with (
                engine.begin() as conn,
                pytest.raises(DBAPIError, match="immutable issuance evidence"),
            ):
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rollouts "
                        "SET execution_sequence = 2 WHERE id = :id"
                    ),
                    {"id": rollout_id},
                )
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rollouts "
                        "SET status = 'dispatched' WHERE id = :id"
                    ),
                    {"id": rollout_id},
                )
                assert (
                    conn.execute(
                        text("SELECT status FROM mod_deploy.rollouts WHERE id = :id"),
                        {"id": rollout_id},
                    ).scalar_one()
                    == "dispatched"
                )
        finally:
            engine.dispose()

    def test_two_credentials_cannot_share_a_fingerprint(self, admin_url: str) -> None:
        """The fingerprint is over the DECODED key bytes precisely so two
        spellings of one key cannot enrol separately."""
        engine = create_engine(admin_url)
        fingerprint = f"sha256:{uuid.uuid4().hex}"
        try:
            with engine.begin() as conn:
                target_id = _insert_target(conn)
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.target_credentials ("
                        " id, target_id, key_id, public_key_b64,"
                        " public_key_fingerprint, status, enrollment_authority"
                        ") VALUES (:id, :tid, :kid, 'AAAA', :fp, 'pending',"
                        " 'policy')"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "tid": target_id,
                        "kid": f"k-{uuid.uuid4().hex[:8]}",
                        "fp": fingerprint,
                    },
                )
            with engine.begin() as conn, pytest.raises(DBAPIError):
                target_id = _insert_target(conn)
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.target_credentials ("
                        " id, target_id, key_id, public_key_b64,"
                        " public_key_fingerprint, status, enrollment_authority"
                        ") VALUES (:id, :tid, :kid, 'BBBB', :fp, 'pending',"
                        " 'policy')"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "tid": target_id,
                        "kid": f"k-{uuid.uuid4().hex[:8]}",
                        "fp": fingerprint,
                    },
                )
        finally:
            engine.dispose()

    def test_two_plans_cannot_share_a_digest(self, admin_url: str) -> None:
        """Two approvals could otherwise bind to one snapshot, which is exactly
        the ambiguity the digest exists to remove."""
        engine = create_engine(admin_url)
        digest = uuid.uuid4().hex
        try:
            for expectation in (None, DBAPIError):
                context = (
                    pytest.raises(expectation) if expectation else _NoExceptionContext()
                )
                with context, engine.begin() as conn:
                    target_id = _insert_target(conn)
                    conn.execute(
                        text(
                            "INSERT INTO mod_deploy.deployment_plans ("
                            " id, target_id, sequence, status, desired_revision,"
                            " plan_digest, requires_approval, record_version,"
                            " purpose, snapshot"
                            ") VALUES (:id, :tid, 1, 'proposed', 1, :digest,"
                            " true, 1, 'foundation_execution', "
                            '\'{"plan_purpose":"foundation_execution"}\'::jsonb)'
                        ),
                        {"id": uuid.uuid4(), "tid": target_id, "digest": digest},
                    )
        finally:
            engine.dispose()

    def test_a_receipt_key_is_scoped_to_the_proven_identity(
        self, admin_url: str
    ) -> None:
        """One target's `report_id` must never collide with another's."""
        engine = create_engine(admin_url)
        report_id = f"rep-{uuid.uuid4().hex[:8]}"
        try:
            with engine.begin() as conn:
                for ref in ("tgt-a", "tgt-b"):
                    conn.execute(
                        text(
                            "INSERT INTO mod_deploy.observation_receipts ("
                            " id, authenticated_target_ref, report_id, key_id,"
                            " first_received_at, original_verdict"
                            ") VALUES (:id, :ref, :rep, 'k1', now(), 'accepted')"
                        ),
                        {"id": uuid.uuid4(), "ref": ref, "rep": report_id},
                    )
            with engine.begin() as conn, pytest.raises(DBAPIError):
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.observation_receipts ("
                        " id, authenticated_target_ref, report_id, key_id,"
                        " first_received_at, original_verdict"
                        ") VALUES (:id, 'tgt-a', :rep, 'k1', now(), 'accepted')"
                    ),
                    {"id": uuid.uuid4(), "rep": report_id},
                )
        finally:
            engine.dispose()

    def test_a_non_positive_attempt_number_is_refused(self, admin_url: str) -> None:
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn, pytest.raises(DBAPIError):
                target_id = _insert_target(conn)
                plan_id, rollout_id = uuid.uuid4(), uuid.uuid4()
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.deployment_plans ("
                        " id, target_id, sequence, status, desired_revision,"
                        " plan_digest, requires_approval, record_version,"
                        " purpose, snapshot"
                        ") VALUES (:id, :tid, 1, 'approved', 1, :digest, false, 1, "
                        "'foundation_execution', "
                        '\'{"plan_purpose":"foundation_execution"}\'::jsonb)'
                    ),
                    {"id": plan_id, "tid": target_id, "digest": uuid.uuid4().hex},
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollouts ("
                        " id, rollout_ref, target_id, plan_id, status,"
                        " record_version"
                        ") VALUES (:id, :ref, :tid, :pid, 'requested', 1)"
                    ),
                    {
                        "id": rollout_id,
                        "ref": f"rol-{uuid.uuid4().hex[:8]}",
                        "tid": target_id,
                        "pid": plan_id,
                    },
                )
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rollout_attempts ("
                        " id, rollout_id, attempt_no, outcome"
                        ") VALUES (:id, :rid, 0, 'pending')"
                    ),
                    {"id": uuid.uuid4(), "rid": rollout_id},
                )
        finally:
            engine.dispose()


class _NoExceptionContext:
    """`pytest.raises`'s shape for the "must succeed" half of a paired test."""

    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc_info: object) -> bool:
        return False


def _insert_recovery_grant(  # type: ignore[no-untyped-def]
    conn, target_id: uuid.UUID, *, not_before: str, issued_at: str, expires_at: str
) -> uuid.UUID:
    grant_id = uuid.uuid4()
    conn.execute(
        text(
            "INSERT INTO mod_deploy.recovery_grants ("
            " id, grant_id, target_id, product_code, environment,"
            " recovery_execution_plan_digest, recovery_bundle_digest,"
            " incumbent_prestate_digest, grant_envelope,"
            " not_before, issued_at, expires_at, record_version"
            ") VALUES (:id, :grant_id, :target_id, 'dotmac_sub', 'production',"
            " 'sha256:aa', 'sha256:bb', 'sha256:cc', '{}'::jsonb,"
            " :not_before, :issued_at, :expires_at, 1)"
        ),
        {
            "id": grant_id,
            "grant_id": f"g-{grant_id.hex[:10]}",
            "target_id": target_id,
            "not_before": not_before,
            "issued_at": issued_at,
            "expires_at": expires_at,
        },
    )
    return grant_id


class TestTheRecoveryWindowCheckAgreesWithTheType:
    """Two statements of one rule, proved equivalent rather than assumed.

    `RecoveryGrantStatementV1.__post_init__` OWNS the window invariant. The
    `ck_recovery_grants_window` CHECK is a backstop for callers that never
    construct the type -- raw SQL, a repair script, a migration -- and is not a
    second decision, because it cannot reach a different verdict about the same
    predicate.

    It CAN drift, though, and that is the hazard worth a test: relax one half
    and the other refuses rows its partner accepts, surfacing as an opaque
    IntegrityError far from the cause. So the boundary is walked here, in the
    tier where the CHECK actually exists, and the day either half moves this
    fails.
    """

    #: `(not_before, issued_at, expires_at, the type accepts it)`. Each invalid
    #: case sits adjacent to a valid one, because a boundary test that only
    #: samples the middle of each range cannot see an off-by-one.
    WINDOWS = (
        ("2026-09-04T11:55Z", "2026-09-04T12:00Z", "2026-09-04T14:00Z", True),
        # not_before == issued_at is the closed lower bound, and valid.
        ("2026-09-04T12:00Z", "2026-09-04T12:00Z", "2026-09-04T14:00Z", True),
        # issued_at == expires_at is the open upper bound, and is not.
        ("2026-09-04T11:55Z", "2026-09-04T12:00Z", "2026-09-04T12:00Z", False),
        # not_before after issued_at.
        ("2026-09-04T12:01Z", "2026-09-04T12:00Z", "2026-09-04T14:00Z", False),
        # expires_at before not_before, which fails both halves at once.
        ("2026-09-04T12:00Z", "2026-09-04T12:00Z", "2026-09-04T11:00Z", False),
    )

    @pytest.fixture
    def admin_url(self, migrated_scratch) -> str:  # type: ignore[no-untyped-def]
        """Same shape as the sibling class's. `admin_url` is CLASS-scoped in
        this file rather than module-scoped, so a new class does not inherit
        it -- which is how these five arrived as setup ERRORS rather than
        assertion failures, and why the extent they were meant to check was
        never reached."""
        return migrated_scratch[0]

    @pytest.mark.parametrize(
        ("not_before", "issued_at", "expires_at", "accepted"), WINDOWS
    )
    def test_the_database_refuses_exactly_what_the_type_refuses(
        self,
        admin_url: str,
        not_before: str,
        issued_at: str,
        expires_at: str,
        accepted: bool,
    ) -> None:
        from datetime import datetime

        from dotmac_deployment_control.ports import DeploymentControlError
        from dotmac_deployment_control.recovery_grant import RecoveryGrantStatementV1

        def _instant(value: str) -> datetime:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))

        # What the TYPE says about this window.
        try:
            RecoveryGrantStatementV1(
                grant_id="g",
                product_code="dotmac_sub",
                target_id="t",
                target_ref="r",
                environment="production",
                recovery_execution_plan_digest="sha256:aa",
                recovery_bundle_digest="sha256:bb",
                incumbent_prestate_digest="sha256:cc",
                incumbent_prestate_discriminator=PRESTATE_DISCRIMINATOR,
                approval_policy_code="p",
                approval_policy_version=1,
                approval_decision_ref="d",
                approval_decision_status="granted",
                approved_at=_instant(not_before),
                not_before=_instant(not_before),
                issued_at=_instant(issued_at),
                expires_at=_instant(expires_at),
                control_version="0.0.0",
                key_id="k",
                algorithm="ed25519",
                public_key_fingerprint="fp",
            )
            type_accepts = True
        except DeploymentControlError:
            type_accepts = False

        assert type_accepts is accepted, (
            "the fixture's own expectation disagrees with the type, so this "
            "comparison would prove nothing"
        )

        # What the DATABASE says about the same window.
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                target_id = _insert_target(conn)
            if accepted:
                with engine.begin() as conn:
                    _insert_recovery_grant(
                        conn,
                        target_id,
                        not_before=not_before,
                        issued_at=issued_at,
                        expires_at=expires_at,
                    )
            else:
                with engine.begin() as conn, pytest.raises(DBAPIError):
                    _insert_recovery_grant(
                        conn,
                        target_id,
                        not_before=not_before,
                        issued_at=issued_at,
                        expires_at=expires_at,
                    )
        finally:
            engine.dispose()


# ── The approval-standing projection, on the dialect that will run it ───────


class TestTheApprovalStandingProjectionHoldsOnPostgres:
    """`list_targets` reads the current plan's approval standing as ONE
    correlated scalar subquery on the statement that lists targets.

    That statement is only ever exercised on SQLite by the unit suite, and a
    correlated subquery is precisely the construct where the two dialects can
    part company: SQLite is permissive about the types of the literals inside
    the `CASE` and about a `LIMIT` in a correlated scalar subquery, and
    PostgreSQL resolves parameter types for real. A projection that works in
    the fast lane and raises at the consumer's first fleet page is the class of
    defect this whole file exists for.

    Rows are inserted as raw SQL rather than through the service. What is under
    test is the READ; rows the writer produced would only prove the module
    agrees with itself, and the four approval shapes below include one
    (`unrecorded`) that the writer cannot easily be made to produce on demand.
    """

    #: The seed's own product code. `migrated_scratch` is MODULE-scoped, so this
    #: database is shared with every other test in the file and accumulates
    #: their targets. Filtering on a product nothing else uses makes the page
    #: under test exactly the four rows seeded below -- which is what lets the
    #: statement count be an equality instead of a bound.
    PRODUCT = "pg-standing-fixture"

    @staticmethod
    def _session(url: str) -> Session:
        return sessionmaker(bind=create_engine(url), future=True)()

    @classmethod
    def _criteria(cls) -> TargetFilter:
        return TargetFilter(product_code=cls.PRODUCT, page_size=200)

    @pytest.fixture(scope="class")
    def fleet(self, migrated_scratch) -> dict[str, uuid.UUID]:  # type: ignore[no-untyped-def]
        """One target per standing, seeded ONCE for the class.

        Class-scoped because `target_ref` is unique and the database outlives
        each test: seeding per test collided on the second one. The four refs
        are fixed rather than random so a failure names the state it is about.
        """
        admin_url, _, _ = migrated_scratch
        ids: dict[str, uuid.UUID] = {}
        engine = create_engine(admin_url)
        try:
            with engine.begin() as conn:
                ids["none"] = _insert_target(
                    conn, ref="pg-standing-none", product=self.PRODUCT
                )
                ids["unrecorded"] = _insert_target(
                    conn, ref="pg-standing-unrecorded", product=self.PRODUCT
                )
                _insert_plan(conn, ids["unrecorded"])
                ids["granted"] = _insert_target(
                    conn, ref="pg-standing-granted", product=self.PRODUCT
                )
                _insert_plan(conn, ids["granted"], decision_status="granted")
                ids["revoked"] = _insert_target(
                    conn, ref="pg-standing-revoked", product=self.PRODUCT
                )
                _insert_plan(
                    conn, ids["revoked"], decision_status="revoked", revoked=True
                )
        finally:
            engine.dispose()
        return ids

    def test_the_four_states_survive_the_real_dialect(  # type: ignore[no-untyped-def]
        self, migrated_scratch, fleet
    ) -> None:
        _, platform_api_url, _ = migrated_scratch

        session = self._session(platform_api_url)
        try:
            page = list_targets(session, self._criteria())
        finally:
            session.close()

        standing = {
            view.target_ref: view.current_plan_approval_status for view in page.targets
        }
        assert standing == {
            "pg-standing-none": "none",
            "pg-standing-unrecorded": "unrecorded",
            "pg-standing-granted": "granted",
            "pg-standing-revoked": "revoked",
        }, standing

    def test_the_page_reads_the_plans_table_once_on_postgres(  # type: ignore[no-untyped-def]
        self, migrated_scratch, fleet
    ) -> None:
        """The SHAPE, on the dialect that will serve it.

        The unit suite asserts this against SQLite. It is repeated here because
        a per-row lookup and a correlated subquery return identical values, and
        the thing that would make them differ — the planner, the parameter
        types, the dialect's handling of a correlated `LIMIT` — is exactly what
        is absent from the fast lane.
        """
        _, platform_api_url, _ = migrated_scratch

        session = self._session(platform_api_url)
        counted: list[str] = []

        def _record(_conn, _cursor, statement, *_rest):  # type: ignore[no-untyped-def]
            if "deployment_plans" in statement:
                counted.append(statement)

        bind = session.get_bind()
        event.listen(bind, "before_cursor_execute", _record)
        try:
            page = list_targets(session, self._criteria())
        finally:
            event.remove(bind, "before_cursor_execute", _record)
            session.close()

        assert len(page.targets) == 4
        assert len(counted) == 1, (
            f"listing the fleet read deployment_plans {len(counted)} times on "
            "PostgreSQL. Every value would still be correct; the standing is "
            "being looked up per row."
        )

    def test_the_single_read_agrees_with_the_page_on_postgres(  # type: ignore[no-untyped-def]
        self, migrated_scratch, fleet
    ) -> None:
        """`get_target` and `list_targets` are written from ONE expression.

        Two SQL renderings of one CASE could still be built differently by the
        dialect — one inside a `SELECT ... FROM targets WHERE id = ?`, the other
        inside a paged, ordered statement — so the agreement is checked where
        the rendering actually happens.
        """
        _, platform_api_url, _ = migrated_scratch

        session = self._session(platform_api_url)
        try:
            page = {
                view.target_ref: view.current_plan_approval_status
                for view in list_targets(session, self._criteria()).targets
            }
            for state, target_id in fleet.items():
                single = get_target(session, target_id)
                assert single is not None
                assert single.current_plan_approval_status == page[single.target_ref], (
                    f"the page and the single read disagree about {state} on "
                    "PostgreSQL"
                )
        finally:
            session.close()


# ── Dispatch-consumption transaction proof ─────────────────────────────────


def _dispatch_attempt_id(engine: Engine, rollout_ref: str):
    with Session(engine) as db:
        return db.execute(
            select(RolloutAttempt.id)
            .join(Rollout, RolloutAttempt.rollout_id == Rollout.id)
            .where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()


def _expected_dispatch_target(engine: Engine, rollout_ref: str):
    with Session(engine) as db:
        target = db.execute(
            select(DeploymentTarget)
            .join(Rollout, Rollout.target_id == DeploymentTarget.id)
            .where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()
        return control_service._ExpectedDispatchTarget(target.id, target.target_ref)


class _HostAdmissionClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


class _HostAdmissionVerifier:
    def verify_host_admission_presentation(self, **values: object) -> bool:
        return values["signature"] == "c2ln"


@pytest.fixture(scope="module", autouse=True)
def _installed_host_admission_security() -> Iterator[None]:
    admission_coordinator._reset_host_admission_security_for_tests()
    _reset_foundation_consumption_security_for_tests()
    install_host_admission_security(
        verifier=_HostAdmissionVerifier(), clock=_HostAdmissionClock()
    )
    install_foundation_consumption_security(
        authorization_verifier=VERIFIER,
        dispatch_verifier=DISPATCH_VERIFIER,
        clock=_HostAdmissionClock(),
    )
    yield
    admission_coordinator._reset_host_admission_security_for_tests()
    _reset_foundation_consumption_security_for_tests()


def _seed_host_admission_coordinate(
    engine: Engine, rollout_ref: str
) -> tuple[
    uuid.UUID,
    uuid.UUID,
    uuid.UUID,
    HostAdmissionPresentationV1,
    str,
    str,
    str,
    str,
]:
    suffix = uuid.uuid4().hex[:10]
    with Session(engine) as db:
        attempt = db.execute(
            select(RolloutAttempt)
            .join(Rollout, RolloutAttempt.rollout_id == Rollout.id)
            .where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()
        target_id = db.execute(
            select(Rollout.target_id).where(Rollout.id == attempt.rollout_id)
        ).scalar_one()
        dispatch = control_service._stored_dispatch_coordinate(db, attempt.id)
        assert dispatch is not None
        key_id = f"host-admission-{suffix}"
        credential_id = enrol_host_admission_credential(
            db,
            EnrolHostAdmissionCredentialCommand(
                command_id=f"enrol-host-admission-{suffix}",
                target_id=target_id,
                key_id=key_id,
                algorithm="ed25519",
                public_key_b64=observation_public_key_b64(key_id),
                enrollment_authority="platform-test",
            ),
        )
        activate_credential(
            db,
            CredentialTransitionCommand(
                command_id=f"activate-host-admission-{suffix}",
                credential_id=credential_id,
            ),
        )
        host_id = f"host-{suffix}"
        bind_target_host(
            db,
            BindTargetHostCommand(
                target_id=target_id,
                host_id=host_id,
                authority="platform-test",
            ),
        )
        candidate_subject = f"foundation-release-{suffix}"
        set_target_admission_policy(
            db,
            SetTargetAdmissionPolicyCommand(
                target_id=target_id,
                candidate_root_subject=candidate_subject,
                candidate_audience=_candidate_audience_for(db, target_id),
                installed_audience="foundation-installed",
                expected_foundation_package="dotmac-sub",
                authority="platform-test",
            ),
        )
        admission_now = datetime.now(UTC)
        candidate_root = enrol_root(
            db,
            custody_domain="candidate_release_signer",
            subject=candidate_subject,
            public_key_b64=observation_public_key_b64(candidate_subject),
            algorithm="ed25519",
            key_custody_pointer=(f"bao://secret/dotmac/test/{candidate_subject}"),
            enrolment_authority="platform-test",
            descriptor=AttestationRootDescriptorTerms(
                issuer="platform-test",
                attestation_key_id=f"candidate-key-{suffix}",
                evidence_purpose="dotmac.foundation.candidate-artifact.v2",
                not_after=admission_now + timedelta(days=1),
            ),
            enrolled_at=admission_now - timedelta(days=1),
        )
        host_root = enrol_root(
            db,
            custody_domain="host_attester",
            subject=host_id,
            public_key_b64=observation_public_key_b64(host_id),
            algorithm="ed25519",
            key_custody_pointer=f"bao://secret/dotmac/test/{host_id}",
            enrolment_authority="platform-test",
            descriptor=AttestationRootDescriptorTerms(
                issuer="platform-test",
                attestation_key_id=f"host-key-{suffix}",
                evidence_purpose="dotmac.foundation.installed-host.v2",
                not_after=admission_now + timedelta(days=1),
            ),
            enrolled_at=admission_now - timedelta(days=1),
        )
        presentation = HostAdmissionPresentationV1(
            statement=HostAdmissionPresentationStatementV1(
                presentation_id=f"presentation-{suffix}",
                key_id=key_id,
                dispatch_id=dispatch.dispatch_id,
                candidate_attestation_envelope_digest=(_CANDIDATE_ATTESTATION_DIGEST),
                installed_attestation_envelope_digest=(_INSTALLED_ATTESTATION_DIGEST),
                issued_at=admission_now,
                expires_at=admission_now + timedelta(minutes=5),
            ),
            signature="c2ln",
        )
        db.commit()
        return (
            attempt.id,
            target_id,
            credential_id,
            presentation,
            candidate_subject,
            candidate_root.public_key_fingerprint,
            host_id,
            host_root.public_key_fingerprint,
        )


def _mutate_host_admission_coordinate(
    db: Session,
    *,
    mutation: str,
    target_id: uuid.UUID,
    credential_id: uuid.UUID,
    candidate_subject: str,
    candidate_fingerprint: str,
    host_id: str,
    host_fingerprint: str,
    admission_instant: datetime,
) -> None:
    if mutation == "credential_revocation":
        revoke_credential(
            db,
            CredentialTransitionCommand(
                command_id=f"revoke-host-admission-{uuid.uuid4()}",
                credential_id=credential_id,
                reason="platform race proof",
            ),
        )
        return
    if mutation == "credential_retirement":
        retire_credential(
            db,
            CredentialTransitionCommand(
                command_id=f"retire-host-admission-{uuid.uuid4()}",
                credential_id=credential_id,
                reason="platform race proof",
            ),
        )
        return
    if mutation == "host_rotation":
        rotate_target_host(
            db,
            BindTargetHostCommand(
                target_id=target_id,
                host_id=f"successor-{uuid.uuid4().hex[:10]}",
                authority="platform-race-test",
            ),
        )
        return
    if mutation == "host_revocation":
        revoke_target_host(db, target_id=target_id, authority="platform-race-test")
        return
    if mutation == "policy_revision":
        revise_target_admission_policy(
            db,
            SetTargetAdmissionPolicyCommand(
                target_id=target_id,
                candidate_root_subject=candidate_subject,
                candidate_audience=_candidate_audience_for(db, target_id),
                installed_audience="foundation-installed",
                expected_foundation_package="dotmac-other",
                authority="platform-race-test",
            ),
        )
        return
    if mutation == "policy_revocation":
        revoke_target_admission_policy(
            db, target_id=target_id, authority="platform-race-test"
        )
        return
    if mutation == "candidate_root_revocation":
        revoke_root(
            db,
            fingerprint=candidate_fingerprint,
            revocation_authority="platform-race-test",
            revocation_reason="platform race proof",
        )
        return
    if mutation in {"candidate_root_rotation", "host_root_rotation"}:
        candidate = mutation == "candidate_root_rotation"
        subject = candidate_subject if candidate else host_id
        fingerprint = candidate_fingerprint if candidate else host_fingerprint
        purpose = (
            "dotmac.foundation.candidate-artifact.v2"
            if candidate
            else "dotmac.foundation.installed-host.v2"
        )
        custody_domain = "candidate_release_signer" if candidate else "host_attester"
        # Keep the successor already valid at the signed presentation instant
        # so this race exercises changed verification context, rather than the
        # separate not-before refusal.
        when = admission_instant - timedelta(microseconds=1)
        rotate_root(
            db,
            custody_domain=custody_domain,
            subject=subject,
            supersedes_fingerprint=fingerprint,
            public_key_b64=observation_public_key_b64(
                f"successor-{mutation}-{uuid.uuid4()}"
            ),
            algorithm="ed25519",
            key_custody_pointer=(f"bao://secret/dotmac/test/successor-{uuid.uuid4()}"),
            enrolment_authority="platform-race-test",
            descriptor=AttestationRootDescriptorTerms(
                issuer="platform-race-test",
                attestation_key_id=f"successor-{uuid.uuid4()}",
                evidence_purpose=purpose,
                not_after=when + timedelta(days=1),
            ),
            enrolled_at=when,
        )
        return
    if mutation == "host_root_revocation":
        revoke_root(
            db,
            fingerprint=host_fingerprint,
            revocation_authority="platform-race-test",
            revocation_reason="platform race proof",
        )
        return
    raise AssertionError(f"unknown mutation {mutation!r}")


def _candidate_audience_for(db: Session, target_id: uuid.UUID) -> str:
    """Slice B: a production-class target must carry the production audience."""
    target = db.get(DeploymentTarget, target_id)
    assert target is not None
    return (
        PRODUCTION_CANDIDATE_AUDIENCE
        if is_production_class(
            environment=target.environment, bao_environment=target.bao_environment
        )
        else "foundation-candidate"
    )


def _foundation_execution_for_context(
    db: Session, context: admission_coordinator.HostAdmissionVerificationContextV1
) -> FoundationDispatchConsumptionV1:
    attempt = db.get(RolloutAttempt, context.attempt_id)
    assert attempt is not None and attempt.dispatch_envelope is not None
    rollout = db.get(Rollout, attempt.rollout_id)
    assert rollout is not None and rollout.authorization_envelope is not None
    authorization = AuthorizationEnvelopeV2.parse(rollout.authorization_envelope)
    dispatch = DispatchEnvelopeV1.parse(attempt.dispatch_envelope)
    receipt = _receipt_from_pair(authorization, dispatch)
    # a19: the resolver serves Control's execution facts, derived from the same
    # stored pair; they must equal what the finalizer is given below.
    assert context.execution_facts == FoundationExecutionContextV1(
        product_code=receipt.product_code,
        environment=receipt.environment,
        target_id=receipt.target_id,
        target_ref=receipt.target_ref,
        operation=receipt.operation,
        release_ref=receipt.release_ref,
        rollout_ref=receipt.rollout_ref,
        plan_id=receipt.plan_id,
        approval_decision_ref=receipt.approval_decision_ref,
        control_plan_digest=receipt.control_plan_digest,
        execution_sequence=receipt.execution_sequence,
        attempt_no=receipt.attempt_no,
    )
    return FoundationDispatchConsumptionV1(
        authorization_material_json=authorization.canonical_bytes,
        dispatch_material_json=dispatch.canonical_bytes,
        expected_context=FoundationExecutionContextV1(
            product_code=receipt.product_code,
            environment=receipt.environment,
            target_id=receipt.target_id,
            target_ref=receipt.target_ref,
            operation=receipt.operation,
            release_ref=receipt.release_ref,
            rollout_ref=receipt.rollout_ref,
            plan_id=receipt.plan_id,
            approval_decision_ref=receipt.approval_decision_ref,
            control_plan_digest=receipt.control_plan_digest,
            execution_sequence=receipt.execution_sequence,
            attempt_no=receipt.attempt_no,
        ),
        expected_execution_plan_digest=receipt.execution_plan_digest,
        control_consumption_ref=f"control-dispatch:{receipt.dispatch_id}",
    )


def _matching_foreign_evidence(
    context,
) -> HostAdmissionForeignVerificationEvidenceV1:
    """Build evidence that matches exactly what `context` itself resolved --
    the equivalent of Foundation genuinely verifying the same coordinate
    Control did."""
    return HostAdmissionForeignVerificationEvidenceV1(
        candidate_attestation_envelope_digest=(
            context.presentation.statement.candidate_attestation_envelope_digest
        ),
        installed_attestation_envelope_digest=(
            context.presentation.statement.installed_attestation_envelope_digest
        ),
        verification_context_digest=context.context_digest,
        verified_host_identity=context.host_id,
        verified_observation_id=context.dispatch_id,
        verified_package=context.expected_foundation_package,
        verified_candidate_audience=context.candidate_audience,
        verified_installed_audience=context.installed_audience,
        verified_candidate_root=admission_coordinator.HostAdmissionForeignRootV1(
            public_key_fingerprint=context.candidate_root.public_key_fingerprint,
            root_version=context.candidate_root.root_version,
            key_id=context.candidate_root.key_id,
            algorithm=context.candidate_root.algorithm,
            purpose=context.candidate_root.purpose,
            custody_domain=context.candidate_root.custody_domain,
            issuer=context.candidate_root.issuer,
        ),
        verified_installed_root=admission_coordinator.HostAdmissionForeignRootV1(
            public_key_fingerprint=context.installed_root.public_key_fingerprint,
            root_version=context.installed_root.root_version,
            key_id=context.installed_root.key_id,
            algorithm=context.installed_root.algorithm,
            purpose=context.installed_root.purpose,
            custody_domain=context.installed_root.custody_domain,
            issuer=context.installed_root.issuer,
        ),
    )


_HOST_ADMISSION_MUTATIONS = (
    (
        "credential_revocation",
        "deployment_targets",
        HostAdmissionRefusalCode.PREPARED_STATE_CHANGED,
        None,
    ),
    (
        "credential_retirement",
        "deployment_targets",
        HostAdmissionRefusalCode.PREPARED_STATE_CHANGED,
        None,
    ),
    (
        "host_rotation",
        "deployment_targets",
        HostAdmissionRefusalCode.PREPARED_STATE_CHANGED,
        None,
    ),
    (
        "host_revocation",
        "deployment_targets",
        HostAdmissionStateRefusalCode.HOST_ABSENT,
        None,
    ),
    (
        "policy_revision",
        "deployment_targets",
        HostAdmissionRefusalCode.PREPARED_STATE_CHANGED,
        None,
    ),
    (
        "policy_revocation",
        "deployment_targets",
        HostAdmissionStateRefusalCode.POLICY_ABSENT,
        None,
    ),
    (
        "candidate_root_revocation",
        "attestation_subject_locks",
        HostAdmissionRefusalCode.ROOT_REFUSED,
        None,
    ),
    (
        "candidate_root_rotation",
        "attestation_subject_locks",
        HostAdmissionRefusalCode.PREPARED_STATE_CHANGED,
        None,
    ),
    (
        "host_root_revocation",
        "attestation_subject_locks",
        HostAdmissionRefusalCode.ROOT_REFUSED,
        None,
    ),
    (
        "host_root_rotation",
        "attestation_subject_locks",
        HostAdmissionRefusalCode.PREPARED_STATE_CHANGED,
        None,
    ),
)


@pytest.mark.parametrize(
    ("mutation", "lock_table", "expected_refusal", "_verification_change"),
    _HOST_ADMISSION_MUTATIONS,
)
def test_committed_coordinate_mutation_wins_before_host_admission(
    observation_race: tuple[Engine, str, str, str],
    mutation: str,
    lock_table: str,
    expected_refusal: object,
    _verification_change: str | None,
) -> None:
    """A committed identity/trust mutation refuses and writes no marker."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    (
        attempt_id,
        target_id,
        credential_id,
        presentation,
        candidate_subject,
        candidate_fingerprint,
        host_id,
        host_fingerprint,
    ) = _seed_host_admission_coordinate(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    lock_subject = (
        candidate_subject
        if mutation.startswith("candidate_root_")
        else host_id
        if mutation.startswith("host_root_")
        else None
    )
    # `resolve_host_admission_context` takes no lock and cannot be blocked by
    # a held row lock at all -- it is resolved ONCE, sequentially, before
    # either thread starts. The real lock-contention race happens entirely
    # around `admit_and_consume_host_admission`, which is where every row
    # lock now lives.
    with sessions() as resolver_session:
        context = resolve_host_admission_context(
            resolver_session, attempt_id=attempt_id, presentation=presentation
        )
        execution = _foundation_execution_for_context(resolver_session, context)
        resolver_session.commit()
    foreign_evidence = _matching_foreign_evidence(context)
    gate = _HoldOneNamedRowLock(lock_table, subject=lock_subject)
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, object] = {}
    errors: list[BaseException] = []

    def mutate_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["mutation"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                _mutate_host_admission_coordinate(
                    db,
                    mutation=mutation,
                    target_id=target_id,
                    credential_id=credential_id,
                    candidate_subject=candidate_subject,
                    candidate_fingerprint=candidate_fingerprint,
                    host_id=host_id,
                    host_fingerprint=host_fingerprint,
                    admission_instant=presentation.statement.issued_at,
                )
                db.commit()
                outcomes["mutation"] = "committed"
        except BaseException as exc:
            errors.append(exc)

    def admit_second() -> None:
        try:
            with sessions() as db:
                backend_pids["admission"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                try:
                    admit_and_consume_host_admission(
                        db,
                        context=context,
                        foreign_evidence=foreign_evidence,
                        execution=execution,
                    )
                    db.commit()
                    outcomes["admission"] = "consumed"
                except (
                    HostAdmissionRefusedError,
                    HostAdmissionStateRefusedError,
                ) as exc:
                    db.rollback()
                    outcomes["admission"] = exc.code
        except BaseException as exc:
            errors.append(exc)

    mutator = threading.Thread(target=mutate_first)
    admission = threading.Thread(target=admit_second)
    try:
        mutator.start()
        assert gate.acquired.wait(timeout=20), "mutation did not acquire its lock"
        admission.start()
        deadline = time.monotonic() + 10
        while "admission" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "admission" in backend_pids, "admission did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["admission"])
        gate.release.set()
        for worker in (mutator, admission):
            worker.join(timeout=30)
            assert not worker.is_alive(), "host-admission mutation race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], errors
    assert outcomes == {
        "mutation": "committed",
        "admission": expected_refusal,
    }
    with sessions() as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == control_service._SCOPE_CONSUME_DISPATCH_CHALLENGE,
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
    assert marker_count == 0


@pytest.mark.parametrize(
    ("mutation", "lock_table", "_expected_refusal", "_verification_change"),
    _HOST_ADMISSION_MUTATIONS,
)
def test_committed_host_admission_wins_before_coordinate_mutation(
    observation_race: tuple[Engine, str, str, str],
    mutation: str,
    lock_table: str,
    _expected_refusal: object,
    _verification_change: str | None,
) -> None:
    """Admission commits once; a later mutation cannot reclaim its marker."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    (
        attempt_id,
        target_id,
        credential_id,
        presentation,
        candidate_subject,
        candidate_fingerprint,
        host_id,
        host_fingerprint,
    ) = _seed_host_admission_coordinate(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    lock_subject = (
        candidate_subject
        if mutation.startswith("candidate_root_")
        else host_id
        if mutation.startswith("host_root_")
        else None
    )
    gate = _HoldOneNamedRowLock(lock_table, subject=lock_subject)
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def admit_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["admission"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                context = resolve_host_admission_context(
                    db, attempt_id=attempt_id, presentation=presentation
                )
                execution = _foundation_execution_for_context(db, context)
                db.commit()
                admit_and_consume_host_admission(
                    db,
                    context=context,
                    foreign_evidence=_matching_foreign_evidence(context),
                    execution=execution,
                )
                db.commit()
                outcomes["admission"] = "consumed"
        except BaseException as exc:
            errors.append(exc)

    def mutate_second() -> None:
        try:
            with sessions() as db:
                backend_pids["mutation"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                _mutate_host_admission_coordinate(
                    db,
                    mutation=mutation,
                    target_id=target_id,
                    credential_id=credential_id,
                    candidate_subject=candidate_subject,
                    candidate_fingerprint=candidate_fingerprint,
                    host_id=host_id,
                    host_fingerprint=host_fingerprint,
                    admission_instant=presentation.statement.issued_at,
                )
                db.commit()
                outcomes["mutation"] = "committed"
        except BaseException as exc:
            errors.append(exc)

    admission = threading.Thread(target=admit_first)
    mutator = threading.Thread(target=mutate_second)
    try:
        admission.start()
        assert gate.acquired.wait(timeout=20), "admission did not acquire its lock"
        mutator.start()
        deadline = time.monotonic() + 10
        while "mutation" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "mutation" in backend_pids, "mutation did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["mutation"])
        gate.release.set()
        for worker in (admission, mutator):
            worker.join(timeout=30)
            assert not worker.is_alive(), "host-admission mutation race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], errors
    assert outcomes == {"admission": "consumed", "mutation": "committed"}
    with sessions() as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == control_service._SCOPE_CONSUME_DISPATCH_CHALLENGE,
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
    assert marker_count == 1


def _resolve_and_admit_host_admission(
    db: Session,
    *,
    attempt_id: uuid.UUID,
    presentation: HostAdmissionPresentationV1,
) -> None:
    context = resolve_host_admission_context(
        db, attempt_id=attempt_id, presentation=presentation
    )
    execution = _foundation_execution_for_context(db, context)
    db.commit()
    admit_and_consume_host_admission(
        db,
        context=context,
        foreign_evidence=_matching_foreign_evidence(context),
        execution=execution,
    )


def test_concurrent_host_admission_replay_commits_exactly_one_marker(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """The authenticated coordinator preserves Control's one-shot arbiter."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    (
        attempt_id,
        *_rest,
        presentation,
        _candidate_subject,
        _candidate_fp,
        _host,
        _host_fp,
    ) = _seed_host_admission_coordinate(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    # Resolve once before either worker starts.  The race this test claims to
    # prove is at Control's final, locked admission/consumption boundary; doing
    # the unlocked resolver inside each worker leaves room for one worker to
    # finish before the other ever reaches the target lock, which is not a
    # concurrency proof at all.
    with sessions() as resolver:
        context = resolve_host_admission_context(
            resolver, attempt_id=attempt_id, presentation=presentation
        )
        execution = _foundation_execution_for_context(resolver, context)
        resolver.commit()
    foreign_evidence = _matching_foreign_evidence(context)
    gate = _HoldOneNamedRowLock("deployment_targets")
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: list[str] = []
    errors: list[BaseException] = []

    def admit(holder: bool) -> None:
        try:
            with sessions() as db:
                if holder:
                    gate.holder_thread_id = threading.get_ident()
                backend_pids["first" if holder else "second"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                try:
                    admit_and_consume_host_admission(
                        db,
                        context=context,
                        foreign_evidence=foreign_evidence,
                        execution=execution,
                    )
                    db.commit()
                    outcomes.append("consumed")
                except control_service._DispatchConsumptionRefusedError as exc:
                    db.rollback()
                    outcomes.append(exc.code.value)
        except BaseException as exc:
            errors.append(exc)

    first = threading.Thread(target=admit, args=(True,))
    second = threading.Thread(target=admit, args=(False,))
    try:
        first.start()
        assert gate.acquired.wait(timeout=20), "first admission did not lock target"
        second.start()
        deadline = time.monotonic() + 10
        while "second" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "second" in backend_pids, "second admission did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["second"])
        gate.release.set()
        for worker in (first, second):
            worker.join(timeout=30)
            assert not worker.is_alive(), "concurrent host admission deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], errors
    assert sorted(outcomes) == [
        "consumed",
        control_service._DispatchConsumptionRefusalCode.ALREADY_CONSUMED.value,
    ]
    with sessions() as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == control_service._SCOPE_CONSUME_DISPATCH_CHALLENGE,
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
    assert marker_count == 1


def test_rolled_back_host_admission_leaves_the_dispatch_reusable(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A staged marker shares the caller's transaction and vanishes with it."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    (
        attempt_id,
        *_rest,
        presentation,
        _candidate_subject,
        _candidate_fp,
        _host,
        _host_fp,
    ) = _seed_host_admission_coordinate(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as abandoned:
        _resolve_and_admit_host_admission(
            abandoned, attempt_id=attempt_id, presentation=presentation
        )
        abandoned.rollback()
    with sessions() as retry:
        _resolve_and_admit_host_admission(
            retry, attempt_id=attempt_id, presentation=presentation
        )
        retry.commit()
    with sessions() as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == control_service._SCOPE_CONSUME_DISPATCH_CHALLENGE,
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
    assert marker_count == 1


def test_dispatch_consumption_rollback_and_commit_interruption(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """PostgreSQL sessions prove rollback retry and commit-then-interruption."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as first:
        _stage_dispatch_consumption(
            first, attempt_id=attempt_id, expected_target=expected_target
        )
        first.rollback()
    with sessions() as winner:
        _stage_dispatch_consumption(
            winner, attempt_id=attempt_id, expected_target=expected_target
        )
        winner.commit()
    with sessions() as interrupted_retry:
        with pytest.raises(control_service._DispatchConsumptionRefusedError) as caught:
            _stage_dispatch_consumption(
                interrupted_retry,
                attempt_id=attempt_id,
                expected_target=expected_target,
            )
        assert (
            caught.value.code
            is control_service._DispatchConsumptionRefusalCode.ALREADY_CONSUMED
        )


def test_consumption_refuses_a_settlement_after_its_session_cached_no_relation(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """Admission reads the database, not an old ``attempt.settlement`` cache."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as stale:
        cached = stale.get(RolloutAttempt, attempt_id)
        assert cached is not None
        assert cached.settlement is None
        rollout_id = cached.rollout_id
        with sessions() as settler:
            settle_attempt(
                settler,
                SettleAttemptCommand(
                    command_id=f"stale-cache-{uuid.uuid4()}",
                    rollout_id=rollout_id,
                    attempt_no=cached.attempt_no,
                    outcome=AttemptOutcome.CANCELLED.value,
                ),
            )
            settler.commit()
        with pytest.raises(control_service._DispatchConsumptionRefusedError) as caught:
            _stage_dispatch_consumption(
                stale, attempt_id=attempt_id, expected_target=expected_target
            )
        assert (
            caught.value.code
            is control_service._DispatchConsumptionRefusalCode.ATTEMPT_NOT_PENDING
        )
        stale.rollback()
    with Session(engine) as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == control_service._SCOPE_CONSUME_DISPATCH_CHALLENGE,
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
    assert marker_count == 0


def test_rollout_view_refreshes_cached_decision_and_attempt_projection(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A view never combines stale rollout status with fresh child evidence."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as stale:
        rollout = stale.execute(
            select(Rollout).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()
        assert rollout.status == "dispatched"
        with sessions() as settler:
            settle_attempt(
                settler,
                SettleAttemptCommand(
                    command_id=f"stale-view-{uuid.uuid4()}",
                    rollout_id=rollout.id,
                    attempt_no=1,
                    outcome=AttemptOutcome.SUCCEEDED.value,
                ),
            )
            settler.commit()
        view = get_rollout(stale, rollout.id)
        assert view is not None
        assert view.status == "succeeded"
        assert view.attempts[0].outcome == AttemptOutcome.SUCCEEDED.value


def test_settlement_unique_conflict_blocks_then_preserves_the_outer_transaction(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """The database race arbiter is real; savepoint recovery stays usable.

    This proves PostgreSQL's unique conflict and the transaction shape used by
    the service. The service-level translation is unreachable under the rollout
    serialization lock: its losing caller observes the committed settlement at
    the fresh precheck and raises `TransitionRefusedError` before INSERT.
    """
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    first = sessions()
    second = sessions()
    ready = threading.Event()
    release = threading.Event()
    errors: list[BaseException] = []
    outer_usable: list[bool] = []
    backend_pids: dict[str, int] = {}

    try:
        first.add(
            RolloutAttemptSettlement(
                id=uuid.uuid4(),
                attempt_id=attempt_id,
                outcome=AttemptOutcome.CANCELLED.value,
            )
        )
        first.flush()

        def lose_unique_race() -> None:
            try:
                backend_pids["loser"] = int(
                    second.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                ready.set()
                with pytest.raises(IntegrityError):
                    with second.begin_nested():
                        second.add(
                            RolloutAttemptSettlement(
                                id=uuid.uuid4(),
                                attempt_id=attempt_id,
                                outcome=AttemptOutcome.FAILED.value,
                            )
                        )
                        second.flush()
                outer_usable.append(
                    second.execute(
                        select(RolloutAttempt.id).where(RolloutAttempt.id == attempt_id)
                    ).scalar_one()
                    == attempt_id
                )
                second.commit()
            except BaseException as exc:
                errors.append(exc)
            finally:
                release.set()

        loser = threading.Thread(target=lose_unique_race)
        loser.start()
        assert ready.wait(timeout=20), "unique-conflict worker did not start"
        _wait_until_postgres_reports_lock(engine, backend_pids["loser"])
        first.commit()
        assert release.wait(timeout=30), "unique-conflict worker did not finish"
        loser.join(timeout=30)
        assert not loser.is_alive(), "unique-conflict worker deadlocked"
    finally:
        first.close()
        second.close()
    assert errors == [], errors
    assert outer_usable == [True]
    with Session(engine) as evidence:
        assert (
            evidence.execute(
                select(func.count())
                .select_from(RolloutAttemptSettlement)
                .where(RolloutAttemptSettlement.attempt_id == attempt_id)
            ).scalar_one()
            == 1
        )


def test_dispatch_consumption_race_serializes_on_the_target_lock(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """Independent PostgreSQL sessions race; exactly one marker may commit."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    gate = _HoldOneTargetLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    outcomes: list[str] = []
    backend_pids: dict[str, int] = {}
    errors: list[BaseException] = []

    def consume(holder: bool) -> None:
        try:
            with sessions() as db:
                if holder:
                    gate.holder_thread_id = threading.get_ident()
                try:
                    backend_pids["first" if holder else "second"] = int(
                        db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                    )
                    _stage_dispatch_consumption(
                        db, attempt_id=attempt_id, expected_target=expected_target
                    )
                    db.commit()
                    outcomes.append("consumed")
                except control_service._DispatchConsumptionRefusedError as exc:
                    db.rollback()
                    outcomes.append(exc.code.value)
        except BaseException as exc:
            errors.append(exc)

    first = threading.Thread(target=consume, args=(True,))
    second = threading.Thread(target=consume, args=(False,))
    try:
        first.start()
        assert gate.acquired.wait(timeout=20), "first consumer did not lock target"
        second.start()
        deadline = time.monotonic() + 10
        while "second" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "second" in backend_pids, "second consumer did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["second"])
        gate.release.set()
        for worker in (first, second):
            worker.join(timeout=30)
            assert not worker.is_alive(), "consumption race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)
    assert errors == [], f"consumer thread failed: {errors!r}"
    assert sorted(outcomes) == [
        "consumed",
        control_service._DispatchConsumptionRefusalCode.ALREADY_CONSUMED.value,
    ]


def test_committed_revocation_refuses_a_dispatched_attempt(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """The revocation side of the serialized cut-off is DB-backed too."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as revoker:
        plan_id = revoker.execute(
            select(Rollout.plan_id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()
        revoke_plan_approval(
            revoker,
            RevokePlanApprovalCommand(
                command_id=f"consume-revoke-{uuid.uuid4()}",
                plan_id=plan_id,
                revocation_ref=f"withdraw-{uuid.uuid4()}",
            ),
        )
        revoker.commit()
    with sessions() as consumer:
        with pytest.raises(control_service._DispatchConsumptionRefusedError) as caught:
            _stage_dispatch_consumption(
                consumer, attempt_id=attempt_id, expected_target=expected_target
            )
        assert (
            caught.value.code
            is control_service._DispatchConsumptionRefusalCode.APPROVAL_NOT_STANDING
        )


def test_revocation_wins_the_lock_race_and_consumption_writes_no_marker(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A revocation holding the target lock withdraws launch authority first."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as lookup:
        plan_id = lookup.execute(
            select(Rollout.plan_id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()

    gate = _HoldOneTargetLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def revoke_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["revoker"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                revoke_plan_approval(
                    db,
                    RevokePlanApprovalCommand(
                        command_id=f"consume-race-revoke-{uuid.uuid4()}",
                        plan_id=plan_id,
                        revocation_ref=f"withdraw-{uuid.uuid4()}",
                    ),
                )
                db.commit()
                outcomes["revoker"] = "revoked"
        except BaseException as exc:
            errors.append(exc)

    def consume_second() -> None:
        try:
            with sessions() as db:
                try:
                    backend_pids["consumer"] = int(
                        db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                    )
                    _stage_dispatch_consumption(
                        db,
                        attempt_id=attempt_id,
                        expected_target=expected_target,
                    )
                    db.commit()
                    outcomes["consumer"] = "consumed"
                except control_service._DispatchConsumptionRefusedError as exc:
                    db.rollback()
                    outcomes["consumer"] = exc.code.value
        except BaseException as exc:
            errors.append(exc)

    revoker = threading.Thread(target=revoke_first)
    consumer = threading.Thread(target=consume_second)
    try:
        revoker.start()
        assert gate.acquired.wait(timeout=20), "revoker did not lock the target"
        consumer.start()
        deadline = time.monotonic() + 10
        while "consumer" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "consumer" in backend_pids, "consumer did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["consumer"])
        gate.release.set()
        for worker in (revoker, consumer):
            worker.join(timeout=30)
            assert not worker.is_alive(), "revocation-first race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"revocation-first thread failed: {errors!r}"
    assert outcomes == {
        "revoker": "revoked",
        "consumer": (
            control_service._DispatchConsumptionRefusalCode.APPROVAL_NOT_STANDING.value
        ),
    }
    with sessions() as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == "deployment.consume_dispatch_challenge.v1",
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
    assert marker_count == 0


def test_consumption_wins_the_lock_race_and_later_revocation_cannot_reclaim_it(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A committed marker survives a revocation that was blocked behind it."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as lookup:
        plan_id = lookup.execute(
            select(Rollout.plan_id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()

    gate = _HoldOneTargetLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def consume_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["consumer"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                _stage_dispatch_consumption(
                    db,
                    attempt_id=attempt_id,
                    expected_target=expected_target,
                )
                db.commit()
                outcomes["consumer"] = "consumed"
        except BaseException as exc:
            errors.append(exc)

    def revoke_second() -> None:
        try:
            with sessions() as db:
                backend_pids["revoker"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                revoke_plan_approval(
                    db,
                    RevokePlanApprovalCommand(
                        command_id=f"consume-race-revoke-{uuid.uuid4()}",
                        plan_id=plan_id,
                        revocation_ref=f"withdraw-{uuid.uuid4()}",
                    ),
                )
                db.commit()
                outcomes["revoker"] = "revoked"
        except BaseException as exc:
            errors.append(exc)

    consumer = threading.Thread(target=consume_first)
    revoker = threading.Thread(target=revoke_second)
    try:
        consumer.start()
        assert gate.acquired.wait(timeout=20), "consumer did not lock the target"
        revoker.start()
        deadline = time.monotonic() + 10
        while "revoker" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "revoker" in backend_pids, "revoker did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["revoker"])
        gate.release.set()
        for worker in (consumer, revoker):
            worker.join(timeout=30)
            assert not worker.is_alive(), "consumption-first race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"consumption-first thread failed: {errors!r}"
    assert outcomes == {"consumer": "consumed", "revoker": "revoked"}
    with sessions() as evidence:
        marker = evidence.execute(
            select(PlatformIdempotencyRecord).where(
                PlatformIdempotencyRecord.scope
                == "deployment.consume_dispatch_challenge.v1",
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
        assert marker.expires_at is None
        assert marker.result["attempt_id"] == str(attempt_id)
        with pytest.raises(control_service._DispatchConsumptionRefusedError) as caught:
            _stage_dispatch_consumption(
                evidence,
                attempt_id=attempt_id,
                expected_target=expected_target,
            )
        assert (
            caught.value.code
            is control_service._DispatchConsumptionRefusalCode.APPROVAL_NOT_STANDING
        )
        marker_after = evidence.execute(
            select(PlatformIdempotencyRecord).where(
                PlatformIdempotencyRecord.scope
                == "deployment.consume_dispatch_challenge.v1",
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
        assert marker_after.id == marker.id


# ── Cancel/settle join the dispatch-consumption lock order ──────────────────
#
# `settle_attempt` and `_rollout_transition` (`cancel_rollout`,
# `require_manual_repair`) used to read the rollout and its attempts
# UNLOCKED, and relied only on the incidental order of their eventual UPDATE
# statements to serialize against a concurrent `_stage_dispatch_consumption`.
# Both now take the mutable rollout `FOR UPDATE` lock. These four tests are the
# revocation races above, replayed for cancel and settle: the gate below fires
# on the ROLLOUT row, since service queries never explicitly `FOR UPDATE`
# immutable attempt evidence.


def test_cancel_wins_the_lock_race_and_consumption_refuses_rollout_not_open(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A cancel holding the rollout lock closes the rollout before consumption
    can read it; consumption never stages a marker."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as lookup:
        rollout_id = lookup.execute(
            select(Rollout.id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()

    gate = _HoldOneRolloutLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def cancel_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["canceller"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                cancel_rollout(
                    db,
                    RolloutTransitionCommand(
                        command_id=f"cancel-race-{uuid.uuid4()}",
                        rollout_id=rollout_id,
                        reason="withdrawn before dispatch resolves",
                    ),
                )
                db.commit()
                outcomes["canceller"] = "cancelled"
        except BaseException as exc:
            errors.append(exc)

    def consume_second() -> None:
        try:
            with sessions() as db:
                try:
                    backend_pids["consumer"] = int(
                        db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                    )
                    _stage_dispatch_consumption(
                        db,
                        attempt_id=attempt_id,
                        expected_target=expected_target,
                    )
                    db.commit()
                    outcomes["consumer"] = "consumed"
                except control_service._DispatchConsumptionRefusedError as exc:
                    db.rollback()
                    outcomes["consumer"] = exc.code.value
        except BaseException as exc:
            errors.append(exc)

    canceller = threading.Thread(target=cancel_first)
    consumer = threading.Thread(target=consume_second)
    try:
        canceller.start()
        assert gate.acquired.wait(timeout=20), "canceller did not lock the rollout"
        consumer.start()
        deadline = time.monotonic() + 10
        while "consumer" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "consumer" in backend_pids, "consumer did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["consumer"])
        gate.release.set()
        for worker in (canceller, consumer):
            worker.join(timeout=30)
            assert not worker.is_alive(), "cancel-first race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"cancel-first thread failed: {errors!r}"
    assert outcomes == {
        "canceller": "cancelled",
        "consumer": (
            control_service._DispatchConsumptionRefusalCode.ROLLOUT_NOT_OPEN.value
        ),
    }
    with sessions() as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == "deployment.consume_dispatch_challenge.v1",
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
        attempt = evidence.execute(
            select(RolloutAttempt).where(RolloutAttempt.id == attempt_id)
        ).scalar_one()
        # `.settlement` is a lazy relationship, unlike the plain columns
        # above -- it must be read while `evidence` is still open, or it
        # raises DetachedInstanceError instead of proving anything.
        assert attempt.settlement is not None
        assert attempt.settlement.outcome == AttemptOutcome.CANCELLED.value
    assert marker_count == 0


def test_consumption_wins_the_lock_race_and_cancel_still_records_its_own_outcome(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A committed consumption is the permanent cut-off; a cancel that loses
    the lock race to it still applies, but reclaims nothing.

    This is the ONE outcome the review flagged as inferred rather than proven:
    the attempt ends CANCELLED even though its dispatch was, moments earlier,
    irrevocably authorized. The marker is the surviving proof of that
    authorization -- asserted unchanged below.
    """
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as lookup:
        rollout_id = lookup.execute(
            select(Rollout.id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()

    gate = _HoldOneRolloutLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def consume_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["consumer"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                _stage_dispatch_consumption(
                    db,
                    attempt_id=attempt_id,
                    expected_target=expected_target,
                )
                db.commit()
                outcomes["consumer"] = "consumed"
        except BaseException as exc:
            errors.append(exc)

    def cancel_second() -> None:
        try:
            with sessions() as db:
                backend_pids["canceller"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                cancel_rollout(
                    db,
                    RolloutTransitionCommand(
                        command_id=f"cancel-race-{uuid.uuid4()}",
                        rollout_id=rollout_id,
                        reason="operator gives up after dispatch",
                    ),
                )
                db.commit()
                outcomes["canceller"] = "cancelled"
        except BaseException as exc:
            errors.append(exc)

    consumer = threading.Thread(target=consume_first)
    canceller = threading.Thread(target=cancel_second)
    try:
        consumer.start()
        assert gate.acquired.wait(timeout=20), "consumer did not lock the rollout"
        canceller.start()
        deadline = time.monotonic() + 10
        while "canceller" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "canceller" in backend_pids, "canceller did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["canceller"])
        gate.release.set()
        for worker in (consumer, canceller):
            worker.join(timeout=30)
            assert not worker.is_alive(), "consumption-first cancel race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"consumption-first cancel thread failed: {errors!r}"
    assert outcomes == {"consumer": "consumed", "canceller": "cancelled"}
    with sessions() as evidence:
        marker = evidence.execute(
            select(PlatformIdempotencyRecord).where(
                PlatformIdempotencyRecord.scope
                == "deployment.consume_dispatch_challenge.v1",
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
        rollout = evidence.execute(
            select(Rollout).where(Rollout.id == rollout_id)
        ).scalar_one()
        attempt = evidence.execute(
            select(RolloutAttempt).where(RolloutAttempt.id == attempt_id)
        ).scalar_one()
        # `.settlement` is a lazy relationship and must be read before
        # `evidence` closes, unlike the plain columns asserted below.
        assert attempt.settlement is not None
        assert attempt.settlement.outcome == AttemptOutcome.CANCELLED.value
    # The marker is untouched -- consumption's authority cut-off is permanent.
    assert marker.expires_at is None
    assert marker.result["attempt_id"] == str(attempt_id)
    # The cancel still applies its own decision on top of it.
    assert rollout.status == "cancelled"


def test_settle_wins_the_lock_race_and_consumption_refuses_attempt_not_pending(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A settle holding the rollout lock resolves the attempt before
    consumption can read it as still PENDING.

    The settled outcome is FAILED, not SUCCEEDED/CANCELLED: those two also
    terminalize the ROLLOUT (`TERMINAL_ROLLOUT_STATUSES`), which would make
    consumption refuse on `ROLLOUT_NOT_OPEN` first and never exercise the
    attempt-level `ATTEMPT_NOT_PENDING` check this test is about.
    """
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as lookup:
        rollout_id = lookup.execute(
            select(Rollout.id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()

    gate = _HoldOneRolloutLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def settle_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["settler"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                settle_attempt(
                    db,
                    SettleAttemptCommand(
                        command_id=f"settle-race-{uuid.uuid4()}",
                        rollout_id=rollout_id,
                        attempt_no=1,
                        outcome=AttemptOutcome.FAILED.value,
                        error_code="transport_error",
                    ),
                )
                db.commit()
                outcomes["settler"] = "settled"
        except BaseException as exc:
            errors.append(exc)

    def consume_second() -> None:
        try:
            with sessions() as db:
                try:
                    backend_pids["consumer"] = int(
                        db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                    )
                    _stage_dispatch_consumption(
                        db,
                        attempt_id=attempt_id,
                        expected_target=expected_target,
                    )
                    db.commit()
                    outcomes["consumer"] = "consumed"
                except control_service._DispatchConsumptionRefusedError as exc:
                    db.rollback()
                    outcomes["consumer"] = exc.code.value
        except BaseException as exc:
            errors.append(exc)

    settler = threading.Thread(target=settle_first)
    consumer = threading.Thread(target=consume_second)
    try:
        settler.start()
        assert gate.acquired.wait(timeout=20), "settler did not lock the rollout"
        consumer.start()
        deadline = time.monotonic() + 10
        while "consumer" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "consumer" in backend_pids, "consumer did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["consumer"])
        gate.release.set()
        for worker in (settler, consumer):
            worker.join(timeout=30)
            assert not worker.is_alive(), "settle-first race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"settle-first thread failed: {errors!r}"
    assert outcomes == {
        "settler": "settled",
        "consumer": (
            control_service._DispatchConsumptionRefusalCode.ATTEMPT_NOT_PENDING.value
        ),
    }
    with sessions() as evidence:
        marker_count = evidence.execute(
            select(func.count())
            .select_from(PlatformIdempotencyRecord)
            .where(
                PlatformIdempotencyRecord.scope
                == "deployment.consume_dispatch_challenge.v1",
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
        attempt = evidence.execute(
            select(RolloutAttempt).where(RolloutAttempt.id == attempt_id)
        ).scalar_one()
        assert marker_count == 0
        # `.settlement` is a lazy relationship and must be read before
        # `evidence` closes.
        assert attempt.settlement is not None
        assert attempt.settlement.outcome == AttemptOutcome.FAILED.value


def test_two_settlements_serialize_on_rollout_and_loser_refuses_once(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """Two command ids cannot produce two terminal effects for one attempt."""
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as lookup:
        rollout_id = lookup.execute(
            select(Rollout.id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()
    gate = _HoldOneRolloutLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def settle(name: str, outcome: AttemptOutcome, *, hold: bool) -> None:
        try:
            with sessions() as db:
                if hold:
                    gate.holder_thread_id = threading.get_ident()
                backend_pids[name] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                try:
                    settle_attempt(
                        db,
                        SettleAttemptCommand(
                            command_id=f"two-settle-{name}-{uuid.uuid4()}",
                            rollout_id=rollout_id,
                            attempt_no=1,
                            outcome=outcome.value,
                        ),
                    )
                    db.commit()
                    outcomes[name] = "settled"
                except TransitionRefusedError as exc:
                    db.rollback()
                    assert "already settled" in str(exc)
                    outcomes[name] = "already_settled"
        except BaseException as exc:
            errors.append(exc)

    first = threading.Thread(
        target=settle, args=("first", AttemptOutcome.FAILED), kwargs={"hold": True}
    )
    second = threading.Thread(
        target=settle, args=("second", AttemptOutcome.TIMED_OUT), kwargs={"hold": False}
    )
    try:
        first.start()
        assert gate.acquired.wait(timeout=20), "first settler did not lock rollout"
        second.start()
        deadline = time.monotonic() + 10
        while "second" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "second" in backend_pids, "second settler did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["second"])
        gate.release.set()
        for worker in (first, second):
            worker.join(timeout=30)
            assert not worker.is_alive(), "two-settlement race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)
    assert errors == [], errors
    assert outcomes == {"first": "settled", "second": "already_settled"}
    with sessions() as evidence:
        assert (
            evidence.execute(
                select(func.count())
                .select_from(RolloutAttemptSettlement)
                .where(RolloutAttemptSettlement.attempt_id == attempt_id)
            ).scalar_one()
            == 1
        )


def test_consumption_wins_the_lock_race_and_settle_still_records_its_own_outcome(
    observation_race: tuple[Engine, str, str, str],
) -> None:
    """A committed consumption is the permanent cut-off; a settle that loses
    the lock race to it still records what the executor reported.

    Symmetric to the cancel case above: consumption never writes
    immutable attempt issuance, so a settle that resumes after it sees the attempt
    still PENDING and applies its own outcome without conflict -- the marker
    stays the sole evidence the dispatch was consumed.
    """
    engine, _target_ref, _key_id, rollout_ref = observation_race
    attempt_id = _dispatch_attempt_id(engine, rollout_ref)
    expected_target = _expected_dispatch_target(engine, rollout_ref)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with sessions() as lookup:
        rollout_id = lookup.execute(
            select(Rollout.id).where(Rollout.rollout_ref == rollout_ref)
        ).scalar_one()

    gate = _HoldOneRolloutLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []

    def consume_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["consumer"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                _stage_dispatch_consumption(
                    db,
                    attempt_id=attempt_id,
                    expected_target=expected_target,
                )
                db.commit()
                outcomes["consumer"] = "consumed"
        except BaseException as exc:
            errors.append(exc)

    def settle_second() -> None:
        try:
            with sessions() as db:
                backend_pids["settler"] = int(
                    db.execute(text("SELECT pg_backend_pid() ")).scalar_one()
                )
                settle_attempt(
                    db,
                    SettleAttemptCommand(
                        command_id=f"settle-race-{uuid.uuid4()}",
                        rollout_id=rollout_id,
                        attempt_no=1,
                        outcome=AttemptOutcome.SUCCEEDED.value,
                    ),
                )
                db.commit()
                outcomes["settler"] = "settled"
        except BaseException as exc:
            errors.append(exc)

    consumer = threading.Thread(target=consume_first)
    settler = threading.Thread(target=settle_second)
    try:
        consumer.start()
        assert gate.acquired.wait(timeout=20), "consumer did not lock the rollout"
        settler.start()
        deadline = time.monotonic() + 10
        while "settler" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "settler" in backend_pids, "settler did not open a backend"
        _wait_until_postgres_reports_lock(engine, backend_pids["settler"])
        gate.release.set()
        for worker in (consumer, settler):
            worker.join(timeout=30)
            assert not worker.is_alive(), "consumption-first settle race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"consumption-first settle thread failed: {errors!r}"
    assert outcomes == {"consumer": "consumed", "settler": "settled"}
    with sessions() as evidence:
        marker = evidence.execute(
            select(PlatformIdempotencyRecord).where(
                PlatformIdempotencyRecord.scope
                == "deployment.consume_dispatch_challenge.v1",
                PlatformIdempotencyRecord.key == str(attempt_id),
            )
        ).scalar_one()
        rollout = evidence.execute(
            select(Rollout).where(Rollout.id == rollout_id)
        ).scalar_one()
        attempt = evidence.execute(
            select(RolloutAttempt).where(RolloutAttempt.id == attempt_id)
        ).scalar_one()
        # `.settlement` is a lazy relationship and must be read before
        # `evidence` closes, unlike the plain columns asserted below.
        assert attempt.settlement is not None
        assert attempt.settlement.outcome == AttemptOutcome.SUCCEEDED.value
    assert marker.expires_at is None
    assert marker.result["attempt_id"] == str(attempt_id)
    assert rollout.status == "succeeded"


# ── cancel_plan joins request_rollout's target-then-plan lock order ─────────
#
# `cancel_plan` used to read its plan with the plain, unlocked `_load_plan`
# and only afterwards check status and query for an existing rollout. A
# concurrent `request_rollout` (which locks target-then-plan, same as
# `revoke_plan_approval`) could commit a rollout in the gap between cancel's
# check and its write, leaving a CANCELLED plan with a live rollout. Packet B
# / debt D18. Both proofs below reuse `_HoldOneTargetLock`: it fires on
# `deployment_targets ... FOR UPDATE`, the first lock BOTH `cancel_plan`
# (after this fix) and `request_rollout` take -- which is also the
# sensitivity proof. Against the OLD unlocked `_load_plan`, `cancel_plan`
# never issues that query, so the gate would never fire, `gate.acquired.wait`
# would time out, and the test would fail on that assertion rather than
# quietly passing by running the two calls sequentially.


@pytest.fixture
def approved_plan_awaiting_rollout(
    migrated_scratch: tuple[str, str, str],
    _module_audit_actions: None,
) -> Iterator[tuple[Engine, uuid.UUID]]:
    """An ACTIVE target with an APPROVED plan and no rollout yet -- the exact
    precondition `cancel_plan` and `request_rollout` both reach for."""
    admin_url, _, _ = migrated_scratch
    engine = create_engine(admin_url, future=True)
    suffix = uuid.uuid4().hex[:10]
    with Session(engine) as db:
        target = register_target(
            db,
            RegisterTargetCommand(
                command_id=f"cancel-race-seed-target-{suffix}",
                target_ref=f"cancel-race-target-{suffix}",
                subject_ref=f"cancel-race-subject-{suffix}",
                product_code="dotmac_sub",
                environment="production",
            ),
        )
        key_id = f"cancel-race-key-{suffix}"
        credential_id = enrol_credential(
            db,
            EnrolCredentialCommand(
                command_id=f"cancel-race-seed-key-{suffix}",
                target_id=target.id,
                key_id=key_id,
                algorithm="test-sha256",
                public_key_b64=observation_public_key_b64(key_id),
                enrollment_authority="platform_admin_policy",
            ),
        )
        activate_credential(
            db,
            CredentialTransitionCommand(
                command_id=f"cancel-race-activate-key-{suffix}",
                credential_id=credential_id,
            ),
        )
        set_desired_state(
            db,
            SetDesiredStateCommand(
                command_id=f"cancel-race-seed-desired-{suffix}",
                target_id=target.id,
                desired=DesiredDeployment(
                    release_ref="dotmac_sub@1", spec={"replicas": 2}, images=[]
                ),
            ),
        )
        plan = propose_plan(
            db,
            ProposePlanCommand(
                command_id=f"cancel-race-seed-plan-{suffix}",
                target_id=target.id,
                operation="deploy",
                descriptor_digest=_DESCRIPTOR,
                execution_plan_digest=_EXECUTION_PLAN,
                purpose="foundation_execution",
                requires_approval=True,
                approval_policy_code="deployment.production",
                approval_policy_version=1,
            ),
        )
        approve_plan(
            db,
            ApprovePlanCommand(
                command_id=f"cancel-race-approve-plan-{suffix}",
                plan_id=plan.id,
                evidence=ApprovalEvidence(
                    policy_code="deployment.production",
                    policy_version=1,
                    decision_ref=f"cancel-race-decision-{suffix}",
                    content_digest=plan.plan_digest or "",
                    decided_at=datetime.now(UTC),
                    operation="deploy",
                    execution_plan_digest=_EXECUTION_PLAN,
                    decision_status="granted",
                ),
            ),
        )
        db.commit()
        plan_id = plan.id
    try:
        yield engine, plan_id
    finally:
        engine.dispose()


def test_cancel_plan_locks_the_target_and_request_rollout_blocks_then_refuses(
    approved_plan_awaiting_rollout: tuple[Engine, uuid.UUID],
) -> None:
    """Cancel-first proof: `cancel_plan` holds the target lock; a concurrent
    `request_rollout` for the same plan must genuinely block on it, and once
    the cancel commits, `request_rollout` must refuse rather than succeed."""
    engine, plan_id = approved_plan_awaiting_rollout
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    gate = _HoldOneTargetLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, object] = {}
    errors: list[BaseException] = []

    def cancel_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["canceller"] = int(
                    db.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                cancel_plan(
                    db,
                    command_id=f"cancel-race-cancel-{uuid.uuid4()}",
                    plan_id=plan_id,
                    reason="withdrawn before rollout is requested",
                )
                db.commit()
                outcomes["canceller"] = "cancelled"
        except BaseException as exc:
            errors.append(exc)

    def request_rollout_second() -> None:
        try:
            with sessions() as db:
                backend_pids["requester"] = int(
                    db.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                try:
                    request_rollout(
                        db,
                        RequestRolloutCommand(
                            command_id=f"cancel-race-rollout-{uuid.uuid4()}",
                            rollout_ref=f"cancel-race-rollout-ref-{uuid.uuid4()}",
                            plan_id=plan_id,
                            authorization_expires_at=datetime(2099, 1, 1, tzinfo=UTC),
                        ),
                        signer=SIGNER,
                    )
                    db.commit()
                    outcomes["requester"] = "rolled_out"
                except ApprovalRefusedError as exc:
                    db.rollback()
                    outcomes["requester"] = ("refused", str(exc))
        except BaseException as exc:
            errors.append(exc)

    canceller = threading.Thread(target=cancel_first)
    requester = threading.Thread(target=request_rollout_second)
    try:
        canceller.start()
        assert gate.acquired.wait(timeout=20), (
            "canceller never took the target FOR UPDATE lock -- cancel_plan "
            "regressed to the unlocked _load_plan"
        )
        requester.start()
        deadline = time.monotonic() + 10
        while "requester" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "requester" in backend_pids, "requester did not open a backend"
        # THE PROOF: PostgreSQL itself reports the requester's backend as
        # blocked on a lock while the canceller's transaction is still open
        # -- not merely that the requester happened to run after the
        # canceller. Against the pre-fix unlocked `_load_plan` this call
        # would time out, since PostgreSQL would never report the requester
        # waiting, and the test would fail here.
        _wait_until_postgres_reports_lock(engine, backend_pids["requester"])
        gate.release.set()
        for worker in (canceller, requester):
            worker.join(timeout=30)
            assert not worker.is_alive(), "cancel-first rollout race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"cancel-first rollout race thread failed: {errors!r}"
    assert outcomes["canceller"] == "cancelled"
    assert isinstance(outcomes["requester"], tuple)
    assert outcomes["requester"][0] == "refused"
    assert "requires approval" in outcomes["requester"][1]
    with sessions() as evidence:
        plan = evidence.get(DeploymentPlan, plan_id)
        assert plan is not None
        assert plan.status == "cancelled"
        rollout_count = evidence.execute(
            select(func.count()).select_from(Rollout).where(Rollout.plan_id == plan_id)
        ).scalar_one()
        assert rollout_count == 0


def test_request_rollout_locks_the_target_and_cancel_plan_blocks_then_refuses(
    approved_plan_awaiting_rollout: tuple[Engine, uuid.UUID],
) -> None:
    """Rollout-first proof: `request_rollout` holds the target lock; a
    concurrent `cancel_plan` for the same plan must genuinely block on it,
    and once the rollout commits, `cancel_plan` must refuse with the
    existing "already has a rollout" `TransitionRefusedError` -- it must not
    commit a CANCELLED plan out from under a rollout requested moments
    earlier."""
    engine, plan_id = approved_plan_awaiting_rollout
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    rollout_ref = f"cancel-race-rollout-ref-{uuid.uuid4()}"

    gate = _HoldOneTargetLock()
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    backend_pids: dict[str, int] = {}
    outcomes: dict[str, object] = {}
    errors: list[BaseException] = []

    def request_rollout_first() -> None:
        try:
            with sessions() as db:
                gate.holder_thread_id = threading.get_ident()
                backend_pids["requester"] = int(
                    db.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                request_rollout(
                    db,
                    RequestRolloutCommand(
                        command_id=f"cancel-race-rollout-{uuid.uuid4()}",
                        rollout_ref=rollout_ref,
                        plan_id=plan_id,
                        authorization_expires_at=datetime(2099, 1, 1, tzinfo=UTC),
                    ),
                    signer=SIGNER,
                )
                db.commit()
                outcomes["requester"] = "rolled_out"
        except BaseException as exc:
            errors.append(exc)

    def cancel_second() -> None:
        try:
            with sessions() as db:
                backend_pids["canceller"] = int(
                    db.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                try:
                    cancel_plan(
                        db,
                        command_id=f"cancel-race-cancel-{uuid.uuid4()}",
                        plan_id=plan_id,
                        reason="operator gives up after rollout was requested",
                    )
                    db.commit()
                    outcomes["canceller"] = "cancelled"
                except TransitionRefusedError as exc:
                    db.rollback()
                    outcomes["canceller"] = ("refused", str(exc))
        except BaseException as exc:
            errors.append(exc)

    requester = threading.Thread(target=request_rollout_first)
    canceller = threading.Thread(target=cancel_second)
    try:
        requester.start()
        assert gate.acquired.wait(
            timeout=20
        ), "requester never took the target FOR UPDATE lock"
        canceller.start()
        deadline = time.monotonic() + 10
        while "canceller" not in backend_pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "canceller" in backend_pids, "canceller did not open a backend"
        # THE PROOF, and the sensitivity check: PostgreSQL reports the
        # canceller's backend genuinely blocked on the target lock the
        # requester holds. Against the pre-fix unlocked `_load_plan`,
        # `cancel_plan` never issues a `deployment_targets ... FOR UPDATE`
        # query, so this call would time out and fail here, before either
        # outcome below is even reached.
        _wait_until_postgres_reports_lock(engine, backend_pids["canceller"])
        gate.release.set()
        for worker in (requester, canceller):
            worker.join(timeout=30)
            assert not worker.is_alive(), "rollout-first cancel race deadlocked"
    finally:
        gate.release.set()
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)

    assert errors == [], f"rollout-first cancel race thread failed: {errors!r}"
    assert outcomes["requester"] == "rolled_out"
    assert isinstance(outcomes["canceller"], tuple)
    assert outcomes["canceller"][0] == "refused"
    assert "already has a rollout" in outcomes["canceller"][1]
    with sessions() as evidence:
        plan = evidence.get(DeploymentPlan, plan_id)
        assert plan is not None
        assert plan.status == "approved"
        rollout_count = evidence.execute(
            select(func.count()).select_from(Rollout).where(Rollout.plan_id == plan_id)
        ).scalar_one()
        assert rollout_count == 1


def test_rehearsal_grant_state_constraint_refuses_null_revocation_reference(
    migrated_scratch: tuple[str, str, str],
) -> None:
    """PostgreSQL CHECK, not only the ORM, rejects UNKNOWN-as-valid revocation."""
    engine = create_engine(migrated_scratch[0])
    try:
        # A valid row is the positive control: a missing table or broken grant
        # cannot masquerade as evidence that this specific CHECK fired.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_grants "
                    "(id, grant_id, single_use_reference, state) "
                    "VALUES (:id, 'valid-grant', 'valid-ref', 'issued')"
                ),
                {"id": uuid.uuid4()},
            )
        with pytest.raises(IntegrityError, match="ck_rehearsal_grants_state_evidence"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rehearsal_grants "
                        "(id, grant_id, single_use_reference, state, "
                        "revoked_at, revocation_ref) "
                        "VALUES (:id, 'invalid-grant', 'invalid-ref', "
                        "'revoked', now(), NULL)"
                    ),
                    {"id": uuid.uuid4()},
                )
    finally:
        engine.dispose()


@pytest.mark.parametrize("revocation_ref", ("", "   ", "\t", "\n"))
def test_rehearsal_grant_state_constraint_refuses_whitespace_revocation_reference(
    migrated_scratch: tuple[str, str, str], revocation_ref: str
) -> None:
    engine = create_engine(migrated_scratch[0])
    try:
        with pytest.raises(IntegrityError, match="ck_rehearsal_grants_state_evidence"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rehearsal_grants "
                        "(id, grant_id, single_use_reference, state, "
                        "revoked_at, revocation_ref) "
                        "VALUES (:id, :grant_id, :reference, 'revoked', "
                        "now(), :revocation_ref)"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "grant_id": f"whitespace-{uuid.uuid4().hex}",
                        "reference": f"reference-{uuid.uuid4().hex}",
                        "revocation_ref": revocation_ref,
                    },
                )
    finally:
        engine.dispose()


def test_platform_api_cannot_reset_a_terminal_rehearsal_grant(
    migrated_scratch: tuple[str, str, str],
) -> None:
    _, platform_api_url, _ = migrated_scratch
    engine = create_engine(platform_api_url)
    grant_id = f"terminal-{uuid.uuid4().hex}"
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_grants "
                    "(id, grant_id, single_use_reference, state, spent_at) "
                    "VALUES (:id, :grant_id, :reference, 'spent', now())"
                ),
                {
                    "id": uuid.uuid4(),
                    "grant_id": grant_id,
                    "reference": f"reference-{uuid.uuid4().hex}",
                },
            )
        with pytest.raises(DBAPIError, match="terminal row is immutable"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rehearsal_grants "
                        "SET state = 'issued' "
                        "WHERE grant_id = :grant_id"
                    ),
                    {"grant_id": grant_id},
                )
    finally:
        engine.dispose()


def test_platform_api_cannot_rewrite_terminal_rehearsal_evidence(
    migrated_scratch: tuple[str, str, str],
) -> None:
    _, platform_api_url, _ = migrated_scratch
    engine = create_engine(platform_api_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_grants "
                    "(id, grant_id, single_use_reference, state, spent_at) "
                    "VALUES (:id, :grant_id, :reference, 'spent', now())"
                ),
                {
                    "id": uuid.uuid4(),
                    "grant_id": f"immutable-{uuid.uuid4().hex}",
                    "reference": f"reference-{uuid.uuid4().hex}",
                },
            )
        with pytest.raises(DBAPIError, match="terminal row is immutable"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rehearsal_grants "
                        "SET spent_at = now() "
                        "WHERE grant_id LIKE 'immutable-%'"
                    )
                )
    finally:
        engine.dispose()


def test_platform_api_cannot_rewrite_issued_rehearsal_identity(
    migrated_scratch: tuple[str, str, str],
) -> None:
    _, platform_api_url, _ = migrated_scratch
    engine = create_engine(platform_api_url)
    grant_id = f"issued-{uuid.uuid4().hex}"
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_grants "
                    "(id, grant_id, single_use_reference, state) "
                    "VALUES (:id, :grant_id, :reference, 'issued')"
                ),
                {
                    "id": uuid.uuid4(),
                    "grant_id": grant_id,
                    "reference": f"reference-{uuid.uuid4().hex}",
                },
            )
        with pytest.raises(DBAPIError, match="identity is immutable"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rehearsal_grants "
                        "SET grant_id = :replacement, state = 'spent', "
                        "spent_at = now() "
                        "WHERE grant_id = :grant_id"
                    ),
                    {
                        "grant_id": grant_id,
                        "replacement": f"replacement-{uuid.uuid4().hex}",
                    },
                )
    finally:
        engine.dispose()


@pytest.mark.parametrize("length", (200, 201, 512))
def test_platform_api_persists_signed_identifier_boundaries(
    migrated_scratch: tuple[str, str, str], length: int
) -> None:
    _, platform_api_url, _ = migrated_scratch
    engine = create_engine(platform_api_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_grants "
                    "(id, grant_id, single_use_reference, state) "
                    "VALUES (:id, :grant_id, :reference, 'issued')"
                ),
                {
                    "id": uuid.uuid4(),
                    "grant_id": "g" * length,
                    "reference": "r" * length,
                },
            )
    finally:
        engine.dispose()


def test_platform_api_refuses_signed_identifier_above_512(
    migrated_scratch: tuple[str, str, str],
) -> None:
    _, platform_api_url, _ = migrated_scratch
    engine = create_engine(platform_api_url)
    try:
        with pytest.raises(DBAPIError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rehearsal_grants "
                        "(id, grant_id, single_use_reference, state) "
                        "VALUES (:id, :grant_id, :reference, 'issued')"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "grant_id": "g" * 513,
                        "reference": "r" * 513,
                    },
                )
    finally:
        engine.dispose()


class _HoldOneRehearsalLock:
    """Pause the winner after PostgreSQL grants the rehearsal row lock."""

    def __init__(self) -> None:
        self.holder_thread_id: int | None = None
        self.acquired = threading.Event()
        self.release = threading.Event()

    def after_cursor_execute(
        self,
        _conn: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        if threading.get_ident() != self.holder_thread_id:
            return
        normalised = " ".join(statement.lower().split())
        if (
            "from mod_deploy.rehearsal_grants" not in normalised
            or "for update" not in normalised
        ):
            return
        self.acquired.set()
        if not self.release.wait(timeout=30):
            raise AssertionError("the rehearsal-lock holder was never released")


@pytest.mark.parametrize(
    ("first", "second", "expected_state", "expected_refusal"),
    (
        ("spend", "spend", "spent", "already spent"),
        ("spend", "revoke", "spent", "not revocable"),
        ("revoke", "spend", "revoked", "revoked"),
    ),
)
def test_rehearsal_spend_and_revocation_serialize_on_postgres(
    migrated_scratch: tuple[str, str, str],
    first: str,
    second: str,
    expected_state: str,
    expected_refusal: str,
) -> None:
    """The second transaction visibly waits, then sees the committed winner."""
    from dotmac_deployment_control.rehearsal_grant_lifecycle import (
        _Refused,
        _revoke_rehearsal_grant,
        _stage_rehearsal_consumption,
    )

    engine = create_engine(migrated_scratch[0])
    grant_id = f"g-race-{uuid.uuid4().hex}"
    reference = f"r-race-{uuid.uuid4().hex}"
    gate = _HoldOneRehearsalLock()
    threads: list[threading.Thread] = []
    event.listen(engine, "after_cursor_execute", gate.after_cursor_execute)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_grants "
                    "(id, grant_id, single_use_reference, state) "
                    "VALUES (:id, :grant_id, :reference, 'issued')"
                ),
                {"id": uuid.uuid4(), "grant_id": grant_id, "reference": reference},
            )
        sessions = sessionmaker(bind=engine)
        outcomes: dict[str, str] = {}
        errors: list[BaseException] = []
        backend_pids: dict[str, int] = {}
        waiter_ready = threading.Event()

        def worker(name: str, action: str) -> None:
            with sessions() as db:
                try:
                    backend_pids[name] = db.execute(
                        text("SELECT pg_backend_pid()")
                    ).scalar_one()
                    if name == "first":
                        gate.holder_thread_id = threading.get_ident()
                    else:
                        waiter_ready.set()
                    if action == "spend":
                        _stage_rehearsal_consumption(
                            db, grant_id=grant_id, single_use_reference=reference
                        )
                    else:
                        _revoke_rehearsal_grant(
                            db,
                            grant_id=grant_id,
                            single_use_reference=reference,
                            revocation_ref=f"revoke-{name}",
                        )
                    db.commit()
                    outcomes[name] = action
                except _Refused as exc:
                    db.rollback()
                    outcomes[name] = f"refused:{exc}"
                except BaseException as exc:
                    db.rollback()
                    errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("first", first)),
            threading.Thread(target=worker, args=("second", second)),
        ]
        threads[0].start()
        assert gate.acquired.wait(timeout=10), "the first FOR UPDATE was not reached"
        threads[1].start()
        assert waiter_ready.wait(timeout=10), "the second backend did not start"
        _wait_until_postgres_reports_lock(engine, backend_pids["second"])
        gate.release.set()
        for thread in threads:
            thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads)
        assert errors == [], errors
        assert outcomes["first"] == first
        assert expected_refusal in outcomes["second"], outcomes
        with sessions() as db:
            state = db.execute(
                text(
                    "SELECT state FROM mod_deploy.rehearsal_grants "
                    "WHERE grant_id = :grant_id"
                ),
                {"grant_id": grant_id},
            ).scalar_one()
        assert state == expected_state
    finally:
        gate.release.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=30)
        event.remove(engine, "after_cursor_execute", gate.after_cursor_execute)
        engine.dispose()


# ── Rehearsal-issuer authorization ledger (`dc_0014`) ───────────────────────
#
# A SIBLING authority to `rehearsal_grants` above -- same lifecycle shape
# (`issued -> spent | revoked`, one terminal-state-immutable trigger), a
# DIFFERENT table and a different signer purpose. See
# `RehearsalIssuerAuthorizationRecord`'s own docstring for why the two never
# merge.


class _FixtureRehearsalIssuerSigner:
    """A genuine test signer: it can only produce `"SIG"`, and the verifier
    below only accepts that exact value -- a stub that accepted anything
    would prove nothing about the boundary being tested."""

    def __init__(self, fingerprint: str = "fp-issuer-pg") -> None:
        self._fingerprint = fingerprint

    @property
    def rehearsal_issuer_identity(self) -> RehearsalIssuerAuthorizationSignerIdentity:
        return RehearsalIssuerAuthorizationSignerIdentity(
            "k-issuer-pg", "ed25519", self._fingerprint
        )

    def sign_rehearsal_issuer_authorization(
        self, canonical_bytes: bytes
    ) -> RehearsalIssuerAuthorizationSignature:
        assert canonical_bytes
        return RehearsalIssuerAuthorizationSignature(
            "k-issuer-pg", "ed25519", REHEARSAL_ISSUER_PURPOSE, self._fingerprint, "SIG"
        )


class _FixtureRehearsalIssuerAuthorizationVerifier:
    """Accepts ONLY the fixture signer's real signature -- a negative control
    for every other value, including a hand-crafted match."""

    def verify_rehearsal_issuer_authorization(self, **kwargs: object) -> bool:
        return kwargs["signature"] == "SIG"


class _FixtureRehearsalHarnessVerifier:
    """Accepts ONLY evidence signed `"SIG"` by `k-harness-pg` -- same negative
    control discipline as the authorization verifier above."""

    def verify_rehearsal_harness_evidence(self, **kwargs: object) -> bool:
        return kwargs["key_id"] == "k-harness-pg" and kwargs["signature"] == b"SIG"


def _fixture_harness_evidence(
    *,
    lease_id: str,
    controller_fingerprint: str,
    target_ref: str,
    issued_at: datetime,
    valid_until: datetime,
    signature: bytes = b"SIG",
) -> dict[str, object]:
    document = {
        "schema": REHEARSAL_HARNESS_EVIDENCE_SCHEMA,
        "version": REHEARSAL_HARNESS_EVIDENCE_VERSION,
        "lease_id": lease_id,
        "controller_fingerprint": controller_fingerprint,
        "target_ref": target_ref,
        "environment": REHEARSAL_ONLY_ENVIRONMENT,
        "issued_at": issued_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "valid_until": valid_until.astimezone(UTC).isoformat().replace("+00:00", "Z"),
    }
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return {
        "canonical_bytes": base64.b64encode(canonical).decode("ascii"),
        "signature": {
            "key_id": "k-harness-pg",
            "algorithm": "ed25519",
            "signature": base64.b64encode(signature).decode("ascii"),
        },
    }


@pytest.fixture
def _installed_rehearsal_issuer_security() -> Iterator[None]:
    _reset_rehearsal_issuer_security_for_tests()
    install_rehearsal_issuer_security(
        signer=_FixtureRehearsalIssuerSigner(),
        authorization_verifier=_FixtureRehearsalIssuerAuthorizationVerifier(),
        harness_verifier=_FixtureRehearsalHarnessVerifier(),
        authorization_ttl=timedelta(hours=1),
    )
    try:
        yield
    finally:
        _reset_rehearsal_issuer_security_for_tests()


def _seed_rehearsal_issuer_target_and_plan(
    engine: Engine, suffix: str
) -> tuple[str, uuid.UUID]:
    """A REHEARSAL-environment target with one standing, deploy-operation
    approval -- D6 and D8's own preconditions, seeded once per test."""
    target_ref = f"rehearsal-issuer-target-{suffix}"
    with Session(engine) as db:
        target = register_target(
            db,
            RegisterTargetCommand(
                command_id=f"seed-rehearsal-target-{suffix}",
                target_ref=target_ref,
                subject_ref=f"subject-{suffix}",
                product_code="dotmac_sub",
                environment=REHEARSAL_ONLY_ENVIRONMENT,
            ),
        )
        set_desired_state(
            db,
            SetDesiredStateCommand(
                command_id=f"seed-rehearsal-desired-{suffix}",
                target_id=target.id,
                desired=DesiredDeployment(
                    release_ref="dotmac_sub@1", spec={"replicas": 1}, images=[]
                ),
            ),
        )
        plan = propose_plan(
            db,
            ProposePlanCommand(
                command_id=f"seed-rehearsal-plan-{suffix}",
                target_id=target.id,
                operation="deploy",
                descriptor_digest=_DESCRIPTOR,
                execution_plan_digest=_EXECUTION_PLAN,
                purpose="rehearsal_issuer_operation",
                requires_approval=True,
                approval_policy_code="deployment.production",
                approval_policy_version=1,
            ),
        )
        approve_plan(
            db,
            ApprovePlanCommand(
                command_id=f"approve-rehearsal-plan-{suffix}",
                plan_id=plan.id,
                evidence=ApprovalEvidence(
                    policy_code="deployment.production",
                    policy_version=1,
                    decision_ref=f"decision-rehearsal-{suffix}",
                    content_digest=plan.plan_digest or "",
                    decided_at=datetime.now(UTC),
                    operation="deploy",
                    execution_plan_digest=_EXECUTION_PLAN,
                    decision_status="granted",
                ),
            ),
        )
        db.commit()
    return target_ref, plan.id


def test_concurrent_issuance_for_one_lease_commits_exactly_one_row(
    migrated_scratch: tuple[str, str, str],
    _installed_rehearsal_issuer_security: None,
) -> None:
    """Two different `command_id`s, identical harness evidence (same
    `lease_id`): exactly one ledger row exists afterward, and the loser gets
    `LEASE_ALREADY_AUTHORIZED`."""
    engine = create_engine(migrated_scratch[0])
    suffix = uuid.uuid4().hex
    target_ref, plan_id = _seed_rehearsal_issuer_target_and_plan(engine, suffix)
    lease_id = f"lease-{suffix}"
    now = datetime.now(UTC)
    evidence = _fixture_harness_evidence(
        lease_id=lease_id,
        controller_fingerprint=f"fp-{suffix}",
        target_ref=target_ref,
        issued_at=now,
        valid_until=now + timedelta(minutes=10),
    )

    class _HoldPlanTargetLock:
        """Pause the winner after PostgreSQL grants the target row lock --
        `_load_plan_with_target_for_update` locks the target BEFORE the
        plan, so this is the real serialization point for two issuance
        attempts against the same plan."""

        def __init__(self) -> None:
            self.holder_thread_id: int | None = None
            self.acquired = threading.Event()
            self.release = threading.Event()

        def after_cursor_execute(
            self,
            _conn: object,
            _cursor: object,
            statement: str,
            _parameters: object,
            _context: object,
            _executemany: bool,
        ) -> None:
            if threading.get_ident() != self.holder_thread_id:
                return
            normalised = " ".join(statement.lower().split())
            if (
                "from mod_deploy.deployment_targets" not in normalised
                or "for update" not in normalised
            ):
                return
            self.acquired.set()
            if not self.release.wait(timeout=30):
                raise AssertionError("the target-lock holder was never released")

    lock_gate = _HoldPlanTargetLock()
    threads: list[threading.Thread] = []
    event.listen(engine, "after_cursor_execute", lock_gate.after_cursor_execute)
    try:
        sessions = sessionmaker(bind=engine)
        outcomes: dict[str, str] = {}
        errors: list[BaseException] = []
        backend_pids: dict[str, int] = {}
        waiter_ready = threading.Event()

        def worker(name: str, command_id: str) -> None:
            with sessions() as db:
                try:
                    backend_pids[name] = db.execute(
                        text("SELECT pg_backend_pid()")
                    ).scalar_one()
                    if name == "first":
                        lock_gate.holder_thread_id = threading.get_ident()
                    else:
                        waiter_ready.set()
                    issue_rehearsal_issuer_authorization_for_plan(
                        db,
                        {"command_id": command_id, "plan_id": str(plan_id)},
                        harness_evidence_document=evidence,
                    )
                    db.commit()
                    outcomes[name] = "issued"
                except RehearsalIssuerIssuanceRefusedError as exc:
                    db.rollback()
                    outcomes[name] = f"refused:{exc.code}"
                except BaseException as exc:
                    db.rollback()
                    errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("first", f"cmd-first-{suffix}")),
            threading.Thread(target=worker, args=("second", f"cmd-second-{suffix}")),
        ]
        threads[0].start()
        assert lock_gate.acquired.wait(
            timeout=10
        ), "the first FOR UPDATE was not reached"
        threads[1].start()
        assert waiter_ready.wait(timeout=10), "the second backend did not start"
        _wait_until_postgres_reports_lock(engine, backend_pids["second"])
        lock_gate.release.set()
        for thread in threads:
            thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads)
        assert errors == [], errors
        assert sorted(outcomes.values()) == [
            "issued",
            "refused:rehearsal_issuer_issuance_lease_already_authorized",
        ]
        with sessions() as db:
            rows = (
                db.execute(
                    select(RehearsalIssuerAuthorizationRecord).where(
                        RehearsalIssuerAuthorizationRecord.lease_id == lease_id
                    )
                )
                .scalars()
                .all()
            )
        assert len(rows) == 1
        assert rows[0].state == RehearsalIssuerAuthorizationState.ISSUED.value
    finally:
        lock_gate.release.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=30)
        event.remove(engine, "after_cursor_execute", lock_gate.after_cursor_execute)
        engine.dispose()


@pytest.mark.parametrize("state", ("issued", "revoked", "spent"))
def test_controller_key_binding_survives_lease_state_and_crosses_targets(
    migrated_scratch: tuple[str, str, str],
    _installed_rehearsal_issuer_security: None,
    state: str,
) -> None:
    """Prove database nonreuse through the real online role, not cryptography.

    Fixed signature fixtures isolate ledger behavior; they do not establish
    signer custody or authenticated issuer readiness.
    """
    admin_engine = create_engine(migrated_scratch[0])
    engine = create_engine(migrated_scratch[1])
    suffix = uuid.uuid4().hex
    fingerprint = f"fp-{suffix}"
    first_target, first_plan = _seed_rehearsal_issuer_target_and_plan(
        admin_engine, f"{suffix}-first"
    )
    second_target, second_plan = _seed_rehearsal_issuer_target_and_plan(
        admin_engine, f"{suffix}-second"
    )
    now = datetime.now(UTC)
    first_evidence = _fixture_harness_evidence(
        lease_id=f"lease-first-{suffix}",
        controller_fingerprint=fingerprint,
        target_ref=first_target,
        issued_at=now,
        valid_until=now + timedelta(minutes=10),
    )
    try:
        with Session(engine) as db:
            assert db.scalar(text("SELECT current_user")) == "platform_api"
            first = issue_rehearsal_issuer_authorization_for_plan(
                db,
                {"command_id": f"issue-first-{suffix}", "plan_id": str(first_plan)},
                harness_evidence_document=first_evidence,
            )
            db.commit()
        with Session(engine) as db:
            replay = issue_rehearsal_issuer_authorization_for_plan(
                db,
                {"command_id": f"issue-first-{suffix}", "plan_id": str(first_plan)},
                harness_evidence_document=first_evidence,
            )
            assert replay.as_mapping() == first.as_mapping()
            db.commit()
        if state != "issued":
            with admin_engine.begin() as conn:
                if state == "revoked":
                    conn.execute(
                        text(
                            "UPDATE mod_deploy.rehearsal_issuer_authorizations "
                            "SET state = 'revoked', revoked_at = now(), "
                            "revocation_ref = 'test:terminal' "
                            "WHERE authorization_id = :authorization_id"
                        ),
                        {"authorization_id": first.statement.authorization_id},
                    )
                else:
                    conn.execute(
                        text(
                            "UPDATE mod_deploy.rehearsal_issuer_authorizations "
                            "SET state = 'spent', spent_at = now() "
                            "WHERE authorization_id = :authorization_id"
                        ),
                        {"authorization_id": first.statement.authorization_id},
                    )
        second_evidence = _fixture_harness_evidence(
            lease_id=f"lease-second-{suffix}",
            controller_fingerprint=fingerprint,
            target_ref=second_target,
            issued_at=now,
            valid_until=now + timedelta(minutes=10),
        )
        with Session(engine) as db:
            with pytest.raises(RehearsalIssuerIssuanceRefusedError) as refused:
                issue_rehearsal_issuer_authorization_for_plan(
                    db,
                    {
                        "command_id": f"issue-second-{suffix}",
                        "plan_id": str(second_plan),
                    },
                    harness_evidence_document=second_evidence,
                )
            assert refused.value.code.value == (
                "rehearsal_issuer_issuance_controller_fingerprint_already_authorized"
            )
            assert "unique" not in str(refused.value).lower()
            db.rollback()
        distinct_evidence = _fixture_harness_evidence(
            lease_id=f"lease-distinct-{suffix}",
            controller_fingerprint=f"fp-distinct-{suffix}",
            target_ref=second_target,
            issued_at=now,
            valid_until=now + timedelta(minutes=10),
        )
        with Session(engine) as db:
            distinct = issue_rehearsal_issuer_authorization_for_plan(
                db,
                {"command_id": f"issue-distinct-{suffix}", "plan_id": str(second_plan)},
                harness_evidence_document=distinct_evidence,
            )
            db.commit()
        assert distinct.statement.lease_id == f"lease-distinct-{suffix}"
        with Session(engine) as db:
            assert (
                db.scalar(
                    select(func.count())
                    .select_from(RehearsalIssuerAuthorizationRecord)
                    .where(
                        RehearsalIssuerAuthorizationRecord.controller_fingerprint
                        == fingerprint
                    )
                )
                == 1
            )
    finally:
        engine.dispose()
        admin_engine.dispose()


def test_cross_target_controller_key_race_serializes_on_postgres_unique_constraint(
    migrated_scratch: tuple[str, str, str],
    _installed_rehearsal_issuer_security: None,
) -> None:
    """Race online-role issuance; fixture signatures do not prove custody."""
    admin_engine = create_engine(migrated_scratch[0])
    engine = create_engine(migrated_scratch[1])
    suffix = uuid.uuid4().hex
    fingerprint = f"fp-race-{suffix}"
    targets = [
        _seed_rehearsal_issuer_target_and_plan(admin_engine, f"{suffix}-{name}")
        for name in ("first", "second")
    ]
    now = datetime.now(UTC)
    inserted = threading.Event()
    release = threading.Event()
    waiter_ready = threading.Event()
    first_thread_id: int | None = None
    outcomes: dict[str, str] = {}
    errors: list[BaseException] = []
    pids: dict[str, int] = {}

    def after_insert(
        _conn: object,
        _cursor: object,
        statement: str,
        _parameters: object,
        _context: object,
        _executemany: bool,
    ) -> None:
        if threading.get_ident() != first_thread_id:
            return
        if "INSERT INTO mod_deploy.rehearsal_issuer_authorizations" not in statement:
            return
        inserted.set()
        if not release.wait(timeout=30):
            raise AssertionError("the inserted controller-key holder was not released")

    def worker(name: str, index: int) -> None:
        nonlocal first_thread_id
        target_ref, plan_id = targets[index]
        evidence = _fixture_harness_evidence(
            lease_id=f"lease-{name}-{suffix}",
            controller_fingerprint=fingerprint,
            target_ref=target_ref,
            issued_at=now,
            valid_until=now + timedelta(minutes=10),
        )
        with Session(engine) as db:
            try:
                assert db.scalar(text("SELECT current_user")) == "platform_api"
                pids[name] = db.execute(text("SELECT pg_backend_pid()")).scalar_one()
                if name == "first":
                    first_thread_id = threading.get_ident()
                else:
                    waiter_ready.set()
                issue_rehearsal_issuer_authorization_for_plan(
                    db,
                    {"command_id": f"issue-{name}-{suffix}", "plan_id": str(plan_id)},
                    harness_evidence_document=evidence,
                )
                db.commit()
                outcomes[name] = "issued"
            except RehearsalIssuerIssuanceRefusedError as exc:
                db.rollback()
                outcomes[name] = f"refused:{exc.code.value}"
            except BaseException as exc:
                db.rollback()
                errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=("first", 0)),
        threading.Thread(target=worker, args=("second", 1)),
    ]
    event.listen(engine, "after_cursor_execute", after_insert)
    try:
        threads[0].start()
        assert inserted.wait(timeout=10), "first insert was not reached"
        threads[1].start()
        assert waiter_ready.wait(timeout=10), "second backend did not start"
        _wait_until_postgres_reports_lock(engine, pids["second"])
        with engine.connect() as conn:
            blockers, blocked_query = conn.execute(
                text(
                    "SELECT pg_blocking_pids(pid), query FROM pg_stat_activity "
                    "WHERE pid = :pid"
                ),
                {"pid": pids["second"]},
            ).one()
        assert pids["first"] in blockers, blockers
        assert "rehearsal_issuer_authorizations" in blocked_query
        assert "INSERT" in blocked_query.upper()
        release.set()
        for thread in threads:
            thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads)
        assert errors == [], errors
        assert sorted(outcomes.values()) == [
            "issued",
            "refused:rehearsal_issuer_issuance_controller_fingerprint_already_authorized",
        ]
        with Session(engine) as db:
            assert (
                db.scalar(
                    select(func.count())
                    .select_from(RehearsalIssuerAuthorizationRecord)
                    .where(
                        RehearsalIssuerAuthorizationRecord.controller_fingerprint
                        == fingerprint
                    )
                )
                == 1
            )
    finally:
        release.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=30)
        event.remove(engine, "after_cursor_execute", after_insert)
        engine.dispose()
        admin_engine.dispose()


@pytest.mark.parametrize(
    ("first", "second", "expected_state"),
    (
        ("consume", "consume", "spent"),
        ("consume", "revoke", "spent"),
        ("revoke", "consume", "revoked"),
    ),
)
def test_rehearsal_issuer_consumption_and_revocation_serialize_on_postgres(
    migrated_scratch: tuple[str, str, str],
    _installed_rehearsal_issuer_security: None,
    first: str,
    second: str,
    expected_state: str,
) -> None:
    """One issued ledger row; two threads race to consume/revoke it. Exactly
    one wins, the loser gets a typed refusal (never a bare `IntegrityError`
    or a deadlock), and the table holds exactly one row throughout."""
    engine = create_engine(migrated_scratch[0])
    suffix = uuid.uuid4().hex
    target_ref, plan_id = _seed_rehearsal_issuer_target_and_plan(engine, suffix)
    lease_id = f"lease-{suffix}"
    now = datetime.now(UTC)
    evidence = _fixture_harness_evidence(
        lease_id=lease_id,
        controller_fingerprint=f"fp-{suffix}",
        target_ref=target_ref,
        issued_at=now,
        valid_until=now + timedelta(minutes=30),
    )
    with Session(engine) as db:
        envelope = issue_rehearsal_issuer_authorization_for_plan(
            db,
            {"command_id": f"cmd-issue-{suffix}", "plan_id": str(plan_id)},
            harness_evidence_document=evidence,
        )
        db.commit()
    authorization_id = envelope.statement.authorization_id
    authorization_document = envelope.as_mapping()

    # A GENUINELY different, later piece of consumption evidence -- issuance's
    # own evidence must never be replayable at consumption (STALE_HARNESS_
    # EVIDENCE). `_fixture_harness_evidence`'s digest is computed over the
    # canonical INNER document (schema/lease_id/controller_fingerprint/
    # target_ref/environment/issued_at/valid_until), not the outer signature
    # bytes, so `issued_at` must actually differ for the digest to differ.
    #
    # Captured as REAL wall-clock time right here, after issuance has already
    # committed -- NOT `envelope.statement.issued_at + a fixed offset`. A
    # fixed future offset races against `verify_rehearsal_harness_evidence_
    # signature`'s strict `now < parsed.issued_at` FUTURE_DATED check (no
    # grace period): whichever thread actually presents this evidence calls
    # `_control_now()` at consumption time, and if that real clock read still
    # trails the offset, the evidence itself is refused as future-dated
    # before the ledger row is ever touched -- which is exactly what made
    # this test flake as "the first FOR UPDATE was not reached" / "PostgreSQL
    # never reported a lock wait" (a `FUTURE_DATED` refusal outside the DB
    # entirely, misread as a locking regression). A timestamp captured NOW,
    # before either thread starts, is by construction already in the past by
    # the time any thread reaches this evidence check, however long the
    # thread-startup/locking dance below takes.
    consumption_evidence_issued_at = datetime.now(UTC)
    consumption_evidence = _fixture_harness_evidence(
        lease_id=lease_id,
        controller_fingerprint=f"fp-{suffix}",
        target_ref=target_ref,
        issued_at=consumption_evidence_issued_at,
        valid_until=consumption_evidence_issued_at + timedelta(minutes=30),
    )

    class _HoldLedgerLock:
        """Pause the winner after PostgreSQL grants the ledger row lock."""

        def __init__(self) -> None:
            self.holder_thread_id: int | None = None
            self.acquired = threading.Event()
            self.release = threading.Event()

        def after_cursor_execute(
            self,
            _conn: object,
            _cursor: object,
            statement: str,
            _parameters: object,
            _context: object,
            _executemany: bool,
        ) -> None:
            if threading.get_ident() != self.holder_thread_id:
                return
            normalised = " ".join(statement.lower().split())
            if (
                "from mod_deploy.rehearsal_issuer_authorizations" not in normalised
                or "for update" not in normalised
            ):
                return
            self.acquired.set()
            if not self.release.wait(timeout=30):
                raise AssertionError("the ledger-lock holder was never released")

    ledger_gate = _HoldLedgerLock()
    threads: list[threading.Thread] = []
    event.listen(engine, "after_cursor_execute", ledger_gate.after_cursor_execute)
    try:
        sessions = sessionmaker(bind=engine)
        outcomes: dict[str, str] = {}
        errors: list[BaseException] = []
        backend_pids: dict[str, int] = {}
        waiter_ready = threading.Event()

        def act(db: Session, action: str) -> None:
            if action == "consume":
                stage_rehearsal_issuer_consumption(
                    db,
                    authorization_document=authorization_document,
                    harness_evidence_document=consumption_evidence,
                )
            else:
                revoke_rehearsal_issuer_authorization(
                    db,
                    authorization_id=authorization_id,
                    revocation_ref=f"revoke-{suffix}",
                )

        def worker(name: str, action: str) -> None:
            with sessions() as db:
                try:
                    backend_pids[name] = db.execute(
                        text("SELECT pg_backend_pid()")
                    ).scalar_one()
                    if name == "first":
                        ledger_gate.holder_thread_id = threading.get_ident()
                    else:
                        waiter_ready.set()
                    act(db, action)
                    db.commit()
                    outcomes[name] = action
                except RehearsalIssuerIssuanceRefusedError as exc:
                    db.rollback()
                    outcomes[name] = f"refused:{exc.code}"
                except BaseException as exc:
                    db.rollback()
                    errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("first", first)),
            threading.Thread(target=worker, args=("second", second)),
        ]
        threads[0].start()
        assert ledger_gate.acquired.wait(
            timeout=10
        ), "the first FOR UPDATE was not reached"
        threads[1].start()
        assert waiter_ready.wait(timeout=10), "the second backend did not start"
        _wait_until_postgres_reports_lock(engine, backend_pids["second"])
        ledger_gate.release.set()
        for thread in threads:
            thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads)
        assert errors == [], errors
        assert outcomes["first"] == first
        assert outcomes["second"].startswith("refused:")
        with sessions() as db:
            row = db.execute(
                select(RehearsalIssuerAuthorizationRecord).where(
                    RehearsalIssuerAuthorizationRecord.authorization_id
                    == authorization_id
                )
            ).scalar_one()
        assert row.state == expected_state
        with sessions() as db:
            # Scoped to THIS test's own authorization_id, not a bare
            # whole-table count: `migrated_scratch` is shared across this
            # test's own parametrized invocations, so a prior invocation's
            # row(s) legitimately remain in the table when this one runs —
            # what this test proves is that exactly ONE row exists for the
            # lease/authorization IT created, not that the table is empty
            # otherwise.
            count = db.execute(
                select(func.count())
                .select_from(RehearsalIssuerAuthorizationRecord)
                .where(
                    RehearsalIssuerAuthorizationRecord.authorization_id
                    == authorization_id
                )
            ).scalar_one()
        assert count == 1
    finally:
        ledger_gate.release.set()
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=30)
        event.remove(engine, "after_cursor_execute", ledger_gate.after_cursor_execute)
        engine.dispose()


def test_rehearsal_issuer_ledger_constraints_and_privileges(
    migrated_scratch: tuple[str, str, str],
) -> None:
    """Raw DB-level tests for the constraints/trigger/privileges a caller
    that bypasses the type could still hit.

    The `app_user`-has-no-privilege claim is ALSO covered generically by the
    parametrized `test_app_user_holds_no_privilege` over `TABLES` (which now
    includes `rehearsal_issuer_authorizations`); it is repeated here as a
    real end-to-end statement execution, not just a catalog privilege check.
    """
    admin_url, _, app_user_url = migrated_scratch
    engine = create_engine(admin_url)
    suffix = uuid.uuid4().hex
    try:
        with engine.begin() as conn:
            target_id = conn.execute(
                text(
                    "INSERT INTO mod_deploy.deployment_targets "
                    "(id, target_ref, subject_ref, product_code, environment, "
                    "status, desired_revision, record_version) "
                    "VALUES (:id, :target_ref, :subject_ref, 'dotmac_sub', "
                    "'rehearsal', 'active', 0, 1) RETURNING id"
                ),
                {
                    "id": uuid.uuid4(),
                    "target_ref": f"raw-rehearsal-target-{suffix}",
                    "subject_ref": f"raw-subject-{suffix}",
                },
            ).scalar_one()
            plan_id = conn.execute(
                text(
                    "INSERT INTO mod_deploy.deployment_plans "
                    "(id, target_id, sequence, snapshot, plan_digest, "
                    "desired_revision, status, requires_approval, "
                    "record_version, purpose) "
                    "VALUES (:id, :target_id, 1, "
                    '\'{"plan_purpose":"rehearsal_issuer_operation"}\'::jsonb, '
                    ":digest, 1, 'proposed', false, 1, "
                    "'rehearsal_issuer_operation') RETURNING id"
                ),
                {
                    "id": uuid.uuid4(),
                    "target_id": target_id,
                    "digest": "sha256:" + suffix.ljust(64, "0")[:64],
                },
            ).scalar_one()

        def _insert(
            conn: object,
            *,
            authorization_id: str,
            single_use_reference: str,
            lease_id: str,
            controller_fingerprint: str,
        ) -> None:
            now = datetime.now(UTC)
            conn.execute(
                text(
                    "INSERT INTO mod_deploy.rehearsal_issuer_authorizations "
                    "(id, authorization_id, single_use_reference, lease_id, "
                    "plan_id, target_id, controller_fingerprint, "
                    "harness_evidence_digest, authorization_envelope, "
                    "not_before, issued_at, expires_at, state) "
                    "VALUES (:id, :authorization_id, :single_use_reference, "
                    ":lease_id, :plan_id, :target_id, :controller_fingerprint, "
                    "'sha256:" + "0" * 64 + "', '{}'::jsonb, "
                    ":not_before, :issued_at, :expires_at, 'issued')"
                ),
                {
                    "id": uuid.uuid4(),
                    "authorization_id": authorization_id,
                    "single_use_reference": single_use_reference,
                    "lease_id": lease_id,
                    "controller_fingerprint": controller_fingerprint,
                    "plan_id": plan_id,
                    "target_id": target_id,
                    "not_before": now,
                    "issued_at": now,
                    "expires_at": now + timedelta(minutes=10),
                },
            )

        with engine.begin() as conn:
            _insert(
                conn,
                authorization_id=f"auth-{suffix}",
                single_use_reference=f"ref-{suffix}",
                lease_id=f"lease-{suffix}",
                controller_fingerprint=f"fp-{suffix}",
            )

        # Duplicate lease_id.
        with pytest.raises(
            IntegrityError, match="uq_rehearsal_issuer_authorizations_lease_id"
        ):
            with engine.begin() as conn:
                _insert(
                    conn,
                    authorization_id=f"auth-2-{suffix}",
                    single_use_reference=f"ref-2-{suffix}",
                    lease_id=f"lease-{suffix}",
                    controller_fingerprint=f"fp-lease-duplicate-{suffix}",
                )

        # Duplicate single_use_reference.
        with pytest.raises(
            IntegrityError,
            match="uq_rehearsal_issuer_authorizations_single_use_reference",
        ):
            with engine.begin() as conn:
                _insert(
                    conn,
                    authorization_id=f"auth-3-{suffix}",
                    single_use_reference=f"ref-{suffix}",
                    lease_id=f"lease-3-{suffix}",
                    controller_fingerprint=f"fp-reference-duplicate-{suffix}",
                )

        # A different lease and reference cannot reuse the same controller key.
        with pytest.raises(
            IntegrityError,
            match="uq_rehearsal_issuer_authorizations_controller_fingerprint",
        ):
            with engine.begin() as conn:
                _insert(
                    conn,
                    authorization_id=f"auth-key-{suffix}",
                    single_use_reference=f"ref-key-{suffix}",
                    lease_id=f"lease-key-{suffix}",
                    controller_fingerprint=f"fp-{suffix}",
                )

        # The window CHECK rejects a violating row.
        with pytest.raises(
            DBAPIError, match="ck_rehearsal_issuer_authorizations_window"
        ):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.rehearsal_issuer_authorizations "
                        "(id, authorization_id, single_use_reference, lease_id, "
                        "plan_id, target_id, controller_fingerprint, "
                        "harness_evidence_digest, authorization_envelope, "
                        "not_before, issued_at, expires_at, state) "
                        "VALUES (:id, :authorization_id, :single_use_reference, "
                        ":lease_id, :plan_id, :target_id, 'fp', "
                        "'sha256:" + "0" * 64 + "', '{}'::jsonb, "
                        ":not_before, :issued_at, :expires_at, 'issued')"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "authorization_id": f"auth-window-{suffix}",
                        "single_use_reference": f"ref-window-{suffix}",
                        "lease_id": f"lease-window-{suffix}",
                        "plan_id": plan_id,
                        "target_id": target_id,
                        "not_before": datetime.now(UTC),
                        "issued_at": datetime.now(UTC),
                        # expires_at BEFORE issued_at -- violates the CHECK.
                        "expires_at": datetime.now(UTC) - timedelta(minutes=5),
                    },
                )

        # The trigger refuses to reopen a terminal row.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE mod_deploy.rehearsal_issuer_authorizations "
                    "SET state = 'revoked', revoked_at = now(), "
                    "revocation_ref = 'trigger-test' "
                    "WHERE authorization_id = :authorization_id"
                ),
                {"authorization_id": f"auth-{suffix}"},
            )
        with pytest.raises(DBAPIError, match="immutable"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rehearsal_issuer_authorizations "
                        "SET state = 'issued', revoked_at = NULL, "
                        "revocation_ref = NULL "
                        "WHERE authorization_id = :authorization_id"
                    ),
                    {"authorization_id": f"auth-{suffix}"},
                )

        # The whitespace-only `revocation_ref` CHECK fires.
        with pytest.raises(
            DBAPIError, match="ck_rehearsal_issuer_authorizations_state_evidence"
        ):
            with engine.begin() as conn:
                _insert(
                    conn,
                    authorization_id=f"auth-ws-{suffix}",
                    single_use_reference=f"ref-ws-{suffix}",
                    lease_id=f"lease-ws-{suffix}",
                    controller_fingerprint=f"fp-ws-{suffix}",
                )
                conn.execute(
                    text(
                        "UPDATE mod_deploy.rehearsal_issuer_authorizations "
                        "SET state = 'revoked', revoked_at = now(), "
                        "revocation_ref = '   ' "
                        "WHERE authorization_id = :authorization_id"
                    ),
                    {"authorization_id": f"auth-ws-{suffix}"},
                )

        # `app_user` has no privilege on the table at all.
        app_user_engine = create_engine(app_user_url)
        try:
            with pytest.raises(DBAPIError):
                with app_user_engine.begin() as conn:
                    conn.execute(
                        text(
                            "SELECT 1 FROM mod_deploy.rehearsal_issuer_authorizations "
                            "LIMIT 1"
                        )
                    )
        finally:
            app_user_engine.dispose()
    finally:
        engine.dispose()


def _insert_policy_version(conn, target_id: uuid.UUID) -> None:  # type: ignore[no-untyped-def]
    conn.execute(
        text(
            "INSERT INTO mod_deploy.legacy_env_policy_versions "
            "(id, target_id, policy_version, state, product_code, names, "
            "file_sha256, expires_at, enabled_by_ref, register_ref) VALUES "
            "(:id, :target, 1, 'enabled', 'dotmac-erp-v2', '[\"A_SECRET\"]'::jsonb, "
            ":sha, now() + interval '30 days', 'operator', 'register-1')"
        ),
        {"id": uuid.uuid4(), "target": target_id, "sha": "sha256:" + "a" * 64},
    )


def _insert_set(conn, primary: uuid.UUID, companion: uuid.UUID | None) -> None:  # type: ignore[no-untyped-def]
    conn.execute(
        text(
            "INSERT INTO mod_deploy.deployment_sets "
            "(id, primary_plan_id, companion_plan_id, order_policy, "
            "required_at_switch, set_digest) VALUES "
            "(:id, :primary, :companion, 'after_primary_ready', false, :digest)"
        ),
        {
            "id": uuid.uuid4(),
            "primary": primary,
            "companion": companion,
            "digest": "sha256:" + uuid.uuid4().hex * 2,
        },
    )


def test_dc_0017_evidence_tables_refuse_update_delete_and_truncate(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    """Real-PG proof that the two new evidence tables are append-only."""
    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            target_id = _insert_target(conn)
            plan_a = _insert_plan(conn, target_id, sequence=1)
            plan_b = _insert_plan(conn, target_id, sequence=2)
            _insert_policy_version(conn, target_id)
            _insert_set(conn, plan_a, plan_b)
        for statement in (
            "UPDATE mod_deploy.legacy_env_policy_versions SET state = 'retired'",
            "DELETE FROM mod_deploy.legacy_env_policy_versions",
            "TRUNCATE mod_deploy.legacy_env_policy_versions",
            "UPDATE mod_deploy.deployment_sets SET required_at_switch = true",
            "DELETE FROM mod_deploy.deployment_sets",
            "TRUNCATE mod_deploy.deployment_sets",
        ):
            with pytest.raises(DBAPIError), engine.begin() as conn:
                conn.execute(text(statement))
        with engine.connect() as conn:
            for table in ("legacy_env_policy_versions", "deployment_sets"):
                assert (
                    conn.execute(
                        text(f"SELECT count(*) FROM mod_deploy.{table}")
                    ).scalar_one()
                    == 1
                )
    finally:
        engine.dispose()


def test_dc_0017_restricts_setting_names_and_set_shape(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url)
    try:
        with pytest.raises(IntegrityError, match="ck_deploy_settings_name"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO mod_deploy.deploy_settings (setting_name, "
                        "value, setting_version, approver_ref, register_ref) "
                        "VALUES ('anything_else', '[]'::jsonb, 1, 'a', 'r')"
                    )
                )
        with engine.begin() as conn:
            target_id = _insert_target(conn)
            plan_id = _insert_plan(conn, target_id)
        with pytest.raises(IntegrityError, match="ck_deployment_sets_distinct_plans"):
            with engine.begin() as conn:
                _insert_set(conn, plan_id, plan_id)
    finally:
        engine.dispose()


@pytest.mark.parametrize("table", ["legacy_env_policy_versions", "deployment_sets"])
def test_dc_0017_refuses_downgrade_with_evidence_rows(
    isolated_migrated_scratch: tuple[str, str, str], table: str
) -> None:
    from alembic import command
    from alembic.config import Config

    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            target_id = _insert_target(conn)
            plan_a = _insert_plan(conn, target_id, sequence=1)
            plan_b = _insert_plan(conn, target_id, sequence=2)
            if table == "deployment_sets":
                _insert_set(conn, plan_a, plan_b)
            else:
                _insert_policy_version(conn, target_id)
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
        with pytest.raises(RuntimeError, match="refuses to discard"):
            command.downgrade(cfg, "dc_0016_controller_key_nonreuse")
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT version_num FROM public.alembic_version "
                        "WHERE version_num LIKE 'dc_%'"
                    )
                ).scalar_one()
                == "dc_0017_deploy_unit_state"
            )
    finally:
        engine.dispose()


# ── The ceiling lock (M2): real-PG races on the legacy settings ─────────────


def _race_under_the_settings_lock(  # type: ignore[no-untyped-def]
    engine: Engine, monkeypatch, first, second
) -> dict[str, str]:
    """Run `first` and `second` in two real sessions, `second` provably BLOCKED.

    `first` is gated INSIDE its transaction, after `_lock_deploy_settings` and
    after it has read the fleet state, and holds the advisory lock there. The
    test then starts `second` and waits until PostgreSQL reports its backend
    waiting on a lock (condition-based, no sleep as synchronisation) before
    releasing `first`. If the lock were missing, `second` would not block and
    the wait below would fail rather than pass by luck.
    """
    from dotmac_deployment_control.legacy_policy import LegacyPolicyRefusedError

    inside = threading.Event()
    release = threading.Event()
    original = control_service._fleet_state

    def gated(session, settings):  # type: ignore[no-untyped-def]
        fleet = original(session, settings)
        if threading.current_thread().name == "race-first":
            inside.set()
            if not release.wait(timeout=30):
                raise AssertionError("the first session was never released")
        return fleet

    monkeypatch.setattr(control_service, "_fleet_state", gated)
    sessions = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    outcomes: dict[str, str] = {}
    pids: dict[str, int] = {}
    errors: list[BaseException] = []

    def run(name: str, work) -> None:  # type: ignore[no-untyped-def]
        try:
            with sessions() as db:
                pids[name] = int(
                    db.execute(text("SELECT pg_backend_pid()")).scalar_one()
                )
                try:
                    work(db)
                    db.commit()
                    outcomes[name] = "ok"
                except LegacyPolicyRefusedError as exc:
                    db.rollback()
                    outcomes[name] = f"refused: {exc}"
        except BaseException as exc:
            errors.append(exc)

    one = threading.Thread(target=run, args=("first", first), name="race-first")
    two = threading.Thread(target=run, args=("second", second), name="race-second")
    try:
        one.start()
        assert inside.wait(timeout=20), "the first session never took the lock"
        two.start()
        deadline = time.monotonic() + 10
        while "second" not in pids and time.monotonic() < deadline:
            time.sleep(0.01)
        assert "second" in pids, "the second session never opened a backend"
        _wait_until_postgres_reports_lock(engine, pids["second"])
        release.set()
        for worker in (one, two):
            worker.join(timeout=30)
            assert not worker.is_alive(), "the settings-lock race deadlocked"
    finally:
        release.set()
    assert not errors, errors
    return outcomes


def _seed_two_legacy_targets(engine: Engine, ceiling: int):  # type: ignore[no-untyped-def]
    from tests.unit.test_deploy_unit_state import FakeSource, _bound_target, _set

    source = FakeSource(legacy=True)
    refs = [f"dotmac-erp-v2/production/race-{uuid.uuid4().hex[:8]}" for _ in range(2)]
    with Session(engine) as db:
        _set(db, "legacy_env_file_allowed_targets", refs)
        _set(db, "legacy_env_file_ceiling", ceiling)
        targets = [_bound_target(db, source, ref=ref) for ref in refs]
        db.commit()
    return source, [target.id for target in targets]


def test_concurrent_legacy_enables_at_the_ceiling_admit_exactly_one(
    isolated_migrated_scratch: tuple[str, str, str],
    _module_audit_actions: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two enables race for ONE ceiling slot: exactly one wins, the other gets the
    typed refusal, and the enabled count never exceeds the ceiling."""
    from tests.unit.test_deploy_unit_state import _enable

    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url, future=True)
    try:
        source, (first_id, second_id) = _seed_two_legacy_targets(engine, ceiling=1)
        outcomes = _race_under_the_settings_lock(
            engine,
            monkeypatch,
            lambda db: _enable(db, first_id, source),
            lambda db: _enable(db, second_id, source),
        )
        assert outcomes["first"] == "ok"
        assert outcomes["second"].startswith("refused:")
        assert "ceiling" in outcomes["second"]
        with Session(engine) as db:
            rows = db.execute(
                text(
                    "SELECT target_id, state FROM mod_deploy.legacy_env_policy_versions"
                )
            ).all()
            ceiling = db.execute(
                text(
                    "SELECT value FROM mod_deploy.deploy_settings "
                    "WHERE setting_name = 'legacy_env_file_ceiling'"
                )
            ).scalar_one()
        assert [(str(t), s) for t, s in rows] == [(str(first_id), "enabled")]
        assert ceiling == 1
        assert sum(1 for _, s in rows if s == "enabled") <= ceiling
    finally:
        engine.dispose()


def test_a_concurrent_retirement_and_ceiling_raise_do_not_lose_an_update(
    isolated_migrated_scratch: tuple[str, str, str],
    _module_audit_actions: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A retirement (ceiling - 1) races an attended raise (ceiling + 1 step).

    Serialised, the retirement takes 1 to 0 and the raise then goes 0 to 2. A
    lost update would leave the retirement's stale write, or the raise's, as the
    final value; both orders of that bug end somewhere other than 2.
    """
    from dotmac_deployment_control.legacy_policy import LegacyRetirementEvidence
    from tests.unit.test_deploy_unit_state import _ATTENDED, _cmd, _enable

    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url, future=True)
    try:
        source, (first_id, _second_id) = _seed_two_legacy_targets(engine, ceiling=1)
        with Session(engine) as db:
            _enable(db, first_id, source)
            db.commit()

        def retire(db: Session) -> None:
            control_service.retire_legacy_policy(
                db,
                control_service.RetireLegacyPolicyCommand(
                    command_id=_cmd(),
                    target_id=first_id,
                    evidence=LegacyRetirementEvidence(True, True, True),
                    approval=_ATTENDED,
                ),
            )

        def raise_to_two(db: Session) -> None:
            control_service.set_deploy_setting(
                db,
                control_service.SetDeploySettingCommand(
                    command_id=_cmd(),
                    name="legacy_env_file_ceiling",
                    value=2,
                    approval=_ATTENDED,
                ),
            )

        outcomes = _race_under_the_settings_lock(
            engine, monkeypatch, retire, raise_to_two
        )
        assert outcomes == {"first": "ok", "second": "ok"}
        with Session(engine) as db:
            final = db.execute(
                text(
                    "SELECT value FROM mod_deploy.deploy_settings "
                    "WHERE setting_name = 'legacy_env_file_ceiling'"
                )
            ).scalar_one()
        assert final == 2
    finally:
        engine.dispose()


def test_dc_0017_fixes_the_namespace_env_once_set(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    """R5-2: a trigger, not just Python: NULL -> value once, then fixed."""
    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            target_id = _insert_target(conn)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE mod_deploy.deployment_targets "
                    "SET bao_environment = 'prod' WHERE id = :id"
                ),
                {"id": target_id},
            )
        for value in ("'staging'", "NULL"):
            with pytest.raises(DBAPIError, match="fixed once set"):
                with engine.begin() as conn:
                    conn.execute(
                        text(
                            "UPDATE mod_deploy.deployment_targets "
                            f"SET bao_environment = {value} WHERE id = :id"
                        ),
                        {"id": target_id},
                    )
        # Unrelated updates, and re-writing the same value, are untouched.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE mod_deploy.deployment_targets "
                    "SET bao_environment = 'prod', record_version = record_version + 1 "
                    "WHERE id = :id"
                ),
                {"id": target_id},
            )
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT bao_environment FROM mod_deploy.deployment_targets "
                        "WHERE id = :id"
                    ),
                    {"id": target_id},
                ).scalar_one()
                == "prod"
            )
    finally:
        engine.dispose()


def test_dc_0017_refuses_downgrade_while_a_namespace_env_is_set(
    isolated_migrated_scratch: tuple[str, str, str],
) -> None:
    from alembic import command
    from alembic.config import Config

    admin_url, _, _ = isolated_migrated_scratch
    engine = create_engine(admin_url)
    try:
        with engine.begin() as conn:
            target_id = _insert_target(conn)
            conn.execute(
                text(
                    "UPDATE mod_deploy.deployment_targets "
                    "SET bao_environment = 'prod' WHERE id = :id"
                ),
                {"id": target_id},
            )
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "alembic"))
        cfg.set_main_option("version_locations", f"{KERNEL_VERSIONS} {DEPLOY_VERSIONS}")
        with pytest.raises(RuntimeError, match="OpenBao namespace-env"):
            command.downgrade(cfg, "dc_0016_controller_key_nonreuse")
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text(
                        "SELECT version_num FROM public.alembic_version "
                        "WHERE version_num LIKE 'dc_%'"
                    )
                ).scalar_one()
                == "dc_0017_deploy_unit_state"
            )
    finally:
        engine.dispose()
