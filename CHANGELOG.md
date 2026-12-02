# Changelog — dotmac-deployment-control

All notable changes to the `dotmac-deployment-control` distribution. This package
follows [Semantic Versioning](https://semver.org). Pre-1.0 (`0.x`, incl. this
alpha) the surface is still settling — a `0.MINOR` bump may carry breaking
changes, each called out here.

## 0.1.0a19 (declared, unpublished) — the authorization envelope in the target-API materials

Additive. The v1 and v2 contract files and the `/1` materials check are unchanged.
Design a32551c2 (WP10a sweep, AB9-C). Approved by Michael: Q-W1, Q-W7 and W-WP10a-1..9 (Gate 2 record v287).

- `target_api_v3`: materials schema `dotmac.deploy_target_materials/2` adds the
  pending key `authorization_envelope`, the rollout's `AuthorizationEnvelopeV2`
  exactly as stored at `request_rollout`. `check_materials_shape_v2` runs the same
  structural check as `/1` (one parametrised body) plus the join: the envelope is
  canonical, its digest equals the signed dispatch statement's
  `authorization_envelope_digest`, `authorization_id` and `plan_id`
  (`authorization_plan_id`) agree, and the terms the dispatch copies are equal.
  Eight closed refusal codes: `authorization_envelope_malformed`,
  `authorization_envelope_not_canonical`, `authorization_digest_missing`,
  `authorization_digest_mismatch`, `authorization_id_mismatch`,
  `authorization_plan_mismatch`, `authorization_term_mismatch`,
  `dispatch_statement_malformed` (strict parse of the dispatch statement).
- The envelope is public and signed by the existing authorization identity: no new
  trust root, key or capability. Signatures and the validity window stay the
  verifier's checks (agent, Foundation, CP attester).
- Resolve facts: `HostAdmissionVerificationContextV1` gains `execution_facts`
  (`FoundationExecutionContextV1`: product_code, environment, target_id,
  target_ref, operation, release_ref, rollout_ref, plan_id,
  approval_decision_ref, control_plan_digest, execution_sequence, attempt_no),
  derived by `foundation_consumption.execution_context_facts` from the stored
  authorization and dispatch through the function that produces the finalizer's
  receipt, after checking that the stored dispatch names the stored authorization (as consume does). It is not part of `context_digest` (a pure function of the stored pair
  that the dispatch digest already commits to). No table or schema change.
- Trust in `execution_facts`: they are NOT signed by Control. In transit they rest
  on CP's response signature (v1/v2 sign only the body sha), and they are
  non-authorizing: consume re-derives everything under locks and the finalizer
  compares them to the verified pair. Foundation's fresh-facts check against them is
  a stored-pair consistency check; liveness (revocation, supersession, cancel) is
  enforced only at consume. The resolve body schema is pinned in the vectors
  (`execution_facts.resolve_body`). A consumer calls only `/2` (no `/1` fallback)
  and refuses before the lease when the envelope is absent.
- The `/2` join compares Control's own `_authorization_projection` /
  `_dispatch_authorization_projection` pair over a strictly parsed
  `DispatchStatementV1` (18 terms, strict types), after the specific-code checks.
- Signatures in the vectors are unpadded base64url (what CP custody emits and the
  agent decodes); `is_denied_identity_key` refuses the unpadded, padded and
  standard spellings.
- `contract/target_api_v3.json` (the AB9-C vectors; real Ed25519 signatures under
  test-only keys that are listed in `denied_identity_keys` and refused as a pinned
  identity by `is_denied_identity_key`): the signed pair, materials ok/idle/refused,
  the agent's pre-lease verification cases, and the execution-facts vectors.
  target_api_v3.json sha256 5b68abdf2969c9f9d4d72059c9db039188d986463dfa6edbeb8ddab0c17e3196.
- The example plan binding carries `secrets_namespace` and `secrets_environment` (required whenever roles are bound); `materials.secrets_naming` pins the derived OpenBao namespace and AppRole names.
- Every `deploy_binding` in the file is the a19 shape (16 keys: split lease `lease_max_seconds`, `dispatched_job`, `jobs`, `job_binding_names`) and the builder runs `check_deploy_binding` on all of them. The unrelated-key negative control is a denylist value only, never a pin.
- The installed-wheel canary also checks that the v3 file ships.
- Small a19 follow-up (Michael's ruling; still 0.1.0a19, unreleased):
  - Lease routes: `check_request`, `parse_target_path`, `target_path` and
    `check_route` now admit the v2 additions (`target_api.ENDPOINTS_V2_ADDED`, i.e.
    `lease/renew`; `target_api_v2.ENDPOINTS_ADDED` is the same object) with v1's
    strictness. v1 `ENDPOINTS` and the v1/v2 contract files are byte-unchanged;
    `lease_requests` in the v3 file replays all five lease routes and the refusals.
  - DR3/DR5 Slice B (design 21a69998): the target admission-policy writer
    (`set_/revise_target_admission_policy`) and both admission entry points
    (`resolve_host_admission_context`, `admit_and_consume_host_admission`) refuse
    `admission_policy_audience_scope_mismatch` unless a production-class target uses
    exactly `dotmac-deployment-foundation/production_governed_deploy` and every other
    target does not. A target is production-class when
    `(bao_environment or default_secrets_environment(environment)) == "prod"`, so a
    target registered before `bao_environment` existed (NULL) is classified by its
    environment (`production` and `prod` map to `prod`). Expand-only: no table,
    migration or wire change. Revocation is by policy revision, not by rotating an
    audience suffix: the match is exact, so the audience value cannot be rotated.

## 0.1.0a18 (published 2026-11-25) — build-once generic deploy contract

Additive and off by default: nothing here is reached unless a caller opts in,
and a plan proposed without a deploy binding keeps its exact snapshot and digest.

- `deploy_unit`: parser and validator for `deploy/deploy-unit.toml`, schema
  `dotmac.deploy_unit/1` (typed params with a value grammar that refuses what
  Foundation's env-file parser would alter and anything secret-shaped,
  `secret_ref` pointers, `[[bindings]]`, `[[companions]]`, `[image]`,
  `[legacy_env_file]`) and the canonical `params.env` render and digest.
- `image_policy`: `source = "transfer"` by default (an absent `[image]` means
  transfer); `pull` only for a repository on the `public_pull_repositories`
  allowlist, which is empty by default; a transferred image must be planned on
  the `127.0.0.1` loopback repository with the same path and the same digest.
- `legacy_policy`: the M11 `[legacy_env_file]` invariants L1-L5 and L8 as pure
  transitions (sha fixed at enable, secret names only, names only shrink,
  enabled-target ceiling starting at 0, one expiry, attended extension, full
  retirement that decrements the ceiling).
- `deploy_binding`: `ProposePlanCommand.deploy_binding` freezes
  `params_env_digest`, the pinned image references and digests, `image.source`,
  the loopback repository, the legacy policy version/sha/names, the companion
  order and the lease TTL (1..3600 seconds) INSIDE the plan snapshot, so the
  approval covers them. `DeploymentSet` carries one `set_digest` and releases the
  companion only after the primary is healthy.
- `reconcile`: the rule that issues a reconcile marker for a lease that expired
  unreleased only on a verified read-only observation that matches the last
  committed or the planned release.
- `dc_0017_deploy_unit_state` (expand-only, three tables): `deploy_settings`
  (mutable; each change records its approver and register line),
  `legacy_env_policy_versions` and `deployment_sets` (append-only evidence).
  Downgrade refuses while either evidence table has rows. The catalogue extent
  is now 25 tables and 273 columns; `contract_version` is the kernel's manifest
  contract and is unchanged.
- Commands and reads that persist the value layer: `set_deploy_setting`,
  `enable_legacy_policy`, `revise_legacy_policy`, `extend_legacy_policy`,
  `retire_legacy_policy`, `legacy_plan_binding`, `create_deployment_set`,
  `get_deploy_settings`, `get_legacy_policy`, `get_deployment_set`,
  `list_deployment_sets`, `approve_deployment_set`. `propose_plan` DERIVES the
  deploy binding from the re-verified descriptor and the STORED pull allowlist
  and legacy policy; a caller supplies only the lease TTL and loopback port.
- `[legacy_env_file]` is DEFAULT-DENY, keyed by TARGET: accepted only for a
  target on the setting `legacy_env_file_allowed_targets` (empty by default) and
  always refused for a descriptor under `deploy/companion/`.
- Control DERIVES the whole plan binding at propose from the re-verified
  descriptor and its stored state (params digest from the canonical render,
  images, active bindings, companion order, legacy part). A caller supplies only
  the lease TTL and loopback port. A descriptor-backed target cannot be planned
  without them, and cannot drop its descriptor.
- A deployment set is validated against the primary descriptor's companions,
  and `approve_deployment_set` binds one approval decision to the set digest.
  A set alone confers no approval.
- The descriptor digest is computed by Control (`DeployUnitDigestV1`) and bound
  into the plan; a descriptor-declared digest is refused.
- Operator surface: `/deployment-sets` and `/deploy-settings` pages.
- `target_api`: the target-API contract, owned by Control and shared by the deploy
  agent and Platform CP (signed request and response messages, header names, the
  closed route and verb table, unpadded base64url, the target ref as three path
  segments, `issued_at` and nonce rules, the materials schema
  `dotmac.deploy_target_materials/1` and the env names). Package data
  `contract/target_api_v1.json` holds the shared vectors; Control's functions
  reproduce every one. The agent vendors the file byte-for-byte and pins its
  digest: target_api_v1.json sha256 2e02f2ca295ee531d819d8c09aa7887ed4801c6272e60dd8b2c151d21929a907. A change is a `_v2` file and a new
  release.
- `target_api` v2 (additive, v1 untouched): `contract/target_api_v2.json` pins the
  job-plan and lease additions on top of the unchanged v1 wire: the plan binding
  keys `jobs`, `dispatched_job` (params keyed by MATERIAL), `job_binding_names`,
  `secrets_namespace`/`secrets_environment`, the split lease (`lease_ttl_seconds`
  per grant 120..900, `lease_max_seconds` total to 10800), the `run_job` operation
  and image source `present`, the observation kind `job` with its kind/operation
  refusals, the lease routes (`acquire`, `covers`, new `renew`, `release`,
  `standing`) with a reference ledger, the PoP-signed agent observation envelope
  (kind deploy|reconcile|job, ingested by `record_observation`), the domain
  separation of a request message from an observation envelope, and the
  host-admission attestation-pair format with Control's own `verify_attestation_pair`. CP and the agent vendor it next to v1 and pin
  its digest: target_api_v2.json sha256 4d847889d516d0613e0214c7b24c718ec9828c661be8bd0170b24a8e3da9be33.
- Contract hardening (architect r4): `request_credential_id` is the one way to
  look the credential up (an absent or repeated header is refused) and
  `check_request` requires the id it finds to equal the looked-up one;
  `check_response` is the client half (path and request nonce, exactly one
  canonical response signature, unsigned 413/429/5xx as `cp_unreachable`);
  `audit_router_source` also requires `request_credential_id`, `signed_message`
  and `nonce_ledger_key` and refuses literal `X-Dotmac-` names. Vectors cover
  repeated headers and the response check.
- Contract hardening (architect r3): `check_request` is the one server-side
  coordinate check (header target == path target == the credential's target, the
  closed verb, empty query, all headers, nonce, skew, canonical signature) with a
  negative vector for each; `audit_router_source` lets Platform CP assert it uses
  it. The nonce ledger is specified (scope `deployment.target_request_nonce.v1`,
  key `(credential_id, nonce)`, permanent). Base64url must round-trip; request
  bodies refuse duplicate JSON keys. Materials define `pending`, drop `roles` and
  `previous_app_image`, and cross-check `dispatch_id`, `target_ref`, product and
  plan digest against the signed statement and the snapshot. The plan binding
  carries the roles (derived from the verified descriptor, sorted) and names the
  primary service, so there is no single-image fallback. A descriptor-backed
  target's ref must be `<product_code>/<environment>/<host>`. The vector file's
  published test keys are refused at enrolment.
- A material whose name says it is a secret (`PASS`, `PWD`, `SECRET`,
  `TOKEN`, `CREDENTIAL`, `DSN`, `SALT`, `COOKIE`, `PRIVATE_KEY`, `API_KEY`,
  `*_KEY`) may only be a `path` param; refused at
  descriptor parse. `secret_ref` is DERIVED (`bao://<ns_env>/<secrets_namespace>/kv/<role>/
  <lower(name)>`, e.g. `bao://prod/erp/kv/app/db_password`), never stored. The
  OpenBao names follow the approved `<env>/<product>` layout, not Control's raw
  identities: `secrets_namespace` is a REQUIRED descriptor field (the `<product>`
  segment), and the namespace-env (`prod`, `staging`) is fixed on the target at
  registration (`deployment_targets.bao_environment`, accepting either CP
  spelling of production) and never sent in a dispatch. The AppRole name is
  `<secrets_namespace>-<ns_env>-<role>` (`erp-prod-app`). Propose refuses a job
  material nothing in the plan supplies; the legacy exit-pre-staged claim is
  derived from the descriptor, not an operator flag. The legacy part of the plan binding carries
  `expires_at`.

## 0.1.0a17 (published 2026-10-01) — permanent controller-key nonreuse

- Rehearsal-issuer issuance refuses a controller fingerprint already bound to
  any lease, including a revoked or spent authorization on another target or
  plan. Exact same-command replay remains idempotent; a new lease does not
  release a previous controller-key binding.
- `dc_0016_controller_key_nonreuse` adds a global unique constraint to the
  append-only ledger. It serializes concurrent inserts across targets and
  fails the migration on historical duplicate fingerprints without modifying
  them. Downgrade refuses while the ledger has rows.

## 0.1.0a16 (published 2026-09-26) — cancel_plan decides "no rollout" under the target and plan locks

- `cancel_plan` now loads its plan through `_load_plan_with_target_for_update`
  — the target row FOR UPDATE, then the plan row FOR UPDATE, the same order
  `request_rollout` and `revoke_plan_approval` already take — before checking
  status or querying for an existing rollout. Previously the handler read the
  plan with a plain, unlocked `_load_plan`, so a concurrent `request_rollout`
  could commit a rollout between cancel's check and its write, leaving a
  CANCELLED plan with a live rollout.

## 0.1.0a15 (published 2026-09-25) — one Foundation V3 execution consumption

- `admit_and_consume_host_admission` now requires an `execution` argument and
  consumes the exact Control authorization/dispatch pair a Foundation V3
  execution presents, once, atomically with standing re-validation; a replay
  refuses, and committed evidence is read back with
  `lookup_foundation_execution_consumption` in a new post-commit session.
- The host observation id is the dispatch id string, exactly as Foundation and
  Platform CP compare it (ADR-0073); no grammar is translated.
- Consumption refuses any plan whose frozen purpose is not
  `foundation_execution`, before any marker is written.
- Execution plan and descriptor digests are compared as parsed values.

## 0.1.0a15 (published 2026-09-25) — frozen Control plan purpose

This change requires the next release coordinate `0.1.0a15`; version
allocation and publication ledger updates belong to the release process.
Stop every `0.1.0a14` process at migration time: until they stop, `a14` code
against the migrated database still treats historical approved plans as
issuer-eligible.

- New public `ApprovedPlanRefusalCode` members: `wrong_plan_purpose` (an
  approved rehearsal-issuer plan is not a Foundation execution plan) and
  `plan_purpose_inconsistent` (the row's purpose column, frozen snapshot marker
  and digest disagree, so it cannot be trusted to name its own purpose).
  `PlanView.purpose` is display-only.

- A plan now freezes a closed `foundation_execution` or
  `rehearsal_issuer_operation` purpose. New snapshots include that purpose in
  the Control plan digest. This intentionally changes the digest of newly
  proposed ordinary Foundation plans; historical snapshots and digests are
  retained as written and migration `dc_0015_plan_purpose` classifies only
  those historical rows as `foundation_execution`.
- A rehearsal-issuer plan can receive standing approval and issue the C1
  authorization only for an active rehearsal target and approved `deploy`
  operation. Foundation rollout, approved-plan lookup, authorization, dispatch,
  and dispatch consumption refuse that purpose at their own boundaries.
- The database constrains the closed purpose set and prevents changing a
  persisted plan's purpose or snapshot marker. Migration revokes outstanding
  pre-purpose rehearsal-issuer authorizations with a durable revocation ref;
  issuer issuance replay, standing and consumption require issuer purpose.
  Downgrade refuses while any post-migration purpose-marked plan exists.

## 0.1.0a14 (published 2026-09-23) — Control's real issuance boundary for the rehearsal-issuer contract

DB-backed issuance, revocation, staged consumption and standing for C1's
`rehearsal_issuer_authorization` contract (the section immediately below).
Closes the exact defect that motivated this whole redesign: a prior CP-side
design derived A6.4 values itself and invented a same-process "harness
witness" object, empirically forgeable two ways (`dataclasses.replace()` on a
legitimate binding, and importing the "private" sentinel that guarded it from
outside its own module). This module is the correction — Control owns the
whole lifecycle, backed by a durable ledger.

### Added

- `rehearsal_harness_evidence.py` — a pure, signature-verified way to know a
  lease presentation came from the disposable rehearsal harness, mirroring
  `authorization_v3.HealthEvidenceVerifier`'s pattern exactly; a verifier's
  boolean answer replaces the forgeable witness. `RehearsalHarnessEvidenceDigestV1`
  (`digests.py`) is a RECEIVED, never-computed digest over its canonical bytes.
- `RehearsalIssuerAuthorizationRecord` (migration `dc_0014_rehearsal_issuer_ledger`)
  — a durable `issued → spent | revoked` ledger, a SIBLING of `RehearsalGrant`
  for a different authority (operating the issuer, not a provoked act once it
  already stands): one `SELECT ... FOR UPDATE` lock, a BEFORE UPDATE trigger
  making terminal rows immutable, a CHECK tying `state` to its evidence
  columns, and `UNIQUE(lease_id)` — a revoked lease is not reusable; a genuine
  retry presents a new lease id.
- `install_rehearsal_issuer_security`/`issue_rehearsal_issuer_authorization_for_plan`/
  `revoke_rehearsal_issuer_authorization`/`stage_rehearsal_issuer_consumption`/
  `rehearsal_issuer_standing_for` (`rehearsal_issuer_issuance.py`) — the
  install-once protected-composition boundary (no public function accepts a
  verifier as a per-call parameter) and the five lifecycle operations.
  Issuance derives every A6.4 value from the plan's OWN standing terms
  (`service._standing_plan_terms`, extracted for this reuse) — never from a
  caller — and refuses unless the resolved target's environment is exactly
  `REHEARSAL_ONLY_ENVIRONMENT` and its authorized operation is `"deploy"`.
- An independent adversarial review of the merged design, run twice (a full
  pass, then a limited re-review of the corrected diff), found and closed
  seven real gaps CI could not catch on its own: (1) `rehearsal_issuer_standing_for`
  resolved a real subject from a presented statement's own claimed
  plan/target even with no matching ledger row, contradicting its own
  documented contract — standing now requires the ledger row to exist AND
  byte-match; (2) the two mutating functions accepted a caller-supplied clock,
  unlike every other mutating function in this package — removed; (3)
  consumption never compared its presented harness evidence against the
  evidence used at issuance, so replaying issuance's own evidence always
  worked — closed with `STALE_HARNESS_EVIDENCE`, refusing a byte-identical or
  non-later (`<=`) presentation; (4) the post-issuance "signer identity
  re-check" compared the minted envelope's statement against the same object
  used to build it, which can never disagree — replaced with genuine
  cryptographic self-verification against the installed verifier; (5) neither
  issuance nor consumption checked `TargetStatus.ACTIVE` — added; (6) the
  issuing session could read its own uncommitted ledger row as valid standing
  — closed with `STANDING_REQUIRES_COMMITTED_SESSION`, refusing standing on a
  session with an open transaction; (7) the `<=` boundary above was
  originally `<`, admitting equal-timestamp-but-distinct evidence as
  "later" — tightened.

## 0.1.0a14 (published 2026-09-23) — the protected rehearsal issuer's authorization contract

A pure, standalone typed contract (`dotmac_platform_control_plane` ADR-0013
amendment A6.4, Gate 0/Gate 1 of the ADR-0070/ADR-0013 build-once programme).
No transport, secret handling, migration or wiring — this PR adds the type
only.

### Added

- `RehearsalIssuerAuthorizationStatementV1`/`RehearsalIssuerAuthorizationV1`
  (`dotmac_deployment_control.rehearsal_issuer_authorization`) — authority to
  operate the protected, disposable rehearsal issuer for one bounded lease.
  Distinct from `rehearsal_grant.py`'s `RehearsalGrantV1` (which authorizes
  one provoked act once the issuer already stands) and from the ADR-0013
  §5-6 bootstrap launcher for the real operator-authorization issuer, which
  this module does not touch, retire or weaken.
- A6.4's five derived values (target, desired state, profile digest,
  authorized images, execution-plan inputs) are each bound together with a
  typed `A6ProvenanceKind` (`DERIVED`/`OVERRIDE`, closed at two members, no
  third "silent" state) — an `OVERRIDE` requires a non-empty, caller-supplied
  reason, refused as malformed if missing or if present on a `DERIVED` value.
  `desired_state_digest` is parsed with `digests.PlanDigestV1` (Control's own
  frozen desired-state snapshot digest), `profile_digest` with
  `digests.DescriptorDigestV1` (the Foundation's descriptor digest, the same
  type `AuthorizationStatementV3` already carries alongside `plan_digest`),
  `authorized_image_digests` with `digests.ImageDigestV1` per entry, and
  `execution_plan_digest` with `digests.ExecutionPlanDigestV1`.
- `REHEARSAL_ONLY_ENVIRONMENT` — `environment` may equal exactly this one
  value, validated unconditionally in `__post_init__`; a structural
  non-production guard rather than a naming convention.
- `single_use_reference` is a PER-LEASE replay coordinate (same discipline as
  `rehearsal_grant.py`'s field of the same name), deliberately not a
  one-time lifetime instance — composing with, rather than weakening, the
  ADR-0013 §5-6 bootstrap's true single-use property.
- `controller_fingerprint` and the signer's `public_key_fingerprint` are two
  independently refusable terms, so a compromised controller and a
  compromised signing key are each independently detectable.
- `REHEARSAL_ISSUER_PURPOSE = "deployment_rehearsal_issuer"`, distinct from
  every other purpose this package exports — proved by a test that DERIVES
  the full inventory from `dotmac_deployment_control.__all__` at test time
  rather than a hand-maintained list, after independent review found the
  first version's hand-maintained list covered 5 of at least 7 real purposes
  while its own test name claimed exhaustiveness. A second review pass then
  found the derived scan itself still missed
  `host_attester_enrolment.HOST_ATTESTER_ENROLMENT_PURPOSE`, because that
  constant — unlike every sibling purpose — was never re-exported at the
  top-level package; fixed by re-exporting it there (`__init__.py`), which is
  what makes the scan's "a future purpose is covered automatically" claim
  true rather than caveated.
- 20 refusal codes (`RehearsalIssuerAuthorizationRefusalCode`), one per
  binding, matching `rehearsal_grant.RehearsalGrantRefusalCode`'s own
  discipline. Three additions beyond the originally enumerated design, made
  under that same "one code per binding" rule and named in the module's
  docstring rather than silently applied: `DESIRED_STATE_MISMATCH` (the
  fifth A6.4 value had no dedicated mismatch code in the decided list),
  `RehearsalIssuerAuthorizationSubject.signer_public_key_fingerprint` (needed
  to make the decided `SIGNER_MISMATCH` refusal reachable at all), and
  `LEASE_MISMATCH`/`RehearsalIssuerAuthorizationSubject.lease_id` (`lease_id`
  was signed into the statement and never compared — caught in independent
  security review of the first version, commit `71915aa`).
- `issue_rehearsal_issuer_authorization`/`verify_rehearsal_issuer_authorization`/
  `rehearsal_issuer_standing`, mirroring `rehearsal_grant.py`'s function trio
  in shape and ordering discipline (authenticity, then window/revocation/
  replay, then subject term-by-term).
- This module is pure and performs no I/O. It cannot itself enforce that a
  verification subject was supplied by the disposable rehearsal harness
  rather than by the application under rehearsal — that remains a
  caller-side obligation, stated explicitly in the module's docstring.

## 0.1.0a14 (published 2026-09-23) — ADR-0073 authenticated host admission

### Added

- A distinct purpose-bound host-admission presentation credential and
  canonical signed presentation contract.
- A three-phase host-admission boundary, redesigned 2026-09-22 from an
  initial same-transaction prepare/finalize shape specifically to hold ZERO
  database locks during Foundation's out-of-process verification call (the
  original shape held a lock global to a host attester, not scoped to one
  target, for that call's entire duration — a real availability/recovery
  hazard, not an authorization gap). `resolve_host_admission_context`
  authenticates and resolves every current fact with plain, non-locking
  reads, returning a freely-copyable, non-authorizing
  `HostAdmissionVerificationContextV1` whose `context_digest` is Control's own
  canonical fingerprint over the complete resolved context. The caller then
  runs Foundation verification with no open transaction.
  `admit_and_consume_host_admission` re-authenticates with a fresh clock,
  re-locks everything fresh in the prior design's same canonical order,
  re-derives every fact, and refuses on any drift against the resolved
  context or against the caller-supplied
  `HostAdmissionForeignVerificationEvidenceV1` (Control's own DTO for
  Foundation's verification result — Control never imports Foundation's
  actual result type) before staging the existing replay marker.
  `HostAdmissionForeignVerificationEvidenceV1` is widened, alongside a new
  `HostAdmissionForeignRootV1` mirror of the trust-root identity fields, to
  carry every semantic fact Foundation reports it actually verified —
  `verified_host_identity`, `verified_observation_id`, `verified_package`,
  `verified_candidate_audience`, `verified_installed_audience`,
  `verified_candidate_root`, `verified_installed_root` — and
  `admit_and_consume_host_admission` compares all seven against the freshly
  re-derived context, refusing with the new
  `FOREIGN_EVIDENCE_SEMANTIC_MISMATCH` code on any disagreement. This closes
  the second half of the caller-supplied-expectation gap an independent
  review found on `dotmac_platform_control_plane`#192: a digest match alone
  proved only that Foundation echoed back what Control gave it, never that
  what Control gave it was the caller's genuine expectation.
- An install-once host-admission security seam. Trusted composition fixes the
  presentation verifier and clock at startup; both phases fail closed if
  startup wiring is absent, and it cannot be replaced.
- Append-only target-to-host associations and target admission-policy revisions,
  each with append-only closure/successor evidence and a separately mutable
  one-current projection. Admission derives truth from history and refuses
  absence, ambiguity, or projection drift without repairing it.
- Immutable one-to-one attestation-root descriptors and permanent subject lock
  rows. New enrolments and rotations require complete issuer/key/purpose/expiry
  metadata; legacy roots without it remain historical and refuse admission.
- A credential-retirement transition, distinct from revocation, which uses the
  same target-then-credential lock order and records the terminal transition in
  Control's append-only fact history.

### Changed

- Dispatch consumption keeps the existing Kernel scope and dispatch-id key but
  now fingerprints the canonical dispatch + candidate-envelope + installed-
  envelope coordinate. The sole production caller is
  `admit_and_consume_host_admission`; rollback writes no marker and a
  committed replay remains spent.
- Every credential transition uses target-then-credential lock ordering, and
  trust-root writers serialize through permanent subject rows.
- The standalone Alembic verification assembly now installs explicit Kernel
  prerequisite bindings before loading module revisions, so clean-room
  migrations prove the real idempotency-ledger and platform-audit dependencies
  rather than relying on ambient registration.

No release version is allocated by this source change.

## 0.1.0a13 (published 2026-09-12) — a trust-root binding a consumer can read, and refusals it can tell apart

Published by run `34687474025` from protected main `817395488639`; independent
verify run `34687542590` fetched both artifacts from the registry by name,
matched their recorded digests, installed and imported the wheel in a clean
read-only consumer environment, drove all fifteen behavioural canaries against
that installed artifact, and only then wrote the annotated tag. Exact
coordinates and the adoption disposition are recorded in
`docs/published-versions.json`.

### Added

- `AttestationBindingV1`, a typed, frozen, `slots=True` public read-only copy
  of the durable registry's answer — never an ORM object, never carrying
  `key_custody_pointer`, never a second authority. It is derived from
  `resolve_current_root`, which is itself derived from the append-only
  `attestation_enrolments`/`attestation_fingerprint_closures` tables;
  `attestation_current_roots` accelerates that read and never decides it.
- Three distinguishable refusals where `resolve_current_root` previously
  returned `None` at five separate points, only one of which was absence.
  The others were security-relevant — a projection resolving to a different
  subject or custody domain, a pointer naming a closed fingerprint, and more
  than one open enrolment for a subject — and all were flattened into the
  same value that also means "nothing is enrolled here"; a verifier reading
  `None` as "no root yet, bootstrap is fine" would have treated a
  substituted, revoked or disputed registry as a clean slate. The result is
  now a type that cannot carry both a root and a refusal, or neither:
  `ABSENT`, `REGISTRY_DISAGREEMENT`, and `DRIFT`. Ambiguity refuses rather
  than picking, and never newest-wins; projection disagreement refuses and
  does not repair on the read path; every fingerprint is recomputed from
  stored public-key material rather than trusted as a stored claim.
- `fingerprint_standing` carries the same guarantee: it counts open
  enrolments for the queried fingerprint's own subject before consulting the
  projection, so the two functions in this facade can no longer disagree
  about whether trust is in dispute.
- Six guards, each with a paired near-miss: no ORM object, session or row
  crosses the boundary; `key_custody_pointer` is unreachable by construction
  and its scan classifies by consumption rather than content (a docstring
  naming the column is not itself a violation, while an attribute access, a
  `getattr`, and a string lookup key all are); no caller-supplied root or
  identity; the read path never reconciles; multiple open roots refuse with
  `REGISTRY_DISAGREEMENT` specifically, paired against a genuinely absent
  subject returning `ABSENT`; and no writing registry call or session
  mutation appears in the module.

### Named open items, not resolved here

- Foundation's `public_key_base64` is padded standard base64; Control's
  `public_key_b64` is unpadded URL-safe. Control rejects any `=` outright and
  requires an exact canonical round-trip, so a key moved verbatim fails safe
  rather than being misread, and no two keys can share a fingerprint — but
  nothing states which side owns the conversion, and that contract is needed
  before Foundation consumes `public_key_b64`.
- `custody_domain` and `subject` are caller-supplied opaque strings; nothing
  derives them from authenticated state. Acceptable only because this module
  adds no network surface, so every caller is in-process — the PR that wires
  this facade to a Foundation or Platform network boundary must carry an
  authorization boundary.
- `fingerprint_standing` alone cannot detect "valid key, wrong subject"; a
  caller needing subject-bound standing must use `resolve_current_root`.
- The read-only guard matches by name, so an import alias, a `getattr`, or a
  call through a variable would evade it.
- When #51 landed no successor was allocated. `0.1.0a13` was subsequently
  allocated, published and independently verified; its immutable coordinates
  now live in `docs/published-versions.json`.

## 0.1.0a13 (published 2026-09-12) — a trust root is resolved from Control-owned state, and ambiguity refuses rather than picks

### Added

- A durable attestation trust registry (`dc_0011_attestation_registry`):
  `attestation_enrolments` and `attestation_fingerprint_closures`, append-only
  via `dc_0001`'s `refuse_evidence_rewrite` (no `WHEN`) plus `dc_0010`'s
  `refuse_evidence_truncate`, applied from day one; and
  `attestation_current_roots`, a derived projection whose only job is the
  database lock its primary key and CAS update provide — it stores nothing
  the append-only tables do not already establish. `reconcile_current_root`
  recomputes the same answer straight from the append-only truth and reports
  disagreement; `repair_current_root` makes the idempotent write that removes
  it. `closure_kind` stores `host_attester_enrolment.FingerprintStatus`'s own
  `REVOKED`/`SUPERSEDED` values directly, not a second parallel enum.
- Schema-enforced invariants rather than code-enforced ones:
  `uq_attestation_enrolments_fingerprint` is UNIQUE on `public_key_fingerprint`
  alone, deliberately not compounded with `custody_domain`, which is what
  makes one key holding both custody roles impossible rather than merely
  discouraged; `attestation_fingerprint_closures.fingerprint` is the PRIMARY
  KEY, so whichever of a concurrent revocation or supersession commits first
  takes the slot permanently, with no UPDATE path and so no un-revoke to
  express; fingerprints are derived and revalidated from stored public-key
  material on every write path, never trusted from a caller-supplied value;
  private keys stay OpenBao pointers (`key_custody_pointer`), and
  `require_custody_pointer`'s existing `bao://` shape check is now called by
  `enrol_root` and `rotate_root` before anything is written, so a malformed
  pointer is refused at the write boundary instead of entering the
  append-only table.
- Four PostgreSQL proofs that actually execute: concurrent enrolment,
  cross-role fingerprint reuse refused by the schema itself, rotation-versus-
  revocation commit ordering (including the two-thread race), and
  stale-reader snapshot behaviour — plus append-only sensitivity proofs and
  the current-root projection's drift/repair path.

### Changed

- `resolve_current_root` refuses cross-host and cross-domain substitution and
  ambiguity rather than ever picking one. `_derive_current_fingerprint`
  previously ordered by `enrolled_at` descending and `repair_current_root`
  persisted that choice, converting a transient registry inconsistency into
  durable state that later readers — including the reconciler meant to detect
  drift — would treat as settled. Both now refuse
  (`AMBIGUOUS_CURRENT_ROOT`) and write nothing when more than one enrolment is
  open for a subject. `resolve_current_root` also refuses, before any
  reconciliation runs, when the projection names a fingerprint that has since
  been closed — a projection row accelerates a read and must never
  independently establish standing.
- `rotate_root` now loads `supersedes_fingerprint`'s own enrolment as ground
  truth and refuses unless its `custody_domain`/`subject` match the requested
  pair, before any write — matching the pattern `revoke_root` already used —
  rather than trusting the corruptible `attestation_current_roots` projection
  to authorize closing a key permanently.
- The caller-supplied registry path is closed by convention, not structurally:
  `evaluate_enrolment`/`host_attester_standing` are renamed private
  (`_evaluate_enrolment`/`_host_attester_standing`), dropped from `__all__`,
  and their docstrings point at the registry-backed functions as the one real
  path. An AST guard fails the build if any function — present now or added
  later, public or not — accepts `active_by_host`/`known_fingerprints` under
  a name other than the two already-private ones, closing reintroduction
  under a fresh name even though the old import still works under the new
  name for any caller.
- The PostgreSQL platform-isolation canary job discovers every
  `tests/test_*_platform_isolation.py` file (`scripts/run_platform_isolation_
  canaries.py`) instead of naming one hardcoded file, refuses an empty
  discovery result, requires the database coordinate rather than skipping,
  and sets `REQUIRE_NO_SKIPS=1` — this module's own four-proof suite had been
  dead code, never executed by CI, until this change. `REQUIRE_NO_SKIPS=1`
  itself now converts a skip at the test's call stage and a whole module
  skipping itself at import time to failures, not only a setup-stage skip as
  before.
- The Foundation `OPERATIONS` vocabulary comparison, which always
  `importorskip`-ed because Foundation is never installed in this
  repository's CI, is now a cold-source check against Foundation's pinned
  source over HTTPS, reusing the existing step-vocabulary comparator rather
  than adding a second one.
- `dc_0011`'s `downgrade()` locks both append-only tables in ACCESS EXCLUSIVE
  MODE and raises rather than dropping either if it holds rows, matching
  `dc_0010`'s own convention for its append-only table; `attestation_current_
  roots` stays an unconditional drop, since it is a re-derivable projection
  and discards no evidence.

### Honestly open

- `custody_domain` has no DB-level CHECK constraint; the docstring prose was
  corrected rather than the constraint added.
- `_evaluate_enrolment`/`_host_attester_standing` are private by convention
  only — Python enforces nothing about a leading underscore. Full retirement
  is a separate, not-yet-authorized slice.
- These `0.1.0a13` bytes do not make Control the authority in production: no
  route calls either the new registry or the old evaluators. It builds a
  correct authority alongside an unretired one; that cutover is tracked
  separately and must not be assumed from this merge.

## 0.1.0a13 (published 2026-09-12) — a V3 authorization binds Platform Health's evidence digest and never its own

### Added

- `AuthorizationStatementV3` (`authorization_v3.py`), a new type alongside
  the unchanged, still-published `AuthorizationStatementV2` — no field is
  added to V2 and no refusal code is repurposed. It carries V2's exact terms
  plus `health_evidence_digest`, `required_component_roster`,
  `health_evidence_evaluated_at`/`valid_until`, and `control_plan_digest`,
  implementing ADR-0070's 2026-09-07 amendment: verify Platform Health's
  inner signature, bind its digest and exact required-component roster
  together with target/environment/product/rollout/approval, and freeze a
  signed successor statement — without importing `dotmac_platform_health` or
  recomputing health.
- `control_plan_digest`, identifying the bound statement as a whole and
  never appearing inside the bytes it digests: `control_plan_digest_preimage`
  is the single builder, applies the exclusion as a set-difference filter
  over `CONTROL_PLAN_DIGEST_EXCLUDED_FIELDS` rather than an assembled dict,
  and re-asserts the filter held before returning.
- Health evidence arrives through Control's own wire contract
  (`parse_signed_health_evidence_document`), since Platform Health's
  `SignedHealthEvidence` has no serialization of its own; Control's
  `HealthEvidenceDigestV1` is a received digest, not a second canonicalizer.
  The injected `HealthEvidenceVerifier` is a second, purpose-separated port
  alongside the existing `AuthorizationVerifier`, since Platform Health's own
  `HealthEvidenceSignature` carries no purpose or key-fingerprint field.
- `verify_authorization_envelope_v3` compares the signed statement against a
  caller-declared `AuthorizationSubjectV3` term by term. `ROLLOUT_MISMATCH`
  and `EXECUTION_SEQUENCE_MISMATCH`, checked and raised separately, name
  Control's existing `(rollout_ref, execution_sequence)` coordinate — no new
  `Lease` type is introduced. `required_component_roster` is checked against
  the evidence's own independently signed roster at issuance, never against
  a value the same caller also supplies unchecked.

### Fixed

- `issue_authorization_envelope_v3` was hashing the caller's raw field
  mapping while `verify_authorization_envelope_v3` recomputed over
  `AuthorizationStatementV3.as_mapping()`'s canonical form — an untampered,
  genuinely-issued statement therefore failed its own re-derivation the
  moment a caller's image order differed from the canonical one. Fixed by
  parsing a placeholder statement first and deriving `control_plan_digest`
  from that parsed statement's own `as_mapping()`, so issuance and
  verification always hash the identical representation.
- `ROLLOUT_MISMATCH`/`EXECUTION_SEQUENCE_MISMATCH` replace an earlier
  `LEASE_MISMATCH`: Foundation already owns the real lease
  (`HostLease.v2`, carrying a mandatory `authorization_run_id` and bound at
  execution time through that field), and no authorization contract anywhere
  carries a `lease_id`. `LEASE_MISMATCH` named the wrong concept; the
  comparison itself is unchanged, only the name and the per-field
  granularity of the refusal moves.

### Not changed, deliberately

- **The admit control is fixture-shaped and says so.** Tests bind against a
  value mirror of `canonical_health_evidence_bytes`'s documented encoding,
  never an import, since Control must not depend on
  `dotmac_platform_health`. No real Platform Health service, real key, or
  real Foundation verifier is exercised; the genuine end-to-end proof comes
  after Foundation is frozen and built once.
- A single caller who builds the evidence bytes, sets
  `required_component_roster` to match exactly, and attaches a fabricated
  signature is refused with `EVIDENCE_SIGNATURE_INVALID`; the converse arm
  swaps in an always-`True` verifier stub and passes, proving the refusal
  depends on the verifier doing real work.
- `product_code` and `environment` are bound, inherited from the already
  published `AuthorizationStatementV2` rather than invented for V3.
  Foundation's descriptor and execution-plan contracts carry neither, and
  that asymmetry predates V3; whether Foundation should independently
  declare them for cross-validation is a named Foundation follow-up.
- The key-eligibility/revocation registry ADR-0070 assigns to Control is not
  built here — the injected `HealthEvidenceVerifier` protocol is the seam; a
  registry-backed implementation is a service/assembly concern.
  `EVIDENCE_FUTURE_DATED` exists as a code with nothing raising it: the ADR
  assigns future-dating to Foundation against its own clock, so it is
  named-but-unwired rather than guessed at.

## 0.1.0a13 (published 2026-09-12) — host-attester enrolment and rotation

### Added

- `host_attester_enrolment.py`: the issuing-side contract binding a Fleet
  `host_id` to an attester incarnation, where the incarnation IS the
  attester-key fingerprint rather than a second, independently authored
  field. `evaluate_enrolment` refuses fingerprint reuse across hosts, reuse
  by the same host of its own prior (superseded) key, and any re-enrolment
  of a revoked fingerprint — permanently, with no operation in this module's
  surface that reverses a `SUPERSEDED`/`REVOKED` status. `host_attester_
  standing` answers, from a caller-supplied registry snapshot, whether a
  fingerprint is currently the enrolled attester for a host. At the time
  this module landed it added no table or migration of its own: the
  fingerprint registry (`active_by_host`, `known_fingerprints`) was
  caller-supplied, the same shape `recovery_grant.py`'s `revoked_grant_ids`
  and `rehearsal_grant.py`'s `consumed_references` already use, because
  persistence for this contract needed sequencing with a sibling lane's
  `models.py`/migration territory rather than a race against it — see
  `docs/HOST_ATTESTER_ENROLMENT.md`. Does not build a Foundation verifier or
  a Platform caller.
- **Superseded, in this same release, by the durable attestation trust
  registry above.** The durable Control-owned registry this module's own
  docstring deferred to a sibling lane now exists (`dc_0011_attestation_
  registry`; see "A trust root is resolved from Control-owned state, and
  ambiguity refuses rather than picks"), and it is the one real path for a
  registry-backed consumer: `evaluate_enrolment`/`host_attester_standing`
  were renamed private (`_evaluate_enrolment`/`_host_attester_standing`),
  dropped from `__all__`, and their docstrings now point at the
  registry-backed functions instead. This is convention, not structural
  closure — the old names are still importable under their new spelling —
  and a guard blocks the caller-supplied `active_by_host`/
  `known_fingerprints` shape from being reintroduced under any other name.

## 0.1.0a13 (published 2026-09-12) — cancel and settle join the dispatch-consumption lock order

### Changed

- **Rollout attempt settlement is now append-only evidence.**
  `dc_0010_attempt_settlements` adds `rollout_attempt_settlements`, one
  immutable terminal row per immutable issuance attempt. `settle_attempt` and
  cancellation insert that row instead of updating `rollout_attempts`; the
  unique `attempt_id` arbitrates competing terminal reports and conflicts are
  returned as an already-settled refusal. Existing terminal rows are copied
  into the new relation without rewriting the old issuance evidence.

### Fixed

`settle_attempt` and `cancel_rollout`/`require_manual_repair`
(`_rollout_transition`) previously decided from an UNLOCKED `session.get`
read of the rollout, with no re-read after any wait. `cancel_rollout` also
cancelled in-flight attempts through the lazy, unlocked `row.attempts`
relationship. That was not merely an ordering nicety — it was two live
durable-state defects, both closed by this change:

- **A cancelled rollout could keep a permanently PENDING attempt.** No lock
  contention was even required: `cancel_rollout` reads the rollout as
  non-terminal and lazy-loads its (empty) attempt set; a concurrent
  `dispatch_attempt` then opens attempt #2 PENDING and commits; the
  cancel's `UPDATE rollouts SET status='cancelled'` applies without
  conflict. The result — a `cancelled` rollout owning an attempt stuck
  PENDING forever — is exactly the state this module's own dispatch-side
  invariant exists to prevent. `cancel_rollout`/`require_manual_repair` now
  lock the rollout `FOR UPDATE` before reading its status, so a concurrent
  `dispatch_attempt` (which locks the same rollout row before inserting)
  genuinely blocks and then refuses once it re-reads a terminal status.
- **`settle_attempt` had a lost update.** Two settlements of the SAME
  attempt under different `command_id`s — realistically a timeout sweeper
  racing a late executor callback — both read the attempt as PENDING from
  unlocked snapshots, both passed the `outcome != PENDING` guard, and the
  second `UPDATE` silently overwrote the first: two audit events, two
  outbox rows, and a rollout status decided by whichever flushed last.
  `process_once_platform`'s idempotency keys on `command_id`, so it does not
  and cannot catch two DIFFERENT commands settling the same attempt.
  `settle_attempt` locks the rollout, then the exact issuance attempt it is
  settling (not "its PENDING attempts" — `settle_attempt` settles one named
  attempt), checks a fresh settlement projection after the rollout lock. The
  terminal record itself is never explicitly `FOR UPDATE` locked or updated;
  its unique `attempt_id`
  is the durable final arbiter, so the loser correctly refuses
  `attempt ... already settled`.

Both fixes lock the mutable rollout, the shared decision boundary after
consumption's target→plan locks. Service queries never explicitly apply
`FOR UPDATE` to issuance or settlement rows (FK referential-integrity locks may
still occur); `require_manual_repair`
(`settle=False`) therefore reads no attempt at all.

### Documented, not changed

- Consumption committing first was already, and remains, the permanent
  authorization cut-off (see `docs/DISPATCH_CONSUMPTION.md`): a `cancel` or
  `settle` that loses the lock race still records its own outcome afterward
  (e.g. an attempt marked `cancelled` whose dispatch was, moments earlier,
  irrevocably consumed). That record is a status update, not a reversal — the
  idempotency marker and dispatch history remain the sole evidence a launch
  was authorized, and only a newly signed attempt lets convergence continue.
  This consequence previously applied to approval revocation only, on paper;
  it is now named for cancel/settle too, and covered by PostgreSQL tests
  proving both lock orderings for each.
- The seam is written to be safe at PostgreSQL READ COMMITTED (its floor;
  every lock and re-read is explicit and repeated after each wait) and
  remains safe at SERIALIZABLE; this was previously unstated in `src/`.

### Renamed

- The dispatch-consumption refusal previously filed under `TARGET_NOT_LIVE`
  for an independently resolved coordinate that names a *different* target
  than the locked one is now `COORDINATE_MISMATCH` — a distinct fault from a
  real, locked target that is not `ACTIVE`. Internal-only code; no production
  caller exists yet.

## 0.1.0a13 (published 2026-09-12) — staged dispatch-consumption boundary

### Added

- An internal staged-consumption seam which locks the persisted attempt,
  rollout, plan and target in the existing Control transaction order, checks
  the exact stored envelopes and current standing, then uses Kernel
  `execute_once_platform` under `deployment.consume_dispatch_challenge.v1`.
  The marker never expires; its fingerprint is bare SHA-256 hex and its result
  retains the typed canonical dispatch digest.

### Not changed, deliberately

- There is no public consumption API, caller-supplied verifier/standing claim,
  authentication constructor, launch grant or after-commit adapter. Control
  currently stages only: trusted composition is still required to authenticate
  the executor and launch after commit. A committed approval revocation refuses
  even a prior dispatch; a committed consumption is final and recovery requires
  a newly signed attempt. This is not external delivery, and adds no table or
  migration; Integrator/outbox continues to own delivery and retry.

## 0.1.0a13 (published 2026-09-12) — the rehearsal grant

### Added

- `rehearsal_grant.py` — `RehearsalGrantV1`, a Control-owned typed
  authorization for a rehearsal whose purpose is to PROVOKE A REFUSAL. Lane 3
  item 8 is *"Rollback, provoked rather than simulated"*, and the only
  authorization Control could issue for it was a `deploy`: a production
  deployment authorization for an act whose entire purpose is to fail.
- `AuthorizedProvocationV1` — WHICH refusal may be provoked
  (`ProvocableRefusal`, closed) and WHERE (a step from the counterparty's
  published vocabulary, mirrored as `FOUNDATION_STEP_KINDS` with its source
  coordinate). Required and undefaulted: there is no provocation-less shape of
  this grant.
- `ProvokedTerminal`, DERIVED from the refusal rather than declared beside it
  and emitted into the signed document, re-derived on parse. This is what
  separates the grant from a boolean: a deployment authorization permits an act
  that may succeed, and this one authorizes an act that must refuse. A document
  naming a refusal and a contradicting outcome authorizes neither.
- `single_use_reference` — the replay coordinate, inside the canonical bytes.
  A re-presentable grant is a second execution authority.
- `CandidateArtifactRef` — the rehearsed bytes by repository, run id and
  artifact id. An artifact id is unique only within its repository, so all
  three are the identity.

### Not changed, deliberately

- **No `rehearse` member was added to `DeploymentOperation`.** The Foundation
  added `recover` to its `OPERATIONS` tuple and withdrew it one commit later,
  recording that *"an executor existing is not the test; an executor for THE
  NAMED ACT is."* A member in the deployment vocabulary reaches the deployment
  executor, the deployment receipt shape and an operation-agnostic settlement,
  all built for an act that is supposed to succeed. A rehearsal is a different
  document, exactly as a recovery is.
- No migration, no version bump, no settlement path. `settle_attempt` settles
  on OUTCOME and never reads the operation, so a rehearsal whose provoked
  refusal fired would settle as a FAILED deployment — recording the rehearsal's
  success as a failure. A rehearsal settlement contract does not exist and is
  not invented here.
- No durable consumption store. `verify_rehearsal_grant` refuses a replay
  coordinate it is TOLD was spent; nothing here can know. The at-most-once
  property belongs to whoever holds the store, and that region is UNMONITORED
  rather than covered.

### What the counterparty gains, and what it does not

Control owns the type. The Deployment Foundation gains a VERIFIER over these
canonical bytes and consumes the replay coordinate — and nothing else. It does
not define `RehearsalGrantV1`, does not gain an `OPERATIONS` member, and does
not learn to mint one. The asymmetry is the same one the deployment
authorization already has: the party that executes may check whether the act in
hand is the act that was authorized; it may never decide that it was.

`FOUNDATION_STEP_KINDS` is a MIRROR of the counterparty's published step
vocabulary, not an import — Control does not depend on
`dotmac-deployment-foundation` and must not start. What protects the mirror and
what does not is stated at the constant: the closure always runs against the
literal, and the installed distribution is compared only where it is
importable, which this repository's CI is not.

## 0.1.0a13 (published 2026-09-12) — the prestate discriminator

### Added

- `FailedSystemObservationDigestV1`, a READ-ONLY digest type for the value
  Foundation produces and Control signs. Named after the document it digests
  rather than after Control's `incumbent_prestate_digest` field, per
  Foundation's ruling: a digest named for a consumer's field would need
  renaming the moment a second consumer stored it elsewhere, with the bytes
  unchanged. It cannot construct, which enforces "Control implements no second
  canonicalizer" structurally rather than by discipline.
- `incumbent_prestate_discriminator` on `RecoveryGrantStatementV1` and
  `RecoveryGrantSubject`, inside the canonical bytes and therefore SIGNED. A
  digest alone is 64 hex characters and cannot say which encoding produced it;
  `incumbent_prestate_digest NOT NULL` proves only that a string exists.
- `PRESTATE_UNDISCRIMINATED` and `PRESTATE_UNKNOWN_DISCRIMINATOR`, distinct
  from `PRESTATE_MISMATCH`. Three refusals with three destinations: a
  historical row nobody can execute, a version this deployment does not have,
  and a host holding a different incumbent.
- `dc_0009_prestate_discriminator`, adding the column NULLABLE. `NOT NULL` with
  a default would make absence unrepresentable and recreate, one column over
  and in the same commit, the exact defect this repairs.

### Changed

- `verify_recovery_grant` checks the discriminator BEFORE the digest. Comparing
  the digest first would report "not the authorized prestate" for a value whose
  provenance was never establishable.
- The discriminator is deliberately NOT required at parse. A grant predating
  the term stays readable so it can be refused precisely as historical, rather
  than failing as a malformed document. Optionality is STATED
  (`_OPTIONAL_STATEMENT_KEYS`) rather than left implicit: the statement's key
  check compares the key set in both directions, so a term named in neither the
  required set nor an optional one is not tolerated but FORBIDDEN, and every
  grant carrying the new term would be refused as unexpected.
- The database catalogue advances to `dc_0009_prestate_discriminator`, nine
  revisions, eight tables and 134 columns — `recovery_grants` gains its
  nineteenth column, nullable, appended by `ALTER TABLE ADD COLUMN` rather than
  placed beside the digest it describes.

### Rename history — recorded here because Foundation's changelog does not carry it

Foundation's discriminator was renamed before anything pinned it. An earlier
spelling used `...incumbent_prestate...`, naming Control's FIELD; the published
identity names the DOCUMENT it digests. **The old spelling is obsolete and is
REFUSED, deliberately not aliased** — an alias would give one contract two valid
spellings, which is the defect the rename removed. A reader meeting the old
string in an archived transcript should conclude it is dead, not that both are
valid. `tests/unit/test_recovery_grant_prestate.py` proves the refusal is active.

### Note on Control's mirror

Control does not depend on `dotmac-deployment-foundation` — every
cross-repository coupling is cut at a value, which is what makes this module
independently releasable — so the identity is mirrored, not imported.
Foundation's frozen release canary asserts its identity strings, so the identity
cannot CHANGE silently. That protection is asymmetric: nothing in Control's CI
can detect a mirror that was WRONG WHEN WRITTEN, because Foundation is not
installed here. The planted cases are what catch a transcription error, and
nothing else does.

## 0.1.0a12 (published 2026-09-04) — recovery grants, and reads that reach a screen

Published by run `33854964978` from protected main `8e8342bcbefc`; independent
verify run `33855190724` fetched both artifacts by name, matched their recorded
digests, installed the wheel with its dependency graph, drove all fifteen
behavioural canaries, and only then wrote the annotated tag. Exact coordinates
and the adoption disposition are recorded in `docs/published-versions.json`.

### Added

- `RecoveryGrantV1`, a separately-signed document authorizing ONE recovery under
  the purpose `deployment_recovery`. It binds the bundle being restored from,
  the incumbent the target was on when that bundle was taken, and the window the
  restoration may run in — none of which a deployment authorization has a place
  for. There is no `operation` field: `schema` identifies the document and
  refuses any other before a field is compared, and `purpose` binds the signer,
  so a deployment authorization presented here is refused as a schema mismatch
  rather than as whichever field happens to be missing.
- `RecoveryStanding`, five answers that are not collapsed into "unavailable":
  `ABSENT`, `NOT_YET_VALID`, `EXPIRED`, `REVOKED` and `UNRESOLVED` (a grant
  exists and does not authorize THIS recovery). Each binding term — product,
  target, environment, recovery-plan digest, bundle digest, incumbent digest —
  is compared rather than merely required to be present, and carries its own
  refusal code, so an operator is not sent round the loop once per field during
  an incident. No path consults a deployment authorization: a dead deployment
  authorization is not weak recovery authority, it is none.
- `dc_0008_recovery_grants`, which stores the exact signed envelope as the
  authority. The product, environment and three digests beside it are a lookup
  projection and are never consulted to decide whether a grant authorizes
  anything, so a drifted lookup column can make a grant hard to FIND and cannot
  make a bad one VERIFY. Revocation is a state change — `revoked_at` withdraws a
  grant and the row stays, because a trail that erases its withdrawn entries
  cannot answer who revoked this and when.
- Four owner-computed read projections over the fleet — approval standing, the
  execution binding, operation executability, and the authorized image set —
  each answering by total function rather than by a write-path gate that raises
  on a historical vocabulary word.
- `ExecutionBindingStanding`, four members. `UNAUTHORIZED` and `DIVERGES` are
  separate because `proposed != authorized` reports an unapproved plan as one
  the executor was authorized differently for, and those send an operator to
  different systems. `UNBOUND` is the third a boolean loses: a `0.1.0a7` plan
  names no execution at all, and reporting a schema-era absence as a mismatch is
  the same false incident one shape up.
- A browser surface rendering every state each projection can answer, with
  explicit branches rather than truthiness — `{% if value %}` reads `False`,
  `None` and `()` as one thing, and `{% for x in value or () %}` merges "nobody
  declared a set" with "this authorizes no image".
- An anti-rot ratchet over `dataclasses.fields` for both read views: each field
  is rendered through its bound name or exempt with a reason on the line, and
  the exemption count is two-directional.
- Two canaries in the environments that can see them. The installed-wheel canary
  RENDERS the shipped macros and requires each state to render distinctly —
  package data is the only part of this distribution with no `__version__`, so a
  wheel carrying an older `_macros.html` passes every check that counts files.
  It runs from a working directory that is not a checkout and states first that
  the naive relative path finds nothing there. The PostgreSQL canary proves the
  correlated standing subquery resolves on the real dialect, returns all four
  states, and reads the plans table exactly once for a page of any size.

### Changed

- Authorizing an operation the executor cannot honour is refused at the
  authorization, not discovered at dispatch.
- A recovery may not be `approval_exempt`, which deployment authorizations
  accept. An exempt recovery is a destructive act with no approval evidence, and
  approval evidence is one of the things this grant exists to bind — a
  deliberate tightening.
- The database catalogue advances to `dc_0008_recovery_grants`, eight revisions,
  with `recovery_grants` declared in `manifest.platform_tables` and joining both
  `TABLES` and `MUTABLE_TABLES` in the isolation canary across all seven
  privileges.
- Fifteen behavioural canaries run against the installed wheel, up from
  fourteen.

## 0.1.0a11 (published 2026-09-03) — signed dispatch attempt

Published by run `33802000337` from protected main `98b2a257f418`;
independent verify run `33802164085` fetched both artifacts by name, matched
their recorded digests, installed the wheel with its dependency graph, drove
all fourteen behavioural canaries, and only then wrote the annotated tag.
Exact coordinates and the adoption disposition are recorded in
`docs/published-versions.json`.

### Added

- `DispatchEnvelopeV1`, a provider-neutral Control-to-executor signed document
  whose canonical statement binds the exact verified authorization envelope,
  its signer identity and Control version, execution sequence, concrete attempt,
  rollout, target, operation, release, authorized images and all three digests.
- A typed refusal when the dispatch signer reuses the authorization signer's
  physical public key, even through a correctly-shaped dispatch adapter.
- Purpose-specific `DispatchSigner` and `DispatchVerifier` protocols. Their
  identity and method names are structurally distinct from both authorization
  and target-observation keys; Control selects no provider or algorithm.
- `dc_0007_signed_dispatch_envelope`, which stores the exact envelope on its
  append-only attempt. Pre-a11 attempts remain readable with a null value; new
  dispatches refuse to return executable intent without signed evidence.
- An installed-wheel canary that verifies the signed dispatch against its exact
  authorization, proves idempotent replay returns identical stored bytes, and
  refuses an `attempt_no`-only mutation, protocol crossing and physical-key
  purpose reuse.

### Changed

- `dispatch_attempt` requires a dispatch signer and signs the attempt inside the
  same idempotent transaction that creates it. `DeliveryIntent` carries the
  signed envelope and no stored unsigned `attempt_no`; the compatibility
  property derives that number only from the signed statement.
- Replaying a pre-a11 dispatch idempotency record now returns a typed refusal
  naming the unsigned historical attempt; malformed, mixed and unknown result
  shapes are refused instead of surfacing an untyped lookup error.
- The database catalogue advances to `dc_0007_signed_dispatch_envelope`, seven
  tables and 115 columns.

### Compatibility

- Published a10 authorization and execution-observation bytes are unchanged.
  This is an additive successor contract, not a rewrite of either published
  schema. Callers adopting a11 must inject a third, dispatch-purpose signer and
  verify the dispatch envelope before executing it.

## 0.1.0a10 (published 2026-09-03) — signed execution result

Published by run `33767109015` from protected main `4a56f5836cab`; independent
verify run `33767371612` fetched both artifacts by name, matched their recorded
digests, installed the wheel with its dependency graph, drove its behavioural
canaries, and only then wrote the annotated tag. Exact coordinates and the
adoption disposition are recorded in `docs/published-versions.json`.

### Added

- **`record_observation` takes ONE bounded raw byte input.** The earlier a10
  shape took a parsed envelope beside an `ObservedState` carrying
  `raw_body`/`raw_body_digest` — two inputs that had to agree, held apart so
  nothing forced them to. Control could verify envelope A while storing
  caller-supplied bytes B, with only a field-by-field comparison bolted between
  the parameters standing in the way. The repair is single-input BY
  CONSTRUCTION: `RecordObservationCommand.observation` is the exact wire
  bytes, Control derives the digest itself (over the FULL body, before any
  truncation), parses those bytes with `parse_bytes` (duplicate JSON keys and
  non-JSON numbers refused, because two readers must never read two reports out
  of one signature), verifies those bytes, and stores those bytes — verbatim,
  even when they are not the rendering Control's own encoder would produce.
  `ObservedState` is REMOVED with the split: there is no projection type left
  for a caller to contradict the body through, no field for a signature
  outcome, an identity, or a digest, and `signed_report_mismatch` is gone from
  the disposition vocabulary because the disagreement it recorded is now
  unrepresentable. Covered by mutation on every path Michael named: malformed,
  unknown key, bad signature, exact replay, changed-byte conflict — plus the
  two the single input newly makes provable, non-canonical wire bytes stored
  exactly as received and an oversize body truncated-stored with its digest
  taken first over everything.
- **The typed `recover` operation.** The closed vocabulary grows its
  coordinated third member — `deploy`, `rollback`, `recover` — for
  post-migration restoration. A RECOVER is neither a deploy (it converges on
  state already authorized once) nor a rollback (it does not return to a
  previous release; it re-establishes the current one), and an operator
  triaging an authorization trail needs those to be three different words
  because they are three different consent conversations. Added as exactly the
  coordinated change `operations.py` says a new member must be, with the
  Foundation's a5 built against the same three-member vocabulary.

- `AuthorizationEnvelopeV2`, adding the `deployment_authorization` key purpose
  and the installed Control distribution version to the signed statement. The
  version is derived inside Control and cannot be caller-supplied.
- `ExecutionObservationEnvelopeV1`, a provider-neutral signed target result
  binding the exact authorization bytes, authorization and rollout identities,
  the per-target execution sequence and attempt, target, operation, release and
  exact image set, all three plan digests, observed spec/revision/runtime,
  outcome and timestamp.
- Purpose-specific target observation signer/verifier protocols whose methods
  and identity type cannot be satisfied by the authorization signer by accident.
- `dc_0006_observation_key_identity`: typed target verification algorithm and
  purpose, immutable rollout execution sequences, and target/receipt execution
  high-water coordinates. The catalogue advances to seven tables and 114
  columns.

### Changed

- `record_observation` verifies against the exact enrolled public key, derives
  the proven target from that credential, and compares every caller projection
  and authorization term. Eligibility and authorization expiry use Control's
  receipt clock; a target cannot backdate itself into standing.
- The first eligible, verified, attributable envelope establishes the canonical
  receipt even when its verdict is a quarantine. Exact bytes replay the original
  verdict; the same report id with different bytes conflicts.
- Target, credential and plan rows serialize in one lock order. The signed
  `(execution_sequence, attempt_no)` coordinate advances a target monotonically:
  delayed reports are retained without regressing newer state, and a reused
  coordinate with different substantive state is refused.
- An observed desired revision is taken only from the exact authorized plan and
  only when the observed spec digest matches its frozen spec. Equal content in a
  later plan cannot borrow an earlier execution, and a mismatched observed spec
  remains visible as drift rather than being attributed to the authorized
  revision.
- Authorization issuance bytes and rollout execution sequence are immutable at
  the database boundary. Transport settlement and signed target execution
  evidence remain separate facts.
- The installed-wheel observation canary replaces the a6 conflict-savepoint
  canary: the service no longer imports that kernel helper now that target-row
  locking makes the old absent-receipt race unreachable. The replacement drives
  acceptance, exact replay, changed-byte conflict, enrolled-key substitution and
  physical-key purpose reuse against the installed artifact.

### Compatibility

- V1 authorizations remain parseable as historical documents but are not
  silently promoted to V2. New service lookups and dispatch require V2 so a
  missing purpose or Control-version binding cannot be invented by a reader.

## 0.1.0a9 (published 2026-09-02) — portable authorization

Published by run `33686171205` from protected main `b8427af26101`; independent
verify run `33686335734` fetched both artifacts by name from the registry,
installed the wheel with its dependency graph, ran the behavioral canaries and
only then wrote the annotated tag. Exact package digests and the human adoption
disposition are recorded in `docs/published-versions.json`. `0.1.0a8` remains
published, verified and pinnable; it simply lacks this release's contracts.

### Added

- `DescriptorDigestV1`, a received-only Foundation descriptor identity. A
  proposal must carry it, and Control freezes it inside the canonical plan
  snapshot. A descriptor-only mutation therefore moves `plan_digest`; Control
  neither imports nor reconstructs the Foundation's canonical document.
- `AuthorizationEnvelopeV1`, a provider-neutral portable authorization whose
  canonical signed statement binds authorization and approval identity, target,
  operation, release, canonical image set, Control plan digest, Foundation
  descriptor digest, Foundation execution-plan digest, approval standing,
  issue/expiry instants, schema version and signer identity/algorithm.
- Injected `AuthorizationSigner` and `AuthorizationVerifier` protocols. The
  signer declares immutable key identity and algorithm before signing, so both
  are inside the signed bytes; a returned identity mismatch is refused. Control
  stores no private key, chooses no cryptographic provider and does not reuse
  the target-to-Control observation signer.
- Typed approved-plan lookup refusals for an absent descriptor, a descriptor
  mismatch, an absent/invalid/unresolved envelope, and an absent verifier.
- `dc_0005_portable_authorization`, appending the immutable envelope to the
  rollout record. Revocation blocks lookup and dispatch but never rewrites the
  historical issuance bytes.

### Changed

- `ProposePlanCommand.descriptor_digest` is required and received-only.
  `ApprovedPlanAuthorization` and `DeliveryIntent` return the identical frozen
  value, separately from `plan_digest` and `execution_plan_digest`.
- `request_rollout` requires an injected signer and an explicit expiry;
  `dispatch_attempt` requires an injected verifier. A live Control database row
  is no longer representable as portable signed authorization.
- The database catalogue advances to `dc_0005_portable_authorization`, seven
  tables and 105 columns.

### Security

- Every signed field has a mutation test; changing any one invalidates the
  signature. Image ordering is canonical (order does not change meaning) while
  membership or digest mutation does. Missing signatures, unsupported versions,
  expiry, not-yet-valid issuance, non-standing approval and signer-identity
  substitution are distinct refusals.
- Transport settlement remains separate from signed authorization: settling an
  attempt changes delivery evidence and cannot replace or rewrite the envelope.

## 0.1.0a8 (published 2026-09-02) — the record stops being remembered

Published from protected main, independently verified and tagged. The release
recorder opened PR #28 and the completed coordinates are in
`docs/published-versions.json`.

### Added

- **The release recorder**, ported from `dotmac_starter_mt` without redesign:
  `.github/actions/release-recorder-token` (byte-identical to the Starter's) and
  `scripts/open_release_record_pr.sh`, plus `scripts/write_release_record.py`
  for this repository's two record files.

  `verify-release.yml` already computed every mechanical field into
  `observations.json`, already wrote the tag on a VERIFIED verdict — and ended
  by printing `::notice::OWED`, **a notice nothing reads**. The follow-up was
  missed twice: `0.1.0a4`'s ledger row said `never-published` and outlived its
  own publication by six hours, and `0.1.0a7`'s absence turned protected `main`
  red for every open pull request. a4 failed silently; a7 failed loudly at
  innocent people. The verify run now opens the record itself, straight after
  tagging, with `if: always()` so a later failure cannot leave a tag with no
  record.

- **COORDINATES ONLY, and it is checked.** The writer opens exactly
  `docs/publication-ledger.json` and `docs/published-versions.json`; the opener
  compares the real `git diff --name-only` against the same two BEFORE staging
  and refuses anything else. Machine-owned and written: version, tag, tag
  object, peeled commit, release and verify run ids, source repository, index,
  status, per-filename sha256, supersedes, declared kernel floor. Human-owned
  and never written: `pinnable`, `superseded_by`, `unpinnable_reason`, the
  release notes — and the release floor's own literals, because a bot writing
  the guard's positive control is a bot editing the constraint that binds it.

- `tests/architecture/test_every_release_tags_a_record.py`, ported and trimmed:
  a tag writer is DISCOVERED rather than listed, must open a record after the
  tag with `if: always()`, and the App token must declare exactly
  `permission-contents: write` and `permission-pull-requests: write`.

### Changed

- The record is written from the REGISTRY's bytes rather than the build's — the
  same values, since verification already proved exact equality in both
  directions, but the stronger of two identical statements: it is what a
  consumer will fetch. The writer refuses if they disagree.
- `observations.json` is copied to `${RUNNER_TEMP}` before the recorder runs.
  The recorder rebinds git with a second `actions/checkout`, whose default
  clean removes untracked files — the evidence the record is written from must
  outlive that checkout.

### The recorder identity's three proofs are observed, not inferred

`.github/workflows/recorder-identity-proofs.yml` (dispatch-only, publishes and
records nothing) observes what the configuration merely implies:

1. the installation resolves **this** repository — access, not mere
   installation, since an App can be installed on an account and still not
   reach a given repository;
2. it can create a branch and open a pull request, demonstrated end to end;
3. it **cannot** put a commit on protected `main`, and holds no administration
   authority over it.

The third is the one worth having. `enforce_admins: true`, no push-restriction
allowlist and `can_approve_pull_request_reviews: false` together imply it — and
configuration implying a property is not the same as observing it. An identity
that *can* bypass protection is a different risk from the one that was granted,
and the only way to know which one you have is to try.

Both negatives are safe by construction. The push attempt is a fast-forward of
an **empty** commit, so an unexpected success leaves `main` carrying no content
change — loud, trivially revertable, and itself the finding. The administration
probe is a **read** of branch protection rather than a write: a malformed write
returns 422 and proves nothing about authority, while a well-formed one that
succeeded would have disabled protection on `main`. Reading protection requires
administration rights, so a refused read is the strictly stronger evidence and
cannot damage anything whichever way it answers.

The workflow's own token is granted `permissions: {}`. Every observation is made
with the App's installation token, or it is not a statement about the App.

### One deliberate divergence from the Starter

The Starter's script ends `gh pr merge --auto --squash`; this one does not, and
the reason is specific to this repository. A coordinates-only record is a
correct record of what was published and an **incomplete** record of what it
means: recording a version raises the derived release floor, and the floor's own
literals — its positive control, its refusal strings, two parametrize lists —
plus the disposition are human-owned and land on the same branch afterwards.

Auto-merge would then do the wrong thing at the worst moment. It stays dormant
while the branch is red for the missing literals and fires the instant somebody
pushes them, merging the disposition in the same breath as the coordinates with
nobody having read either. `required_approving_review_count` on this repository
is 0, so nothing else would have stopped it.

The recorder opens the record and never merges it, and
`test_the_recorder_opens_the_record_and_never_merges_it` asserts the absence so
the divergence stays deliberate rather than becoming drift.

### Not automated, and recorded rather than implied

Two entries in `docs/CONTROL_EXCEPTIONS.md`: the recorder App is not yet
installed on this repository (so the loud `GITHUB_TOKEN` fallback is in force),
and a coordinates-only pull request is RED until a human adds the floor
literals and the disposition. The recorder removes the bookkeeping that was
forgotten twice; it does not remove the judgement.


## Unreleased — a verifiable approved plan: the image set, and a read API

No version is allocated and nothing is published here. `0.1.0a7` remains the
published, tagged and VERIFIED release; the browser surface (#18), the execution
plan binding (#22) and this change all wait on the shared release-recorder hold.

**Why this exists.** Two gaps, both established by the Observability lane
reading this package's code rather than by supposition, and both of which made
a promotion receipt unverifiable:

1. **This module's plan record carried no image field.** The images a deployment
   runs sat inside `desired_spec`, which this module declares OPAQUE and never
   interprets. So a consumer checking that what ran was what was approved had to
   be TOLD the authorized set by whoever was asking it — its `authorized_images`
   was caller-supplied, and the comparison proved a caller consistent with
   itself.
2. **There was no read API for an approved plan.** No fetch-by-digest, no
   verify-approved: only the write path, which compares an expected digest while
   an approval is being recorded. A promotion was HANDED an authorization and
   could not confirm one.

**The property that carries the repair: the authorized image set is INSIDE the
plan digest, never beside it.** An approval binds `plan_digest`; a set stored in
a sibling column is a set an `UPDATE` can change while the digest — and the
approval, and every screen — sit still. So there is deliberately no
`deployment_plans.authorized_images` column, and
`tests/unit/test_authorized_image_set.py` plants an image change, requires the
digest to move, and then reconstructs the rejected "beside the digest" shape to
show the same plant moving nothing — which is the only way to know the first
assertion is testing anything.

### Added

- **`AuthorizedImage` and the canonical image set**
  (`dotmac_deployment_control.images`): three typed terms — `service`,
  `repository`, `digest` — matching what a consumer's receipt actually compares.
  Pinned by DIGEST and never by tag, because a tag is a mutable pointer and a
  tag-pinned set authorizes whatever the tag names later under an approval
  nobody re-ran. Canonically ordered (a set has no order, and two orderings must
  not be two authorizations) and duplicate-refusing (two digests for one service
  is a question with two answers, and choosing either would be inferring an
  authorization).
- **`ImageDigestV1`** — a fourth digest type, added deliberately and NOT a
  fourth plan digest: its subject is an OCI image manifest, so it takes part in
  no plan/spec/execution comparison and being a distinct dataclass is what makes
  that structural. It inherits the READ-ONLY base for the plainest reason
  available — Control does not build images and holds none of the bytes — so
  `ImageDigestV1.over_json(...)` is an `AttributeError`.
- **`find_approved_plan` / `require_approved_plan`** — the read-only lookup. It
  writes nothing, derives nothing, and returns what was frozen; in particular it
  hands back the Foundation's `execution_plan_digest` without re-deriving it,
  which remains structurally impossible.
  - `find_approved_plan` is TOTAL: every path returns an `ApprovedPlanLookup`
    carrying exactly one of an authorization or a typed refusal. It is FALSY for
    every refusal, so `if find_approved_plan(...)` cannot pass on a no — a plain
    dataclass would have been truthy for all of them.
  - `require_approved_plan` raises `ApprovedPlanRefusedError` carrying the same
    typed refusal, for a caller that must not proceed without an authorization.
    One decision, one function, no second copy of the rules.
- **Eight typed refusal codes** (`ApprovedPlanRefusalCode`), each a different
  finding with a different reader, each observed on its own in
  `tests/unit/test_approved_plan_lookup.py`: `digest_unreadable` (an encoding
  fault in the caller, naming no plan — the `0.1.0a4` lesson applied to the read
  path), `digest_unresolved` (a statement about this database),
  `not_approved`, `approval_revoked`, `approval_standing_unrecorded`,
  `execution_binding_absent`, `image_set_undeclared` and
  `execution_plan_mismatch`.
- **`revoke_plan_approval`** and `deployment.plan.approval_revoked.v1`.
  Revocation is answered by the LOOKUP a consumer already calls, not by a
  separate query it has to remember: a consumer told "yes" for a revoked plan is
  worse off than one with no API, because the one with no API asks a person.
- **`ApprovalDecisionStatus`** (`dotmac_deployment_control.approvals`) — a closed
  `granted` / `revoked` vocabulary. Deliberately not a second copy of the
  approvals lifecycle: Control holds the standing of a decision it was handed,
  and every other state belongs to the system that owns it.
- **Five columns** (`dc_0004_authorized_image_set`): `deployment_targets
  .desired_images`, and `deployment_plans.approval_decision_status` /
  `approval_revoked_at` / `approval_revocation_ref` /
  `approval_revocation_reason`. All nullable with NO server default — `'[]'`
  would make every existing target claim to authorize no images (a declaration,
  not an absence) and `'granted'` would make every previously approved plan
  assert a standing decision nobody recorded.

### Changed

- `DesiredDeployment` carries `images`; `ApprovalEvidence` carries
  `decision_status`, which `approve_plan` now REQUIRES. Reaching `approve_plan`
  is not evidence that a decision granted anything — that is the same inference
  a defaulted `operation` makes — and a revoked decision replayed there is
  refused rather than recorded as an approval.
- `request_rollout` refuses a plan whose approval was revoked. A second gate and
  not a redundant one: the plan's `status` still reads `approved` after a
  revocation, deliberately, because it WAS approved and that is history.
  `PlanStatus` gains no member, so the standing has exactly one writer.
- `plan_snapshot` carries `authorized_images`, unconditionally — present as
  `null` when nothing was declared, so "predates the field" and "declared
  nothing" are one state rather than two encodings of one absence.
- `PlanView` surfaces the approval's standing and its withdrawal, and projects
  the frozen image set out of the snapshot. A surface showing only `status`
  would render a revoked authorization as an approved plan.
- The published catalogue is now **seven tables and 104 columns** with lineage
  head `dc_0004_authorized_image_set`. The canary literal in
  `scripts/artifact_canaries.py` moved with it; the two are held in sync in both
  directions by `test_the_canary_literal_and_the_declaration_do_not_drift`.

### Not changed, and stated because it is the property most easily lost

`ExecutionPlanDigestV1` still inherits `_ReceivedSha256Digest`, so
`over_json` is still an `AttributeError`. The new lookup RETURNS that value,
which is exactly the point at which somebody would be tempted to re-derive it;
`test_the_lookup_returns_the_frozen_digest_and_still_cannot_compute_one` asserts
both halves together.

Revocation deliberately does not reach an already-dispatched rollout, and does
not quarantine a report that arrives after it. Rule 3 stands: every arrival is
recorded, and what actually ran is evidence regardless of what happened to the
authorization afterwards.


## Unreleased — the execution plan binding, and the first receipt it makes possible

No version is allocated and nothing is published here. `0.1.0a7` remains the
published, tagged and VERIFIED release; the browser surface (#18) and this
change both wait on the shared release-recorder hold.

**Why this exists.** Platform CP authorizes a deployment and the Deployment
Foundation executes it, and until now the two could not exchange a receipt at
all. Three independent reasons, all measured:

1. Platform CP's receipt carried 17 fields; the Foundation's parser required
   exactly 9 and was strict about both unknown and missing keys.
2. **The digests disagreed about what is hashed.** Control's `plan_digest`
   hashes the desired-state snapshot WRAPPED IN SIX SIBLING KEYS; the Foundation
   hashes its rendered execution plan ALONE. Both use canonical JSON with sorted
   keys and sha256, so they agree completely about SERIALIZATION and disagree
   about PAYLOAD — they can never be equal, and both implementations read as
   correct in review.
3. The Foundation refuses any receipt whose `operation` is not `deploy` or
   `rollback`. At `0.1.0a7`, `operation` appeared in this package only as an
   English word inside docstrings: no column, absent from the seven-table
   catalogue, from all eight `StrEnum`s, from `DeliveryIntent` and from all 19
   fact types.

The middle term is `ExecutionPlanDigestV1 = sha256(canonical
FoundationExecutionPlanV1 bytes)` — NOT the descriptor digest, NOT the
authorization-envelope digest, and NOT Control's own `PlanDigestV1`. The
Foundation owns that type and its canonicalization. Control owns the closed
operation vocabulary and holds both values on its plan model, receiving,
freezing and signing them.

### Added

- **A closed operation vocabulary** (`dotmac_deployment_control.operations`):
  `deploy` and `rollback`. `require_operation` refuses anything else —
  `None`, a non-string, the empty string, an unknown word, and a case variant of
  a known one. Never defaulted, never coerced, never inferred from a diff or a
  command name. Deliberately the one closed vocabulary in a module whose other
  vocabularies are open by ADR-0008: this one is a word Control says to an
  executor that has already published which words it accepts, so an open set
  would let Control sign an authorization that can never produce a receipt.
- **`ExecutionPlanDigestV1`** — a RECEIVED-ONLY digest type. It does not inherit
  `over_json`, so `ExecutionPlanDigestV1.over_json(...)` is an `AttributeError`
  rather than a second canonicalization discovered in production. Its only
  constructor is a STRICT `parse`: a non-canonical spelling is REFUSED rather
  than rewritten, so the text Control stores is byte-identical to the text it
  was handed. Refusing is not normalizing. There is no `parse_a4_bare_hex`,
  because this value never existed in `0.1.0a4` and tolerance would mean
  reshaping somebody else's digest.
- **Four columns on `deployment_plans`** (`dc_0003_execution_plan_binding`), in
  two pairs: `operation` / `execution_plan_digest` are the PROPOSAL, frozen at
  `propose_plan`; `authorized_operation` /
  `authorized_execution_plan_digest` are the AUTHORIZATION, written once at
  `approve_plan`. Two pairs because the acceptance rule is a THREE-term one, and
  one stored pair plus the report is a two-term gate wearing a three-term name.
  All four nullable with NO server default: nullable because `0.1.0a7` rows
  predate the contract, no default because a default is an inference.
- **Three new observation dispositions**, because a failed binding is three
  findings with three readers: `execution_plan_mismatch` (the executor ran a
  plan nobody authorized), `operation_mismatch` (the right plan as the wrong
  kind of act — invisible to a digest-only check, which is why DEPLOY and
  ROLLBACK are separately authorized), and `unbound_report` (the arrival named
  no authorization at all — an absence, not a contradiction).
- `ExecutionPlanBindingError` and `OperationRefusedError`, neither a subclass of
  the other and neither an `ApprovalRefusedError`. Same discipline `0.1.0a5`
  established for `DigestEncodingError`: "I cannot read what you sent", "you
  authorized a different execution" and "the plan moved under your approval"
  are three findings for three people.
- `tests/architecture/test_control_cannot_recompute_the_execution_plan.py` —
  the structural property, held as a fact about the class graph and the source
  rather than as a convention, each non-existence claim paired with the positive
  control that stops it passing over an empty set.

### Changed

- `ProposePlanCommand` requires `operation` and `execution_plan_digest`.
  `ApprovalEvidence` and `ObservedState` carry the values they bind;
  `DeliveryIntent` carries the authorized operation and execution plan so the
  executor can recompute before running and report the same values back.
  `PlanView` surfaces both pairs.
- `request_rollout` REFUSES a plan carrying no execution plan binding. An
  unbound plan cannot produce a receipt, and dispatching one would put an
  execution into a running system that this control plane could never
  acknowledge — the rollout would time out and read as a transport fault. This
  is where `0.1.0a7` plans stop.
- The published catalogue is now **seven tables and 99 columns** with lineage
  head `dc_0003_execution_plan_binding`. The canary literal in
  `scripts/artifact_canaries.py` moved with it; the two are held in sync in both
  directions by `test_the_canary_literal_and_the_declaration_do_not_drift`.
- The read-contract property narrowed rather than lapsed. It said
  `ProposePlanCommand` carries no digest field at all; it now says exactly ONE
  digest field exists on the whole input surface and it is exactly the one whose
  type cannot be computed here. Both halves are asserted, because either alone
  is satisfiable by the wrong shape.

### Removed, in effect

- **The admin surface can no longer propose a plan.** `POST
  /deployments/{id}/plans` now returns 400 in the module's own words.
  `refuse_client_supplied_digest` rejects a digest by SHAPE whatever the field
  is called — correctly, because a browser is not the Deployment Foundation and
  has rendered no execution plan — so this surface cannot construct a bound
  proposal. That is the architecture rather than a regression: a proposal that
  can produce a receipt is made by Platform CP's composition adapter, and an
  operator's part of the flow is upstream in the desired state. The operator MAY
  still declare the `operation`; it is a word, not a digest.
- The old POSITIVE CONTROL for the digest refusal — "the same submission without
  a digest succeeds" — is replaced by a stronger one: a clean submission is
  refused with DIFFERENT words, having reached the handler. Distinguishing two
  refusals proves the digest guard fires specifically, where distinguishing a
  refusal from a success only proved the surface accepts something.

## Unreleased — the catalogue canary a7 shipped without

**CLOSED for `0.1.0a7` by supplemental verify run `33517740717`** (2026-09-01),
dispatched from main `61611da8` against the SAME published bytes. VERIFIED on
all seven properties with ELEVEN canaries; `database_catalogue_as_published` and
`catalogue_digest_binds` passed against the wheel the registry served, reporting
`7 tables / 95 columns` and
`sha256:92be901f92ec2a2861d2b44e3693bb7645e84d9d60c14d7caeb6c12051abb01e over
21399 canonical bytes`. Nothing was published; the tag reached `tag_once`'s
ALREADY notice and was not written. a7's original record is appended to, never
rewritten — run `33508897684` still drove nine canaries and none of them the
catalogue, and that stays true of that run.

**One constraint a consumer must read before adopting by digest:** the digest
moves with the resolved kernel, not with this wheel. See a7's
`supplemental_verify_runs[0].adoption_constraint`.

No published artifact changes here, and no version is allocated. `0.1.0a7` is
published, tagged and VERIFIED, and stays exactly where it is.

**The gap.** a7's headline is a source-owned
`ModuleDatabaseCatalogContributionV1` publishing `mod_deploy`'s exact seven
platform tables and 95 columns. It was verified on seven release properties and
nine behavioural canaries — a6's exact set. **No canary drove the catalogue.**
The extent was proven only by source tests on the release commit, so the
artifact proved nothing about the contract the artifact exists to ship: a proof
of one question read as a proof of another, which is the a4 shape one level up.

### Added

- `database_catalogue_as_published` — a verifier-only canary that drives the
  INSTALLED distribution's catalogue: module identity (document schema and
  scope, distribution name and version, module code and release version,
  `mod_deploy`, the `dc_0002` lineage head), all seven table identities in
  canonical order, all 95 columns by name, physical ordinal, PostgreSQL type
  identity AND rendered spelling, nullability, generation and server default,
  and every table's plane and owner. Compared element-by-element against
  literals, because `len(tables) == 7 and len(columns) == 95` passes against a
  catalogue holding seven wrong tables.
- `catalogue_digest_binds` — the canonical digest is the sha256 of the document
  the artifact serialises (recomputed with `hashlib`, not read back from the
  property that produced it), the bytes round-trip through the kernel's strict
  parser, and a one-byte change to a server default is REFUSED against that
  digest. A digest a consumer adopts by has to bind. No literal digest is
  pinned: the document carries the release version, so a literal would go stale
  every release; the release's digest belongs in its record.
- `scripts/plant_catalogue_mutation.py` and `scripts/assert_catalogue_refusal.sh`
  — two planted mutations, in two environments, each with its own refusal. A
  table nobody declared (`rollout_attempts` → `rollout_events`, edited in BOTH
  the contribution and the manifest so the artifact stays internally coherent
  rather than failing at import) and a column right by name and wrong by type
  (`deployment_plans.plan_digest` back to the `dc_0001` width `character
  varying(64)`). The assertion is not satisfied by any red run: it requires the
  refusal to name what moved, requires `database_catalogue_as_published` to be
  the canary that refused, and requires `installed_not_source` and
  `conflict_savepoint_executes` to still PASS — which is how "the catalogue
  canary refused a lie" is told apart from "the mutated package no longer
  imports".
- The canary runner now prints `sys.path` and this interpreter's install
  directories. The absence of a checkout import is evidence, so it belongs in
  the run's own output rather than only inside a refusal that fires too late.

### Added — the operator's browser surface

**NOT in `0.1.0a7`.** These entries were authored while a7 was the pending
version and a clean textual rebase filed them under a heading that had since
become `RELEASED`. a7 was published, verified twice and tagged without the
browser surface; a changelog claiming otherwise is a published release
describing a feature it does not contain, which no amount of correct merging
makes true. They belong to whatever version ships them, and no version is
allocated yet.

- **The operator's browser surface**, as a contract-v2 `WebSurfaceContribution`
  targeting the kernel's existing `platform_admin` facet. Four facet-relative
  routes and two navigation entries: the fleet list, one target's detail (desired
  and observed state, reconciliation, the server-derived canonical plan and its
  digest, plans with their approval standing and immutable decision reference,
  rollouts with their full attempt history, and observation receipts), the plan
  proposal itself, and a fleet-wide arrival log for the reports that proved
  nothing and therefore belong to no target.
- **A refusal that makes "the browser may never submit its own PlanDigest" a
  property rather than a convention.** `ProposePlanCommand` still has no digest
  field and `PlanProposalPreview` still takes no input, but both of those are
  absences — nothing fails when somebody adds a field, and nothing has ever
  watched them hold. `refuse_client_supplied_digest` is declared on the ROUTER,
  so it covers every route in the surface, and it refuses in two directions: by
  field NAME (`plan_digest`, `content_digest`, …) and by VALUE SHAPE (`sha256:`
  canonical or `0.1.0a4` bare hex, in any field, including one the surface
  legitimately reads). Planted requests in
  `tests/unit/test_deployment_control_browser_surface.py` observe it firing on
  all three routes a digest could arrive by, and a positive control shows the
  same submission without a digest producing a plan whose digest the server
  derived.
- `ProposePlanCommand.expected_desired_revision` — the immutable evidence
  coordinate plan creation now runs from. It is an integer THIS MODULE issued,
  naming which desired state the operator was shown; if the desired state moved
  between the render and the click, `propose_plan` refuses rather than freezing
  a plan nobody read. It is the opposite kind of value from a digest: a
  coordinate identifies WHICH state, a digest would name the thing the approval
  is checked against.
- Typed read contracts for everything the surface renders, all in the module's
  own service layer so no consuming assembly builds a query over these tables:
  `plans_for_target`, `rollouts_for_target`, `observation_log`,
  `observation_receipts`, and the `ObservationAttemptView` /
  `ObservationReceiptView` projections behind the last two. The projections
  exist because a presentation surface must never be handed a live ORM row, and
  they deliberately carry a body DIGEST and never the stored bytes.
- `PlanProposalPreview` gained `canonical_plan_json` (the exact serialization the
  digest is taken over, so the screen and the hash are one artefact),
  `blocking_reasons` and `can_propose`. The last two come from `_plan_blockers`,
  which is now the single owner of the target-state half of `propose_plan`'s
  refusals: the write path raises the first and the preview shows all of them,
  so a screen never works eligibility out for itself.
- `python-multipart` as a DEV dependency only. Starlette's `Request.form()`
  asserts the library is importable BEFORE it looks at the content type, so even
  an `application/x-www-form-urlencoded` body needs it — and the kernel's own
  platform surface reads forms the same way while deliberately not depending on
  it, because form parsing is an assembly concern (the vendor control plane pins
  it itself). It is in the dev group so this repository can drive its own surface
  with real requests, and it must never become a runtime dependency of a
  distribution whose defining property is that it performs no I/O.
- A ninth artifact canary, `web_surface_ships_its_templates`. The templates ship
  as package data and the kernel validates that directory with `is_dir()` while
  building the surface graph — at the CONSUMER's startup. A wheel carrying
  `web.py` and not `templates/` imports perfectly, passes every other canary,
  and composes nowhere; that is the `0.1.0a5` failure shape in different
  clothes, so it is proven against the built artifact rather than this tree.

### Changed — the operator's browser surface

- The surface renders timestamps as explicit UTC through its own `moment(...)`
  context helper rather than the kernel's `local_datetime` / `local_date`
  filters. Those resolve TENANT display settings and fall back to
  `default_display()`, which reads the `display` setting specs — and this is the
  platform plane, where there is no tenant and where an assembly that never
  registered those specs (the vendor control plane has not) would get a
  `KeyError` out of the fallback and a 500 out of every dated screen. A fleet
  operator is also the reader least served by a localized stamp.

### Not covered

The pre-merge lane runs against a wheel built on the runner. Until a
`verify-release` run of the PUBLISHED `0.1.0a7` reports these canaries passing,
a7 carries no artifact-level catalogue proof — see
`docs/CONTROL_EXCEPTIONS.md`.

## 0.1.0a7 — RELEASED 2026-09-01, verified on seven properties with nine canaries

Published by run `33507951778` from protected main `6b1ce371`; independently
verified by run `33508897684`, which wrote the tag on a VERIFIED verdict.
Wheel `b9534111a197ce818c3d0bac166f3a5a2857dc3ceb937cc9e53452e3d7ffcfb0`, sdist
`d5ca7ae82469f57ae0b9443f579be5316dc3c31004a791a38c0bf5200f9e9b51`.

**Both halves of the floor mutation are now derived, not written down.** On the
release commit the lane derived `0.1.0a99` from the index as the newest kernel
the floor excludes and `dotmac_kernel.product_database_catalog` as the module
that exclusion must fail on, saw pip refuse the pairing (`ERROR: Cannot install
dotmac-deployment-control==0.1.0a7 and dotmac-kernel==0.1.0a99 because these
package versions have conflicting dependencies`), then forced a99 in with
`--no-deps --force-reinstall` and saw all nine canaries fail with
`ModuleNotFoundError: No module named 'dotmac_kernel.product_database_catalog'`.
a6's literal would have demanded a failure naming `dotmac_kernel.transactions`,
which a99 contains.

**The nine canaries are the same nine a6 shipped.** None of them drives the
database catalogue. Its seven-table, 95-column extent is proven by source tests
on the release commit, not by the published artifact, and is not
production-adoption evidence.

### Added

- A source-owned `ModuleDatabaseCatalogContributionV1` binding the exact
  post-`dc_0002_canonical_plan_digest` structure: seven `mod_deploy` platform
  tables and 95 columns. It records PostgreSQL type identity and modifiers,
  physical ordinals, nullability, server defaults and relation kinds. It is
  authored from the frozen migration lineage, never from Platform CP production.
- A typed release-build emission seam accepts composed lineage-head evidence and
  produces the canonical `ModuleDatabaseCatalogSnapshot`. It records the
  distribution coordinate, module release version and integer manifest-contract
  generation as three explicit facts and makes no PostgreSQL-major or
  all-product-completeness claim.
- A clean-room PostgreSQL comparison checks the declaration in both directions
  after applying the module lineage. A `VARCHAR(64)` declaration for
  `deployment_plans.plan_digest` therefore fails against the `VARCHAR(128)`
  result even though the table and column counts are unchanged.

### Corrected

- `ModuleManifest.version` stays DERIVED from installed metadata, as the
  unreleased `ce9e44d0` made it. Publishing the module's database structure is orthogonal
  to how the manifest reports its version, so this change reintroduces no
  literal there and the catalogue tests read `module.version` rather than
  restating `pyproject.toml`. Manifest compatibility remains the independent
  integer `ModuleManifest.contract_version`, unchanged at `2`: the declared
  surface a composing assembly is checked against did not move, only this
  distribution's release coordinate did.

### Changed

- **The declared `dotmac-kernel` floor is `>=0.1.0a100`, not `>=0.1.0a98`.**
  `database_catalog.py` reads `from dotmac_kernel.product_database_catalog
  import ...`, and `dotmac_kernel/product_database_catalog.py` is **absent**
  from the published `dotmac_kernel-0.1.0a99` wheel and **present** in
  `dotmac_kernel-0.1.0a100` — the same kind of observation that set the a98
  floor, made against the wheels on either side of the boundary rather than
  against a changelog entry about them. `dotmac_kernel.transactions` is still
  imported and still a real lower bound; it is simply no longer the highest one.
- The kernel contract is imported through its SUBMODULE rather than the
  top-level re-export, matching how every other module in this package names a
  kernel dependency. It is also what keeps the mutation lane honest: `from
  dotmac_kernel.product_database_catalog import X` against a kernel that lacks
  it raises `ModuleNotFoundError: No module named
  'dotmac_kernel.product_database_catalog'`, which names the boundary, where
  `from dotmac_kernel import X` raises an `ImportError` naming no module at all.
- The module the mutation lane greps for is now DERIVED. `FIRST_SHIPPED_IN` and
  the import collector moved from `tests/architecture/test_kernel_floor.py` into
  `scripts/kernel_floor.py`, which grew a `symbol` subcommand, and `ci.yml`
  calls it instead of holding `dotmac_kernel.transactions` as a literal. That
  literal would have gone stale at exactly this change: the lane would have
  demanded a failure naming a module that a99 contains perfectly well, and gone
  red for a reason that says nothing about the floor. `floor_symbol()` refuses
  three ways — no recorded module introduced the floor, more than one did, or
  the package no longer imports the one that did.

### Release blocker — CLEARED

The contract types were absent from published kernel `0.1.0a98` and `0.1.0a99`.
`dotmac-kernel 0.1.0a100` is published from `dotmac_starter_mt` protected main
`917181b38dcc5954bac932b630909afdfb19012b`, tag `dotmac-kernel-v0.1.0a100`
peeling to that same commit, wheel
`sha256:60a9ba68e4f659ada1d38583e2e5a8d6c803f387a692496cb49e60019772b88c` and
sdist `sha256:d7d6bd6e4ae9bddf90e1b473fdefd02277a20645561f57929d461ce4da0840ae`,
and it carries `product_database_catalog`, `database_catalog_comparator` and
`ModuleManifest.database_catalog`. The floor is moved to that version and
proved in both directions by the floor and mutation lanes, and the release guard
has allocated `0.1.0a7`. **Publication is still owed:** this version is declared,
recorded in `docs/publication-ledger.json`, and not on the index. Nothing may pin
it until a release run and an independent verify run record its coordinates.

## 0.1.0a6 — RELEASED 2026-08-30, verified on seven properties with nine canaries

Published by run `33322980430` from protected main `518711c3`; independently
verified by run `33323067886`, which wrote the tag on a VERIFIED verdict.
Wheel `9b02cf33f954b6562858af320b518c10f9e93aa92fbc3873e4a83fdf117b8fc0`, sdist
`68871c24360ece99d8cd8301daa6c0d246e646c2c57ed19a7b9ea3d42b1adad0`.

**The floor was observed failing before it was observed passing.** On the
release commit the mutation lane derived `0.1.0a97` from the index as the newest
kernel the floor excludes, saw pip refuse the pairing (`ERROR: Cannot install
dotmac-deployment-control==0.1.0a6 and dotmac-kernel==0.1.0a97 because these
package versions have conflicting dependencies`), then forced a97 in with
`--no-deps --force-reinstall` and saw all nine canaries fail with
`ModuleNotFoundError: No module named 'dotmac_kernel.transactions'`. The floor
lane then installed `dotmac-kernel==0.1.0a98` exactly — the declared minimum,
not the resolver's choice — and all nine passed.

Supersedes `0.1.0a5` for its DECLARED DEPENDENCY FLOOR. **a5's artifact identity
and its behaviour are sound and are not withdrawn**; what failed is the
declaration. Platform CP pins a6 with kernel a98, never a5.

**No behaviour changes in this release.** The public surface, models and
migrations were untouched. The published a6 artifact also left
`ModuleManifest.version` at `0.1.0a2`; that was based on the incorrect premise
that this string named manifest compatibility rather than the module release.
The held source correction is recorded above and cannot rewrite a6's bytes.

### Fixed

- **The declared `dotmac-kernel` floor is `>=0.1.0a98`, not `>=0.1.0a77`.**
  `service.py:73` imports `dotmac_kernel.transactions`, and that module first
  shipped in kernel `a98` — it is absent from the published `a97` wheel.
  Under-constrained by 21 alphas.

  a5 is the strongest artifact this repository has published and it could not be
  composed. Its bytes are the published bytes, seven canaries passed against the
  wheel the registry served, and the Platform CP lane raised
  `ModuleNotFoundError` at container boot after resolution succeeded, the lock
  wrote cleanly, and both sha256 digests matched byte-for-byte.

  **A hash comparison proves you got the published bytes; it cannot prove they
  import.** a5's verification did exercise importability — in an environment
  where a compatible kernel happened to be installed. That proves the wheel
  imports; it says nothing about whether the declared floor is honest, because
  nothing in that run ever installed the declared floor.

### Added

- **A floor lane, in the required `behavioural canaries (installed wheel)`
  context.** It installs the built wheel with `dotmac-kernel==${FLOOR}` — the
  floor read from the declaration by `scripts/kernel_floor.py`, never a literal
  — and runs the canaries with `--expect-kernel`, so an environment holding
  anything else is refused. "Some compatible kernel" is what let a5 through.

- **A mutation lane, without which the floor lane passes for the wrong reason.**
  It asks the index for the newest kernel the floor EXCLUDES — the closest
  possible near-miss — and requires two independent things: that pip refuses to
  place that kernel beside this wheel, and that forcing it in (`--no-deps
  --force-reinstall`) makes the canaries fail **naming
  `dotmac_kernel.transactions`**. Any other failure is unrelated breakage
  standing in for the proof.

  Together the two lanes make the floor falsifiable in BOTH directions: too low
  and the floor lane goes red, too high and the mutation lane does. An
  over-constrained floor is a smaller harm than a5's and it is still a harm — it
  forces a consumer into an upgrade nothing requires.

- **Two canaries, running in every lane.** `declared_kernel_floor` reads the
  floor out of the artifact's own `Requires-Dist` (never `pyproject.toml`, which
  is the source tree these canaries exist to exclude) and checks that
  `dotmac_kernel.transactions` resolves from `site-packages`.
  `conflict_savepoint_executes` drives the symbol that floor is set by: an
  accepted observation runs the `with conflict_savepoint(...)` block, and a real
  unique-constraint collision through the same context manager must leave the
  caller's transaction usable — the property `0.1.0a1` shipped without.

- **`scripts/kernel_floor.py`**, which both lanes ask for their versions so the
  workflow carries no second literal. It refuses a constraint shape it was not
  written for, and refuses loudly when the index lists nothing below the floor —
  an empty answer there would turn the mutation into a lane that proves nothing.

### Consequence for consumers, recorded and not discharged here

Adopting a6 obliges a **21-alpha kernel jump, a77 → a98**. That upgrade gets its
own migration and compatibility run; it must not be chosen silently by a
resolver.

### Historical version declaration — corrected in the held source above

- a6 deliberately left `ModuleManifest.version` at `0.1.0a2`, but the premise
  was wrong: the kernel contract defines that field as the module release
  version. Manifest compatibility is the independent integer
  `ModuleManifest.contract_version`. Published a6 is immutable; the next release
  must carry the corrected semantics and its own properly allocated version.
- **The replay path is untouched and stays out of scope.**
  `_replay_observation` compares `payload_digest` as text. It is a recorded
  unmonitored region with an enforceable premise
  (`test_digest_comparison_is_typed.py`), it is being addressed independently,
  and `test_the_conflict_savepoint_canary_does_not_touch_the_replay_path` keeps
  the new canary out of it.

## 0.1.0a5 — RELEASED 2026-08-30, independently verified on seven properties

Supersedes `0.1.0a4` for FUNCTIONAL reasons. a4's identity proofs stand and are
not withdrawn: it is immutable, independently verified, and **unadoptable**
(Michael's ruling, 2026-08-30). Platform CP pins a5, never a4.

### Fixed

- **`approve_plan` no longer reports an encoding difference as a plan
  mutation.** This is the defect a5 exists for. `snapshot_digest` returned bare
  hex, `spec_digest` returned the `sha256:`-prefixed form, `propose_plan` stored
  the bare one, and `approve_plan` compared the two as STRINGS — so a caller
  supplying the plan's own digest in the other encoding was refused with *"the
  plan changed after approval, so a new approval is required"*.

  A security refusal standing in for a formatting bug is the worst available
  failure shape: it looks exactly like the system working, and the operator
  re-runs an approval that was never stale.

- **`__version__` is derived from the installed distribution's metadata.** The
  published a4 wheel carries `__version__ = "0.1.0a2"` while declaring
  `0.1.0a4`, so an authorization would have recorded the wrong version of the
  deciding module. Two literals for one fact is the root cause; one is deleted
  rather than a third check added. A source tree with no install reports
  `0.0.0+not-installed`, a shape `release_guard` refuses, rather than guessing.

### Added

- **`dotmac_deployment_control.digests` — Control-owned `PlanDigestV1`.** An
  ALGORITHM and its digest BYTES, not a string. Canonical serialization
  `sha256:<64 lowercase hex>`. Equality is over the bytes, so no encoding can
  change it, and nothing on the authorization path compares digest text —
  `tests/architecture/test_digest_comparison_is_typed.py` parses the package and
  fails the build if it comes back.

  `SpecDigestV1` is a separate type for the observation path. Same algorithm and
  encoding, different subject, and the values compare unequal across types — so
  a spec digest can never satisfy a plan-digest binding by arriving in the right
  shape.

  Malformed, uppercase, wrong-length and unknown-algorithm values are refused,
  each naming what is wrong: those have genuinely different repairs.

- **`DigestEncodingError`, and it is deliberately NOT an
  `ApprovalRefusedError`.** "I cannot read the value you sent" and "the plan you
  approved is not the plan you are approving" are different findings, for
  different readers, with different repairs. Both remain catchable as
  `DeploymentControlError`.

- **a4's bare-hex form is accepted, in ONE named place, inside Control.**
  `PlanDigestV1.parse_a4_bare_hex` / `parse_accepting_a4_bare_hex` — named for
  the version they exist for, so the compatibility carries an expiry
  conversation rather than becoming the format. **Consumers must not normalize
  a Control digest.** A second implementation of this parser will disagree
  eventually, and the disagreement arrives as a false "the plan changed".

- **`scripts/artifact_canaries.py` — seven behavioural canaries that execute the
  INSTALLED wheel**, never a source checkout. Its first canary refuses to
  continue unless the module it imported came out of the environment's
  `site-packages`; without that the rest would be a slower copy of the unit
  tests wearing a stronger claim, which is precisely how a4 shipped a stale
  `__version__`. Run pre-merge in `ci.yml` against a wheel built from the pull
  request, and post-publication in `verify-release.yml` against the wheel the
  registry served.

- **Property 7 of the release verdict: "the installed distribution behaves as
  published".** a4 passed all six identity properties and was unadoptable; the
  seventh is what stops that combination reaching a tag. A failing canary is
  UNPROVABLE and therefore untagged.

### Changed

- `mod_deploy.deployment_plans.plan_digest` widened `VARCHAR(64)` ->
  `VARCHAR(128)` by `dc_0002_canonical_plan_digest`. 64 was exactly the width of
  bare hex, which is a fair summary of why a4 stored bare hex: the column could
  not hold a value that said which algorithm produced it. Metadata-only in
  PostgreSQL; existing rows are deliberately NOT rewritten, because rewriting
  them would be a migration silently restating other people's frozen approval
  bindings.
- `snapshot_digest` now returns the canonical `sha256:`-prefixed form. Its
  bare-hex return is the a4 behaviour and is gone. `spec_digest` is unchanged.
  `plan_digest_of` and `spec_digest_of` are the new typed accessors.
- `0.1.0a4` is recorded `pinnable: false` and refused BY NAME by
  `scripts/release_guard.py`, distinctly from the floor. Its original PASS
  record is untouched and the superseding disposition is APPENDED beside it —
  both facts are true and the pair is the useful evidence.

### Released

- Published by release run `33318227812` from peeled commit
  `b182a99892067f26c0c1d03d958c5fcdc97c5869`, the exact tip of protected main.
  That run neither verified itself nor tagged.

- **Independently** verified by run `33318433336`, which returned VERIFIED on
  all seven properties: both artifacts fetched from the index by name and
  sha256-equal to the release build (wheel
  `c02804b1b9f6dab7becc21696efccdf3820de06dba50903568e2db4c966e0aec`, sdist
  `5883f8ead3caab1a5d93977e6f086ad0f9f2b9df3e5828b5380ea0c41d841ef8`),
  provenance closed on that commit, publisher read-back, a read-only consumer
  install with the real dependency graph, import, exactly one wheel and one
  sdist on the index, and **all seven behavioural canaries passing against the
  wheel the registry served**.

  The first release cut through the corrected two-workflow path, and the first
  verified on seven properties rather than six. Only the verification run wrote
  the tag, on a VERIFIED verdict, through `tag_once.py`.

## 0.1.0a4 — RELEASED 2026-08-30, independently verified

Supersedes `0.1.0a3`. No source change from a3: the module's code is identical,
and the bump exists because a3 can never be pinned.

### Changed

- Nothing in the package. `0.1.0a3` was published by a release run cancelled
  during its own verification, so the upload succeeded while the read-back,
  consumer proof and tag never ran. Both a3 artifacts were later confirmed
  byte-correct out of band — the BYTES are sound and the EVIDENCE CHAIN is not.
  An index cannot un-publish, so a3 remains on it permanently, recorded
  UNPROVABLE and never pinnable, and a4 carries the same code with a complete
  chain behind it.

### Released

- Published by release run `33297423568` from peeled commit
  `2c61540f74018b7e19d7c5add893e0653cfcdb17`, and **independently** verified by
  run `33310594187`: both artifacts fetched from the index by name and
  sha256-equal to the release build (wheel
  `ad1aaaa2d20b9a565d0656f64762564f4dfd90eb4c367187aa63fdd54a33c37e`, sdist
  `a5dae85d76e17ab34b1868741def46aab514ffba119110ec750794f5dc1c6e2c`),
  provenance closed on that commit, publisher read-back, read-only consumer
  install, and exactly one wheel and one sdist on the index.

  The tag was written earlier, by a job in the release run that called itself a
  verification and compared the wheel only. That defect is recorded in
  `docs/CONTROL_EXCEPTIONS.md` and structurally removed: a publishing run can no
  longer tag, and only `verify-release.yml` may.

## 0.1.0a3 — PUBLISHED, UNPROVABLE, NEVER PIN

**Published and unusable.** It was declared a3 rather than a2 because the package
source changed after a2 was published, and a version that names two different
contents is the hazard, not the bump. a2's artifact in the index is untouched
and stays the authoritative a2 forever.

### Fixed

- `record_observation` imported `conflict_savepoint` from `dotmac_kernel.db` —
  the reference assembly's CONFIGURED instance, which builds a
  `DatabaseRuntime` at module import time. Every operation in this package
  takes a caller-owned `Session` and opens nothing, so importing the module
  that makes a connection was a boundary violation whether or not the runtime
  was ever used. It now imports the engine-free `dotmac_kernel.transactions`,
  which re-exports the same function and constructs nothing.

  The import was also LAZY, inside the handler, which is how the violation
  stayed invisible: absent from the file's imports, absent when the package was
  imported, and surfacing only as `ArgumentError: Could not parse SQLAlchemy
  URL` deep inside SQLAlchemy when an observation was finally admitted. It is
  now a module-level import, so the boundary is a fact static analysis can
  read.

  A consumer sees one behavioural difference: admitting an observation no
  longer causes the assembly's database runtime to be constructed as a side
  effect.

## 0.1.0a2 — 2026-08-21

Published, installed back from the private index, conformance-checked and
tagged from exact protected-main revision `5c87272a` by release run
`32471956734`. Publication is supply-chain evidence only; it composes no product
and moves no authority.

### Fixed

- A genuinely concurrent first observation now establishes exactly one
  canonical receipt. The receipt insert runs inside a savepoint; the losing
  transaction retains its append-only attempt, points it at the winner, and
  returns the winner's original verdict as a replay or conflict instead of
  leaking the unique-constraint error.
- The PostgreSQL rehearsal now gates both workers after their first production
  receipt lookup has returned empty. This makes the race deterministic and
  covers identical and divergent arrivals rather than relying on thread-start
  timing.
- The README now uses the dossier's authoritative
  `greenfield-after-inventory` source mode. The receipt half has a historical
  tested reference, but it was never production-used and therefore does not
  qualify as product-first extraction under rule 24.

## 0.1.0a1 — 2026-08-19

First release, under ADR-0057 § 3. **Split historical evidence**, recorded as
`source_mode = "greenfield-after-inventory"`: the receipt half ports the
never-merged and never-deployed Vendor V6 admission design as a tested
reference, while the plan/rollout half is greenfield with the absence evidenced.

### Added

- `mod_deploy` — `deployment_targets`, `target_credentials`, `deployment_plans`,
  `rollouts`, `rollout_attempts`, `observation_receipts`, `observation_attempts`
  on the platform plane. Lineage root `dc_0001_deployment_control`, which verifies
  `idempotency_ledger.v1` and `platform_audit_log.v1` before any DDL of its own.
- Versioned desired state, immutable digest-bearing plan snapshots, and
  approval evidence bound to the plan digest (ADR-0026 § 2's binding, applied
  where the blast radius is other people's running systems).
- Rollouts with one in-flight attempt at a time, a provider-neutral
  `DeliveryIntent` return, and the full outcome vocabulary including `TIMED_OUT`
  and `MANUAL_REPAIR` as states distinct from `FAILED` and `CANCELLED`.
- Observation admission: every arrival written as an append-only attempt, only
  valid-and-eligible-and-matching arrivals admitted, replays returning the
  original verdict verbatim, and the proven identity kept in a different column
  from the reported claim under two CHECK constraints.
- Drift computed on demand against the plan that was actually **rolled out** —
  never against the current desired state, which would make every desired-state
  edit look like fleet-wide drift.

### Ported from the V6 reference

- The attempt/receipt pair, and the reasoning for it: a single table keyed on
  `(identity, report_id)` cannot store the second arrival, which is the row worth
  keeping.
- The claim/proof separation, and the two CHECK constraints that make it
  structural rather than conventional.
- The stable-verdict rule: a replay returns the original decision rather than
  recomputing, so an at-least-once transport cannot look like a state change.
- Credential eligibility as a half-open window evaluated against the stored
  timestamps, so a report that arrived while a credential was live stays
  evaluable after it is rotated out.
- Enrollment to `PENDING`, never straight to `ACTIVE`.
- The fingerprint over DECODED key bytes, never the base64 text.

### Deliberately NOT included

- **Any provider client, HTTP library or transport.** The Integrator's
  (ADR-0024, hard rule 28).
- **Any signature verification.** `dotmac_kernel.licensing` owns it (ADR-0007);
  a second verifier could disagree with the first.
- **Any health status.** Ruling A4 keeps health separate from fleet.
- **Any private key or provider credential.** `target_credentials` holds a
  deployment's own PUBLIC verification key and nothing else.
