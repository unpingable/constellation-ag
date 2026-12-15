//! Exercise the Docket-facing CLI with a real campaign and executor journal.
use super::*;
use ag_app::effect_executor_adapter::{EffectExecutorDispatchV1, reconcile_systemd_effect_attempt};
use ag_app::governed_ports::{AgIssuanceSignerV1, PinnedDeploymentFileV1};
use base64::Engine as _;
use ring::signature::KeyPair as _;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn profile(root: &Path) -> (Vec<u8>, AgIssuanceSignerV1) {
    let inspector = root.join("fixture-docket");
    fs::write(
        &inspector,
        r#"#!/bin/sh
set -eu
[ "$1 $2 $3" = 'governed-loop inspect --state' ]
cat "$4/inspection.json"
if [ -f "$4/replace" ]; then
  # Replace an executor pathname after the inspection was emitted.
  path="$4/$(cat "$4/replace")"
  cp "$path" "$path.new"
  mv "$path.new" "$path"
fi
if [ -f "$4/race" ]; then
  python3 - "$4" <<'RACE'
import fcntl, os, pathlib, sqlite3, sys
root = pathlib.Path(sys.argv[1])
# Try to settle after the exact inspection has been emitted.
db = sqlite3.connect(root/"state.sqlite", timeout=0)
try:
    db.execute("UPDATE governed_loop_attempt SET status='settled'")
    db.commit()
except sqlite3.OperationalError as error:
    assert "locked" in str(error)
else:
    sys.exit("settlement raced retirement")
for path in (root, root/"attempts.sqlite.systemd-execution-lock", root/"attempts.sqlite"):
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        sys.exit("missing fence")
(root/"blocked").touch()
RACE
fi
"#,
    )
    .unwrap();
    fs::set_permissions(&inspector, fs::Permissions::from_mode(0o700)).unwrap();
    let pinned = PinnedDeploymentFileV1::measure(&inspector, true).unwrap();
    let key =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    fs::write(root.join("issuer"), key.as_ref()).unwrap();
    let signer = AgIssuanceSignerV1::from_pkcs8("fixture", "fixture", key.as_ref()).unwrap();
    let issuer = PinnedDeploymentFileV1::measure(root.join("issuer"), false).unwrap();
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
    let public =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    fs::write(
        root.join("trust"),
        json!({"issuers":[{"issuer_principal":"fixture","key_id":"fixture","public_key":public}]})
            .to_string(),
    )
    .unwrap();
    let trust = PinnedDeploymentFileV1::measure(root.join("trust"), false).unwrap();
    let profile = serde_jcs::to_vec(&json!({
        "schema": RUNTIME_PROFILE_DIGEST_DOMAIN_V1, "profile_label":"fixture",
        "observation_resolver": pinned, "observation_resolver_id": OBSERVATION_RESOLVER_ID,
        "standing_resolver": pinned, "standing_resolver_id": STANDING_RESOLVER_ID,
        "max_standing_ttl_ms": MAX_STANDING_TTL_MS, "exact_work_catalog": pinned,
        "docket":{"schema":"ag.governed-loop.docket-root/v1","docket_program":pinned,
            "state_directory":root,"trust_config":trust,"issuer_principal":"fixture",
            "issuer_key_id":"fixture","standing_resolver":pinned,"executor_adapter":pinned,"issuer_key":issuer}
    })).unwrap();
    (profile, signer)
}

fn terminal_receipt(
    plan: &EffectExecutorSystemdPlanV2,
    issuance: &AgIssuanceV1,
    custody: &DocketCustodyV1,
) -> Digest {
    let dispatch = EffectExecutorDispatchV1 {
        attempt: custody.attempt.as_digest().clone(),
        marker: custody.executor_marker.as_digest().clone(),
        work_schema: issuance.work_schema.clone(),
        work: issuance.work.clone(),
        scope: issuance.scope.clone(),
        subject: issuance.subject.clone(),
    };
    assert!(reconcile_systemd_effect_attempt(plan, &dispatch).is_err());
    rusqlite::Connection::open(&plan.attempt_store).unwrap().execute(
        "INSERT INTO docket_effect_attempt(attempt,marker,work,subject,scope,status) VALUES (?1,?2,?3,?4,?5,'started')",
        [dispatch.attempt.as_str(),dispatch.marker.as_str(),dispatch.work.as_str(),dispatch.subject.as_str(),dispatch.scope.as_str()]).unwrap();
    let terminal = reconcile_systemd_effect_attempt(plan, &dispatch).unwrap();
    terminal.receipt
}

fn fixture(root: &Path, transport_loss: bool) -> Value {
    let (profile, signer) = profile(root);
    let digest_profile = Digest::hash_domain(RUNTIME_PROFILE_DIGEST_DOMAIN_V1, &profile);
    let mut plan = systemd_plan(CANARY_UNIT, "inactive", Some(digest_profile.clone()));
    plan.attempt_store = root.join("attempts.sqlite");
    fs::write(root.join("plan.json"), serde_jcs::to_vec(&plan).unwrap()).unwrap();
    let mut catalog = remediation_catalog();
    catalog.entries.values_mut().next().unwrap().admitted_plans = Some(BTreeSet::from([
        systemd_plan_enrollment_identity(&plan).unwrap(),
    ]));
    let witness = ExactPlanWitnessV1::from_systemd_plan(&plan, &digest_profile).unwrap();
    let mut engine = CampaignEngineV1::create_with_runtime_profile(
        &root.join("campaign.sqlite"),
        campaign(),
        occurrence(1),
        ProgramBasisRefV1::from_digest(digest("program")),
        plan.identity().unwrap(),
        ResidualSetV1::default(),
        budget(),
        RUNTIME_PROFILE_DIGEST_DOMAIN_V1,
        &profile,
        NOW,
    )
    .unwrap();
    let mut observation = remediation_resolver(
        remediation_basis("systemd-not-active"),
        TypedObservationStatusV1::Current,
    );
    let mut standing = StandingBoundary::current();
    record_remediation_proposal(&mut engine, &plan, &mut observation);
    decide_pinned(
        &mut engine,
        &mut observation,
        &mut standing,
        &catalog,
        Some(&witness),
        NOW + 3,
    )
    .unwrap();
    authorize_pinned(
        &mut engine,
        &mut observation,
        &mut standing,
        &catalog,
        Some(&witness),
        NOW + 4,
    )
    .unwrap();
    let mut docket = FakeDocket::default();
    let dispatched = engine.dispatch(&mut docket, NOW + 5).unwrap();
    let issuance = dispatched.issuance().unwrap();
    let custody = dispatched.docket_custody().unwrap();
    let receipt = terminal_receipt(&plan, issuance, custody);
    let evidence = if transport_loss {
        // First evidence from g-recovery-2/unknown/docket-inspect.json.
        // Rebind it to this signed fixture. Like the installed executor,
        // recover a started reservation independently of Docket's first error.
        "sha256:982c506ece9a221b9ec3072d41894cd8720c58b826e5e9050c40ffef1292086b"
            .parse()
            .unwrap()
    } else {
        receipt
    };
    let unknown = IndeterminateOutcomeV1 {
        issuance: issuance.issuance.clone(),
        attempt: custody.attempt.clone(),
        reconciliation: ReconciliationRefV1::from_digest(Digest::hash_domain(
            "docket.governed-loop.reconciliation/v1",
            format!(
                "{}:{}:{}",
                issuance.issuance.as_str(),
                custody.attempt.as_str(),
                evidence.as_str()
            )
            .as_bytes(),
        )),
        evidence,
    };
    docket.shared.lock().unwrap().attempts.insert(
        issuance.issuance.clone(),
        FakeAttemptState::Indeterminate(custody.clone(), unknown.clone()),
    );
    engine.recover(&mut docket, NOW + 6).unwrap();
    assert_eq!(engine.replay().unwrap().settlements, 0);
    let program = Digest::hash_domain(
        "docket.governed-loop.executor-program/v1",
        &fs::read(root.join("fixture-docket")).unwrap(),
    );
    let binding = Digest::hash_domain(
        "docket.governed-loop.executor-binding/v1",
        &serde_jcs::to_vec(&json!({"plan":issuance.work,"program_digest":program})).unwrap(),
    );
    let report = json!({
        "schema":"docket.governed-loop.inspection/v1","requested_issuance":issuance.issuance,
        "record":{"issuance":issuance,"custody":custody,"status":"indeterminate",
            "settlement":null,"indeterminate":unknown,"executor_plan":issuance.work,
            "executor_binding":binding,"executor_program_digest":program,
            "authentication":signer.sign(issuance).unwrap().authentication}
    });
    fs::write(root.join("inspection.json"), report.to_string()).unwrap();
    rusqlite::Connection::open(root.join("state.sqlite")).unwrap().execute_batch(
        "CREATE TABLE governed_loop_attempt(status TEXT); INSERT INTO governed_loop_attempt VALUES ('indeterminate')").unwrap();
    report
}

fn command(root: &Path, op: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ag-loopctl"));
    cmd.arg(op)
        .arg("--database")
        .arg(root.join("campaign.sqlite"))
        .arg("--executor-plan")
        .arg(root.join("plan.json"))
        .arg("--docket")
        .arg(root.join("fixture-docket"))
        .arg("--docket-state")
        .arg(root);
    cmd
}

fn assert_refused(out: &Output, expected: &str) {
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && error.contains(expected),
        "expected {expected}, got {:?} {error}",
        out.status
    );
}

#[test]
fn installed_transport_loss_and_terminal_receipt_are_both_inspectable() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let report = fixture(root, true);
    let inspection = success(&command(root, "inspect-indeterminate").output().unwrap());
    assert_both_unknowns(root, &report, &inspection);
}

fn assert_both_unknowns(root: &Path, report: &Value, inspection: &Value) {
    let first = &report["record"]["indeterminate"];
    let custody = &report["record"]["custody"];
    let (digest, body): (String, Vec<u8>) =
        rusqlite::Connection::open(root.join("attempts.sqlite"))
            .unwrap()
            .query_row(
                "SELECT receipt, receipt_body FROM docket_effect_attempt",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
    assert_ne!(first["evidence"], digest);
    assert_eq!(
        &inspection["current"]["state"]["reconciliation_required"]["indeterminate"],
        first
    );
    assert_eq!(
        inspection["executor"],
        json!({
            "attempt":custody["attempt"], "marker":custody["executor_marker"],
            "outcome":"indeterminate", "receipt":digest
        })
    );
    assert_eq!(
        serde_jcs::to_vec(&inspection["executor_receipt"]).unwrap(),
        body
    );
}

#[test]
#[ignore = "root CLI, run as uid 0 in a disposable user namespace"]
fn archive_retains_distinct_unknowns_for_one_bound_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let report = fixture(root, true);
    let req = request(&report);
    let result = success(&archive(root, &req));
    let target = Path::new(result["evidence"]["archive"].as_str().unwrap());
    let saved: Value =
        serde_json::from_slice(&fs::read(target.join("ag-disposition.json")).unwrap()).unwrap();
    assert_eq!(saved, result["evidence"]);
    assert_eq!(saved["request"], req);
    assert_both_unknowns(root, &report, &saved["inspection"]);
    assert_eq!(success(&archive(root, &req)), result);
    let archived = CampaignEngineV1::open(&target.join("campaign.sqlite")).unwrap();
    assert_eq!(archived.replay().unwrap().settlements, 0);
    assert_eq!(
        serde_json::to_value(archived.current().unwrap().indeterminate()).unwrap(),
        report["record"]["indeterminate"]
    );
}

#[test]
fn authenticated_docket_binding() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let valid = fixture(root, true);
    let inspect = || command(root, "inspect-indeterminate").output().unwrap();
    let out = inspect();
    assert!(
        out.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    for path in [
        "/record/custody/executor_marker",
        "/record/custody/attempt",
        "/record/executor_binding",
        "/record/executor_program_digest",
        "/record/executor_plan",
        "/record/authentication/signature",
    ] {
        let mut changed = valid.clone();
        *changed.pointer_mut(path).unwrap() = json!(digest("substitution"));
        fs::write(root.join("inspection.json"), changed.to_string()).unwrap();
        assert_refused(&inspect(), "substitution");
    }
}

fn request(report: &Value) -> Value {
    let issuance = &report["record"]["issuance"];
    json!({"campaign":issuance["key"]["campaign"],"occurrence":issuance["key"]["occurrence"],
           "issuance":issuance["issuance"],"attempt":report["record"]["custody"]["attempt"],
           "work":issuance["work"],"reason":"lost response","observed_unit_state":"unit inactive, console"})
}

fn archive(root: &Path, request: &Value) -> Output {
    command(root, "archive-indeterminate")
        .arg("--request")
        .arg(request.to_string())
        .output()
        .unwrap()
}

fn success(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
#[ignore = "root CLI, run as uid 0 in a disposable user namespace"]
fn archive_fences_recovery_settlement_and_wal() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let report = fixture(root, false);
    let req = request(&report);
    let db = root.join("campaign.sqlite");
    let engine = CampaignEngineV1::open(&db).unwrap();
    assert_refused(&archive(root, &req), "campaign directory busy");
    drop(engine);
    let writer = rusqlite::Connection::open(root.join("state.sqlite")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_refused(&archive(root, &req), "Docket writer busy");
    writer.execute_batch("ROLLBACK").unwrap();
    let wal = rusqlite::Connection::open(&db).unwrap();
    wal.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_refused(&archive(root, &req), "busy campaign WAL");
    drop(wal);
    let mut changed = report.clone();
    changed["record"]["status"] = json!("settled");
    changed["record"]["settlement"] = json!({"outcome":"success"});
    fs::write(root.join("inspection.json"), changed.to_string()).unwrap();
    assert_refused(&archive(root, &req), "Docket does not confirm");
    assert!(db.exists());
    fs::write(root.join("inspection.json"), report.to_string()).unwrap();
    fs::write(root.join("race"), "").unwrap();
    // A competing SQLite writer and ordinary executor locks would be
    // available here if retirement only checked a previous inspection.
    let result = success(&archive(root, &req));
    assert!(root.join("blocked").exists());
    assert_eq!(
        writer
            .query_row("SELECT status FROM governed_loop_attempt", [], |r| r
                .get::<_, String>(0))
            .unwrap(),
        "indeterminate"
    );
    writer.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
    assert!(!db.exists());
    let target = Path::new(result["evidence"]["archive"].as_str().unwrap());
    let archived = CampaignEngineV1::open(&target.join("campaign.sqlite")).unwrap();
    assert_eq!(archived.replay().unwrap().settlements, 0);
    assert_eq!(
        serde_json::to_value(archived.current().unwrap().indeterminate()).unwrap(),
        report["record"]["indeterminate"]
    );
}

#[test]
#[ignore = "root CLI, run as uid 0 in a disposable user namespace"]
fn archive_resumes_every_file_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let req = request(&fixture(root, true));
    let files = [
        "campaign.sqlite",
        "campaign.sqlite.intervention-receipts",
        "campaign.sqlite.intervention-submissions.lock",
    ];
    rusqlite::Connection::open(root.join(files[1]))
        .unwrap()
        .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE receipts(value TEXT)")
        .unwrap();
    fs::write(root.join(files[2]), "").unwrap();
    fs::write(root.join("campaign.sqlite.other"), "keep").unwrap();
    let first = success(&archive(root, &req));
    let target = Path::new(first["evidence"]["archive"].as_str().unwrap());
    let mut wrong = req.clone();
    wrong["reason"] = json!("different");
    // Every placement of the three files once the disposition is durable,
    // including sidecar-before-main layouts.
    for moved in 0..8 {
        for (index, file) in files.iter().enumerate() {
            if moved & (1 << index) == 0 {
                fs::rename(target.join(file), root.join(file)).unwrap();
            }
        }
        assert_refused(&archive(root, &wrong), "differs from original");
        assert_eq!(success(&archive(root, &req)), first);
        for file in files {
            assert!(!root.join(file).exists());
            assert!(target.join(file).is_file());
        }
    }
    assert_eq!(
        fs::read(root.join("campaign.sqlite.other")).unwrap(),
        b"keep"
    );
    fs::rename(target.join(files[0]), root.join(files[0])).unwrap();
    fs::remove_file(target.join("ag-disposition.json")).unwrap();
    assert_refused(&archive(root, &req), "partial archive");
}

fn ledgers(root: &Path) {
    rusqlite::Connection::open(root.join("campaign.sqlite.intervention-receipts"))
        .unwrap()
        .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE receipts(value TEXT)")
        .unwrap();
    fs::write(
        root.join("campaign.sqlite.intervention-submissions.lock"),
        "",
    )
    .unwrap();
}

#[test]
fn inspection_refuses_executor_path_replacement_after_docket() {
    for replaced in ["attempts.sqlite", "attempts.sqlite.systemd-execution-lock"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fixture(root, true);
        fs::write(root.join("replace"), replaced).unwrap();
        let out = command(root, "inspect-indeterminate").output().unwrap();
        assert_refused(&out, "identity-substitution");
    }
}

#[test]
#[ignore = "root CLI, run as uid 0 in a disposable user namespace"]
fn archive_refuses_executor_path_replacement_before_retirement() {
    for replaced in ["attempts.sqlite", "attempts.sqlite.systemd-execution-lock"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let req = request(&fixture(root, true));
        fs::write(root.join("replace"), replaced).unwrap();
        assert_refused(&archive(root, &req), "identity-substitution");
        assert!(root.join("campaign.sqlite").is_file());
        assert!(
            !root
                .join("archive")
                .join(req["campaign"].as_str().unwrap())
                .join("campaign.sqlite")
                .exists()
        );
    }
}

/// Abort the root CLI at each named step (feature `archive-fault-injection`),
/// then require the identical request to finish from what remains on disk.
#[cfg(feature = "archive-fault-injection")]
#[test]
#[ignore = "root CLI, run as uid 0 in a disposable user namespace"]
fn archive_recovers_from_a_crash_after_disposition_and_each_rename() {
    use std::os::unix::process::ExitStatusExt as _;
    let files = [
        "campaign.sqlite",
        "campaign.sqlite.intervention-receipts",
        "campaign.sqlite.intervention-submissions.lock",
    ];
    let steps = ["disposition"]
        .into_iter()
        .map(str::to_owned)
        .chain(files.iter().map(|file| format!("rename:{file}")));
    for (crashed, step) in steps.enumerate() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let req = request(&fixture(root, true));
        ledgers(root);
        let out = command(root, "archive-indeterminate")
            .arg("--request")
            .arg(req.to_string())
            .env("AG_ARCHIVE_FAULT", &step)
            .output()
            .unwrap();
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGABRT),
            "{step}: {:?} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let target = root.join("archive").join(req["campaign"].as_str().unwrap());
        let saved: Value =
            serde_json::from_slice(&fs::read(target.join("ag-disposition.json")).unwrap()).unwrap();
        for (index, file) in files.iter().enumerate() {
            assert_eq!(target.join(file).exists(), index < crashed, "{step} {file}");
            assert_eq!(root.join(file).exists(), index >= crashed, "{step} {file}");
        }
        let mut wrong = req.clone();
        wrong["reason"] = json!("different");
        assert_refused(&archive(root, &wrong), "differs from original");
        let result = success(&archive(root, &req));
        assert_eq!(result["evidence"], saved, "{step}");
        assert_eq!(success(&archive(root, &req)), result);
        for file in files {
            assert!(!root.join(file).exists());
            assert!(target.join(file).is_file());
        }
    }
}
