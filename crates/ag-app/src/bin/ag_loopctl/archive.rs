//! The live directory also contains other campaigns' archives and operator
//! files. Rename only inventoried files. The main DB rename retires the
//! campaign. No successful response until all sidecars are durable too.
//! The disposition and its directory entry are durable before any rename.
use super::{
    decode_profile, inspect_indeterminate_systemd, load_effect_executor_systemd_plan, now_unix_ms,
};
use ag_primitives::{Digest, JcsDocument};
use ag_protocol::strict_json_from_slice;
use ag_store::campaign::CampaignStoreV1;
use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::Duration;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    campaign: Digest,
    occurrence: String,
    issuance: Digest,
    attempt: Digest,
    work: Digest,
    reason: String,
    observed_unit_state: String,
}

/// Test-only crash points. With `archive-fault-injection`, abort without
/// unwinding at the step named in `AG_ARCHIVE_FAULT`.
#[cfg(feature = "archive-fault-injection")]
fn crash_point(step: &str) {
    if std::env::var_os("AG_ARCHIVE_FAULT").is_some_and(|named| named == step) {
        std::process::abort();
    }
}

#[cfg(not(feature = "archive-fault-injection"))]
fn crash_point(_: &str) {}

const DISPOSITION: &str = "ag-disposition.json";
const DISPOSITION_TEMP: &str = ".ag-disposition.json.tmp";

// Publish by rename, never by hard link: an interrupted publication must
// not leave the disposition with a second link that a retry would refuse.
fn write_disposition(dest_dir: &File, target: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = target.join(DISPOSITION_TEMP);
    if existing(&temporary)? {
        fs::remove_file(&temporary)?; // Never published.
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    rustix::fs::renameat_with(
        dest_dir,
        DISPOSITION_TEMP,
        dest_dir,
        DISPOSITION,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    Ok(())
}

fn directory(path: &Path) -> Result<File> {
    ensure!(
        fs::symlink_metadata(path)?.is_dir(),
        "invalid campaign directory"
    );
    let dir = File::open(path)?;
    dir.try_lock().context("campaign directory busy")?;
    Ok(dir)
}

fn existing(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        metadata => {
            let metadata = metadata?;
            ensure!(
                metadata.is_file() && metadata.nlink() == 1,
                "unsafe campaign file {}",
                path.display()
            );
            Ok(true)
        }
    }
}

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::ZERO)?;
    Ok(db)
}

fn checkpoint(path: &Path) -> Result<()> {
    let db = connect(path)?;
    let busy: i64 = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    ensure!(busy == 0, "busy campaign WAL");
    db.close().map_err(|(_, e)| e)?;
    require_clean(path)
}

fn require_clean(path: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        ensure!(!existing(Path::new(&sidecar))?, "campaign not checkpointed");
    }
    Ok(())
}

fn inventory(parent: &Path, target: &Path, name: &str) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    for (suffix, sqlite) in [
        ("", true),
        (".intervention-receipts", true),
        (".intervention-submissions.lock", false),
    ] {
        let file = format!("{name}{suffix}");
        let live = parent.join(&file);
        let archived = target.join(&file);
        let (is_live, is_archived) = (existing(&live)?, existing(&archived)?);
        // Never attach a stale or split journal at the other location.
        if sqlite && !is_live {
            require_clean(&live)?;
        }
        if sqlite && !is_archived {
            require_clean(&archived)?;
        }
        let path = match (is_live, is_archived) {
            (true, false) => live,
            (false, true) => archived,
            (false, false) if !suffix.is_empty() => continue,
            _ => anyhow::bail!("missing or duplicated campaign file {file}"),
        };
        if sqlite {
            checkpoint(&path)?;
        }
        let mut hash = Sha256::new();
        std::io::copy(&mut File::open(path)?, &mut hash)?;
        files.insert(file, format!("sha256:{}", hex::encode(hash.finalize())));
    }
    Ok(files)
}

fn lock_ledgers(parent: &Path, target: &Path, name: &str) -> Result<Vec<File>> {
    let lock_name = format!("{name}.intervention-submissions.lock");
    let mut locks = Vec::new();
    for dir in [parent, target] {
        let path = dir.join(&lock_name);
        if existing(&path)? {
            let lock = File::open(path)?;
            lock.try_lock().context("intervention ledger busy")?;
            locks.push(lock);
        }
    }
    Ok(locks)
}

pub(super) fn inspection_evidence(
    current: &ag_campaign::governed::OccurrenceSnapshotV1,
    inspection: &ag_app::effect_executor_adapter::IndeterminateInspection,
) -> Value {
    json!({
        "current": current,
        "executor": inspection.executor,
        "executor_receipt": inspection.executor_receipt,
    })
}

pub(super) fn retire(
    database: &Path,
    docket: &Path,
    docket_state: &Path,
    executor_plan: &Path,
    request: &Request,
) -> Result<Value> {
    ensure!(
        database.is_absolute()
            && [&request.reason, &request.observed_unit_state]
                .iter()
                .all(|s| !s.trim().is_empty() && s.len() <= 4096),
        "require absolute database and operator testimony"
    );
    let parent = database.parent().context("no campaign parent")?;
    let name = database
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid campaign filename")?;
    // All normal campaign engines (including recovery and ingress) hold a
    // shared lock through SQLite close, including gaps between transactions.
    let live_dir = directory(parent)?;
    let container = parent.join("archive");
    let target = container.join(request.campaign.as_str());
    let disposition = target.join(DISPOSITION);
    let archived = target.join(name);
    let mut dest_dir = target
        .try_exists()?
        .then(|| directory(&target))
        .transpose()?;
    let prior: Option<Value> = existing(&disposition)?
        .then(|| fs::read(&disposition))
        .transpose()?
        .map(|bytes| strict_json_from_slice(&bytes))
        .transpose()?;
    let moved = existing(&archived)?;
    ensure!(
        existing(database)? != moved,
        "expected exactly one live or archived campaign"
    );
    if prior.is_none() {
        ensure!(
            !moved
                && !target.join("disposition.json").try_exists()?
                && !existing(&target.join(format!("{name}.intervention-receipts")))?
                && !existing(&target.join(format!("{name}.intervention-submissions.lock")))?,
            "partial archive without AG disposition"
        );
    }
    let _ledger_locks = lock_ledgers(parent, &target, name)?;
    let source = if moved { archived.as_path() } else { database };
    let store = CampaignStoreV1::open(source)?;
    let (profile, digest) = decode_profile(store.runtime_profile()?)?;
    ensure!(
        profile.docket.docket_program.path == docket
            && profile.docket.state_directory == docket_state,
        "Docket paths differ from the genesis profile"
    );
    // Docket's governed-loop inspect opens state.sqlite read-only. Reserve
    // its writer slot *before* querying it. Even a previously running
    // reconciliation cannot commit settlement until after retirement.
    let fence = connect(&docket_state.join("state.sqlite"))?;
    fence
        .execute_batch("BEGIN IMMEDIATE")
        .context("Docket writer busy")?;
    let current = store.current()?;
    ensure!(
        store.replay()?.current_state_digest == *current.state_digest(),
        "campaign replay mismatch"
    );
    let custody = current.docket_custody().context("missing custody")?;
    ensure!(
        current.key().campaign.as_digest() == &request.campaign
            && current.key().occurrence.to_string() == request.occurrence
            && custody.issuance.as_digest() == &request.issuance
            && custody.attempt.as_digest() == &request.attempt
            && current.issuance().context("missing issuance")?.work == request.work,
        "wrong campaign or attempt"
    );
    let plan = load_effect_executor_systemd_plan(executor_plan).map_err(anyhow::Error::msg)?;
    let inspection = inspect_indeterminate_systemd(&current, profile, digest, &plan)
        .map_err(anyhow::Error::msg)?;
    drop(store);
    let files = inventory(parent, &target, name)?;
    let timestamp = match &prior {
        Some(original) => original["at_unix_ms"]
            .as_u64()
            .context("missing disposition time")?,
        None => now_unix_ms()?,
    };
    let evidence = json!({
        "archive":target, "request":request, "operator_uid":nix::unistd::geteuid().as_raw(),
        "at_unix_ms": timestamp,
        "inspection":inspection_evidence(&current, &inspection), "files":files,
    });
    if let Some(original) = prior {
        ensure!(
            original == evidence,
            "archive differs from original evidence or attestation"
        );
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&target)?;
        if dest_dir.is_none() {
            dest_dir = Some(directory(&target)?);
        }
        write_disposition(
            dest_dir.as_ref().context("missing archive directory")?,
            &target,
            JcsDocument::canonicalize(&evidence)?.as_bytes(),
        )?;
    }
    let dest_dir = dest_dir.context("missing archive directory")?;
    crash_point("disposition");
    // Make the disposition, its directory entry and the archive path durable
    // before the first rename, including when a retry finds a disposition
    // published just before a crash.
    File::open(&disposition)?.sync_all()?;
    dest_dir.sync_all()?;
    File::open(&container)?.sync_all()?;
    live_dir.sync_all()?;
    // Docket's inspector ran outside this process. Retire only while the
    // executor locks still cover the current attempt store and lock paths.
    inspection.revalidate().map_err(anyhow::Error::msg)?;
    // BTreeMap puts the main DB before its suffixed sidecars. Re-sync
    // already moved entries too, in case the crash preceded directory sync.
    for file in files.keys() {
        let dest = target.join(file);
        if !existing(&dest)? {
            rustix::fs::renameat_with(
                &live_dir,
                file,
                &dest_dir,
                file,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
            crash_point(&format!("rename:{file}"));
        }
        dest_dir.sync_all()?;
        live_dir.sync_all()?;
    }
    drop(inspection);
    drop(fence); // Rolls back the empty reservation. Never writes Docket.
    Ok(json!({"outcome":"archived_indeterminate","evidence":evidence}))
}
