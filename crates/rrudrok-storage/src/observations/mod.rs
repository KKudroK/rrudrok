mod memory;
mod node;
mod records;
mod seal;
use crate::{
    cluster,
    net::slugify_node,
    writer::{self, WriteParams},
};
use anyhow::{ensure, Context, Result};
use rrudrok_core::{
    elf_core::{ElfCore, PodTarget},
    progress::Reporter,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

pub const DATABASE: &str = "observations.db";
#[derive(Clone, Copy)]
pub(crate) enum Inputs<'a> {
    Capture,
    Observations {
        db: &'a Connection,
        cores: &'a RefCell<HashMap<String, Arc<ElfCore>>>,
    },
}

fn query_identity(db: &Connection, path: &Path) -> Result<Option<(String, u64)>> {
    let raw = path.to_string_lossy();
    let candidates = [
        raw.as_ref(),
        &raw.replace('\\', "/"),
        &raw.replace('/', "\\"),
    ];
    let mut stmt =
        db.prepare_cached("SELECT fingerprint,length FROM input_identity WHERE path=?")?;
    for candidate in candidates {
        if let Some(hit) = stmt
            .query_row([candidate], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
        {
            return Ok(Some(hit));
        }
    }
    Ok(None)
}

impl<'a> Inputs<'a> {
    pub(crate) fn observations(
        db: &'a Connection,
        cores: &'a RefCell<HashMap<String, Arc<ElfCore>>>,
    ) -> Self {
        Self::Observations { db, cores }
    }
    pub(crate) fn core(self, t: &PodTarget) -> Result<Arc<ElfCore>> {
        match self {
            Self::Capture => Ok(Arc::new(ElfCore::open_with_mappings(
                &t.core_path,
                &t.manifest_mappings,
            )?)),
            Self::Observations { db, cores } => {
                if let Some(cached) = cores.borrow().get(&t.target_id).cloned() {
                    return Ok(cached);
                }
                let loaded = Arc::new(memory::load_core(db, t)?);
                cores
                    .borrow_mut()
                    .insert(t.target_id.clone(), Arc::clone(&loaded));
                Ok(loaded)
            }
        }
    }
    pub(crate) fn fingerprint(
        self,
        path: &Path,
        verify: bool,
        known: Option<&str>,
    ) -> Result<(String, u64)> {
        match self {
            Self::Capture => writer::input_fingerprint(path, verify, known),
            Self::Observations { db, .. } => query_identity(db, path)?
                .with_context(|| format!("Missing stored input identity for {}", path.display())),
        }
    }
    pub(crate) fn kernel_manifest(self, directory: &Path) -> Result<Option<PathBuf>> {
        let native = directory.join("manifest.json");
        if self.exists(&native)? {
            return Ok(Some(native));
        }
        if matches!(self, Self::Observations { .. }) {
            // Paths describe the acquisition host. Preserve its separator when replaying on another OS.
            let root = directory.to_string_lossy();
            for separator in ["/", r"\"] {
                let candidate = PathBuf::from(format!(
                    "{}{separator}manifest.json",
                    root.trim_end_matches(['/', '\\'])
                ));
                if self.exists(&candidate)? {
                    return Ok(Some(candidate));
                }
            }
        }
        Ok(None)
    }
    pub(crate) fn exists(self, path: &Path) -> Result<bool> {
        match self {
            Self::Capture => Ok(path.is_file()),
            Self::Observations { db, .. } => Ok(query_identity(db, path)?.is_some()),
        }
    }
}
fn save_identities(db: &Connection, p: &WriteParams<'_>) -> Result<()> {
    let c = &p.kernel_report.kernel.case;
    let add = |path: &Path, verify: bool, known: Option<&str>| -> Result<()> {
        let (sha, len) = writer::input_fingerprint(path, verify, known)?;
        db.execute(
            "INSERT INTO input_identity VALUES(?,?,?) ON CONFLICT(path) DO NOTHING",
            params![path.to_string_lossy(), sha, len],
        )?;
        Ok(())
    };
    add(&c.image_path, p.verify_hashes, None)?;
    let manifest = c.directory.join("manifest.json");
    if manifest.is_file() {
        add(&manifest, p.verify_hashes, Some(&c.manifest_sha256))?;
    }
    if c.ledger_path != c.image_path && c.ledger_path.is_file() {
        add(&c.ledger_path, p.verify_hashes, None)?;
    }
    add(p.isf_path, p.verify_hashes, None)?;
    for m in p.pod_manifests {
        add(&m.manifest_path, false, Some(&m.manifest_sha256))?;
    }
    for t in p.pod_targets {
        if t.target_id.starts_with("container:") {
            add(&t.manifest_path, true, None)?;
        }
        if t.core_path.is_file() {
            add(
                &t.core_path,
                p.verify_hashes,
                if p.verify_hashes {
                    t.core_sha256.as_deref()
                } else {
                    None
                },
            )?;
        } else {
            db.execute(
                "INSERT INTO input_identity VALUES(?,?,0) ON CONFLICT(path) DO NOTHING",
                params![
                    t.core_path.to_string_lossy(),
                    t.core_sha256.as_deref().unwrap_or("")
                ],
            )?;
        }
    }
    for r in p
        .runtime_results
        .iter()
        .flat_map(|t| &t.records)
        .filter(|r| r.kind == "host_daemon_provenance")
    {
        if let Some(path) = r
            .payload
            .get("core_path")
            .and_then(|s| s.as_str())
            .map(Path::new)
            .filter(|p| p.is_file())
        {
            add(path, p.verify_hashes, None)?;
        }
    }
    Ok(())
}
pub(crate) fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("Open observation database {}", path.display()))?;
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
    let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(
        app == 1381125954 && version == 1,
        "Unsupported observation database {}",
        path.display()
    );
    Ok(db)
}
pub(crate) fn extract_with_progress(
    p: &WriteParams<'_>,
    skip: bool,
    progress: &Reporter,
) -> Result<PathBuf> {
    let stage = progress.start("storage", "seal node observations");
    fs::create_dir_all(p.out_dir)?;
    let path = p.out_dir.join(DATABASE);
    let file = tempfile::NamedTempFile::new_in(p.out_dir)?;
    {
        let mut db = Connection::open(file.path())?;
        db.execute_batch(
            "PRAGMA page_size = 32768;
             PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -65536;
             PRAGMA foreign_keys = ON;",
        )?;
        let tx = db.transaction()?;
        tx.execute_batch(include_str!("../../sql/observations.sql"))?;
        node::save(&tx, p, skip)?;
        tx.execute(
            "INSERT INTO observation_seal VALUES(1,?)",
            [seal::digest(&tx)?],
        )?;
        tx.commit()?;
    }
    file.as_file().sync_all()?;
    file.persist_noclobber(&path)
        .with_context(|| format!("Publish observation database {}", path.display()))?;
    stage.finish("complete");
    Ok(path)
}
pub(crate) fn open_restricted_kernel(
    path: &Path,
    original: &rrudrok_core::linux::LinuxKernel,
) -> Result<rrudrok_core::linux::LinuxKernel> {
    let db = open(path)?;
    node::restricted_kernel(&db, original)
}
pub(crate) fn project_in_memory(
    path: &Path,
    p: &WriteParams<'_>,
    progress: &Reporter,
    skip: bool,
) -> Result<(writer::SingleNodeWriteSummary, Connection)> {
    let db = open(path)?;
    let cores = RefCell::new(HashMap::new());
    writer::project(
        p,
        progress,
        skip,
        Inputs::observations(&db, &cores),
        p.out_dir,
    )
    .context("Project sealed node observations")
}
pub(crate) fn project(
    path: &Path,
    out: &Path,
    progress: &Reporter,
) -> Result<(writer::SingleNodeWriteSummary, Connection)> {
    let db = open(path)?;
    node::project(&db, &node::header(&db)?, out, out, progress)
}
pub(crate) use memory::read_file_extent;

pub fn inspect_replay_nodes(paths: &[PathBuf]) -> Result<Vec<(String, bool)>> {
    ensure!(
        !paths.is_empty(),
        "Supply at least one observation database"
    );
    let mut headers = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for path in paths {
        let db = open(path)?;
        let h = node::header(&db)?;
        ensure!(
            seen.insert((h.node_name.clone(), h.manifest_sha256.clone())),
            "Duplicate node capture"
        );
        headers.push((
            (
                slugify_node(&h.node_name),
                h.node_name.clone(),
                h.boot_id.clone(),
                h.manifest_sha256.clone(),
            ),
            h.node_name,
            h.verify_hashes,
        ));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(headers
        .into_iter()
        .map(|(_, node_name, verify)| (node_name, verify))
        .collect())
}

/// Replay needs only independently sealed node extractions. Nothing in the source directory is used implicitly.
pub fn replay(paths: &[PathBuf], out: &Path, progress: &Reporter) -> Result<()> {
    rebuild(paths, out, progress).map(|_| ())
}
pub(crate) fn rebuild(
    paths: &[PathBuf],
    out: &Path,
    progress: &Reporter,
) -> Result<Option<cluster::ClusterWriteSummary>> {
    ensure!(
        !paths.is_empty(),
        "Supply at least one observation database"
    );
    let out = std::path::absolute(out)?;
    ensure!(
        !out.exists(),
        "Replay output already exists: {}",
        out.display()
    );
    let parent = out.parent().context("Missing output parent")?;
    fs::create_dir_all(parent)?;
    let staging = tempfile::Builder::new()
        .prefix(".rrudrok-replay-")
        .tempdir_in(parent)?;
    let mut headers = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for path in paths {
        let db = open(path)?;
        let h = node::header(&db)?;
        ensure!(
            seen.insert((h.node_name.clone(), h.manifest_sha256.clone())),
            "Duplicate node capture"
        );
        headers.push((
            (
                slugify_node(&h.node_name),
                h.node_name.clone(),
                h.boot_id.clone(),
                h.manifest_sha256.clone(),
            ),
            path,
            h,
        ));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));

    let mut nodes = Vec::new();
    let mut used = BTreeSet::new();
    let mut run_ids = BTreeSet::new();
    let mut started: Option<String> = None;
    let mut finished: Option<String> = None;
    for (_, path, h) in headers {
        let base = slugify_node(&h.node_name);
        let mut name = base.clone();
        let mut i = 2;
        while !used.insert(name.clone()) {
            name = format!("{base}_{i}");
            i += 1;
        }
        let nprog = progress.for_node(&h.node_name);
        let in_stage = nprog.start("input", "verify sealed observations.db");
        run_ids.insert(h.run_id.clone());
        started = Some(match started {
            Some(prev) => prev.min(h.started_at.clone()),
            None => h.started_at.clone(),
        });
        finished = Some(match finished {
            Some(prev) => prev.max(h.finished_at.clone()),
            None => h.finished_at.clone(),
        });
        let dir = if paths.len() == 1 {
            staging.path().to_owned()
        } else {
            staging.path().join("nodes").join(&name)
        };
        fs::create_dir_all(&dir)?;
        fs::copy(path, dir.join(DATABASE))?;
        let published_dir = out.join(dir.strip_prefix(staging.path())?);
        let copied = open(&dir.join(DATABASE))?;
        in_stage.finish("complete");
        nprog.start("kernel", "kernel analysis").finish("complete");
        let st = nprog.start("storage", "write node results / correlate evidence");
        let (_, rows) = node::project(
            &copied,
            &node::header(&copied)?,
            &dir,
            &published_dir,
            &nprog,
        )?;
        st.finish("complete");
        nodes.push(cluster::NodeProjection {
            slug: name,
            dir,
            rows,
        });
    }
    let summary = if nodes.len() > 1 {
        let cs = progress.start("cluster", "merge nodes / cross-node evidence chains");
        fs::create_dir_all(staging.path().join("details"))?;
        let id = if run_ids.len() == 1 {
            run_ids.pop_first().unwrap()
        } else {
            writer::new_run_id()
        };
        let mut summary = cluster::merge_projections_with_finish(
            staging.path(),
            &id,
            &started.unwrap(),
            finished.as_deref(),
            &nodes,
        )?;
        summary.out_dir = out.clone();
        cs.finish("complete");
        Some(summary)
    } else {
        None
    };
    drop(nodes);
    fs::rename(staging.path(), &out)
        .with_context(|| format!("Publish replay {}", out.display()))?;
    Ok(summary)
}

#[cfg(test)]
pub(crate) fn save_core_for_test(db: &Connection, t: &PodTarget) -> Result<()> {
    memory::save_core(db, t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn query_identity_matches_cross_os_separators_and_seal_catches_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join(DATABASE);
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        conn.execute_batch(include_str!("../../sql/observations.sql"))
            .unwrap();
        conn.execute(
            "INSERT INTO extraction VALUES(1,'{}',?1)",
            [&sha2::Sha256::digest(b"{}")[..]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO input_identity VALUES('/var/tmp/node1/manifest.json','abc123',42)",
            [],
        )
        .unwrap();
        let seal = seal::digest(&conn).unwrap();
        conn.execute("INSERT INTO observation_seal VALUES(1,?)", [seal])
            .unwrap();

        assert_eq!(
            query_identity(&conn, Path::new(r"\var\tmp\node1\manifest.json")).unwrap(),
            Some(("abc123".into(), 42))
        );
        let cores = RefCell::new(HashMap::new());
        assert!(Inputs::observations(&conn, &cores)
            .exists(Path::new(r"\var\tmp\node1\manifest.json"))
            .unwrap());
        assert!(seal::verify(&conn).is_ok());

        conn.execute(
            "INSERT INTO input_identity VALUES('/var/tmp/tampered','dead',1)",
            [],
        )
        .unwrap();
        assert!(seal::verify(&conn).is_err());
    }
}
