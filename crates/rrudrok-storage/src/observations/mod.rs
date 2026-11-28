//! Read-only import for sealed archives created by older releases.
mod memory;
mod node;
mod records;
mod seal;
use crate::{cluster, net::slugify_node, writer};
use anyhow::{ensure, Context, Result};
use rrudrok_core::{
    elf_core::{ElfCore, PodTarget},
    progress::Reporter,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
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
    rebuild_with_indicators(paths, out, progress, &[]).map(|_| ())
}
pub fn replay_with_indicators(
    paths: &[PathBuf],
    out: &Path,
    progress: &Reporter,
    malicious_images: &[String],
) -> Result<()> {
    rebuild_with_indicators(paths, out, progress, malicious_images).map(|_| ())
}
fn rebuild_with_indicators(
    paths: &[PathBuf],
    out: &Path,
    progress: &Reporter,
    malicious_images: &[String],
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
        let published_dir = out.join(dir.strip_prefix(staging.path())?);
        let source = open(path)?;
        in_stage.finish("complete");
        nprog.start("kernel", "kernel analysis").finish("complete");
        let st = nprog.start("storage", "write node results / correlate evidence");
        let (_, rows) = node::project(
            &source,
            &node::header(&source)?,
            &dir,
            &published_dir,
            &nprog,
            malicious_images,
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
            malicious_images,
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
