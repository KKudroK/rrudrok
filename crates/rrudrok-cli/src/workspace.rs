//! Explicit input bundles and a directory-local result selection.

use anyhow::{bail, Context, Result};
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::{load_container_core_manifest, load_pod_manifest_detailed};
use rrudrok_storage::{AnalysisReader, NodeInputSpec};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const CONTEXT_FILE: &str = ".rrudrok.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaseFile {
    pub version: u32,
    pub cluster: String,
    pub nodes: Vec<CaseNode>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CaseNode {
    pub kernel_dump: PathBuf,
    pub isf: PathBuf,
    #[serde(default)]
    pub pod_manifests: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pod_core_dirs: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub container_core_manifests: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daemon_cores: Vec<PathBuf>,
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        base.join(path)
    }
}

pub fn load_case(path: &Path, verify_hashes: bool) -> Result<(String, Vec<NodeInputSpec>)> {
    let case: CaseFile = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("Cannot read case {}", path.display()))?,
    )
    .context("Invalid case file")?;
    if case.version != 1 || case.cluster.trim().is_empty() || case.nodes.is_empty() {
        bail!("Case requires version=1, a non-empty cluster name, and at least one node");
    }
    let base = path.parent().unwrap_or(Path::new("."));
    let specs = case
        .nodes
        .iter()
        .map(|n| NodeInputSpec {
            kernel_dump_dir: resolve(base, &n.kernel_dump),
            isf_candidates: vec![resolve(base, &n.isf)],
            pod_manifest_paths: n.pod_manifests.iter().map(|p| resolve(base, p)).collect(),
            pod_core_dirs: n.pod_core_dirs.iter().map(|p| resolve(base, p)).collect(),
            container_core_manifests: n
                .container_core_manifests
                .iter()
                .map(|p| resolve(base, p))
                .collect(),
            daemon_core_paths: n.daemon_cores.iter().map(|p| resolve(base, p)).collect(),
            verify_hashes,
            ..Default::default()
        })
        .collect::<Vec<_>>();
    validate_specs(&specs)?;
    Ok((case.cluster, specs))
}

/// Reject ambiguous node attribution before creating any output.
pub fn validate_specs(specs: &[NodeInputSpec]) -> Result<()> {
    let mut nodes = HashSet::new();
    let mut manifests = HashSet::new();
    for spec in specs {
        let mut target_ids = HashSet::new();
        let kernel = DumpCase::open(&spec.kernel_dump_dir, false)?;
        if !nodes.insert(kernel.source_node_name().to_ascii_lowercase()) {
            bail!(
                "Duplicate node name '{}'; keep separate clusters/captures in separate cases",
                kernel.source_node_name()
            );
        }
        for path in &spec.isf_candidates {
            if !path.exists() {
                bail!("ISF path does not exist: {}", path.display());
            }
        }
        for path in &spec.pod_manifest_paths {
            if !manifests.insert(fs::canonicalize(path)?) {
                bail!("Duplicate PodDump manifest: {}", path.display());
            }
            let pod = load_pod_manifest_detailed(path, &spec.pod_core_dirs, false)?;
            for target in &pod.targets {
                if !target_ids.insert(target.target_id.clone()) {
                    bail!("Duplicate Core target identity: {}", target.target_id);
                }
            }
            if let Some(boot) = pod.boot_id.as_deref().filter(|s| !s.is_empty()) {
                let kboot = kernel.source_boot_id();
                if !kboot.is_empty() && !boot.eq_ignore_ascii_case(kboot) {
                    bail!(
                        "PodDump boot_id does not match node '{}': {}",
                        kernel.source_node_name(),
                        path.display()
                    );
                }
            }
            if !kernel.is_raw_lime_only() {
                if let Some(node) = pod.node.as_deref().filter(|s| !s.is_empty()) {
                    if !node.eq_ignore_ascii_case(kernel.source_node_name()) {
                        bail!(
                            "PodDump node does not match '{}': {}",
                            kernel.source_node_name(),
                            path.display()
                        );
                    }
                }
            }
        }
        for path in &spec.container_core_manifests {
            if !manifests.insert(fs::canonicalize(path)?) {
                bail!("Duplicate Core manifest: {}", path.display());
            }
            let (manifest, targets) = load_container_core_manifest(path, spec.verify_hashes)?;
            if !manifest
                .boot_id
                .eq_ignore_ascii_case(kernel.source_boot_id())
            {
                bail!(
                    "Container Core boot_id does not match node '{}': {}",
                    kernel.source_node_name(),
                    path.display()
                );
            }
            if !kernel.is_raw_lime_only()
                && !manifest
                    .node
                    .eq_ignore_ascii_case(kernel.source_node_name())
            {
                bail!(
                    "Container Core node does not match '{}': {}",
                    kernel.source_node_name(),
                    path.display()
                );
            }
            for target in targets {
                if !target_ids.insert(target.target_id.clone()) {
                    bail!("Duplicate Core target identity: {}", target.target_id);
                }
            }
        }
        for path in &spec.daemon_core_paths {
            if !path.is_file() {
                bail!("Daemon core does not exist: {}", path.display());
            }
        }
    }
    Ok(())
}

pub fn init_case(path: &Path) -> Result<()> {
    use std::io::Write;
    let value = CaseFile {
        version: 1,
        cluster: "lab".into(),
        nodes: vec![CaseNode {
            kernel_dump: "evidence/node_1/kernel".into(),
            isf: "evidence/symbols/kernel.isf.json".into(),
            pod_manifests: vec!["evidence/node_1/pod/manifest.json".into()],
            pod_core_dirs: vec![],
            container_core_manifests: vec![],
            daemon_cores: vec![],
        }],
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| {
            format!(
                "Cannot create {}; existing files are preserved",
                path.display()
            )
        })?;
    writeln!(file, "{}", serde_json::to_string_pretty(&value)?)?;
    Ok(())
}

pub fn save_case_scope(out: &Path, cluster: Option<&str>, specs: &[NodeInputSpec]) -> Result<()> {
    let nodes = specs
        .iter()
        .map(|spec| {
            let kernel = DumpCase::open(&spec.kernel_dump_dir, false)?;
            Ok(serde_json::json!({
                "node": kernel.source_node_name(),
                "boot_id": kernel.source_boot_id(),
                "kernel_manifest_sha256": kernel.manifest_sha256,
                "kernel_dump": fs::canonicalize(&spec.kernel_dump_dir)?,
                "pod_manifests": spec.pod_manifest_paths,
                "container_core_manifests": spec.container_core_manifests,
                "isf_candidates": spec.isf_candidates,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    fs::write(
        out.join("case_scope.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1, "cluster": cluster, "nodes": nodes,
            "atomic_snapshot": false
        }))?,
    )?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    version: u32,
    out: PathBuf,
}

pub fn select_output(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path)?;
    AnalysisReader::open(&resolved)?;
    let value = Selection {
        version: 1,
        out: resolved.clone(),
    };
    fs::write(CONTEXT_FILE, serde_json::to_vec_pretty(&value)?)?;
    Ok(resolved)
}

pub fn resolve_output(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_owned());
    }
    if let Some(path) = std::env::var_os("RRUDROK_OUT").filter(|s| !s.is_empty()) {
        return Ok(path.into());
    }
    if Path::new("analysis.db").is_file() {
        return std::env::current_dir().map_err(Into::into);
    }
    if Path::new(CONTEXT_FILE).is_file() {
        let value: Selection = serde_json::from_slice(&fs::read(CONTEXT_FILE)?)
            .context("Invalid .rrudrok.json; run `rrudrok use <DIR>` again")?;
        if value.version != 1 {
            bail!("Unsupported .rrudrok.json version");
        }
        return Ok(value.out);
    }
    bail!("Select a result: rrudrok use <DIR> (or pass -o <DIR>)")
}
