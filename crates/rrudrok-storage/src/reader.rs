//! Read-only SQLite Schema v4 and Schema v2 query engine for single-node and cluster analysis outputs.

use anyhow::{Context, Result};
use rrudrok_core::elf_image::safe_text;
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::net::{format_capture_timestamp, normalize_pod_uid};

/// Query filtering & pagination controls shared across `show` views.
#[derive(Debug, Clone, Default)]
pub struct QueryFilter {
    pub limit: usize,
    pub offset: usize,
    pub all: bool,
    pub node: Option<String>,
    pub pod: Option<String>,
    pub pid: Option<i64>,
    pub target_id: Option<String>,
    pub query: Option<String>,
    pub detail: bool,
}

impl QueryFilter {
    pub fn effective_limit(&self) -> usize {
        if self.all {
            usize::MAX
        } else if self.limit == 0 {
            50
        } else {
            self.limit
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DbCapabilities {
    pub user_version: i64,
    pub tables: HashSet<String>,
    pub columns: HashMap<String, HashSet<String>>,
}

impl DbCapabilities {
    pub fn inspect(conn: &Connection) -> Result<Self> {
        let user_version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        let mut tables = HashSet::new();
        let mut columns = HashMap::new();
        {
            let mut stmt =
                conn.prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let name: String = r.get(0)?;
                tables.insert(name);
            }
        }
        for tbl in &tables {
            let mut cols = HashSet::new();
            let q = format!("PRAGMA table_info(\"{}\")", tbl.replace('"', "\"\""));
            if let Ok(mut stmt) = conn.prepare(&q) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let Ok(cname) = r.get::<_, String>(1) {
                            cols.insert(cname);
                        }
                    }
                }
            }
            columns.insert(tbl.clone(), cols);
        }
        Ok(Self {
            user_version,
            tables,
            columns,
        })
    }

    pub fn has_table(&self, name: &str) -> bool {
        self.tables.contains(name)
    }

    pub fn has_col(&self, table: &str, col: &str) -> bool {
        self.columns
            .get(table)
            .map(|c| c.contains(col))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SummaryView {
    pub run_id: String,
    pub overall_status: String,
    pub schema_version: i64,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub is_cluster: bool,
    pub started_at: String,
    pub ended_at: String,
    pub capture_windows: Vec<CaptureWindowEntry>,
    pub counts: SummaryCounts,
    pub engines: Vec<EngineStatusEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaptureWindowEntry {
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub atomic: bool,
    pub clock_domain: String,
    pub started: String,
    pub finished: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SummaryCounts {
    pub nodes: usize,
    pub inputs: usize,
    pub processes: usize,
    pub matched_targets: usize,
    pub pods: usize,
    pub sockets: usize,
    pub conntrack: usize,
    pub timewait_sockets: usize,
    pub fds: usize,
    pub dcache_files: usize,
    pub slab_dead_tasks: usize,
    pub vfs_residuals: usize,
    pub goroutines: usize,
    pub code_units: usize,
    pub runtime_objects: usize,
    pub horizontal_relations: usize,
    pub diagnostics: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatusEntry {
    pub engine_name: String,
    pub status: String,
    pub error_count: i64,
    pub warning_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub node_id: String,
    pub node_name: String,
    pub boot_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub clock_domain: String,
    pub capture_started: String,
    pub capture_finished: String,
    pub atomic: bool,
    pub poddump_count: i64,
    pub pod_count: usize,
    pub process_count: usize,
    pub cross_node_links: usize,
    pub isolation_status: String,
    pub sub_output_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PodView {
    pub node_name: String,
    pub pod_uid: String,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub pod_ip: Option<String>,
    pub state: String,
    pub sandbox_status: Option<String>,
    pub pause_pid: Option<i64>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub live_proc_count: i64,
    pub dead_slab_count: i64,
    pub target_dump_count: i64,
    pub death_cause: Option<String>,
    pub confidence: String,
    pub basis: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct PodDetailView {
    pub pod: PodView,
    pub processes: Vec<ProcessView>,
    pub relations: Vec<HorizontalRelationView>,
    pub dead_tasks: Vec<SlabDeadTaskView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HorizontalRelationView {
    pub relation_id: String,
    pub relation_kind: String,
    pub tier: Option<String>,
    pub src_node: Option<String>,
    pub src_pod_uid: Option<String>,
    pub src_pod_name: Option<String>,
    pub src_pid: Option<i64>,
    pub src_endpoint: Option<String>,
    pub dst_node: Option<String>,
    pub dst_pod_uid: Option<String>,
    pub dst_pod_name: Option<String>,
    pub dst_pid: Option<i64>,
    pub dst_endpoint: Option<String>,
    pub service_vip: Option<String>,
    pub observed_clock_domain: Option<String>,
    pub observed_at: Option<String>,
    pub confidence: Option<String>,
    pub basis: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct BetweenView {
    pub relations: Vec<HorizontalRelationView>,
    pub no_cross_link_nodes: Vec<String>,
    pub no_cross_link_pods: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessView {
    pub process_key: String,
    pub node_name: String,
    pub target_id: Option<String>,
    pub host_pid: i64,
    pub host_tgid: Option<i64>,
    pub ppid: Option<i64>,
    pub comm: String,
    pub starttime_ticks: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub match_status: String,
    pub runtime_family: Option<String>,
    pub runtime_version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessDetailView {
    pub process: ProcessView,
    pub identity_record: Option<Value>,
    pub sections: Vec<(String, String, String, String)>,
    pub fds: Vec<FdView>,
    pub threads: Vec<ThreadView>,
    pub goroutines: Vec<GoroutineView>,
    pub code_units: Vec<CodeUnitView>,
    pub runtime_objects: Vec<RuntimeObjectView>,
    pub capabilities: Vec<(String, String, String)>,
    pub diagnostics: Vec<DiagnosticView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SocketView {
    pub node_name: String,
    pub sock_address: String,
    pub protocol: String,
    pub state: Option<String>,
    pub netns_inum: Option<i64>,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub unix_path: Option<String>,
    pub owner_pids: Vec<i64>,
    pub payload_recovered_bytes: Option<i64>,
    pub payload_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimewaitView {
    pub node_name: String,
    pub sk_address: String,
    pub state: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub netns_inum: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConntrackView {
    pub node_name: String,
    pub ct_address: String,
    pub protocol: Option<String>,
    pub orig_src_ip: Option<String>,
    pub orig_src_port: Option<i64>,
    pub orig_dst_ip: Option<String>,
    pub orig_dst_port: Option<i64>,
    pub reply_src_ip: Option<String>,
    pub reply_src_port: Option<i64>,
    pub reply_dst_ip: Option<String>,
    pub reply_dst_port: Option<i64>,
    pub status_bits: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArpView {
    pub node_name: String,
    pub neighbour_address: String,
    pub ip_address: Option<String>,
    pub mac_address: Option<String>,
    pub nud_state: Option<String>,
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetView {
    pub sockets: Vec<SocketView>,
    pub timewait_sockets: Vec<TimewaitView>,
    pub conntrack: Vec<ConntrackView>,
    pub arp_neighbors: Vec<ArpView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FdView {
    pub node_name: String,
    pub process_key: String,
    pub host_pid: i64,
    pub fd: i64,
    pub kind: Option<String>,
    pub path: Option<String>,
    pub unlinked: Option<i64>,
    pub file_address: String,
    pub sk_address: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadView {
    pub node_name: String,
    pub process_key: String,
    pub tid: i64,
    pub task_address: Option<String>,
    pub comm: Option<String>,
    pub rip: Option<String>,
    pub rsp: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadActivityView {
    pub node_name: String,
    pub process_key: String,
    pub tid: i64,
    pub syscall_name: Option<String>,
    pub syscall_status: Option<String>,
    pub target_fd: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyscallBufferView {
    pub node_name: String,
    pub process_key: String,
    pub tid: i64,
    pub fd: Option<i64>,
    pub argument: Option<String>,
    pub role: Option<String>,
    pub requested_bytes: Option<i64>,
    pub recovered_bytes: Option<i64>,
    pub preview_utf8: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThreadsView {
    pub threads: Vec<ThreadView>,
    pub activities: Vec<ThreadActivityView>,
    pub syscall_buffers: Vec<SyscallBufferView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DcacheFileView {
    pub node_name: String,
    pub file_id: String,
    pub path: String,
    pub inode_address: Option<String>,
    pub size_bytes: Option<i64>,
    pub cached_pages: Option<i64>,
    pub cached_bytes: Option<i64>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrintkView {
    pub node_name: String,
    pub seq: String,
    pub ts_nsec: String,
    pub ts_seconds: String,
    pub level: Option<i64>,
    pub caller: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlabDeadTaskView {
    pub node_name: String,
    pub task_address: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub state: Option<String>,
    pub exit_code: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub cgroup_path: Option<String>,
    pub spoofed_kthread: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlabNamespaceView {
    pub node_name: String,
    pub nsproxy_address: String,
    pub nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlabView {
    pub dead_tasks: Vec<SlabDeadTaskView>,
    pub namespaces: Vec<SlabNamespaceView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VfsView {
    pub node_name: String,
    pub inode_address: String,
    pub fs_kind: Option<String>,
    pub path: Option<String>,
    pub unlinked: i64,
    pub size_bytes: Option<i64>,
    pub vfs_state: Option<String>,
    pub preview: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GoroutineView {
    pub node_name: String,
    pub target_id: String,
    pub goid: String,
    pub g_address: Option<String>,
    pub status_label: Option<String>,
    pub waitreason: Option<String>,
    pub top_func_name: Option<String>,
    pub top_pc: Option<String>,
    pub frame_count: Option<i64>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GoroutinesView {
    pub goroutines: Vec<GoroutineView>,
    pub unsupported_targets: Vec<UnsupportedTargetInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnsupportedTargetInfo {
    pub target_id: String,
    pub runtime_family: Option<String>,
    pub runtime_version: Option<String>,
    pub status: String,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeUnitView {
    pub node_name: String,
    pub unit_id: String,
    pub target_id: String,
    pub module_id: Option<String>,
    pub name: String,
    pub kind: String,
    pub start_addr: Option<String>,
    pub end_addr: Option<String>,
    pub representations: Vec<String>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeObjectView {
    pub node_name: String,
    pub object_id: String,
    pub target_id: String,
    pub address: Option<String>,
    pub type_name: Option<String>,
    pub object_kind: String,
    pub status: String,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimelineEntry {
    pub clock_domain: String,
    pub timestamp_raw: String,
    pub timestamp_display: String,
    pub node_name: String,
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticView {
    pub node_name: String,
    pub engine_name: String,
    pub severity: String,
    pub code: String,
    pub target_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InputEntry {
    pub input_id: String,
    pub input_kind: String,
    pub file_path: String,
    pub sha256: Option<String>,
    pub size_bytes: i64,
    pub capture_status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactEntry {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArtifactsView {
    pub inputs: Vec<InputEntry>,
    pub artifacts: Vec<ArtifactEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryReadArtifactView {
    pub node_name: String,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindView {
    pub query: String,
    pub pods: Vec<PodView>,
    pub processes: Vec<ProcessView>,
    pub files: Vec<DcacheFileView>,
    pub code_units: Vec<CodeUnitView>,
    pub diagnostics: Vec<DiagnosticView>,
}

pub struct SubNodeHandle {
    pub node_id: String,
    pub node_name: String,
    pub dir: PathBuf,
    pub conn: Connection,
    pub caps: DbCapabilities,
}

pub struct AnalysisReader {
    pub out_dir: PathBuf,
    pub conn: Connection,
    pub caps: DbCapabilities,
    pub sub_nodes: Vec<SubNodeHandle>,
}

fn decode_be_u64_blob(blob: Option<Vec<u8>>) -> Option<String> {
    let b = blob?;
    if b.len() == 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&b);
        let val = u64::from_be_bytes(arr);
        Some(format!("{val:#x}"))
    } else if !b.is_empty() {
        Some(format!("0x{}", hex::encode(&b)))
    } else {
        None
    }
}

fn read_record_at(
    base_dir: &Path,
    path: &str,
    byte_offset: Option<i64>,
    byte_length: Option<i64>,
) -> Option<Value> {
    let full = base_dir.join(path.trim_start_matches('/'));
    if !full.exists() {
        return None;
    }
    if let (Some(off), Some(len)) = (byte_offset, byte_length) {
        if off >= 0 && len > 0 {
            if let Ok(mut f) = File::open(&full) {
                if f.seek(SeekFrom::Start(off as u64)).is_ok() {
                    let mut buf = vec![0u8; len as usize];
                    if f.read_exact(&mut buf).is_ok() {
                        if let Ok(v) = serde_json::from_slice::<Value>(&buf) {
                            return Some(v);
                        }
                    }
                }
            }
        }
    }
    None
}

fn slice_vec<T>(mut v: Vec<T>, filter: &QueryFilter) -> Vec<T> {
    let start = filter.offset.min(v.len());
    let limit = filter.effective_limit();
    let end = start.saturating_add(limit).min(v.len());
    v.drain(start..end).collect()
}

fn matches_q(opt: Option<&str>, q_lower: &str) -> bool {
    opt.map(|s| s.to_ascii_lowercase().contains(q_lower))
        .unwrap_or(false)
}

impl AnalysisReader {
    pub fn open(out_dir: &Path) -> Result<Self> {
        let db_path = out_dir.join("analysis.db");
        anyhow::ensure!(
            db_path.exists(),
            "Analysis database not found at {}",
            db_path.display()
        );
        let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let caps = DbCapabilities::inspect(&conn)?;

        let mut sub_nodes = Vec::new();
        if caps.has_table("capture_nodes") && caps.has_col("capture_nodes", "sub_output_dir") {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT node_id, node_name, sub_output_dir FROM capture_nodes WHERE sub_output_dir IS NOT NULL AND sub_output_dir != ''",
            ) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let nid: String = r.get(0).unwrap_or_default();
                        let nname: String = r.get(1).unwrap_or_default();
                        let sub: String = r.get(2).unwrap_or_default();
                        let sdir = out_dir.join(&sub);
                        let sdb = sdir.join("analysis.db");
                        if sdb.exists() {
                            if let Ok(sc) = Connection::open_with_flags(&sdb, OpenFlags::SQLITE_OPEN_READ_ONLY) {
                                if let Ok(scaps) = DbCapabilities::inspect(&sc) {
                                    sub_nodes.push(SubNodeHandle {
                                        node_id: nid,
                                        node_name: nname,
                                        dir: sdir,
                                        conn: sc,
                                        caps: scaps,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            out_dir: out_dir.to_path_buf(),
            conn,
            caps,
            sub_nodes,
        })
    }

    pub fn is_cluster(&self) -> bool {
        !self.sub_nodes.is_empty()
    }

    fn count_table(&self, conn: &Connection, caps: &DbCapabilities, tbl: &str) -> usize {
        if !caps.has_table(tbl) {
            return 0;
        }
        let sql = format!("SELECT COUNT(*) FROM \"{tbl}\"");
        conn.query_row(&sql, [], |r| r.get::<_, i64>(0))
            .map(|v| v.max(0) as usize)
            .unwrap_or(0)
    }

    fn default_node_name(&self) -> String {
        if self.caps.has_table("capture_nodes") {
            if let Ok(n) =
                self.conn
                    .query_row("SELECT node_name FROM capture_nodes LIMIT 1", [], |r| {
                        r.get::<_, String>(0)
                    })
            {
                return n;
            }
        }
        self.conn
            .query_row(
                "SELECT COALESCE(node_name, 'node') FROM analysis_runs LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .unwrap_or_else(|_| "node".to_string())
    }

    pub fn summary(&self) -> Result<SummaryView> {
        let (run_id, started_at, ended_at, overall_status, boot_id, node_name, kernel_release): (
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = self
            .conn
            .query_row(
                "SELECT run_id, COALESCE(started_at, ''), COALESCE(ended_at, ''), COALESCE(overall_status, 'unknown'), boot_id, node_name, kernel_release FROM analysis_runs LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .unwrap_or_else(|_| {
                (
                    "unknown".to_string(),
                    String::new(),
                    String::new(),
                    "unknown".to_string(),
                    None,
                    None,
                    None,
                )
            });

        let mut capture_windows = Vec::new();
        if self.caps.has_table("capture_nodes") {
            let mut stmt = self.conn.prepare(
                "SELECT node_name, COALESCE(boot_id, ''), COALESCE(kernel_release, ''), COALESCE(capture_policy, ''), COALESCE(atomic, 0), capture_started_utc, capture_finished_utc FROM capture_nodes ORDER BY node_name",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let sraw: Option<String> = r.get(5)?;
                let eraw: Option<String> = r.get(6)?;
                let (dom, sdisp) = format_capture_timestamp(sraw.as_deref());
                let (_, edisp) = format_capture_timestamp(eraw.as_deref());
                capture_windows.push(CaptureWindowEntry {
                    node_name: r.get(0)?,
                    boot_id: r.get(1)?,
                    kernel_release: r.get(2)?,
                    capture_policy: r.get(3)?,
                    atomic: r.get::<_, i64>(4)? != 0,
                    clock_domain: dom.unwrap_or("UNSPECIFIED").to_string(),
                    started: sdisp,
                    finished: edisp,
                });
            }
        } else {
            let (dom, sdisp) = format_capture_timestamp(Some(&started_at));
            capture_windows.push(CaptureWindowEntry {
                node_name: node_name.clone().unwrap_or_else(|| "node".to_string()),
                boot_id: boot_id.clone().unwrap_or_default(),
                kernel_release: kernel_release.clone().unwrap_or_default(),
                capture_policy: "v2_schema".to_string(),
                atomic: false,
                clock_domain: dom.unwrap_or("CAPTURE_UTC").to_string(),
                started: sdisp,
                finished: ended_at.clone(),
            });
        }

        let mut engines = Vec::new();
        if self.caps.has_table("engine_runs") {
            let mut stmt = self.conn.prepare(
                "SELECT engine_name, status, COALESCE(error_count, 0), COALESCE(warning_count, 0) FROM engine_runs",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                engines.push(EngineStatusEntry {
                    engine_name: r.get(0)?,
                    status: r.get(1)?,
                    error_count: r.get(2)?,
                    warning_count: r.get(3)?,
                });
            }
        }

        let matched_targets: usize = if self.caps.has_table("processes") {
            self.conn
                .query_row(
                    "SELECT COUNT(DISTINCT target_id) FROM processes WHERE target_id IS NOT NULL",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as usize
        } else {
            0
        };

        let counts = if self.is_cluster() {
            let mut c = SummaryCounts {
                nodes: self.sub_nodes.len(),
                inputs: self.count_table(&self.conn, &self.caps, "inputs"),
                processes: self.count_table(&self.conn, &self.caps, "processes"),
                matched_targets,
                pods: self
                    .pods(&QueryFilter {
                        all: true,
                        ..Default::default()
                    })?
                    .len(),
                horizontal_relations: self.count_table(
                    &self.conn,
                    &self.caps,
                    "horizontal_relations",
                ),
                diagnostics: self.count_table(&self.conn, &self.caps, "diagnostics"),
                ..Default::default()
            };
            for sub in &self.sub_nodes {
                c.sockets += self.count_table(&sub.conn, &sub.caps, "kernel_sockets");
                c.conntrack += self.count_table(&sub.conn, &sub.caps, "kernel_conntrack");
                c.timewait_sockets +=
                    self.count_table(&sub.conn, &sub.caps, "kernel_timewait_sockets");
                c.fds += self.count_table(&sub.conn, &sub.caps, "kernel_fds");
                c.dcache_files += self.count_table(&sub.conn, &sub.caps, "kernel_files_dcache");
                c.slab_dead_tasks += self.count_table(&sub.conn, &sub.caps, "slab_dead_tasks");
                c.vfs_residuals += self.count_table(&sub.conn, &sub.caps, "vfs_residual_files");
                c.goroutines += self.count_table(&sub.conn, &sub.caps, "goroutines");
                c.code_units += self.count_table(&sub.conn, &sub.caps, "code_units");
                c.runtime_objects += self.count_table(&sub.conn, &sub.caps, "runtime_objects");
            }
            c
        } else {
            SummaryCounts {
                nodes: capture_windows.len().max(1),
                inputs: self.count_table(&self.conn, &self.caps, "inputs"),
                processes: self.count_table(&self.conn, &self.caps, "processes"),
                matched_targets,
                pods: self
                    .pods(&QueryFilter {
                        all: true,
                        ..Default::default()
                    })?
                    .len(),
                sockets: self.count_table(&self.conn, &self.caps, "kernel_sockets"),
                conntrack: self.count_table(&self.conn, &self.caps, "kernel_conntrack"),
                timewait_sockets: self.count_table(
                    &self.conn,
                    &self.caps,
                    "kernel_timewait_sockets",
                ),
                fds: self.count_table(&self.conn, &self.caps, "kernel_fds"),
                dcache_files: self.count_table(&self.conn, &self.caps, "kernel_files_dcache"),
                slab_dead_tasks: self.count_table(&self.conn, &self.caps, "slab_dead_tasks"),
                vfs_residuals: self.count_table(&self.conn, &self.caps, "vfs_residual_files"),
                goroutines: self.count_table(&self.conn, &self.caps, "goroutines"),
                code_units: self.count_table(&self.conn, &self.caps, "code_units"),
                runtime_objects: self.count_table(&self.conn, &self.caps, "runtime_objects"),
                horizontal_relations: self.count_table(
                    &self.conn,
                    &self.caps,
                    "horizontal_relations",
                ),
                diagnostics: self.count_table(&self.conn, &self.caps, "diagnostics"),
            }
        };

        let inferred_ver = if self.caps.user_version > 0 {
            self.caps.user_version
        } else if self.caps.has_table("pod_inventory") || self.caps.has_table("capture_nodes") {
            4
        } else {
            2
        };

        Ok(SummaryView {
            run_id,
            overall_status,
            schema_version: inferred_ver,
            node_name: node_name.unwrap_or_else(|| self.default_node_name()),
            boot_id: boot_id.unwrap_or_default(),
            kernel_release: kernel_release.unwrap_or_default(),
            is_cluster: self.is_cluster(),
            started_at,
            ended_at,
            capture_windows,
            counts,
            engines,
        })
    }

    pub fn nodes(&self) -> Result<Vec<NodeView>> {
        let mut cross_counts: HashMap<String, usize> = HashMap::new();
        if self.caps.has_table("horizontal_relations") {
            let mut stmt = self.conn.prepare(
                "SELECT src_node, dst_node FROM horizontal_relations WHERE src_node IS NOT NULL AND dst_node IS NOT NULL AND src_node != dst_node",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let s: String = r.get(0)?;
                let d: String = r.get(1)?;
                *cross_counts.entry(s).or_default() += 1;
                *cross_counts.entry(d).or_default() += 1;
            }
        }

        let all_pods = self.pods(&QueryFilter {
            all: true,
            ..Default::default()
        })?;
        let mut pods_by_node: HashMap<String, usize> = HashMap::new();
        for p in &all_pods {
            *pods_by_node.entry(p.node_name.clone()).or_default() += 1;
        }

        let mut procs_by_node: HashMap<String, usize> = HashMap::new();
        for p in self.processes(&QueryFilter {
            all: true,
            ..Default::default()
        })? {
            *procs_by_node.entry(p.node_name).or_default() += 1;
        }

        let mut out = Vec::new();
        if self.caps.has_table("capture_nodes") {
            let has_sub = self.caps.has_col("capture_nodes", "sub_output_dir");
            let sql = if has_sub {
                "SELECT node_id, node_name, COALESCE(boot_id, ''), COALESCE(kernel_release, ''), COALESCE(capture_policy, ''), capture_started_utc, capture_finished_utc, COALESCE(atomic, 0), COALESCE(poddump_count, 0), sub_output_dir FROM capture_nodes ORDER BY node_name"
            } else {
                "SELECT node_id, node_name, COALESCE(boot_id, ''), COALESCE(kernel_release, ''), COALESCE(capture_policy, ''), capture_started_utc, capture_finished_utc, COALESCE(atomic, 0), COALESCE(poddump_count, 0), NULL FROM capture_nodes ORDER BY node_name"
            };
            let mut stmt = self.conn.prepare(sql)?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let nname: String = r.get(1)?;
                let sraw: Option<String> = r.get(5)?;
                let eraw: Option<String> = r.get(6)?;
                let (dom, sdisp) = format_capture_timestamp(sraw.as_deref());
                let (_, edisp) = format_capture_timestamp(eraw.as_deref());
                let clinks = *cross_counts.get(&nname).unwrap_or(&0);
                let iso = if clinks == 0 {
                    "NO_CROSS_LINK"
                } else {
                    "LINKED"
                };
                out.push(NodeView {
                    node_id: nid,
                    node_name: nname.clone(),
                    boot_id: r.get(2)?,
                    kernel_release: r.get(3)?,
                    capture_policy: r.get(4)?,
                    clock_domain: dom.unwrap_or("UNSPECIFIED").to_string(),
                    capture_started: sdisp,
                    capture_finished: edisp,
                    atomic: r.get::<_, i64>(7)? != 0,
                    poddump_count: r.get(8)?,
                    pod_count: *pods_by_node.get(&nname).unwrap_or(&0),
                    process_count: *procs_by_node.get(&nname).unwrap_or(&0),
                    cross_node_links: clinks,
                    isolation_status: iso.to_string(),
                    sub_output_dir: r.get(9)?,
                });
            }
        }
        if out.is_empty() {
            let s = self.summary()?;
            out.push(NodeView {
                node_id: s.node_name.clone(),
                node_name: s.node_name.clone(),
                boot_id: s.boot_id,
                kernel_release: s.kernel_release,
                capture_policy: "v2".to_string(),
                clock_domain: "CAPTURE_UTC".to_string(),
                capture_started: s.started_at,
                capture_finished: s.ended_at,
                atomic: false,
                poddump_count: s.counts.matched_targets as i64,
                pod_count: s.counts.pods,
                process_count: s.counts.processes,
                cross_node_links: 0,
                isolation_status: "NO_CROSS_LINK".to_string(),
                sub_output_dir: None,
            });
        }
        Ok(out)
    }

    pub fn pods(&self, filter: &QueryFilter) -> Result<Vec<PodView>> {
        let mut out = Vec::new();
        if self.caps.has_table("pod_inventory") {
            let mut stmt = self.conn.prepare(
                "SELECT node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, pause_pid, netns_inum, mntns_inum, COALESCE(live_proc_count, 0), COALESCE(dead_slab_count, 0), COALESCE(target_dump_count, 0), death_cause, COALESCE(confidence, 'MEDIUM'), basis_json FROM pod_inventory ORDER BY node_name, pod_namespace, pod_name, pod_uid",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let basis_str: Option<String> = r.get(15)?;
                let basis = basis_str
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .unwrap_or_else(|| json!([]));
                let pv = PodView {
                    node_name: r.get(0)?,
                    pod_uid: r.get(1)?,
                    pod_name: r.get(2)?,
                    pod_namespace: r.get(3)?,
                    pod_ip: r.get(4)?,
                    state: r
                        .get::<_, Option<String>>(5)?
                        .unwrap_or_else(|| "unknown".to_string()),
                    sandbox_status: r.get(6)?,
                    pause_pid: r.get(7)?,
                    netns_inum: r.get(8)?,
                    mntns_inum: r.get(9)?,
                    live_proc_count: r.get(10)?,
                    dead_slab_count: r.get(11)?,
                    target_dump_count: r.get(12)?,
                    death_cause: r.get(13)?,
                    confidence: r.get(14)?,
                    basis,
                };
                out.push(pv);
            }
        } else if self.caps.has_table("processes") {
            // Schema v2 fallback: synthesize pod rows from `processes`
            let def_node = self.default_node_name();
            let mut map: BTreeMap<String, PodView> = BTreeMap::new();
            let mut stmt = self.conn.prepare(
                "SELECT pod_uid, pod_name, pod_namespace, target_id, match_status FROM processes WHERE pod_uid IS NOT NULL",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let raw_uid: String = r.get(0)?;
                let uid = normalize_pod_uid(Some(&raw_uid)).unwrap_or(raw_uid);
                let pname: Option<String> = r.get(1)?;
                let pns: Option<String> = r.get(2)?;
                let tid: Option<String> = r.get(3)?;
                let mstat: String = r.get(4)?;
                let entry = map.entry(uid.clone()).or_insert_with(|| PodView {
                    node_name: def_node.clone(),
                    pod_uid: uid,
                    pod_name: None,
                    pod_namespace: None,
                    pod_ip: None,
                    state: "live".to_string(),
                    sandbox_status: None,
                    pause_pid: None,
                    netns_inum: None,
                    mntns_inum: None,
                    live_proc_count: 0,
                    dead_slab_count: 0,
                    target_dump_count: 0,
                    death_cause: None,
                    confidence: "MEDIUM".to_string(),
                    basis: json!(["processes"]),
                });
                if entry.pod_name.is_none() {
                    entry.pod_name = pname;
                }
                if entry.pod_namespace.is_none() {
                    entry.pod_namespace = pns;
                }
                if mstat != "core_only" {
                    entry.live_proc_count += 1;
                }
                if tid.is_some() {
                    entry.target_dump_count += 1;
                }
            }
            out.extend(map.into_values());
        }

        if let Some(ref nf) = filter.node {
            let nl = nf.to_ascii_lowercase();
            out.retain(|p| p.node_name.to_ascii_lowercase().contains(&nl));
        }
        if let Some(ref pf) = filter.pod {
            let pl = pf.to_ascii_lowercase();
            out.retain(|p| {
                p.pod_uid.to_ascii_lowercase().contains(&pl)
                    || matches_q(p.pod_name.as_deref(), &pl)
                    || matches_q(p.pod_namespace.as_deref(), &pl)
            });
        }
        Ok(slice_vec(out, filter))
    }

    pub fn pod_detail(&self, selector: &str) -> Result<PodDetailView> {
        let sel = selector.trim().to_ascii_lowercase();
        let all = self.pods(&QueryFilter {
            all: true,
            ..Default::default()
        })?;
        let pod = all
            .into_iter()
            .find(|p| {
                p.pod_uid.to_ascii_lowercase() == sel
                    || p.pod_name
                        .as_deref()
                        .map(|n| n.to_ascii_lowercase() == sel)
                        .unwrap_or(false)
                    || p.pod_uid.to_ascii_lowercase().contains(&sel)
                    || matches_q(p.pod_name.as_deref(), &sel)
            })
            .with_context(|| format!("No pod found matching '{selector}'"))?;

        let procs = self
            .processes(&QueryFilter {
                all: true,
                ..Default::default()
            })?
            .into_iter()
            .filter(|pr| pr.pod_uid.as_deref() == Some(pod.pod_uid.as_str()))
            .collect();
        let rels = self
            .between(&QueryFilter {
                all: true,
                ..Default::default()
            })?
            .relations
            .into_iter()
            .filter(|r| {
                r.src_pod_uid.as_deref() == Some(pod.pod_uid.as_str())
                    || r.dst_pod_uid.as_deref() == Some(pod.pod_uid.as_str())
            })
            .collect();
        let dead = self
            .slab(&QueryFilter {
                all: true,
                ..Default::default()
            })?
            .dead_tasks
            .into_iter()
            .filter(|d| d.pod_uid.as_deref() == Some(pod.pod_uid.as_str()))
            .collect();

        Ok(PodDetailView {
            pod,
            processes: procs,
            relations: rels,
            dead_tasks: dead,
        })
    }

    pub fn between(&self, filter: &QueryFilter) -> Result<BetweenView> {
        let mut relations = Vec::new();
        if self.caps.has_table("horizontal_relations") {
            let mut stmt = self.conn.prepare(
                "SELECT relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
                        dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip,
                        observed_clock_domain, observed_at, confidence, basis_json
                 FROM horizontal_relations ORDER BY confidence, relation_kind, relation_id",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let basis_s: Option<String> = r.get(17)?;
                let basis = basis_s
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .unwrap_or_else(|| json!({}));
                relations.push(HorizontalRelationView {
                    relation_id: r.get(0)?,
                    relation_kind: r.get(1)?,
                    tier: r.get(2)?,
                    src_node: r.get(3)?,
                    src_pod_uid: r.get(4)?,
                    src_pod_name: r.get(5)?,
                    src_pid: r.get(6)?,
                    src_endpoint: r.get(7)?,
                    dst_node: r.get(8)?,
                    dst_pod_uid: r.get(9)?,
                    dst_pod_name: r.get(10)?,
                    dst_pid: r.get(11)?,
                    dst_endpoint: r.get(12)?,
                    service_vip: r.get(13)?,
                    observed_clock_domain: r.get(14)?,
                    observed_at: r.get(15)?,
                    confidence: r.get(16)?,
                    basis,
                });
            }
        }

        let mut linked_nodes: HashSet<String> = HashSet::new();
        let mut linked_pods: HashSet<String> = HashSet::new();
        for r in &relations {
            if r.src_node != r.dst_node {
                if let Some(ref sn) = r.src_node {
                    linked_nodes.insert(sn.clone());
                }
                if let Some(ref dn) = r.dst_node {
                    linked_nodes.insert(dn.clone());
                }
                if let Some(ref su) = r.src_pod_uid {
                    linked_pods.insert(su.clone());
                }
                if let Some(ref du) = r.dst_pod_uid {
                    linked_pods.insert(du.clone());
                }
            }
        }

        let no_cross_link_nodes: Vec<String> = if self.caps.has_table("capture_nodes") {
            let mut s = self
                .conn
                .prepare("SELECT node_name FROM capture_nodes ORDER BY node_name")?;
            let list: Vec<String> = s
                .query_map([], |r| r.get::<_, String>(0))?
                .filter_map(|res| res.ok())
                .filter(|n| !linked_nodes.contains(n))
                .collect();
            list
        } else {
            Vec::new()
        };

        let no_cross_link_pods: Vec<String> = if self.caps.has_table("pod_inventory") {
            let mut s = self.conn.prepare(
                "SELECT pod_uid, pod_name FROM pod_inventory ORDER BY node_name, pod_name",
            )?;
            let list: Vec<String> = s
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })?
                .filter_map(|res| res.ok())
                .filter(|(uid, _)| !linked_pods.contains(uid))
                .map(|(uid, pname)| pname.map(|n| format!("{n} ({uid})")).unwrap_or(uid))
                .collect();
            list
        } else {
            Vec::new()
        };

        if let Some(ref nf) = filter.node {
            let nl = nf.to_ascii_lowercase();
            relations.retain(|r| {
                matches_q(r.src_node.as_deref(), &nl) || matches_q(r.dst_node.as_deref(), &nl)
            });
        }
        if let Some(ref pf) = filter.pod {
            let pl = pf.to_ascii_lowercase();
            relations.retain(|r| {
                matches_q(r.src_pod_uid.as_deref(), &pl)
                    || matches_q(r.src_pod_name.as_deref(), &pl)
                    || matches_q(r.dst_pod_uid.as_deref(), &pl)
                    || matches_q(r.dst_pod_name.as_deref(), &pl)
            });
        }

        Ok(BetweenView {
            relations: slice_vec(relations, filter),
            no_cross_link_nodes,
            no_cross_link_pods,
        })
    }

    pub fn processes(&self, filter: &QueryFilter) -> Result<Vec<ProcessView>> {
        if !self.caps.has_table("processes") {
            return Ok(Vec::new());
        }
        let has_node = self.caps.has_col("processes", "node_name");
        let def_node = self.default_node_name();
        let node_expr = if has_node {
            "COALESCE(node_name, 'node')"
        } else {
            "''"
        };
        let sql = format!(
            "SELECT process_key, {node_expr}, target_id, host_pid, host_tgid, ppid, comm, starttime_ticks,
                    pod_uid, pod_name, pod_namespace, container_id, match_status, runtime_family, runtime_version
             FROM processes ORDER BY {node_expr}, host_pid"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let mut node_name: String = r.get(1)?;
            if node_name.is_empty() {
                node_name = def_node.clone();
            }
            out.push(ProcessView {
                process_key: r.get(0)?,
                node_name,
                target_id: r.get(2)?,
                host_pid: r.get(3)?,
                host_tgid: r.get(4)?,
                ppid: r.get(5)?,
                comm: safe_text(&r.get::<_, String>(6)?),
                starttime_ticks: r.get(7)?,
                pod_uid: r.get(8)?,
                pod_name: r.get(9)?,
                pod_namespace: r.get(10)?,
                container_id: r.get(11)?,
                match_status: r.get(12)?,
                runtime_family: r.get(13)?,
                runtime_version: r.get(14)?,
            });
        }

        if let Some(pid) = filter.pid {
            out.retain(|p| p.host_pid == pid);
        }
        if let Some(ref tid) = filter.target_id {
            out.retain(|p| p.target_id.as_deref() == Some(tid.as_str()));
        }
        if let Some(ref nf) = filter.node {
            let nl = nf.to_ascii_lowercase();
            out.retain(|p| p.node_name.to_ascii_lowercase().contains(&nl));
        }
        if let Some(ref pf) = filter.pod {
            let pl = pf.to_ascii_lowercase();
            out.retain(|p| {
                matches_q(p.pod_uid.as_deref(), &pl) || matches_q(p.pod_name.as_deref(), &pl)
            });
        }
        Ok(slice_vec(out, filter))
    }

    pub fn process_detail(&self, selector: &str) -> Result<ProcessDetailView> {
        let all_procs = self.processes(&QueryFilter {
            all: true,
            ..Default::default()
        })?;
        let sel_pid = selector.parse::<i64>().ok();
        let sel_lower = selector.to_ascii_lowercase();
        let process = all_procs
            .into_iter()
            .find(|p| {
                p.process_key == selector
                    || p.target_id.as_deref() == Some(selector)
                    || sel_pid == Some(p.host_pid)
                    || p.comm.to_ascii_lowercase() == sel_lower
            })
            .with_context(|| format!("No process found matching '{selector}'"))?;

        // Look up identity record payload in `record_refs`
        let mut identity_record = None;
        let find_identity = |conn: &Connection,
                             caps: &DbCapabilities,
                             dir: &Path,
                             key_pat: &str|
         -> Option<Value> {
            if !caps.has_table("record_refs") {
                return None;
            }
            let rid = format!("kernel:proc:{key_pat}:identity");
            if let Ok((path, off, len)) = conn.query_row(
                "SELECT path, byte_offset, byte_length FROM record_refs WHERE record_id = ?1 LIMIT 1",
                params![rid],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
            ) {
                return read_record_at(dir, &path, Some(off), Some(len));
            }
            None
        };

        let bare_pkey = process
            .process_key
            .split_once(':')
            .and_then(|(slug, rest)| {
                if self.sub_nodes.iter().any(|s| s.node_id == slug) {
                    Some(rest)
                } else {
                    None
                }
            })
            .unwrap_or(&process.process_key);

        if let Some(sub) = self
            .sub_nodes
            .iter()
            .find(|s| s.node_name == process.node_name)
        {
            identity_record = find_identity(&sub.conn, &sub.caps, &sub.dir, bare_pkey);
        }
        if identity_record.is_none() {
            identity_record =
                find_identity(&self.conn, &self.caps, &self.out_dir, &process.process_key);
        }

        let mut sections = Vec::new();
        if self.caps.has_table("process_sections") {
            if let Ok(mut s) = self.conn.prepare(
                "SELECT section, engine, COALESCE(record_id, ''), status FROM process_sections WHERE process_key = ?1",
            ) {
                if let Ok(mut rows) = s.query(params![process.process_key]) {
                    while let Ok(Some(r)) = rows.next() {
                        sections.push((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
                    }
                }
            }
        }

        let fds = self.fds(&QueryFilter {
            all: true,
            pid: Some(process.host_pid),
            node: Some(process.node_name.clone()),
            ..Default::default()
        })?;
        let tv = self.threads(&QueryFilter {
            all: true,
            pid: Some(process.host_pid),
            node: Some(process.node_name.clone()),
            ..Default::default()
        })?;

        let goroutines = if let Some(ref tid) = process.target_id {
            self.goroutines(&QueryFilter {
                all: true,
                target_id: Some(tid.clone()),
                ..Default::default()
            })?
            .goroutines
        } else {
            Vec::new()
        };
        let code_units = if let Some(ref tid) = process.target_id {
            self.code(&QueryFilter {
                all: true,
                target_id: Some(tid.clone()),
                ..Default::default()
            })?
        } else {
            Vec::new()
        };
        let runtime_objects = if let Some(ref tid) = process.target_id {
            self.objects(&QueryFilter {
                all: true,
                target_id: Some(tid.clone()),
                ..Default::default()
            })?
        } else {
            Vec::new()
        };

        let mut capabilities = Vec::new();
        if let Some(ref tid) = process.target_id {
            if self.caps.has_table("capabilities") {
                if let Ok(mut s) = self.conn.prepare(
                    "SELECT engine, feature, status FROM capabilities WHERE target_id = ?1",
                ) {
                    if let Ok(mut rows) = s.query(params![tid]) {
                        while let Ok(Some(r)) = rows.next() {
                            capabilities.push((r.get(0)?, r.get(1)?, r.get(2)?));
                        }
                    }
                }
            }
        }

        let diagnostics = if let Some(ref tid) = process.target_id {
            self.diagnostics(&QueryFilter {
                all: true,
                target_id: Some(tid.clone()),
                ..Default::default()
            })?
        } else {
            Vec::new()
        };

        Ok(ProcessDetailView {
            process,
            identity_record,
            sections,
            fds,
            threads: tv.threads,
            goroutines,
            code_units,
            runtime_objects,
            capabilities,
            diagnostics,
        })
    }

    pub fn net(&self, filter: &QueryFilter) -> Result<NetView> {
        let mut sockets = Vec::new();
        let mut timewait_sockets = Vec::new();
        let mut conntrack = Vec::new();
        let mut arp_neighbors = Vec::new();

        let scopes: Vec<(&str, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty() {
            let n = Box::leak(self.default_node_name().into_boxed_str());
            vec![(n, &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), &s.conn, &s.caps))
                .collect()
        };

        for (node_name, conn, caps) in scopes {
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }

            let mut pay_by_sock: HashMap<String, (i64, Option<String>)> = HashMap::new();
            if caps.has_table("kernel_socket_states") {
                if let Ok(mut s) = conn.prepare(
                    "SELECT sock_address, COALESCE(payload_recovered_bytes, 0), payload_preview_utf8 FROM kernel_socket_states",
                ) {
                    if let Ok(mut rows) = s.query([]) {
                        while let Ok(Some(r)) = rows.next() {
                            let sa: String = r.get(0).unwrap_or_default();
                            let rb: i64 = r.get(1).unwrap_or(0);
                            let pv: Option<String> = r.get(2).unwrap_or(None);
                            if rb > 0 || pv.is_some() {
                                pay_by_sock.insert(sa, (rb, pv.map(|p| safe_text(&p))));
                            }
                        }
                    }
                }
            }

            if caps.has_table("kernel_sockets") {
                let mut s = conn.prepare(
                    "SELECT sock_address, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json FROM kernel_sockets",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    let saddr: String = r.get(0)?;
                    let oj: Option<String> = r.get(9)?;
                    let pids: Vec<i64> = oj
                        .as_deref()
                        .and_then(|s| serde_json::from_str(s).ok())
                        .unwrap_or_default();
                    if let Some(fpid) = filter.pid {
                        if !pids.contains(&fpid) {
                            continue;
                        }
                    }
                    let (prb, ppv) = pay_by_sock
                        .get(&saddr)
                        .cloned()
                        .map(|(b, p)| (Some(b), p))
                        .unwrap_or((None, None));
                    sockets.push(SocketView {
                        node_name: node_name.to_string(),
                        sock_address: saddr,
                        protocol: r.get(1)?,
                        state: r.get(2)?,
                        netns_inum: r.get(3)?,
                        src_ip: r.get(4)?,
                        src_port: r.get(5)?,
                        dst_ip: r.get(6)?,
                        dst_port: r.get(7)?,
                        unix_path: r.get::<_, Option<String>>(8)?.map(|u| safe_text(&u)),
                        owner_pids: pids,
                        payload_recovered_bytes: prb,
                        payload_preview: ppv,
                    });
                }
            }

            if caps.has_table("kernel_timewait_sockets") {
                let mut s = conn.prepare(
                    "SELECT sk_address, state, src_ip, src_port, dst_ip, dst_port, netns_inum FROM kernel_timewait_sockets",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    timewait_sockets.push(TimewaitView {
                        node_name: node_name.to_string(),
                        sk_address: r.get(0)?,
                        state: r
                            .get::<_, Option<String>>(1)?
                            .unwrap_or_else(|| "TIME_WAIT".to_string()),
                        src_ip: r.get(2)?,
                        src_port: r.get(3)?,
                        dst_ip: r.get(4)?,
                        dst_port: r.get(5)?,
                        netns_inum: r.get(6)?,
                    });
                }
            }

            if caps.has_table("kernel_conntrack") {
                let mut s = conn.prepare(
                    "SELECT ct_address, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, status_bits FROM kernel_conntrack",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    conntrack.push(ConntrackView {
                        node_name: node_name.to_string(),
                        ct_address: r.get(0)?,
                        protocol: r.get(1)?,
                        orig_src_ip: r.get(2)?,
                        orig_src_port: r.get(3)?,
                        orig_dst_ip: r.get(4)?,
                        orig_dst_port: r.get(5)?,
                        reply_src_ip: r.get(6)?,
                        reply_src_port: r.get(7)?,
                        reply_dst_ip: r.get(8)?,
                        reply_dst_port: r.get(9)?,
                        status_bits: r.get(10)?,
                    });
                }
            }

            if caps.has_table("kernel_arp_neighbors") {
                let mut s = conn.prepare(
                    "SELECT neighbour_address, ip_address, mac_address, nud_state, interface FROM kernel_arp_neighbors",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    arp_neighbors.push(ArpView {
                        node_name: node_name.to_string(),
                        neighbour_address: r.get(0)?,
                        ip_address: r.get(1)?,
                        mac_address: r.get(2)?,
                        nud_state: r.get(3)?,
                        interface: r.get(4)?,
                    });
                }
            }
        }

        Ok(NetView {
            sockets: slice_vec(sockets, filter),
            timewait_sockets: slice_vec(timewait_sockets, filter),
            conntrack: slice_vec(conntrack, filter),
            arp_neighbors: slice_vec(arp_neighbors, filter),
        })
    }

    pub fn fds(&self, filter: &QueryFilter) -> Result<Vec<FdView>> {
        let mut out = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty() {
            vec![(def_node.as_str(), &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), &s.conn, &s.caps))
                .collect()
        };

        for (node_name, conn, caps) in scopes {
            if !caps.has_table("kernel_fds") {
                continue;
            }
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let mut s = conn.prepare(
                "SELECT process_key, host_pid, fd, kind, path, unlinked, file_address, sk_address FROM kernel_fds ORDER BY host_pid, fd",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let hpid: i64 = r.get(1)?;
                if filter.pid.map(|p| p != hpid).unwrap_or(false) {
                    continue;
                }
                let path_s: Option<String> = r.get::<_, Option<String>>(4)?.map(|p| safe_text(&p));
                if let Some(ref q) = filter.query {
                    if !matches_q(path_s.as_deref(), &q.to_ascii_lowercase()) {
                        continue;
                    }
                }
                out.push(FdView {
                    node_name: node_name.to_string(),
                    process_key: r.get(0)?,
                    host_pid: hpid,
                    fd: r.get(2)?,
                    kind: r.get(3)?,
                    path: path_s,
                    unlinked: r.get(5)?,
                    file_address: r.get(6)?,
                    sk_address: r.get(7)?,
                });
            }
        }
        Ok(slice_vec(out, filter))
    }

    pub fn threads(&self, filter: &QueryFilter) -> Result<ThreadsView> {
        let mut threads = Vec::new();
        let mut activities = Vec::new();
        let mut syscall_buffers = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty() {
            vec![(def_node.as_str(), &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), &s.conn, &s.caps))
                .collect()
        };

        for (node_name, conn, caps) in scopes {
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let mut allowed_pkeys: Option<HashSet<String>> = None;
            if let Some(fpid) = filter.pid {
                if caps.has_table("processes") {
                    let mut set = HashSet::new();
                    let mut sp =
                        conn.prepare("SELECT process_key FROM processes WHERE host_pid = ?1")?;
                    let mut rows = sp.query(params![fpid])?;
                    while let Some(r) = rows.next()? {
                        set.insert(r.get::<_, String>(0)?);
                    }
                    allowed_pkeys = Some(set);
                }
            }

            if caps.has_table("kernel_threads") {
                let mut s = conn.prepare(
                    "SELECT process_key, tid, task_address, comm, rip, rsp FROM kernel_threads ORDER BY process_key, tid",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    let pk: String = r.get(0)?;
                    if allowed_pkeys
                        .as_ref()
                        .map(|a| !a.contains(&pk))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    threads.push(ThreadView {
                        node_name: node_name.to_string(),
                        process_key: pk,
                        tid: r.get(1)?,
                        task_address: r.get(2)?,
                        comm: r.get::<_, Option<String>>(3)?.map(|c| safe_text(&c)),
                        rip: r.get(4)?,
                        rsp: r.get(5)?,
                    });
                }
            }

            if caps.has_table("kernel_thread_activities") {
                let mut s = conn.prepare(
                    "SELECT process_key, tid, syscall_name, syscall_status, target_fd FROM kernel_thread_activities",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    let pk: String = r.get(0)?;
                    if allowed_pkeys
                        .as_ref()
                        .map(|a| !a.contains(&pk))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    activities.push(ThreadActivityView {
                        node_name: node_name.to_string(),
                        process_key: pk,
                        tid: r.get(1)?,
                        syscall_name: r.get(2)?,
                        syscall_status: r.get(3)?,
                        target_fd: r.get(4)?,
                    });
                }
            }

            if caps.has_table("kernel_syscall_buffers") {
                let mut s = conn.prepare(
                    "SELECT process_key, tid, fd, argument, role, requested_bytes, recovered_bytes, preview_utf8 FROM kernel_syscall_buffers",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    let pk: String = r.get(0)?;
                    if allowed_pkeys
                        .as_ref()
                        .map(|a| !a.contains(&pk))
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    syscall_buffers.push(SyscallBufferView {
                        node_name: node_name.to_string(),
                        process_key: pk,
                        tid: r.get(1)?,
                        fd: r.get(2)?,
                        argument: r.get(3)?,
                        role: r.get(4)?,
                        requested_bytes: r.get(5)?,
                        recovered_bytes: r.get(6)?,
                        preview_utf8: r.get::<_, Option<String>>(7)?.map(|u| safe_text(&u)),
                    });
                }
            }
        }

        Ok(ThreadsView {
            threads: slice_vec(threads, filter),
            activities: slice_vec(activities, filter),
            syscall_buffers: slice_vec(syscall_buffers, filter),
        })
    }

    pub fn files(&self, filter: &QueryFilter) -> Result<Vec<DcacheFileView>> {
        if !self.caps.has_table("kernel_files_dcache") {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let def_node = self.default_node_name();
        let mut s = self.conn.prepare(
            "SELECT file_id, path, inode_address, size_bytes, cached_pages, cached_bytes, status FROM kernel_files_dcache ORDER BY CASE WHEN status = 'cached' THEN 0 ELSE 1 END, COALESCE(cached_bytes, 0) DESC, file_id",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let fid: String = r.get(0)?;
            let path = safe_text(&r.get::<_, String>(1)?);
            let node_name = fid
                .split_once(':')
                .map(|(s, _)| s.to_string())
                .unwrap_or_else(|| def_node.clone());
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            if let Some(ref q) = filter.query {
                let ql = q.to_ascii_lowercase();
                if !fid.to_ascii_lowercase().contains(&ql)
                    && !path.to_ascii_lowercase().contains(&ql)
                {
                    continue;
                }
            }
            out.push(DcacheFileView {
                node_name,
                file_id: fid,
                path,
                inode_address: r.get(2)?,
                size_bytes: r.get(3)?,
                cached_pages: r.get(4)?,
                cached_bytes: r.get(5)?,
                status: r.get(6)?,
            });
        }
        Ok(slice_vec(out, filter))
    }

    pub fn printk(&self, filter: &QueryFilter) -> Result<Vec<PrintkView>> {
        let mut out = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty() {
            vec![(def_node.as_str(), &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), &s.conn, &s.caps))
                .collect()
        };
        for (node_name, conn, caps) in scopes {
            if !caps.has_table("printk_events") {
                continue;
            }
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let mut s = conn.prepare(
                "SELECT COALESCE(seq, ''), COALESCE(ts_nsec, ''), level, caller, message FROM printk_events ORDER BY CAST(seq AS INTEGER)",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let seq: String = r.get(0)?;
                let ts_nsec: String = r.get(1)?;
                let (_, ts_seconds) = format_capture_timestamp(Some(&ts_nsec));
                let msg = safe_text(&r.get::<_, String>(4)?);
                if let Some(ref q) = filter.query {
                    if !msg.to_ascii_lowercase().contains(&q.to_ascii_lowercase()) {
                        continue;
                    }
                }
                out.push(PrintkView {
                    node_name: node_name.to_string(),
                    seq,
                    ts_nsec,
                    ts_seconds,
                    level: r.get(2)?,
                    caller: r.get(3)?,
                    message: msg,
                });
            }
        }
        Ok(slice_vec(out, filter))
    }

    pub fn slab(&self, filter: &QueryFilter) -> Result<SlabView> {
        let mut dead_tasks = Vec::new();
        let mut namespaces = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty() {
            vec![(def_node.as_str(), &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), &s.conn, &s.caps))
                .collect()
        };

        for (node_name, conn, caps) in scopes {
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            if caps.has_table("slab_dead_tasks") {
                let mut s = conn.prepare(
                    "SELECT task_address, host_pid, comm, state, exit_code, pod_uid, pod_name, cgroup_path, COALESCE(spoofed_kthread, 0) FROM slab_dead_tasks",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    dead_tasks.push(SlabDeadTaskView {
                        node_name: node_name.to_string(),
                        task_address: r.get(0)?,
                        host_pid: r.get(1)?,
                        comm: r.get::<_, Option<String>>(2)?.map(|c| safe_text(&c)),
                        state: r.get(3)?,
                        exit_code: r.get(4)?,
                        pod_uid: r.get(5)?,
                        pod_name: r.get(6)?,
                        cgroup_path: r.get::<_, Option<String>>(7)?.map(|c| safe_text(&c)),
                        spoofed_kthread: r.get(8)?,
                    });
                }
            }
            if caps.has_table("slab_namespaces") {
                let mut s = conn.prepare(
                    "SELECT nsproxy_address, nodename, netns_inum, mntns_inum, status FROM slab_namespaces",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    namespaces.push(SlabNamespaceView {
                        node_name: node_name.to_string(),
                        nsproxy_address: r.get(0)?,
                        nodename: r.get::<_, Option<String>>(1)?.map(|n| safe_text(&n)),
                        netns_inum: r.get(2)?,
                        mntns_inum: r.get(3)?,
                        status: r.get(4)?,
                    });
                }
            }
        }
        Ok(SlabView {
            dead_tasks: slice_vec(dead_tasks, filter),
            namespaces: slice_vec(namespaces, filter),
        })
    }

    pub fn vfs(&self, filter: &QueryFilter) -> Result<Vec<VfsView>> {
        let mut out = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty() {
            vec![(def_node.as_str(), &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), &s.conn, &s.caps))
                .collect()
        };
        for (node_name, conn, caps) in scopes {
            if !caps.has_table("vfs_residual_files") {
                continue;
            }
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let mut s = conn.prepare(
                "SELECT inode_address, fs_kind, path, COALESCE(unlinked, 0), size_bytes, vfs_state, preview FROM vfs_residual_files",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                out.push(VfsView {
                    node_name: node_name.to_string(),
                    inode_address: r.get(0)?,
                    fs_kind: r.get(1)?,
                    path: r.get::<_, Option<String>>(2)?.map(|p| safe_text(&p)),
                    unlinked: r.get(3)?,
                    size_bytes: r.get(4)?,
                    vfs_state: r.get(5)?,
                    preview: r.get::<_, Option<String>>(6)?.map(|p| safe_text(&p)),
                });
            }
        }
        Ok(slice_vec(out, filter))
    }

    pub fn goroutines(&self, filter: &QueryFilter) -> Result<GoroutinesView> {
        let mut goroutines = Vec::new();
        let def_node = self.default_node_name();
        if self.caps.has_table("goroutines") {
            let mut s = self.conn.prepare(
                "SELECT target_id, goid, g_address, status_label, waitreason, top_func_name, top_pc, frame_count, detail_file, json_pointer FROM goroutines ORDER BY target_id, CAST(goid AS INTEGER)",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: String = r.get(0)?;
                if let Some(ref ft) = filter.target_id {
                    if &tid != ft && !tid.ends_with(&format!(":{ft}")) {
                        continue;
                    }
                }
                let node_name = tid
                    .split_once(':')
                    .and_then(|(s, _)| {
                        self.sub_nodes
                            .iter()
                            .find(|sn| sn.node_id == s)
                            .map(|sn| sn.node_name.clone())
                    })
                    .unwrap_or_else(|| def_node.clone());
                let goid: String = r.get(1)?;
                let df: String = r.get(8)?;
                let mut detail = None;
                if filter.detail {
                    if let Ok((p, o, l)) = self.conn.query_row(
                        "SELECT path, byte_offset, byte_length FROM record_refs WHERE target_id = ?1 AND kind = 'goroutine' LIMIT 1",
                        params![tid],
                        |rr| Ok((rr.get::<_, String>(0)?, rr.get::<_, i64>(1)?, rr.get::<_, i64>(2)?)),
                    ) {
                        detail = read_record_at(&self.out_dir, &p, Some(o), Some(l));
                    } else if df.ends_with(".jsonl") {
                        detail = None;
                    }
                }
                goroutines.push(GoroutineView {
                    node_name,
                    target_id: tid,
                    goid,
                    g_address: r.get(2)?,
                    status_label: r.get(3)?,
                    waitreason: r.get(4)?,
                    top_func_name: r.get::<_, Option<String>>(5)?.map(|f| safe_text(&f)),
                    top_pc: r.get(6)?,
                    frame_count: r.get(7)?,
                    detail,
                });
            }
        }

        let mut unsupported_targets = Vec::new();
        if self.caps.has_table("processes") {
            let mut s = self.conn.prepare(
                "SELECT DISTINCT target_id, runtime_family, runtime_version FROM processes WHERE target_id IS NOT NULL",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: String = r.get(0)?;
                let rf: Option<String> = r.get(1)?;
                let rv: Option<String> = r.get(2)?;
                let mut is_unsup = false;
                let mut msg = None;
                if self.caps.has_table("diagnostics") {
                    if let Ok((sev, code, m)) = self.conn.query_row(
                        "SELECT severity, code, message FROM diagnostics WHERE target_id = ?1 AND (code LIKE '%unsupported%' OR code LIKE '%version%') LIMIT 1",
                        params![tid],
                        |dr| Ok((dr.get::<_, String>(0)?, dr.get::<_, String>(1)?, dr.get::<_, String>(2)?)),
                    ) {
                        let _ = (sev, code);
                        is_unsup = true;
                        msg = Some(m);
                    }
                }
                if self.caps.has_table("capabilities") {
                    if let Ok(st) = self.conn.query_row(
                        "SELECT status FROM capabilities WHERE target_id = ?1 AND status = 'unsupported' LIMIT 1",
                        params![tid],
                        |cr| cr.get::<_, String>(0),
                    ) {
                        if st == "unsupported" {
                            is_unsup = true;
                        }
                    }
                }
                if is_unsup {
                    unsupported_targets.push(UnsupportedTargetInfo {
                        target_id: tid,
                        runtime_family: rf,
                        runtime_version: rv,
                        status: "unsupported".to_string(),
                        message: msg,
                    });
                }
            }
        }

        Ok(GoroutinesView {
            goroutines: slice_vec(goroutines, filter),
            unsupported_targets,
        })
    }

    pub fn code(&self, filter: &QueryFilter) -> Result<Vec<CodeUnitView>> {
        let mut out = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Path, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty()
        {
            vec![(def_node.as_str(), &self.out_dir, &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), s.dir.as_path(), &s.conn, &s.caps))
                .collect()
        };

        for (node_name, base_dir, conn, caps) in scopes {
            if !caps.has_table("code_units") {
                continue;
            }
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let mut s = conn.prepare(
                "SELECT cu.unit_id, cu.target_id, cu.module_id, cu.name, cu.kind, cr.start_addr, cr.end_addr
                 FROM code_units cu
                 LEFT JOIN code_ranges cr ON cr.unit_id = cu.unit_id
                 ORDER BY cu.target_id, cu.unit_id",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let uid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                if let Some(ref ft) = filter.target_id {
                    let bare_ft = ft.rsplit_once(':').map(|(_, b)| b).unwrap_or(ft);
                    if tid != *ft && tid != bare_ft {
                        continue;
                    }
                }
                let name = safe_text(&r.get::<_, String>(3)?);
                if let Some(ref q) = filter.query {
                    if !name.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
                        && !uid.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
                    {
                        continue;
                    }
                }
                let mut reps = Vec::new();
                let mut detail = None;
                if caps.has_table("code_representations") {
                    if let Ok(mut rs) = conn.prepare(
                        "SELECT cr.kind, cr.status, rr.path, rr.byte_offset, rr.byte_length
                         FROM code_representations cr
                         LEFT JOIN record_refs rr ON rr.record_id = cr.record_id
                         WHERE cr.unit_id = ?1",
                    ) {
                        if let Ok(mut rrows) = rs.query(params![uid]) {
                            let mut det_map = serde_json::Map::new();
                            while let Ok(Some(rr)) = rrows.next() {
                                let rk: String = rr.get(0)?;
                                let st: String = rr.get(1)?;
                                reps.push(format!("{rk}:{st}"));
                                if filter.detail {
                                    if let (Ok(p), Ok(o), Ok(l)) = (
                                        rr.get::<_, String>(2),
                                        rr.get::<_, i64>(3),
                                        rr.get::<_, i64>(4),
                                    ) {
                                        if let Some(val) =
                                            read_record_at(base_dir, &p, Some(o), Some(l))
                                        {
                                            det_map.insert(rk, val);
                                        }
                                    }
                                }
                            }
                            if !det_map.is_empty() {
                                detail = Some(Value::Object(det_map));
                            }
                        }
                    }
                }

                out.push(CodeUnitView {
                    node_name: node_name.to_string(),
                    unit_id: uid,
                    target_id: tid,
                    module_id: r.get(2)?,
                    name,
                    kind: r.get(4)?,
                    start_addr: decode_be_u64_blob(r.get(5)?),
                    end_addr: decode_be_u64_blob(r.get(6)?),
                    representations: reps,
                    detail,
                });
            }
        }
        Ok(slice_vec(out, filter))
    }

    pub fn objects(&self, filter: &QueryFilter) -> Result<Vec<RuntimeObjectView>> {
        let mut out = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Path, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty()
        {
            vec![(def_node.as_str(), &self.out_dir, &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), s.dir.as_path(), &s.conn, &s.caps))
                .collect()
        };

        for (node_name, base_dir, conn, caps) in scopes {
            if !caps.has_table("runtime_objects") {
                continue;
            }
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let mut s = conn.prepare(
                "SELECT ro.object_id, ro.target_id, ro.address, ro.type_name, ro.object_kind, ro.status, rr.path, rr.byte_offset, rr.byte_length
                 FROM runtime_objects ro
                 LEFT JOIN record_refs rr ON rr.record_id = ro.record_id
                 ORDER BY ro.target_id, ro.object_id",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: String = r.get(1)?;
                if let Some(ref ft) = filter.target_id {
                    let bare_ft = ft.rsplit_once(':').map(|(_, b)| b).unwrap_or(ft);
                    if tid != *ft && tid != bare_ft {
                        continue;
                    }
                }
                let tname = r.get::<_, Option<String>>(3)?.map(|t| safe_text(&t));
                let okind: String = r.get(4)?;
                if let Some(ref q) = filter.query {
                    let ql = q.to_ascii_lowercase();
                    if !matches_q(tname.as_deref(), &ql)
                        && !okind.to_ascii_lowercase().contains(&ql)
                    {
                        continue;
                    }
                }
                let detail = if filter.detail {
                    if let (Ok(Some(p)), Ok(Some(o)), Ok(Some(l))) = (
                        r.get::<_, Option<String>>(6),
                        r.get::<_, Option<i64>>(7),
                        r.get::<_, Option<i64>>(8),
                    ) {
                        read_record_at(base_dir, &p, Some(o), Some(l))
                    } else {
                        None
                    }
                } else {
                    None
                };
                out.push(RuntimeObjectView {
                    node_name: node_name.to_string(),
                    object_id: r.get(0)?,
                    target_id: tid,
                    address: decode_be_u64_blob(r.get(2)?),
                    type_name: tname,
                    object_kind: okind,
                    status: r.get(5)?,
                    detail,
                });
            }
        }
        Ok(slice_vec(out, filter))
    }

    pub fn timeline(&self, filter: &QueryFilter) -> Result<Vec<TimelineEntry>> {
        let mut entries = Vec::new();
        for w in self.summary()?.capture_windows {
            if !w.started.is_empty() {
                entries.push(TimelineEntry {
                    clock_domain: w.clock_domain.clone(),
                    timestamp_raw: w.started.clone(),
                    timestamp_display: w.started,
                    node_name: w.node_name.clone(),
                    kind: "capture_start".to_string(),
                    summary: format!("policy={} kernel={}", w.capture_policy, w.kernel_release),
                });
            }
            if !w.finished.is_empty() {
                entries.push(TimelineEntry {
                    clock_domain: w.clock_domain,
                    timestamp_raw: w.finished.clone(),
                    timestamp_display: w.finished,
                    node_name: w.node_name,
                    kind: "capture_finish".to_string(),
                    summary: "capture completed".to_string(),
                });
            }
        }
        for dt in self
            .slab(&QueryFilter {
                all: true,
                node: filter.node.clone(),
                ..Default::default()
            })?
            .dead_tasks
        {
            entries.push(TimelineEntry {
                clock_domain: "KERN_BOOT_NS".to_string(),
                timestamp_raw: dt.task_address.clone(),
                timestamp_display: "slab_residual".to_string(),
                node_name: dt.node_name,
                kind: "slab_dead_task".to_string(),
                summary: format!(
                    "pid={} comm={} exit={}",
                    dt.host_pid.unwrap_or(-1),
                    dt.comm.as_deref().unwrap_or("-"),
                    dt.exit_code.unwrap_or(-1)
                ),
            });
        }
        for pk in self.printk(&QueryFilter {
            all: true,
            node: filter.node.clone(),
            ..Default::default()
        })? {
            let low = pk.message.to_ascii_lowercase();
            if low.contains("killed")
                || low.contains("oom")
                || low.contains("taint")
                || low.contains("segfault")
            {
                entries.push(TimelineEntry {
                    clock_domain: "KERN_BOOT_NS".to_string(),
                    timestamp_raw: pk.ts_nsec,
                    timestamp_display: pk.ts_seconds,
                    node_name: pk.node_name,
                    kind: "printk".to_string(),
                    summary: pk.message,
                });
            }
        }
        Ok(slice_vec(entries, filter))
    }

    pub fn diagnostics(&self, filter: &QueryFilter) -> Result<Vec<DiagnosticView>> {
        if !self.caps.has_table("diagnostics") {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let def_node = self.default_node_name();
        let mut s = self
            .conn
            .prepare("SELECT engine_name, severity, code, target_id, message FROM diagnostics")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let tid: Option<String> = r.get(3)?;
            if let Some(ref ft) = filter.target_id {
                if tid.as_deref() != Some(ft.as_str()) {
                    continue;
                }
            }
            out.push(DiagnosticView {
                node_name: tid
                    .as_deref()
                    .and_then(|t| t.split_once(':').map(|(s, _)| s.to_string()))
                    .unwrap_or_else(|| def_node.clone()),
                engine_name: r.get(0)?,
                severity: r.get(1)?,
                code: r.get(2)?,
                target_id: tid,
                message: safe_text(&r.get::<_, String>(4)?),
            });
        }
        Ok(slice_vec(out, filter))
    }

    pub fn artifacts(&self) -> Result<ArtifactsView> {
        let mut inputs = Vec::new();
        if self.caps.has_table("inputs") {
            let mut s = self.conn.prepare(
                "SELECT input_id, input_kind, file_path, sha256, size_bytes, COALESCE(capture_status, '') FROM inputs ORDER BY input_id",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                inputs.push(InputEntry {
                    input_id: r.get(0)?,
                    input_kind: r.get(1)?,
                    file_path: r.get(2)?,
                    sha256: r.get(3)?,
                    size_bytes: r.get(4)?,
                    capture_status: r.get(5)?,
                });
            }
        }
        let mut artifacts = Vec::new();
        if self.caps.has_table("artifacts") {
            let mut s = self
                .conn
                .prepare("SELECT path, kind, sha256, size_bytes FROM artifacts ORDER BY path")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                artifacts.push(ArtifactEntry {
                    path: r.get(0)?,
                    kind: r.get(1)?,
                    sha256: r.get(2)?,
                    size_bytes: r.get(3)?,
                });
            }
        }
        Ok(ArtifactsView { inputs, artifacts })
    }

    pub fn memory_reads(&self) -> Result<Vec<MemoryReadArtifactView>> {
        let mut out = Vec::new();
        let mut scan_dir = |node_name: &str, base: &Path| {
            let dir = base.join("details/memory_reads");
            if let Ok(rd) = fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_file() {
                        let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                        out.push(MemoryReadArtifactView {
                            node_name: node_name.to_string(),
                            path: p.to_string_lossy().to_string(),
                            size_bytes: sz,
                        });
                    }
                }
            }
        };
        let def = self.default_node_name();
        scan_dir(&def, &self.out_dir);
        for sub in &self.sub_nodes {
            scan_dir(&sub.node_name, &sub.dir);
        }
        Ok(out)
    }

    pub fn find(&self, query: &str, filter: &QueryFilter) -> Result<FindView> {
        let ql = query.to_ascii_lowercase();
        let all_f = QueryFilter {
            all: true,
            ..Default::default()
        };
        let pods: Vec<PodView> = self
            .pods(&all_f)?
            .into_iter()
            .filter(|p| {
                p.pod_uid.to_ascii_lowercase().contains(&ql)
                    || matches_q(p.pod_name.as_deref(), &ql)
                    || matches_q(p.pod_ip.as_deref(), &ql)
            })
            .take(filter.effective_limit())
            .collect();
        let processes: Vec<ProcessView> = self
            .processes(&all_f)?
            .into_iter()
            .filter(|pr| {
                pr.comm.to_ascii_lowercase().contains(&ql)
                    || pr.process_key.to_ascii_lowercase().contains(&ql)
                    || pr.host_pid.to_string() == query
            })
            .take(filter.effective_limit())
            .collect();
        let files = self.files(&QueryFilter {
            query: Some(query.to_string()),
            ..filter.clone()
        })?;
        let code_units = self.code(&QueryFilter {
            query: Some(query.to_string()),
            ..filter.clone()
        })?;
        let diagnostics: Vec<DiagnosticView> = self
            .diagnostics(&all_f)?
            .into_iter()
            .filter(|d| {
                d.message.to_ascii_lowercase().contains(&ql)
                    || d.code.to_ascii_lowercase().contains(&ql)
            })
            .take(filter.effective_limit())
            .collect();
        Ok(FindView {
            query: query.to_string(),
            pods,
            processes,
            files,
            code_units,
            diagnostics,
        })
    }

    pub fn raw_pointer(&self, selector: &str) -> Result<Value> {
        let mut candidates: Vec<(&Path, &Connection, &DbCapabilities)> =
            vec![(&self.out_dir, &self.conn, &self.caps)];
        for s in &self.sub_nodes {
            candidates.push((&s.dir, &s.conn, &s.caps));
        }
        for (base_dir, conn, caps) in candidates {
            if caps.has_table("record_refs") {
                if let Ok((p, o, l)) = conn.query_row(
                    "SELECT path, byte_offset, byte_length FROM record_refs WHERE record_id = ?1 LIMIT 1",
                    params![selector],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
                ) {
                    if let Some(val) = read_record_at(base_dir, &p, Some(o), Some(l)) {
                        return Ok(val);
                    }
                }
            }
            if caps.has_table("blob_refs") {
                if let Ok((p, o, l, sha)) = conn.query_row(
                    "SELECT path, byte_offset, byte_length, sha256 FROM blob_refs WHERE blob_id = ?1 LIMIT 1",
                    params![selector],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?)),
                ) {
                    let bpath = base_dir.join(&p);
                    if let Ok(mut f) = File::open(&bpath) {
                        if f.seek(SeekFrom::Start(o as u64)).is_ok() {
                            let take_len = (l as usize).min(4096);
                            let mut buf = vec![0u8; take_len];
                            if f.read_exact(&mut buf).is_ok() {
                                return Ok(json!({
                                    "blob_id": selector,
                                    "path": p,
                                    "byte_offset": o,
                                    "byte_length": l,
                                    "sha256": sha,
                                    "preview_hex": hex::encode(&buf),
                                    "preview_text": safe_text(&String::from_utf8_lossy(&buf)),
                                }));
                            }
                        }
                    }
                }
            }
        }
        anyhow::bail!("No record or blob found matching '{selector}'")
    }

    pub fn inspect(&self, target: &str) -> Result<Value> {
        if let Ok(v) = self.raw_pointer(target) {
            return Ok(v);
        }
        if let Ok(pd) = self.pod_detail(target) {
            return Ok(serde_json::to_value(pd)?);
        }
        if let Ok(proc_det) = self.process_detail(target) {
            return Ok(serde_json::to_value(proc_det)?);
        }
        // Check unit_id or object_id across code/objects
        let mut units = self.code(&QueryFilter {
            all: true,
            detail: true,
            ..Default::default()
        })?;
        units.retain(|u| u.unit_id == target || u.name == target);
        if !units.is_empty() {
            return Ok(serde_json::to_value(units)?);
        }
        let mut objs = self.objects(&QueryFilter {
            all: true,
            detail: true,
            ..Default::default()
        })?;
        objs.retain(|o| o.object_id == target);
        if !objs.is_empty() {
            return Ok(serde_json::to_value(objs)?);
        }
        // Check file_id line
        if self.caps.has_table("kernel_files_dcache") {
            if let Ok((df, off, len, ln)) = self.conn.query_row(
                "SELECT detail_file, byte_offset, byte_length, line_number FROM kernel_files_dcache WHERE file_id = ?1 LIMIT 1",
                params![target],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<i64>>(3)?)),
            ) {
                if let Some(v) = read_record_at(&self.out_dir, &df, off, len) {
                    return Ok(v);
                }
                if let Some(line_no) = ln {
                    if let Ok(f) = File::open(self.out_dir.join(&df)) {
                        for (idx, line) in BufReader::new(f).lines().enumerate() {
                            if (idx + 1) as i64 == line_no {
                                if let Ok(v) = serde_json::from_str::<Value>(&line?) {
                                    return Ok(v);
                                }
                            }
                        }
                    }
                }
            }
        }
        anyhow::bail!(
            "Inspect target '{target}' not found in {}",
            self.out_dir.display()
        )
    }
}
