//! Read-only SQLite Schema v4 and Schema v2 query engine for single-node and cluster analysis outputs.

use anyhow::{Context, Result};
use rrudrok_core::elf_image::safe_text;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use crate::net::{format_capture_timestamp, normalize_ip, normalize_pod_uid};

mod function_flow;
mod memory_inventory;
mod memory_notes;
mod memory_resources;
pub(crate) use function_flow::store_function_flows;
pub use function_flow::{
    FunctionFlowArgument, FunctionFlowArgumentSource, FunctionFlowBlock, FunctionFlowCall,
    FunctionFlowEdge, FunctionFlowEvidence, FunctionFlowInputUse, FunctionFlowView,
};
pub use memory_inventory::MAX_MEMORY_READ_BYTES;

const MAX_CODE_DETAIL_RECORD_BYTES: i64 = 2 * 1024 * 1024;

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
    pub kind: Option<String>,
    pub scope: Option<String>,
    pub protocol: Option<String>,
    pub external_only: bool,
    pub mismatch_only: bool,
    pub source: Option<String>,
    pub category: Option<String>,
    pub service_account: Option<String>,
    pub token: Option<String>,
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
        if user_version >= 12 {
            let mut caps = Self {
                user_version,
                tables: HashSet::new(),
                columns: HashMap::new(),
            };
            crate::v12_views::populate_v12_caps(&mut caps);
            return Ok(caps);
        }
        let mut tables = HashSet::new();
        let mut columns = HashMap::new();
        {
            let mut stmt =
                conn.prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT GLOB 'node_local_*'")?;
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
    pub started_raw: String,
    pub finished_raw: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SummaryCounts {
    pub nodes: usize,
    pub inputs: usize,
    pub processes: usize,
    pub core_processes: usize,
    pub kernel_only_processes: usize,
    pub matched_targets: usize,
    pub pods: usize,
    pub sockets: usize,
    pub conntrack: usize,
    pub timewait_sockets: usize,
    pub fds: usize,
    pub dcache_files: usize,
    pub slab_dead_tasks: usize,
    pub vfs_residuals: usize,
    pub tty_buffers: usize,
    pub code_anomalies: usize,
    pub carved_artifacts: usize,
    pub goroutines: usize,
    pub code_units: usize,
    pub runtime_objects: usize,
    pub horizontal_relations: usize,
    pub diagnostics: usize,
    pub cross_layer_chains: usize,
    pub secrets: usize,
    pub session_buffers: usize,
    pub runtime_requests: usize,
    pub drift_files: usize,
    pub reconstructed_elfs: usize,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodDetailView {
    pub pod: PodView,
    pub processes: Vec<ProcessView>,
    pub relations: Vec<HorizontalRelationView>,
    pub dead_tasks: Vec<SlabDeadTaskView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HorizontalRelationView {
    pub relation_id: String,
    pub relation_kind: String,
    pub tier: Option<String>,
    pub flow_category: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BetweenView {
    pub relations: Vec<HorizontalRelationView>,
    pub no_cross_link_nodes: Vec<String>,
    pub no_cross_link_pods: Vec<String>,
    pub hidden_infra_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketView {
    pub node_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Catalog socket ID, matching indicator_candidates.socket_id when available.
    pub socket_id: Option<i64>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArpView {
    pub node_name: String,
    pub neighbour_address: String,
    pub ip_address: Option<String>,
    pub mac_address: Option<String>,
    pub nud_state: Option<String>,
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetView {
    pub sockets: Vec<SocketView>,
    pub timewait_sockets: Vec<TimewaitView>,
    pub conntrack: Vec<ConntrackView>,
    pub arp_neighbors: Vec<ArpView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadView {
    pub node_name: String,
    pub process_key: String,
    pub tid: i64,
    pub task_address: Option<String>,
    pub comm: Option<String>,
    pub rip: Option<String>,
    pub rsp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadActivityView {
    pub node_name: String,
    pub process_key: String,
    pub tid: i64,
    pub syscall_name: Option<String>,
    pub syscall_status: Option<String>,
    pub target_fd: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadsView {
    pub threads: Vec<ThreadView>,
    pub activities: Vec<ThreadActivityView>,
    pub syscall_buffers: Vec<SyscallBufferView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrintkView {
    pub node_name: String,
    pub seq: String,
    pub ts_nsec: String,
    pub ts_seconds: String,
    pub level: Option<i64>,
    pub caller: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlabDeadTaskView {
    pub node_name: String,
    pub task_address: String,
    pub host_pid: Option<i64>,
    pub host_tgid: Option<i64>,
    pub comm: Option<String>,
    pub state: Option<String>,
    pub exit_code: Option<i64>,
    pub start_boottime_ns: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub cgroup_path: Option<String>,
    pub spoofed_kthread: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlabNamespaceView {
    pub node_name: String,
    pub nsproxy_address: String,
    pub nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlabView {
    pub dead_tasks: Vec<SlabDeadTaskView>,
    pub namespaces: Vec<SlabNamespaceView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoroutinesView {
    pub goroutines: Vec<GoroutineView>,
    pub unsupported_targets: Vec<UnsupportedTargetInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsupportedTargetInfo {
    pub target_id: String,
    pub runtime_family: Option<String>,
    pub runtime_version: Option<String>,
    pub status: String,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeUnitView {
    pub node_name: String,
    #[serde(skip)]
    pub source_node_id: Option<String>,
    pub unit_id: String,
    pub target_id: String,
    pub module_id: Option<String>,
    pub name: String,
    pub kind: String,
    pub start_addr: Option<String>,
    pub end_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,
    pub representations: Vec<String>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeObjectView {
    pub node_name: String,
    pub object_id: String,
    pub target_id: String,
    pub address: Option<String>,
    pub type_name: Option<String>,
    pub object_kind: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_bindings: Vec<Value>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub clock_domain: String,
    pub timestamp_raw: String,
    pub timestamp_display: String,
    pub node_name: String,
    pub kind: String,
    pub summary: String,
    pub time_basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CaptureBoundarySummary {
    pub policy_mode: String,
    pub excluded_namespaces: Vec<String>,
    pub excluded_anon_pages: i64,
    pub excluded_buddy_free_pages: i64,
    pub captured_slab_pages: i64,
    pub captured_pagecache_pages: i64,
    pub daemon_core_supplied: bool,
    pub matched_cores: usize,
    pub carved_count: usize,
    pub policy_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlabDecayField {
    pub name: String,
    pub intact: bool,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlabDecayEntry {
    pub node_name: String,
    pub task_address: String,
    pub host_pid: Option<i64>,
    pub host_tgid: Option<i64>,
    pub comm: Option<String>,
    pub state: Option<String>,
    pub exit_code: Option<i64>,
    pub term_signal: Option<i64>,
    pub exit_status: Option<i64>,
    pub oom_score_adj: Option<i64>,
    pub start_boottime_ns: Option<i64>,
    pub parent_comm: Option<String>,
    pub cgroup_path: Option<String>,
    pub spoofed_kthread: i64,
    pub live_fields_mask: i64,
    pub intact_count: usize,
    pub fields: Vec<SlabDecayField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadActivityDetail {
    pub tid: i64,
    pub syscall_name: Option<String>,
    pub syscall_status: Option<String>,
    pub vma_path: Option<String>,
    pub backing_status: Option<String>,
    pub target_fd: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeAnomalyEntry {
    pub host_pid: i64,
    pub comm: String,
    pub kind: String,
    pub vma_start: String,
    pub vma_end: String,
    pub perms: String,
    pub backing_path: Option<String>,
    pub modified_pages: i64,
    pub preview_hex: Option<String>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseProcessEntry {
    pub process: ProcessView,
    pub exe_path: Option<String>,
    pub cmdline: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_argv: Vec<String>,
    pub environ: Vec<String>,
    pub active_syscalls: Vec<ThreadActivityDetail>,
    pub code_anomalies: Vec<CodeAnomalyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TtyRecoveryEntry {
    pub node_name: String,
    pub tty_address: String,
    pub tty_name: String,
    pub driver_name: Option<String>,
    pub pgrp_pid: Option<i64>,
    pub session_pid: Option<i64>,
    pub owner_pids: Vec<i64>,
    pub source: String,
    pub read_buf_utf8: Option<String>,
    pub echo_buf_utf8: Option<String>,
    pub flip_active_utf8: Option<String>,
    pub flip_free_residual_utf8: Option<String>,
    pub recovered_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseRuntimeObjectEntry {
    pub target_id: String,
    pub comm: Option<String>,
    pub runtime_family: Option<String>,
    pub object_id: String,
    pub address: Option<String>,
    pub type_name: Option<String>,
    pub object_kind: String,
    pub status: String,
    pub summary_text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_bindings: Vec<Value>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerView {
    pub node_name: String,
    pub id: i64,
    pub source: String,
    pub host_pid: Option<i64>,
    pub summary: String,
    pub definition: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvedArtifactView {
    pub node_name: String,
    pub kind: String,
    pub source: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub host_pid: Option<i64>,
    pub address_or_path: Option<String>,
    pub text_preview: Option<String>,
    pub detail: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceGapEntry {
    pub code: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodCaseView {
    pub api: crate::api_usage::ApiUsageView,
    pub share_host: crate::isolation::IsolationView,
    pub host_access: crate::isolation::HostAccessView,
    pub control: crate::control_socket::ControlSocketView,
    pub pod: PodView,
    pub capture_window_start: Option<String>,
    pub capture_window_end: Option<String>,
    pub clock_domain: Option<String>,
    pub capture_boundary: CaptureBoundarySummary,
    pub slab_decay: Vec<SlabDecayEntry>,
    pub slab_namespaces: Vec<SlabNamespaceView>,
    pub processes: Vec<CaseProcessEntry>,
    pub tty_buffers: Vec<TtyRecoveryEntry>,
    pub syscall_buffers: Vec<SyscallBufferView>,
    pub runtime_objects: Vec<CaseRuntimeObjectEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_roots: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_links: Vec<Value>,
    pub goroutines_total: usize,
    pub code_units_total: usize,
    pub sockets: Vec<SocketView>,
    pub timewait_sockets: Vec<TimewaitView>,
    pub relations: Vec<HorizontalRelationView>,
    pub vfs_residuals: Vec<VfsView>,
    pub carved_artifacts: Vec<CarvedArtifactView>,
    pub evidence_gaps: Vec<EvidenceGapEntry>,
    pub filtered_boilerplate_objects: usize,
    pub chains: Vec<ChainView>,
    pub secrets: Vec<SecretLineageView>,
    pub sessions: Vec<SessionBufferView>,
    pub drift_files: Vec<DriftFileView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainView {
    pub chain_id: String,
    pub scope: String,
    pub chain_kind: String,
    pub src_node: Option<String>,
    pub src_pod_uid: Option<String>,
    pub src_pod_name: Option<String>,
    pub src_pod_state: Option<String>,
    pub src_pid: Option<i64>,
    pub src_comm: Option<String>,
    pub src_runtime_actor: Option<String>,
    pub src_fd: Option<i64>,
    pub src_endpoint: Option<String>,
    pub service_vip: Option<String>,
    pub dst_node: Option<String>,
    pub dst_pod_uid: Option<String>,
    pub dst_pod_name: Option<String>,
    pub dst_pod_state: Option<String>,
    pub dst_pid: Option<i64>,
    pub dst_comm: Option<String>,
    pub dst_runtime_actor: Option<String>,
    pub dst_fd: Option<i64>,
    pub dst_endpoint: Option<String>,
    pub data_artifacts: Vec<String>,
    pub correlation_ids: Vec<String>,
    pub payload_summary: Option<String>,
    pub confidence: String,
    pub basis: Option<Value>,
}

impl ChainView {
    pub fn is_sandbox_self_reference(&self) -> bool {
        self.chain_kind == "workload_file_impact"
            && self.src_comm.as_deref() == Some("pause")
            && self.dst_comm.as_deref() == Some("pause")
            && self.src_pid.is_some()
            && self.src_pid == self.dst_pid
            && self.src_node == self.dst_node
            && self.src_pod_uid == self.dst_pod_uid
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretSightingView {
    pub node_name: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub location_kind: String,
    pub address_or_path: Option<String>,
    pub is_origin_pod: bool,
    pub context_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretLineageView {
    pub secret_id: String,
    pub secret_kind: String,
    pub key_or_label: String,
    pub sha256_prefix: String,
    pub raw_value: Option<String>,
    pub jwt_issuer: Option<String>,
    pub jwt_namespace: Option<String>,
    pub jwt_service_account: Option<String>,
    pub jwt_pod_name: Option<String>,
    pub jwt_pod_uid: Option<String>,
    pub jwt_exp: Option<i64>,
    pub origin_node: Option<String>,
    pub origin_pod_uid: Option<String>,
    pub origin_pod_name: Option<String>,
    pub origin_source: Option<String>,
    pub sighting_count: i64,
    pub cross_pod_spread: bool,
    pub cross_node_spread: bool,
    pub sightings: Vec<SecretSightingView>,
    pub basis: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_usage: Option<crate::api_usage::ApiUsageView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionBufferView {
    pub session_id: String,
    pub node_name: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub process_key: Option<String>,
    pub target_id: Option<String>,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub protocol: String,
    pub direction: Option<String>,
    pub source_kind: String,
    pub fd: Option<i64>,
    pub sock_address: Option<String>,
    pub local_endpoint: Option<String>,
    pub remote_endpoint: Option<String>,
    pub peer_node: Option<String>,
    pub peer_pod_uid: Option<String>,
    pub peer_pod_name: Option<String>,
    pub method_or_status: Option<String>,
    pub path_or_uri: Option<String>,
    pub host_header: Option<String>,
    pub correlation_ids: Vec<String>,
    pub byte_length: i64,
    pub address_or_offset: Option<String>,
    pub preview_utf8: Option<String>,
    pub preview_hex: Option<String>,
    pub basis: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftFileView {
    pub drift_id: String,
    pub node_name: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub drift_kind: String,
    pub backing_source: String,
    pub path: String,
    pub file_id: Option<String>,
    pub inode_address: Option<String>,
    pub unlinked: bool,
    pub is_executable: bool,
    pub elf_classification: Option<String>,
    pub size_bytes: Option<i64>,
    pub recovered_bytes: Option<i64>,
    pub sha256: Option<String>,
    pub reconstructed_unit_count: i64,
    pub preview_text: Option<String>,
    pub basis: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted_preview_utf8: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted_preview_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted_basis: Option<Value>,
    // Populated only for grouped terminal output. Stored dossiers retain their original records.
    #[serde(skip)]
    pub fragment_locations: BTreeMap<u64, Vec<String>>,
}

/// Names read from separate sources at capture. None of these fields records a rename.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, Ord, PartialOrd, PartialEq)]
pub struct ProcessNames {
    pub executable: Option<String>,
    pub comm: Option<String>,
    pub argv0: Option<String>,
    pub stack_argv0: Option<String>,
    pub go_module: Option<String>,
}

impl DriftFileView {
    pub fn process_names(&self) -> Option<ProcessNames> {
        if self.drift_kind != "identity_mismatch" {
            return None;
        }
        let field = |pointer| {
            self.basis
                .as_ref()?
                .pointer(pointer)?
                .as_str()
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        };
        Some(ProcessNames {
            executable: field("/exe_path").or_else(|| {
                (self.backing_source == "process_identity" && self.path.starts_with('/'))
                    .then(|| self.path.clone())
            }),
            comm: field("/comm").or_else(|| self.comm.clone()),
            argv0: field("/mm_argv/0"),
            stack_argv0: field("/stack_argv/0"),
            go_module: field("/go_module_path"),
        })
    }
}

/// Return true for runtime standard-library boilerplate types hidden by default in object views.
pub fn is_runtime_boilerplate_object(object_kind: &str, type_name: Option<&str>) -> bool {
    let Some(raw) = type_name else {
        return false;
    };
    let mut clean = raw.trim();
    loop {
        if let Some(rest) = clean.strip_prefix('*') {
            clean = rest.trim_start();
        } else if let Some(rest) = clean.strip_prefix("[]") {
            clean = rest.trim_start();
        } else {
            break;
        }
    }
    if clean.is_empty() {
        return false;
    }
    match object_kind {
        "go_value" => {
            if clean.starts_with("internal/poll.")
                || clean.starts_with("internal/nettrace.")
                || clean.starts_with("os.File")
                || clean.starts_with("net.")
                || clean.starts_with("net/")
                || clean.starts_with("crypto/")
                || clean.starts_with("runtime.v1.")
                || clean.starts_with("main.")
            {
                return false;
            }
            clean.starts_with("runtime.")
                || clean.starts_with("runtime/")
                || clean.starts_with("internal/")
                || clean.starts_with("reflect.")
                || clean.starts_with("sync.")
                || clean.starts_with("unicode")
                || clean.starts_with("syscall.")
                || clean.starts_with("strconv.")
                || clean.starts_with("math.")
                || clean.starts_with("math/")
                || clean.starts_with("sort.")
                || clean.starts_with("fmt.")
                || clean.starts_with("errors.")
                || clean.starts_with("io.")
                || matches!(
                    clean,
                    "time.Location"
                        | "time.zone"
                        | "time.zoneTrans"
                        | "http.htmlSig"
                        | "http.exactSig"
                        | "http.maskedSig"
                        | "http.http2httpError"
                        | "hpke.hkdfKDF"
                        | "ecdh.nistCurve"
                )
        }
        "cpp_object_candidate" | "cpp_vtable_instance" => {
            clean.starts_with("std::")
                || clean.starts_with("__cxxabiv1::")
                || clean.starts_with("__gnu_cxx::")
                || clean.starts_with("gnu_cxx::")
        }
        "rust_arc_dyn" | "rust_box_dyn" | "rust_ref_dyn" => {
            clean.contains("core::fmt::") || clean.contains("std::io::error::")
        }
        "native_global" | "rust_global" => {
            clean.starts_with("_nl_")
                || clean.starts_with("_thread_db_")
                || clean.starts_with("_rtld_")
                || clean.starts_with("_dl_")
                || clean.starts_with("_sys_")
                || clean.starts_with("_itoa_")
                || clean.starts_with("_libc_")
                || matches!(
                    clean,
                    "_IO_file_jumps"
                        | "_IO_wfile_jumps"
                        | "_IO_list_all"
                        | "_res"
                        | "_res_hconf"
                        | "_obstack"
                        | "_null_auth"
                        | "_r_debug"
                        | "_LIB_VERSION"
                )
        }
        _ => false,
    }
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
    require_attack_evaluation: bool,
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

pub(crate) fn read_record_at(
    conn: &Connection,
    base_dir: &Path,
    path: &str,
    byte_offset: Option<i64>,
    byte_length: Option<i64>,
) -> Option<Value> {
    let bytes = crate::result_store::read_range(
        conn,
        base_dir,
        path,
        byte_offset?.try_into().ok()?,
        byte_length?.try_into().ok()?,
    )
    .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn slice_vec<T>(mut v: Vec<T>, filter: &QueryFilter) -> Vec<T> {
    let start = filter.offset.min(v.len());
    let limit = filter.effective_limit();
    let end = start.saturating_add(limit).min(v.len());
    v.drain(start..end).collect()
}

pub fn drift_summary(mut rows: Vec<DriftFileView>) -> Vec<DriftFileView> {
    use std::collections::HashMap;
    // Within each kind, put an observation with recovered content ahead of a path alone.
    rows.sort_by_key(|row| {
        !(row.recovered_bytes.unwrap_or(0) > 0
            || row.backing_source == "kernel_page_residual"
            || row.decrypted_status.is_some())
    });
    let mut groups = HashMap::new();
    let mut counts = HashMap::new();
    let mut ranked: Vec<(usize, bool, DriftFileView)> = Vec::new();
    for mut row in rows {
        if let Some((fragment, address)) = partial_key_location(&row) {
            let key = (row.node_name.clone(), fragment.to_owned());
            let index = *groups.entry(key).or_insert(ranked.len());
            if let Some((_, _, first)) = ranked.get_mut(index) {
                first
                    .fragment_locations
                    .entry(address)
                    .or_default()
                    .push(row.drift_id);
                continue;
            }
            row.fragment_locations
                .entry(address)
                .or_default()
                .push(row.drift_id.clone());
        }
        let ordinal = counts.entry(row.drift_kind.clone()).or_insert(0usize);
        let background = matches!(
            row.drift_kind.as_str(),
            "identity_mismatch" | "modified_exec_vma"
        );
        ranked.push((*ordinal, background, row));
        *ordinal += 1;
    }
    ranked.sort_by_key(|(ordinal, background, _)| (*ordinal, *background));
    ranked.into_iter().map(|(_, _, row)| row).collect()
}

fn partial_key_location(row: &DriftFileView) -> Option<(&str, u64)> {
    let extra = row.basis.as_ref()?.get("extra")?;
    if row.backing_source != "kernel_page_residual"
        || extra["carved_kind"] != "ssh_authorized_key_residual"
    {
        return None;
    }
    let address = extra["reason"]
        .as_str()?
        .strip_prefix("partial_openssh_public_key physical=0x")?;
    let text = row.preview_text.as_deref()?;
    // Old databases do not record the original length. A capped preview is ambiguous.
    if !text.is_ascii()
        || text.is_empty()
        || !extra["fragment_length"]
            .as_u64()
            .map_or(text.len() < 240, |n| n == text.len() as u64)
    {
        return None;
    }
    Some((text, u64::from_str_radix(address, 16).ok()?))
}

fn matches_q(opt: Option<&str>, q_lower: &str) -> bool {
    opt.map(|s| s.to_ascii_lowercase().contains(q_lower))
        .unwrap_or(false)
}

pub(crate) fn matches_pod_filter(
    pf: &str,
    pod_uid: Option<&str>,
    pod_name: Option<&str>,
    pod_ns: Option<&str>,
) -> bool {
    if let Some((ns, name)) = pf.split_once('/') {
        return pod_ns.is_some_and(|x| x.eq_ignore_ascii_case(ns))
            && pod_name.is_some_and(|x| x.eq_ignore_ascii_case(name));
    }
    let pl = pf.to_ascii_lowercase();
    let pnorm = normalize_pod_uid(Some(pf)).unwrap_or_else(|| pl.clone());
    let uid_norm = normalize_pod_uid(pod_uid);
    matches_q(uid_norm.as_deref(), &pnorm)
        || matches_q(pod_uid, &pl)
        || matches_q(pod_name, &pl)
        || matches_q(pod_ns, &pl)
}

struct ObjectLinksIndex {
    roots_by_target_obj: HashMap<(String, String), Vec<Value>>,
    roots_by_target: HashMap<String, Vec<Value>>,
    bindings_by_target_obj: HashMap<(String, String), Vec<Value>>,
}

fn load_object_links_index(conn: &Connection, caps: &DbCapabilities) -> ObjectLinksIndex {
    let mut roots_by_target_obj: HashMap<(String, String), Vec<Value>> = HashMap::new();
    let mut roots_by_target: HashMap<String, Vec<Value>> = HashMap::new();
    let mut bindings_by_target_obj: HashMap<(String, String), Vec<Value>> = HashMap::new();

    if caps.has_table("runtime_roots") {
        let has_v8_cols = caps.has_col("runtime_roots", "target_object_id")
            && caps.has_col("runtime_roots", "symbol_name")
            && caps.has_col("runtime_roots", "section_name");
        let sql = if has_v8_cols {
            "SELECT root_id, target_id, kind, goroutine_address, frame_index, slot_address, value_address,
                    func_name, frame_identity, status, root_kind, symbol_name, section_name, target_object_id, type_name
             FROM runtime_roots ORDER BY target_id, root_id"
        } else {
            "SELECT root_id, target_id, kind, goroutine_address, frame_index, slot_address, value_address,
                    func_name, frame_identity, status, NULL, NULL, NULL, NULL, NULL
             FROM runtime_roots ORDER BY target_id, root_id"
        };
        if let Ok(mut s) = conn.prepare(sql) {
            if let Ok(mut rows) = s.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let tid: String = r.get(1).unwrap_or_default();
                    let toid: Option<String> = r.get(13).unwrap_or(None);
                    let root_val = json!({
                        "root_id": r.get::<_, String>(0).unwrap_or_default(),
                        "target_id": tid,
                        "kind": r.get::<_, String>(2).unwrap_or_default(),
                        "goroutine_address": r.get::<_, Option<String>>(3).unwrap_or(None),
                        "frame_index": r.get::<_, Option<i64>>(4).unwrap_or(None),
                        "slot_address": decode_be_u64_blob(r.get(5).unwrap_or(None)),
                        "value_address": decode_be_u64_blob(r.get(6).unwrap_or(None)),
                        "func_name": r.get::<_, Option<String>>(7).unwrap_or(None),
                        "frame_identity": r.get::<_, Option<String>>(8).unwrap_or(None),
                        "status": r.get::<_, String>(9).unwrap_or_default(),
                        "root_kind": r.get::<_, Option<String>>(10).unwrap_or(None),
                        "symbol_name": r.get::<_, Option<String>>(11).unwrap_or(None),
                        "section_name": r.get::<_, Option<String>>(12).unwrap_or(None),
                        "target_object_id": toid,
                        "type_name": r.get::<_, Option<String>>(14).unwrap_or(None),
                    });
                    if let Some(ref oid) = toid {
                        roots_by_target_obj
                            .entry((tid.clone(), oid.clone()))
                            .or_default()
                            .push(root_val.clone());
                    }
                    roots_by_target.entry(tid).or_default().push(root_val);
                }
            }
        }
    }

    if caps.has_table("runtime_resource_bindings") {
        if let Ok(mut s) = conn.prepare(
            "SELECT binding_id, target_id, process_key, resource_id, fd_number, binding_kind,
                    status, confidence, reason, object_id
             FROM runtime_resource_bindings ORDER BY target_id, fd_number, binding_id",
        ) {
            if let Ok(mut rows) = s.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let tid: String = r.get(1).unwrap_or_default();
                    let oid: Option<String> = r.get(9).unwrap_or(None);
                    let Some(oid) = oid else {
                        continue;
                    };
                    let bval = json!({
                        "binding_id": r.get::<_, String>(0).unwrap_or_default(),
                        "process_key": r.get::<_, Option<String>>(2).unwrap_or(None),
                        "resource_id": r.get::<_, Option<String>>(3).unwrap_or(None),
                        "fd_number": r.get::<_, Option<i64>>(4).unwrap_or(None),
                        "binding_kind": r.get::<_, String>(5).unwrap_or_default(),
                        "status": r.get::<_, String>(6).unwrap_or_default(),
                        "confidence": r.get::<_, String>(7).unwrap_or_default(),
                        "reason": r.get::<_, Option<String>>(8).unwrap_or(None),
                    });
                    bindings_by_target_obj
                        .entry((tid, oid))
                        .or_default()
                        .push(bval);
                }
            }
        }
    }

    ObjectLinksIndex {
        roots_by_target_obj,
        roots_by_target,
        bindings_by_target_obj,
    }
}

impl AnalysisReader {
    pub fn open(out_dir: &Path) -> Result<Self> {
        Self::open_with_policy(out_dir, true)
    }

    /// Open a completed analysis for a read-only dashboard without requiring
    /// the independent ATT&CK evaluation to have finished.
    pub fn open_for_dashboard(out_dir: &Path) -> Result<Self> {
        Self::open_with_policy(out_dir, false)
    }

    fn open_with_policy(out_dir: &Path, require_attack_evaluation: bool) -> Result<Self> {
        let directory =
            if out_dir.file_name().is_some_and(|n| n == "analysis.db") && out_dir.is_file() {
                out_dir.parent().unwrap_or_else(|| Path::new("."))
            } else {
                out_dir
            };
        Self::open_catalog_with_policy(directory, true, require_attack_evaluation)
    }

    pub(crate) fn open_catalog(out_dir: &Path, require_complete: bool) -> Result<Self> {
        Self::open_catalog_with_policy(out_dir, require_complete, require_complete)
    }

    fn open_catalog_with_policy(
        out_dir: &Path,
        require_complete: bool,
        require_attack_evaluation: bool,
    ) -> Result<Self> {
        let db_path = out_dir.join("analysis.db");
        Self::open_catalog_at(
            out_dir,
            &db_path,
            require_complete,
            require_attack_evaluation,
        )
    }

    pub(crate) fn open_staging_catalog(out_dir: &Path, db_path: &Path) -> Result<Self> {
        Self::open_catalog_at(out_dir, db_path, false, false)
    }

    fn open_catalog_at(
        out_dir: &Path,
        db_path: &Path,
        require_complete: bool,
        require_attack_evaluation: bool,
    ) -> Result<Self> {
        anyhow::ensure!(
            db_path.exists(),
            "Analysis database not found at {}",
            db_path.display()
        );
        let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut caps = DbCapabilities::inspect(&conn)?;
        if caps.user_version >= 12 {
            if require_complete {
                let state: Option<(String, String, i64)> = conn
                    .query_row(
                        "SELECT view_state, dashboard_view_state, catalog_complete FROM main.analysis_runs LIMIT 1",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let ready = state.is_some_and(|(vs, dvs, cc)| {
                    cc == 1
                        && (if require_attack_evaluation {
                            vs == "complete"
                        } else {
                            dvs == "complete"
                        })
                });
                anyhow::ensure!(ready, "Analysis incomplete: stored views are not ready");
            }
            let is_cluster: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM main.capture_nodes WHERE sub_output_dir IS NOT NULL AND sub_output_dir != '')",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(false);
            crate::v12_views::bind(&conn, &mut caps, None, is_cluster)?;
            let mut sub_nodes = Vec::new();
            if is_cluster {
                let mut stmt = conn.prepare(
                    "SELECT node_id, node_name, sub_output_dir FROM main.capture_nodes WHERE node_id != '__cluster__' AND sub_output_dir IS NOT NULL AND sub_output_dir != '' ORDER BY node_id",
                )?;
                let mut rows = stmt.query([])?;
                while let Some(r) = rows.next()? {
                    let nid: String = r.get(0)?;
                    let nname: String = r.get(1)?;
                    let sub: String = r.get(2)?;
                    let sdir = out_dir.join(&sub);
                    let sc =
                        Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                    let mut scaps = DbCapabilities::inspect(&sc)?;
                    crate::v12_views::bind(&sc, &mut scaps, Some(&nid), true)?;
                    sub_nodes.push(SubNodeHandle {
                        node_id: nid,
                        node_name: nname,
                        dir: sdir,
                        conn: sc,
                        caps: scaps,
                    });
                }
            }
            return Ok(Self {
                out_dir: out_dir.to_path_buf(),
                conn,
                caps,
                sub_nodes,
                require_attack_evaluation,
            });
        }
        anyhow::ensure!(
            // Old catalogs can advertise a format version without storing optional tables.
            (!caps.tables.is_empty() || (2..10).contains(&caps.user_version))
                && (!caps.has_table("case_info") || caps.has_table("analysis_runs")),
            "Analysis incomplete: catalog initialization in progress"
        );
        crate::evidence::bind_reader(&conn, &caps)?;
        if require_complete
            && ((!require_attack_evaluation && caps.user_version == 10) || caps.user_version >= 11)
        {
            anyhow::ensure!(
                caps.has_table("pod_dossiers"),
                "Analysis incomplete: dashboard views are missing"
            );
        }
        if require_complete && caps.has_table("pod_dossiers") {
            let state_key = if !require_attack_evaluation && caps.user_version >= 10 {
                "dashboard_view_state"
            } else {
                "view_state"
            };
            let mut state: Option<String> = conn.query_row(
                "SELECT (SELECT value FROM storage_state WHERE key=?1)",
                [state_key],
                |r| r.get(0),
            )?;
            // Results published before the dashboard marker still use view_state.
            if state.is_none() && state_key == "dashboard_view_state" {
                state = conn.query_row(
                    "SELECT (SELECT value FROM storage_state WHERE key='view_state')",
                    [],
                    |r| r.get(0),
                )?;
            }
            let ready = match state.as_deref() {
                Some("complete") => true,
                Some(_) => false,
                // A version 10 catalog must have an explicit publication marker.
                None if caps.user_version >= 10 => false,
                // Older v9 results predate the atomic completion marker.
                None => conn.query_row("SELECT (NOT EXISTS(SELECT 1 FROM pod_inventory)
                    OR (EXISTS(SELECT 1 FROM pod_diff_profiles) AND EXISTS(SELECT 1 FROM pod_dossiers)))
                    AND (NOT EXISTS(SELECT 1 FROM analysis_runs) OR EXISTS(SELECT 1 FROM timeline_events))",
                    [], |r| r.get(0))?,
            };
            anyhow::ensure!(ready, "Analysis incomplete: stored views are not ready");
        }

        if require_attack_evaluation && caps.user_version == 10 {
            let complete:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM attack_evaluations WHERE evaluation_status='complete')",[],|r|r.get(0))?;
            anyhow::ensure!(
                complete,
                "Analysis incomplete: ATT&CK evaluation is not ready"
            );
        }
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
                        let has_saved_node_rows = caps.has_table("node_reader_tables")
                            && conn
                                .query_row(
                                    "SELECT EXISTS(SELECT 1 FROM node_reader_tables WHERE node_id=?1)",
                                    [&nid],
                                    |r| r.get(0),
                                )
                                .unwrap_or(false);
                        if has_saved_node_rows {
                            sub_nodes.push(crate::result_store::node_handle(db_path,&sdir,nid,nname)?);
                            continue;
                        }
                        let sdb = sdir.join("analysis.db");
                        if sdb.exists() {
                            if let Ok(sc) = Connection::open_with_flags(&sdb, OpenFlags::SQLITE_OPEN_READ_ONLY) {
                                if let Ok(mut scaps) = DbCapabilities::inspect(&sc) {
                                    if scaps.user_version >= 12 {
                                        crate::v12_views::bind(&sc, &mut scaps, None, false)?;
                                    } else {
                                        crate::evidence::bind_reader(&sc,&scaps)?;
                                    }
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
            require_attack_evaluation,
        })
    }

    pub fn is_cluster(&self) -> bool {
        !self.sub_nodes.is_empty()
    }

    fn count_sessions(&self, typed: bool) -> usize {
        if !self.caps.has_table("session_buffers") {
            return 0;
        }
        self.conn
            .query_row(
                "SELECT count(*) FROM session_buffers WHERE (source_kind IN ('go_http_request','go_http2_stream','go_grpc_stream','rust_h2_stream')) = ?1",
                [typed],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as usize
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

    pub(crate) fn default_node_name(&self) -> String {
        if self.caps.has_table("capture_nodes") {
            let sql = if self.caps.user_version >= 12 {
                "SELECT node_name FROM main.capture_nodes WHERE node_id != '__cluster__' ORDER BY node_id LIMIT 1"
            } else {
                "SELECT node_name FROM capture_nodes LIMIT 1"
            };
            if let Ok(n) = self.conn.query_row(sql, [], |r| r.get::<_, String>(0)) {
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
                    started_raw: sraw.unwrap_or_default(),
                    finished_raw: eraw.unwrap_or_default(),
                });
            }
        } else {
            let (_, sdisp) = format_capture_timestamp(Some(&started_at));
            capture_windows.push(CaptureWindowEntry {
                node_name: node_name.clone().unwrap_or_else(|| "node".to_string()),
                boot_id: boot_id.clone().unwrap_or_default(),
                kernel_release: kernel_release.clone().unwrap_or_default(),
                capture_policy: "v2_schema".to_string(),
                atomic: false,
                clock_domain: "ANALYSIS_UTC".to_string(),
                started: sdisp,
                finished: ended_at.clone(),
                started_raw: started_at.clone(),
                finished_raw: ended_at.clone(),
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

        let reconstructed_elfs = if self.caps.has_table("container_drift_files") {
            self.conn
                .query_row(
                    "SELECT COUNT(*) FROM container_drift_files WHERE reconstructed_unit_count > 0",
                    [],
                    |r| r.get::<_, usize>(0),
                )
                .unwrap_or(0)
        } else {
            0
        };

        let mut counts = if self.is_cluster() {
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
                cross_layer_chains: self.count_table(&self.conn, &self.caps, "cross_layer_chains"),
                secrets: self.count_table(&self.conn, &self.caps, "secret_lineage"),
                session_buffers: self.count_sessions(false),
                runtime_requests: self.count_sessions(true),
                drift_files: self.count_table(&self.conn, &self.caps, "container_drift_files"),
                reconstructed_elfs,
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
                c.tty_buffers += self.count_table(&sub.conn, &sub.caps, "kernel_tty_buffers");
                c.code_anomalies += self.count_table(&sub.conn, &sub.caps, "kernel_code_anomalies");
                c.carved_artifacts += self.count_table(&sub.conn, &sub.caps, "carved_artifacts");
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
                tty_buffers: self.count_table(&self.conn, &self.caps, "kernel_tty_buffers"),
                code_anomalies: self.count_table(&self.conn, &self.caps, "kernel_code_anomalies"),
                carved_artifacts: self.count_table(&self.conn, &self.caps, "carved_artifacts"),
                goroutines: self.count_table(&self.conn, &self.caps, "goroutines"),
                code_units: self.count_table(&self.conn, &self.caps, "code_units"),
                runtime_objects: self.count_table(&self.conn, &self.caps, "runtime_objects"),
                horizontal_relations: self.count_table(
                    &self.conn,
                    &self.caps,
                    "horizontal_relations",
                ),
                diagnostics: self.count_table(&self.conn, &self.caps, "diagnostics"),
                cross_layer_chains: self.count_table(&self.conn, &self.caps, "cross_layer_chains"),
                secrets: self.count_table(&self.conn, &self.caps, "secret_lineage"),
                session_buffers: self.count_sessions(false),
                runtime_requests: self.count_sessions(true),
                drift_files: self.count_table(&self.conn, &self.caps, "container_drift_files"),
                reconstructed_elfs,
                core_processes: 0,
                kernel_only_processes: 0,
            }
        };
        if self.caps.has_table("processes") && self.caps.has_col("processes", "target_id") {
            let (core, kernel_only): (usize, usize) = self.conn.query_row(
                "SELECT COUNT(CASE WHEN target_id IS NOT NULL THEN 1 END), COUNT(CASE WHEN target_id IS NULL THEN 1 END) FROM processes", [], |r| Ok((r.get(0)?,r.get(1)?)))?;
            counts.core_processes = core;
            counts.kernel_only_processes = kernel_only;
        }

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
        let selected = self.resolve_target_filter(filter)?;
        if let Some((slug, raw)) = selected.as_ref().and_then(|t| t.source_target()) {
            let source = self
                .sub_nodes
                .iter()
                .find(|n| n.node_id == slug)
                .context("Missing target source")?;
            return Self::open_with_policy(&source.dir, self.require_attack_evaluation)?.pods(
                &QueryFilter {
                    target_id: Some(raw.to_owned()),
                    ..filter.clone()
                },
            );
        }
        let mut out = Vec::new();
        if self.caps.has_table("pod_inventory") {
            let mut skip = filter.offset;
            let mut stmt = self.conn.prepare(
                "SELECT node_name, pod_uid, pod_name, pod_namespace, pod_ip, state, sandbox_status, pause_pid, netns_inum, mntns_inum, COALESCE(live_proc_count, 0), COALESCE(dead_slab_count, 0), COALESCE(target_dump_count, 0), death_cause, COALESCE(confidence, 'MEDIUM'), basis_json FROM pod_inventory ORDER BY node_name, pod_namespace, pod_name, pod_uid",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                let node_name: String = r.get(0)?;
                let pod_uid: String = r.get(1)?;
                let pod_name: Option<String> = r.get(2)?;
                let pod_namespace: Option<String> = r.get(3)?;
                if filter
                    .node
                    .as_ref()
                    .is_some_and(|n| !matches_q(Some(&node_name), &n.to_ascii_lowercase()))
                    || filter.pod.as_ref().is_some_and(|p| {
                        !matches_pod_filter(
                            p,
                            Some(&pod_uid),
                            pod_name.as_deref(),
                            pod_namespace.as_deref(),
                        )
                    })
                    || selected
                        .as_ref()
                        .is_some_and(|t| !t.matches_pod(&node_name, &pod_uid))
                {
                    continue;
                }
                if skip > 0 {
                    skip -= 1;
                    continue;
                }
                let basis_str: Option<String> = r.get(15)?;
                let basis = basis_str
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .unwrap_or_else(|| json!([]));
                let pv = PodView {
                    node_name,
                    pod_uid,
                    pod_name,
                    pod_namespace,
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
                if out.len() == filter.effective_limit() {
                    break;
                }
            }
            return Ok(out);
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
            out.retain(|p| {
                matches_pod_filter(
                    pf,
                    Some(&p.pod_uid),
                    p.pod_name.as_deref(),
                    p.pod_namespace.as_deref(),
                )
            });
        }
        if let Some(target) = selected {
            out.retain(|p| target.matches_pod(&p.node_name, &p.pod_uid));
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
            let flow_col = if self.caps.has_col("horizontal_relations", "flow_category") {
                "flow_category"
            } else {
                "NULL"
            };
            let sql = format!(
                "SELECT relation_id, relation_kind, tier, src_node, src_pod_uid, src_pod_name, src_pid, src_endpoint,
                        dst_node, dst_pod_uid, dst_pod_name, dst_pid, dst_endpoint, service_vip,
                        observed_clock_domain, observed_at, confidence, basis_json, {flow_col}
                 FROM horizontal_relations ORDER BY confidence, relation_kind, relation_id"
            );
            let mut stmt = self.conn.prepare(&sql)?;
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
                    flow_category: r.get(18)?,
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
            if let Some(ref su) = r.src_pod_uid {
                linked_pods.insert(su.clone());
            }
            if let Some(ref du) = r.dst_pod_uid {
                linked_pods.insert(du.clone());
            }
            if r.src_node != r.dst_node {
                if let Some(ref sn) = r.src_node {
                    linked_nodes.insert(sn.clone());
                }
                if let Some(ref dn) = r.dst_node {
                    linked_nodes.insert(dn.clone());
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
            let mut seen_uids = HashSet::new();
            let list: Vec<String> = s
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })?
                .filter_map(|res| res.ok())
                .filter(|(uid, _)| !linked_pods.contains(uid) && seen_uids.insert(uid.clone()))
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
            relations.retain(|r| {
                matches_pod_filter(
                    pf,
                    r.src_pod_uid.as_deref(),
                    r.src_pod_name.as_deref(),
                    None,
                ) || matches_pod_filter(
                    pf,
                    r.dst_pod_uid.as_deref(),
                    r.dst_pod_name.as_deref(),
                    None,
                )
            });
        }

        let mut hidden_infra_count = 0usize;
        if !filter.all {
            let before = relations.len();
            relations.retain(|r| r.flow_category.as_deref() != Some("cni_infra"));
            hidden_infra_count = before.saturating_sub(relations.len());
        }

        Ok(BetweenView {
            relations: slice_vec(relations, filter),
            no_cross_link_nodes,
            no_cross_link_pods,
            hidden_infra_count,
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
        if let Some(target) = self.resolve_target_filter(filter)? {
            out.retain(|p| target.matches_target(&p.node_name, p.target_id.as_deref()));
        }
        if let Some(ref nf) = filter.node {
            let nl = nf.to_ascii_lowercase();
            out.retain(|p| p.node_name.to_ascii_lowercase().contains(&nl));
        }
        if let Some(ref pf) = filter.pod {
            out.retain(|p| {
                matches_pod_filter(
                    pf,
                    p.pod_uid.as_deref(),
                    p.pod_name.as_deref(),
                    p.pod_namespace.as_deref(),
                )
            });
        }
        out.sort_by_key(|p| (p.target_id.is_none(), p.node_name.clone(), p.host_pid));
        Ok(slice_vec(out, filter))
    }

    /// Core-backed external containers and other processes with the same exact
    /// node and container ID. This is container membership, not process identity.
    pub fn external_containers(&self, filter: &QueryFilter) -> Result<Vec<ProcessView>> {
        let identity_scope = QueryFilter {
            all: true,
            offset: 0,
            pid: None,
            target_id: None,
            pod: None,
            ..filter.clone()
        };
        let external_ids: HashSet<(String, String)> = self
            .processes(&identity_scope)?
            .iter()
            .filter(|p| {
                p.target_id
                    .as_deref()
                    .is_some_and(|id| id.starts_with("container:"))
            })
            .filter_map(|p| {
                p.container_id
                    .as_deref()
                    .map(|cid| (p.node_name.to_ascii_lowercase(), cid.to_ascii_lowercase()))
            })
            .collect();
        let unpaged = QueryFilter {
            all: true,
            offset: 0,
            ..filter.clone()
        };
        let mut rows = self.processes(&unpaged)?;
        rows.retain(|p| {
            p.container_id.as_deref().is_some_and(|cid| {
                external_ids.contains(&(p.node_name.to_ascii_lowercase(), cid.to_ascii_lowercase()))
            })
        });
        Ok(slice_vec(rows, filter))
    }

    fn lookup_process_identity(&self, process: &ProcessView) -> Option<Value> {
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
                    let mut val = read_record_at(conn,dir, &path, Some(off), Some(len))?;
                    if caps.has_table("process_sections") {
                        if let Ok(prov_rid) = conn.query_row(
                            "SELECT record_id FROM process_sections WHERE process_key = ?1 AND section = 'daemon_runtime' LIMIT 1",
                            params![key_pat],
                            |r| r.get::<_, String>(0),
                        ) {
                            if let Ok((pp, poff, plen)) = conn.query_row(
                                "SELECT path, byte_offset, byte_length FROM record_refs WHERE record_id = ?1 LIMIT 1",
                                params![prov_rid],
                                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
                            ) {
                                if let Some(prov) = read_record_at(conn,dir, &pp, Some(poff), Some(plen)) {
                                    if let Some(obj) = val.as_object_mut() {
                                        obj.insert("host_daemon_provenance".to_string(), prov);
                                    }
                                }
                            }
                        }
                    }
                    return Some(val);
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
            if let Some(rec) = find_identity(&sub.conn, &sub.caps, &sub.dir, bare_pkey) {
                return Some(rec);
            }
        }
        find_identity(&self.conn, &self.caps, &self.out_dir, &process.process_key)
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

        let identity_record = self.lookup_process_identity(&process);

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
        // Node tables keep local IDs, while indicator candidates reference
        // the IDs assigned to the merged cluster catalog.
        let mut catalog_socket_ids = HashMap::new();
        if !self.sub_nodes.is_empty() && self.caps.has_table("kernel_sockets") {
            let mut stmt = self
                .conn
                .prepare("SELECT id, detail_file, json_pointer FROM kernel_sockets")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for row in rows {
                let (id, path, pointer) = row?;
                catalog_socket_ids.insert((path, pointer), id);
            }
        }
        let mut timewait_sockets = Vec::new();
        let mut conntrack = Vec::new();
        let mut arp_neighbors = Vec::new();

        let mut known_pod_ips: HashSet<String> = HashSet::new();
        if filter.external_only && self.caps.has_table("pod_inventory") {
            if let Ok(mut s) = self
                .conn
                .prepare("SELECT pod_ip FROM pod_inventory WHERE pod_ip IS NOT NULL")
            {
                if let Ok(mut rows) = s.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let Some(ip) =
                            normalize_ip(r.get::<_, Option<String>>(0).unwrap_or(None).as_deref())
                        {
                            known_pod_ips.insert(ip);
                        }
                    }
                }
            }
        }
        let is_external_ep = |ip_opt: Option<&str>, port_opt: Option<i64>| -> bool {
            let Some(ip) = normalize_ip(ip_opt) else {
                return false;
            };
            !(port_opt.unwrap_or(0) <= 0
                || ip == "0.0.0.0"
                || ip == "::"
                || ip.starts_with("127.")
                || ip == "::1"
                || ip.starts_with("169.254.")
                || ip.to_ascii_lowercase().starts_with("fe80:")
                || known_pod_ips.contains(&ip)
                || ip.starts_with("10.42.")
                || ip.starts_with("10.43.")
                || ip.starts_with("10.244."))
        };
        let proto_match = |proto_opt: Option<&str>| -> bool {
            filter
                .protocol
                .as_deref()
                .is_none_or(|pf| proto_opt.is_some_and(|p| p.eq_ignore_ascii_case(pf)))
        };

        let def_node = self.default_node_name();
        let scopes: Vec<(&str, Option<&Path>, &Connection, &DbCapabilities)> =
            if self.sub_nodes.is_empty() {
                vec![(def_node.as_str(), None, &self.conn, &self.caps)]
            } else {
                self.sub_nodes
                    .iter()
                    .map(|s| {
                        (
                            s.node_name.as_str(),
                            Some(s.dir.as_path()),
                            &s.conn,
                            &s.caps,
                        )
                    })
                    .collect()
            };

        for (node_name, source_dir, conn, caps) in scopes {
            let source_prefix = source_dir
                .and_then(|dir| dir.strip_prefix(&self.out_dir).ok())
                .map(|path| path.to_string_lossy().replace('\\', "/"));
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
                    "SELECT sock_address, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, unix_path, owner_pids_json, id, detail_file, json_pointer FROM kernel_sockets",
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
                    let protocol: String = r.get(1)?;
                    if !proto_match(Some(&protocol)) {
                        continue;
                    }
                    let dst_ip: Option<String> = r.get(6)?;
                    let dst_port: Option<i64> = r.get(7)?;
                    if filter.external_only && !is_external_ep(dst_ip.as_deref(), dst_port) {
                        continue;
                    }
                    let (prb, ppv) = pay_by_sock
                        .get(&saddr)
                        .cloned()
                        .map(|(b, p)| (Some(b), p))
                        .unwrap_or((None, None));
                    let socket_id = if self.sub_nodes.is_empty() {
                        Some(r.get(10)?)
                    } else {
                        let detail_file: String = r.get(11)?;
                        let pointer: String = r.get(12)?;
                        source_prefix.as_ref().and_then(|prefix| {
                            let path = format!(
                                "{}/{}",
                                prefix.trim_end_matches('/'),
                                detail_file.trim_start_matches('/')
                            );
                            catalog_socket_ids.get(&(path, pointer)).copied()
                        })
                    };
                    sockets.push(SocketView {
                        node_name: node_name.to_string(),
                        socket_id,
                        sock_address: saddr,
                        protocol,
                        state: r.get(2)?,
                        netns_inum: r.get(3)?,
                        src_ip: r.get(4)?,
                        src_port: r.get(5)?,
                        dst_ip,
                        dst_port,
                        unix_path: r.get::<_, Option<String>>(8)?.map(|u| safe_text(&u)),
                        owner_pids: pids,
                        payload_recovered_bytes: prb,
                        payload_preview: ppv,
                    });
                }
            }

            if caps.has_table("kernel_timewait_sockets") && filter.protocol.is_none() {
                let mut s = conn.prepare(
                    "SELECT sk_address, state, src_ip, src_port, dst_ip, dst_port, netns_inum FROM kernel_timewait_sockets",
                )?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    let dst_ip: Option<String> = r.get(4)?;
                    let dst_port: Option<i64> = r.get(5)?;
                    if filter.external_only && !is_external_ep(dst_ip.as_deref(), dst_port) {
                        continue;
                    }
                    timewait_sockets.push(TimewaitView {
                        node_name: node_name.to_string(),
                        sk_address: r.get(0)?,
                        state: r
                            .get::<_, Option<String>>(1)?
                            .unwrap_or_else(|| "TIME_WAIT".to_string()),
                        src_ip: r.get(2)?,
                        src_port: r.get(3)?,
                        dst_ip,
                        dst_port,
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
                    let protocol: Option<String> = r.get(1)?;
                    if !proto_match(protocol.as_deref()) {
                        continue;
                    }
                    let orig_dst_ip: Option<String> = r.get(4)?;
                    let orig_dst_port: Option<i64> = r.get(5)?;
                    if filter.external_only
                        && !is_external_ep(orig_dst_ip.as_deref(), orig_dst_port)
                    {
                        continue;
                    }
                    conntrack.push(ConntrackView {
                        node_name: node_name.to_string(),
                        ct_address: r.get(0)?,
                        protocol,
                        orig_src_ip: r.get(2)?,
                        orig_src_port: r.get(3)?,
                        orig_dst_ip,
                        orig_dst_port,
                        reply_src_ip: r.get(6)?,
                        reply_src_port: r.get(7)?,
                        reply_dst_ip: r.get(8)?,
                        reply_dst_port: r.get(9)?,
                        status_bits: r.get(10)?,
                    });
                }
            }

            if caps.has_table("kernel_arp_neighbors")
                && filter.protocol.is_none()
                && !filter.external_only
            {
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
            let node_name = if self.sub_nodes.is_empty() {
                def_node.clone()
            } else {
                fid.split_once(':')
                    .and_then(|(s, _)| {
                        self.sub_nodes
                            .iter()
                            .find(|n| n.node_id == s || n.node_name == s)
                            .map(|n| n.node_name.clone())
                    })
                    .unwrap_or_else(|| def_node.clone())
            };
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
                let tgid_expr = if caps.has_col("slab_dead_tasks", "host_tgid") {
                    "host_tgid"
                } else {
                    "NULL"
                };
                let start_expr = if caps.has_col("slab_dead_tasks", "start_boottime_ns") {
                    "start_boottime_ns"
                } else {
                    "NULL"
                };
                let sql = format!(
                    "SELECT task_address, host_pid, {tgid_expr}, comm, state, exit_code, {start_expr}, pod_uid, pod_name, cgroup_path, COALESCE(spoofed_kthread, 0) FROM slab_dead_tasks"
                );
                let mut s = conn.prepare(&sql)?;
                let mut rows = s.query([])?;
                while let Some(r) = rows.next()? {
                    dead_tasks.push(SlabDeadTaskView {
                        node_name: node_name.to_string(),
                        task_address: r.get(0)?,
                        host_pid: r.get(1)?,
                        host_tgid: r.get(2)?,
                        comm: r.get::<_, Option<String>>(3)?.map(|c| safe_text(&c)),
                        state: r.get(4)?,
                        exit_code: r.get(5)?,
                        start_boottime_ns: r.get(6)?,
                        pod_uid: r.get(7)?,
                        pod_name: r.get(8)?,
                        cgroup_path: r.get::<_, Option<String>>(9)?.map(|c| safe_text(&c)),
                        spoofed_kthread: r.get(10)?,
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

    fn target_filter_pairs(&self, filter: &QueryFilter) -> Result<Option<Vec<(String, String)>>> {
        if filter.pod.is_none() && filter.pid.is_none() {
            return Ok(None);
        }
        let procs = self.processes(&QueryFilter {
            all: true,
            node: filter.node.clone(),
            pod: filter.pod.clone(),
            pid: filter.pid,
            target_id: filter.target_id.clone(),
            ..Default::default()
        })?;
        let pairs = procs
            .into_iter()
            .filter_map(|p| p.target_id.map(|tid| (p.node_name, tid)))
            .collect();
        Ok(Some(pairs))
    }

    fn matches_target_pair(
        &self,
        allowed: Option<&[(String, String)]>,
        node_name: &str,
        tid: &str,
    ) -> bool {
        let Some(pairs) = allowed else {
            return true;
        };
        pairs.iter().any(|(pn, pt)| pn == node_name && pt == tid)
    }

    pub fn goroutines(&self, filter: &QueryFilter) -> Result<GoroutinesView> {
        let target = self.resolve_target_filter(filter)?;
        let target_pairs = self.target_filter_pairs(filter)?;
        let mut goroutines = Vec::new();
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Path, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty()
        {
            vec![(def_node.as_str(), &self.out_dir, &self.conn, &self.caps)]
        } else {
            let mut v: Vec<(&str, &Path, &Connection, &DbCapabilities)> = self
                .sub_nodes
                .iter()
                .map(|s| (s.node_name.as_str(), s.dir.as_path(), &s.conn, &s.caps))
                .collect();
            if v.is_empty() {
                v.push((def_node.as_str(), &self.out_dir, &self.conn, &self.caps));
            }
            v
        };
        let mut seen_rows: HashSet<(String, String, String)> = HashSet::new();

        for (node_name_scope, base_dir, conn, caps) in scopes {
            if !caps.has_table("goroutines") {
                continue;
            }
            let mut frames_by_key: HashMap<(String, String), Value> = HashMap::new();
            let mut legacy_by_target: HashMap<String, Value> = HashMap::new();
            if filter.detail && caps.has_table("record_refs") {
                if let Ok(mut fs) = conn.prepare(
                    "SELECT target_id, kind, path, byte_offset, byte_length
                     FROM record_refs
                     WHERE target_id IS NOT NULL AND kind IN ('frames', 'goroutine')",
                ) {
                    if let Ok(mut frows) = fs.query([]) {
                        while let Ok(Some(fr)) = frows.next() {
                            let ftid: String = fr.get(0).unwrap_or_default();
                            let fkind: String = fr.get(1).unwrap_or_default();
                            let Ok(fp) = fr.get::<_, String>(2) else {
                                continue;
                            };
                            let Ok(fo) = fr.get::<_, i64>(3) else {
                                continue;
                            };
                            let Ok(fl) = fr.get::<_, i64>(4) else {
                                continue;
                            };
                            if let Some(val) =
                                read_record_at(conn, base_dir, &fp, Some(fo), Some(fl))
                            {
                                if let Some(vgoid) = val.get("goid").and_then(|v| {
                                    v.as_str()
                                        .map(str::to_string)
                                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                                        .or_else(|| v.as_i64().map(|n| n.to_string()))
                                }) {
                                    frames_by_key.entry((ftid, vgoid)).or_insert(val);
                                } else if fkind == "goroutine" {
                                    legacy_by_target.entry(ftid).or_insert(val);
                                }
                            }
                        }
                    }
                }
            }
            let mut s = conn.prepare(
                "SELECT target_id, goid, g_address, status_label, waitreason, top_func_name, top_pc, frame_count, detail_file, json_pointer FROM goroutines ORDER BY target_id, CAST(goid AS INTEGER)",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: String = r.get(0)?;
                let node_name = tid
                    .split_once(':')
                    .and_then(|(s, _)| {
                        self.sub_nodes
                            .iter()
                            .find(|sn| sn.node_id == s || sn.node_name == s)
                            .map(|sn| sn.node_name.clone())
                    })
                    .unwrap_or_else(|| node_name_scope.to_string());
                if let Some(ref nf) = filter.node {
                    if !node_name
                        .to_ascii_lowercase()
                        .contains(&nf.to_ascii_lowercase())
                    {
                        continue;
                    }
                }
                let qualified_tid = self.source_target_id(base_dir, &tid);
                if target
                    .as_ref()
                    .is_some_and(|t| !t.matches_target(&node_name, Some(&qualified_tid)))
                {
                    continue;
                }
                if !self.matches_target_pair(target_pairs.as_deref(), &node_name, &qualified_tid) {
                    continue;
                }
                let goid: String = r.get(1)?;
                let g_addr: Option<String> = r.get(2)?;
                let st_lbl: Option<String> = r.get(3)?;
                let wreason: Option<String> = r.get(4)?;
                let top_fn = r.get::<_, Option<String>>(5)?.map(|f| safe_text(&f));
                if let Some(ref q) = filter.query {
                    let ql = q.to_ascii_lowercase();
                    if !goid.to_ascii_lowercase().contains(&ql)
                        && !matches_q(top_fn.as_deref(), &ql)
                        && !matches_q(wreason.as_deref(), &ql)
                        && !matches_q(st_lbl.as_deref(), &ql)
                        && !matches_q(g_addr.as_deref(), &ql)
                    {
                        continue;
                    }
                }
                let _df: String = r.get(8)?;
                let detail = if filter.detail {
                    frames_by_key
                        .get(&(tid.clone(), goid.clone()))
                        .cloned()
                        .or_else(|| legacy_by_target.get(&tid).cloned())
                } else {
                    None
                };
                if !seen_rows.insert((node_name.clone(), tid.clone(), goid.clone())) {
                    continue;
                }
                goroutines.push(GoroutineView {
                    node_name,
                    target_id: tid,
                    goid,
                    g_address: g_addr,
                    status_label: st_lbl,
                    waitreason: wreason,
                    top_func_name: top_fn,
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
        self.code_with_selection(filter, None, false)
    }

    /// Load saved representations for one exact function on one capture node.
    pub fn code_unit_detail(
        &self,
        node: &str,
        unit: &str,
        target: &str,
    ) -> Result<Option<CodeUnitView>> {
        self.code_unit_detail_in_source(node, None, unit, target)
    }

    /// Load the function from its exact capture source when node names are reused.
    pub fn code_unit_detail_in_source(
        &self,
        node: &str,
        source_node_id: Option<&str>,
        unit: &str,
        target: &str,
    ) -> Result<Option<CodeUnitView>> {
        let filter = QueryFilter {
            detail: true,
            limit: 1,
            ..Default::default()
        };
        Ok(self
            .code_with_selection(&filter, Some((node, source_node_id, unit, target)), false)?
            .pop())
    }

    fn code_with_selection(
        &self,
        filter: &QueryFilter,
        selection: Option<(&str, Option<&str>, &str, &str)>,
        flow_index: bool,
    ) -> Result<Vec<CodeUnitView>> {
        let exact_unit = selection.map(|(_, _, unit, _)| unit);
        let target = self.resolve_target_filter(filter)?;
        let target_pairs = self.target_filter_pairs(filter)?;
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

        'sources: for (node_name, base_dir, conn, caps) in scopes {
            let source = self.sub_nodes.iter().find(|source| source.dir == base_dir);
            let source_id = source.map(|source| source.node_id.as_str());
            if selection.is_some_and(|(node, source, _, _)| {
                node != node_name || source.is_some_and(|want| source_id != Some(want))
            }) || !caps.has_table("code_units")
            {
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
            type RepEntry = (String, String, Option<(String, i64, i64)>);
            let mut reps_by_uid: HashMap<String, Vec<RepEntry>> = HashMap::new();
            if !flow_index && caps.has_table("code_representations") {
                let join_rec = caps.has_table("record_refs");
                let rsql = if join_rec {
                    "SELECT cr.unit_id, cr.kind, cr.status, rr.path, rr.byte_offset, rr.byte_length
                     FROM code_representations cr
                     LEFT JOIN record_refs rr ON rr.record_id = cr.record_id
                     WHERE (?1 IS NULL OR cr.unit_id = ?1) ORDER BY cr.unit_id,rr.byte_offset,cr.representation_id"
                } else {
                    "SELECT cr.unit_id, cr.kind, cr.status, NULL, NULL, NULL
                     FROM code_representations cr WHERE (?1 IS NULL OR cr.unit_id = ?1) ORDER BY cr.unit_id,cr.representation_id"
                };
                if let Ok(mut rs) = conn.prepare(rsql) {
                    if let Ok(mut rrows) = rs.query([exact_unit]) {
                        while let Ok(Some(rr)) = rrows.next() {
                            let ruid: String = rr.get(0).unwrap_or_default();
                            let rk: String = rr.get(1).unwrap_or_default();
                            let st: String = rr.get(2).unwrap_or_default();
                            let loc =
                                if filter.detail || (rk == "rust_like" && filter.query.is_some()) {
                                    match (
                                        rr.get::<_, Option<String>>(3),
                                        rr.get::<_, Option<i64>>(4),
                                        rr.get::<_, Option<i64>>(5),
                                    ) {
                                        (Ok(Some(p)), Ok(Some(o)), Ok(Some(l))) => Some((p, o, l)),
                                        _ => None,
                                    }
                                } else {
                                    None
                                };
                            reps_by_uid.entry(ruid).or_default().push((rk, st, loc));
                        }
                    }
                }
            }
            let has_cu_meta = caps.has_col("code_units", "dialect")
                && caps.has_col("code_units", "source_file")
                && caps.has_col("code_units", "source_line");
            let cu_sql = if flow_index {
                let (source, dialect) = if has_cu_meta {
                    ("cu.source_file, cu.source_line", "NULLIF(cu.dialect, '')")
                } else {
                    ("NULL, NULL", "NULL")
                };
                let legacy_dialect = if caps.has_table("code_representations") {
                    "(SELECT CASE rep.producer WHEN 'go_runtime_analyzer' THEN 'go'
                         WHEN 'rust_runtime_analyzer' THEN 'rust'
                         WHEN 'native_runtime_analyzer' THEN 'native' END
                       FROM code_representations rep WHERE rep.unit_id=cu.unit_id
                         AND rep.kind='control_flow' LIMIT 1)"
                } else {
                    "NULL"
                };
                let restriction = if exact_unit.is_some() {
                    "cu.unit_id=?1"
                } else {
                    "?1 IS NULL"
                };
                format!(
                    "SELECT cu.unit_id, cu.target_id, cu.module_id, cu.name, cu.kind,
                            cr.start_addr, cr.end_addr, {source}, COALESCE({dialect}, {legacy_dialect})
                     FROM code_units cu LEFT JOIN code_ranges cr ON cr.unit_id=cu.unit_id AND cr.ordinal=0
                     WHERE cu.kind='function' AND {restriction}
                     ORDER BY cu.target_id, cu.unit_id"
                )
            } else if has_cu_meta {
                "SELECT cu.unit_id, cu.target_id, cu.module_id, cu.name, cu.kind, cr.start_addr, cr.end_addr,
                        cu.source_file, cu.source_line, cu.dialect
                 FROM code_units cu
                 LEFT JOIN code_ranges cr ON cr.unit_id = cu.unit_id
                 WHERE (?1 IS NULL OR cu.unit_id = ?1) ORDER BY cu.target_id, cu.unit_id"
                    .to_string()
            } else {
                "SELECT cu.unit_id, cu.target_id, cu.module_id, cu.name, cu.kind, cr.start_addr, cr.end_addr,
                        NULL, NULL, NULL
                 FROM code_units cu
                 LEFT JOIN code_ranges cr ON cr.unit_id = cu.unit_id
                 WHERE (?1 IS NULL OR cu.unit_id = ?1) ORDER BY cu.target_id, cu.unit_id"
                    .to_string()
            };
            let mut s = conn.prepare(&cu_sql)?;
            let mut rows = s.query([exact_unit])?;
            while let Some(r) = rows.next()? {
                let uid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                if selection.is_some_and(|(_, _, _, target)| target != tid) {
                    continue;
                }
                let qualified_tid = self.source_target_id(base_dir, &tid);
                if !self.matches_target_pair(target_pairs.as_deref(), node_name, &qualified_tid) {
                    continue;
                }
                if target
                    .as_ref()
                    .is_some_and(|t| !t.matches_target(node_name, Some(&qualified_tid)))
                {
                    continue;
                }
                let name = safe_text(&r.get::<_, String>(3)?);
                let source_file: Option<String> = r.get(7)?;
                let source_line: Option<i64> = r.get(8)?;
                let dialect: Option<String> = r.get(9)?;
                let start_addr = decode_be_u64_blob(r.get(5)?);
                if flow_index
                    && !function_flow::matches_dialect(dialect.as_deref(), filter.kind.as_deref())
                {
                    continue;
                }
                if let Some(ref q) = filter.query {
                    let ql = q.to_ascii_lowercase();
                    if !name.to_ascii_lowercase().contains(&ql)
                        && !uid.to_ascii_lowercase().contains(&ql)
                        && !matches_q(source_file.as_deref(), &ql)
                        && !matches_q(dialect.as_deref(), &ql)
                        && !(flow_index && start_addr.as_deref() == Some(ql.as_str()))
                    {
                        continue;
                    }
                }
                let mut reps = Vec::new();
                let mut detail = None;
                if let Some(rep_list) = reps_by_uid.get(&uid) {
                    let mut det_map = serde_json::Map::new();
                    for (rk, st, loc) in rep_list {
                        reps.push(format!("{rk}:{st}"));
                        // Selecting a Rust function opens its primary source body.
                        // Other runtime representations retain their existing loading behavior.
                        if filter.detail
                            || (rk == "rust_like"
                                && filter.query.is_some()
                                && out.len() >= filter.offset
                                && out.len().saturating_sub(filter.offset)
                                    < filter.effective_limit())
                        {
                            if let Some((p, o, l)) = loc.as_ref().filter(|(_, _, length)| {
                                selection.is_none() || *length <= MAX_CODE_DETAIL_RECORD_BYTES
                            }) {
                                if let Some(val) =
                                    read_record_at(conn, base_dir, p, Some(*o), Some(*l))
                                {
                                    det_map.insert(rk.clone(), val);
                                }
                            }
                        }
                    }
                    if !det_map.is_empty() {
                        detail = Some(Value::Object(det_map));
                    }
                }

                out.push(CodeUnitView {
                    node_name: node_name.to_string(),
                    source_node_id: source_id.map(str::to_owned),
                    unit_id: uid,
                    target_id: tid,
                    module_id: r.get(2)?,
                    name,
                    kind: r.get(4)?,
                    start_addr,
                    end_addr: decode_be_u64_blob(r.get(6)?),
                    source_file,
                    source_line,
                    dialect,
                    representations: reps,
                    detail,
                });
                if flow_index && out.len() >= filter.offset.saturating_add(filter.effective_limit())
                {
                    break 'sources;
                }
            }
        }
        Ok(slice_vec(out, filter))
    }

    pub fn objects(&self, filter: &QueryFilter) -> Result<Vec<RuntimeObjectView>> {
        let target = self.resolve_target_filter(filter)?;
        let target_pairs = self.target_filter_pairs(filter)?;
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
            let obj_links = load_object_links_index(conn, caps);
            let mut s = conn.prepare(
                "SELECT ro.object_id, ro.target_id, ro.address, ro.type_name, ro.object_kind, ro.status, rr.path, rr.byte_offset, rr.byte_length
                 FROM runtime_objects ro
                 LEFT JOIN record_refs rr ON rr.record_id = ro.record_id
                 ORDER BY ro.target_id, ro.object_id",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let oid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let qualified_tid = self.source_target_id(base_dir, &tid);
                if !self.matches_target_pair(target_pairs.as_deref(), node_name, &qualified_tid) {
                    continue;
                }
                if target
                    .as_ref()
                    .is_some_and(|t| !t.matches_target(node_name, Some(&qualified_tid)))
                {
                    continue;
                }
                let tname = r.get::<_, Option<String>>(3)?.map(|t| safe_text(&t));
                let okind: String = r.get(4)?;
                if !filter.all
                    && filter.query.is_none()
                    && filter.category.is_none()
                    && is_runtime_boilerplate_object(&okind, tname.as_deref())
                {
                    continue;
                }
                let roots = obj_links
                    .roots_by_target_obj
                    .get(&(tid.clone(), oid.clone()))
                    .cloned()
                    .unwrap_or_default();
                let resource_bindings = obj_links
                    .bindings_by_target_obj
                    .get(&(tid.clone(), oid.clone()))
                    .cloned()
                    .unwrap_or_default();
                if let Some(ref q) = filter.query {
                    let ql = q.to_ascii_lowercase();
                    let root_hit = roots.iter().any(|rv| {
                        matches_q(rv.get("symbol_name").and_then(Value::as_str), &ql)
                            || matches_q(rv.get("kind").and_then(Value::as_str), &ql)
                            || matches_q(rv.get("func_name").and_then(Value::as_str), &ql)
                    });
                    if !matches_q(tname.as_deref(), &ql)
                        && !okind.to_ascii_lowercase().contains(&ql)
                        && !oid.to_ascii_lowercase().contains(&ql)
                        && !root_hit
                    {
                        continue;
                    }
                }
                let detail = if filter.detail || filter.category.is_some() {
                    if let (Ok(Some(p)), Ok(Some(o)), Ok(Some(l))) = (
                        r.get::<_, Option<String>>(6),
                        r.get::<_, Option<i64>>(7),
                        r.get::<_, Option<i64>>(8),
                    ) {
                        read_record_at(conn, base_dir, &p, Some(o), Some(l))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(ref want_cat) = filter.category {
                    let cat =
                        Self::infer_object_category(&okind, tname.as_deref(), detail.as_ref());
                    if !cat.eq_ignore_ascii_case(want_cat) {
                        continue;
                    }
                }
                out.push(RuntimeObjectView {
                    node_name: node_name.to_string(),
                    object_id: oid,
                    target_id: tid,
                    address: decode_be_u64_blob(r.get(2)?),
                    type_name: tname,
                    object_kind: okind,
                    status: r.get(5)?,
                    roots,
                    resource_bindings,
                    detail,
                });
            }
        }
        Ok(slice_vec(out, filter))
    }

    fn infer_object_category(
        okind: &str,
        tname: Option<&str>,
        detail: Option<&Value>,
    ) -> &'static str {
        if let Some(raw_cat) = detail
            .and_then(|d| d.get("category"))
            .and_then(|v| v.as_str())
        {
            let lc = raw_cat.to_ascii_lowercase();
            match lc.as_str() {
                "tls" => return "tls",
                "crypto" => return "crypto",
                "cri" => return "cri",
                "exec" => return "exec",
                "k8s" => return "k8s",
                "db" => return "db",
                "ssh" => return "ssh",
                "io" => return "io",
                "config" => return "config",
                "net" | "http" => return "net",
                _ => {}
            }
        }
        match okind {
            "go_cri_object" => return "cri",
            "go_exec_cmd" | "rust_process_child" => return "exec",
            "go_k8s_config" | "go_cloud_credential" => return "k8s",
            "go_db_client" | "native_sqlite_db" | "native_pg_conn" => return "db",
            "go_ssh_session" => return "ssh",
            "go_bufio_buffer" | "glibc_stdio_stream" => return "io",
            "go_websocket_conn" | "native_curl_easy" | "go_http2_stream" | "go_grpc_stream" => {
                return "net";
            }
            _ => {}
        }
        let tl = tname.unwrap_or_default().to_ascii_lowercase();
        if tl.contains("crypto/tls") || tl.contains("*tls.") || tl.starts_with("tls.") {
            "tls"
        } else if tl.contains("crypto/")
            || tl.contains("cipher.")
            || tl.contains("aes.")
            || tl.contains("gcm.")
            || tl.contains("aead")
            || tl.contains("chacha20")
            || tl.contains("poly1305")
            || tl.contains("hmac")
            || tl.contains("sha256")
            || tl.contains("sha512")
            || tl.contains("rsa.")
            || tl.contains("ecdsa.")
            || tl.contains("ed25519.")
        {
            "crypto"
        } else if tl.contains("runtime.v1.")
            || tl.contains("cri/")
            || tl.contains("k8s.io/cri")
            || tl.contains("containerd")
            || tl.contains("grpc.")
        {
            "cri"
        } else if okind == "go_http_client"
            || okind == "go_http_request"
            || tl.contains("net/http")
            || tl.contains("net.")
            || tl.contains("http.")
            || tl.contains("url.")
        {
            "net"
        } else if tl.contains("config")
            || tl.contains("route")
            || tl.contains("router")
            || tl.contains("auth")
            || tl.contains("policy")
            || tl.contains("handler")
            || tl.contains("acl")
            || tl.contains("jwt")
            || tl.contains("token")
            || tl.contains("gin.")
            || tl.contains("mux.")
            || tl.contains("echo.")
            || tl.contains("chi.")
        {
            "config"
        } else {
            "runtime"
        }
    }

    pub fn count_filtered_boilerplate_objects(&self, filter: &QueryFilter) -> Result<usize> {
        let target = self.resolve_target_filter(filter)?;
        if filter.all || filter.query.is_some() || filter.category.is_some() {
            return Ok(0);
        }
        let mut hidden = 0usize;
        let def_node = self.default_node_name();
        let scopes: Vec<(&str, &Path, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty()
        {
            vec![(
                def_node.as_str(),
                self.out_dir.as_path(),
                &self.conn,
                &self.caps,
            )]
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
            let mut s =
                conn.prepare("SELECT target_id, type_name, object_kind FROM runtime_objects")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let tid: String = r.get(0)?;
                let qualified_tid = self.source_target_id(base_dir, &tid);
                if target
                    .as_ref()
                    .is_some_and(|t| !t.matches_target(node_name, Some(&qualified_tid)))
                {
                    continue;
                }
                let tname: Option<String> = r.get(1)?;
                let okind: String = r.get(2)?;
                if is_runtime_boilerplate_object(&okind, tname.as_deref()) {
                    hidden += 1;
                }
            }
        }
        Ok(hidden)
    }

    fn qualified_pod_ids(&self, filter: &QueryFilter) -> Result<Option<HashSet<(String, String)>>> {
        let Some(pod) = filter.pod.as_ref().filter(|p| p.contains('/')) else {
            return Ok(None);
        };
        let rows = self.pods(&QueryFilter {
            pod: Some(pod.clone()),
            all: true,
            ..Default::default()
        })?;
        Ok(Some(
            rows.into_iter()
                .filter_map(|p| Some((p.node_name, normalize_pod_uid(Some(&p.pod_uid))?)))
                .collect(),
        ))
    }

    pub fn chains(&self, filter: &QueryFilter) -> Result<Vec<ChainView>> {
        self.chains_by_stored_kind(filter, &[])
    }

    pub(crate) fn chains_by_stored_kind(
        &self,
        filter: &QueryFilter,
        kinds: &[&str],
    ) -> Result<Vec<ChainView>> {
        if !self.caps.has_table("cross_layer_chains") {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let target = self.resolve_target_filter(filter)?;
        let exact_id = if let Some(q) = &filter.query {
            self.conn.query_row("SELECT chain_id FROM cross_layer_chains WHERE chain_id=?1 COLLATE NOCASE ORDER BY (chain_id=?1) DESC LIMIT 1", [q], |r| r.get::<_,String>(0)).optional()?
        } else {
            None
        };
        let qualified_pods = self.qualified_pod_ids(filter)?;
        let sql_page = target.is_none()
            && filter.node.is_none()
            && filter.pod.is_none()
            && filter.pid.is_none()
            && filter.kind.is_none()
            && (filter.query.is_none() || exact_id.is_some());
        let mut skip = if sql_page { 0 } else { filter.offset };
        let id_condition = if exact_id.is_some() {
            "chain_id=:id"
        } else {
            ":id IS NULL"
        };
        let sql = format!(
            "SELECT chain_id, scope, chain_kind, src_node, src_pod_uid, src_pod_name, src_pod_state,
                    src_pid, src_comm, src_runtime_actor, src_fd, src_endpoint, service_vip,
                    dst_node, dst_pod_uid, dst_pod_name, dst_pod_state, dst_pid, dst_comm,
                    dst_runtime_actor, dst_fd, dst_endpoint, data_artifacts_json,
                    correlation_ids_json, payload_summary, confidence, basis_json
             FROM cross_layer_chains
             WHERE {id_condition} AND (:scope IS NULL OR scope=:scope COLLATE NOCASE)
               AND (:kinds IS NULL OR chain_kind IN (SELECT value FROM json_each(:kinds)))
             ORDER BY CASE WHEN chain_kind='workload_file_impact' AND src_comm='pause' AND dst_comm='pause'
               AND src_pid IS NOT NULL AND src_pid=dst_pid AND src_node IS dst_node AND src_pod_uid IS dst_pod_uid THEN 2
               WHEN chain_kind='host_service_chain' AND dst_endpoint IS NULL THEN 1 ELSE 0 END,
               CASE scope WHEN 'cluster' THEN 0 ELSE 1 END, chain_kind, chain_id LIMIT :lim OFFSET :off");
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::named_params!{
            ":id":exact_id, ":scope":filter.scope,
            ":kinds":if kinds.is_empty() { None } else { Some(serde_json::to_string(kinds)?) },
            ":lim":if sql_page { i64::try_from(filter.effective_limit()).unwrap_or(i64::MAX) } else { -1 },
            ":off":if sql_page { i64::try_from(filter.offset).unwrap_or(i64::MAX) } else { 0 },
        })?;
        while let Some(r) = rows.next()? {
            let src_node: Option<String> = r.get(3)?;
            let dst_node: Option<String> = r.get(13)?;
            let src_pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref());
            let dst_pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(14)?.as_deref());
            let src_pod_name: Option<String> = r.get(5)?;
            let dst_pod_name: Option<String> = r.get(15)?;
            let src_pid: Option<i64> = r.get(7)?;
            let dst_pid: Option<i64> = r.get(17)?;
            if let Some(ref nf) = filter.node {
                let nl = nf.to_ascii_lowercase();
                if !matches_q(src_node.as_deref(), &nl) && !matches_q(dst_node.as_deref(), &nl) {
                    continue;
                }
            }
            if let Some(ref pf) = filter.pod {
                let matches = |node: Option<&str>, uid: Option<&str>, name: Option<&str>| {
                    if let Some(ids) = &qualified_pods {
                        node.zip(uid)
                            .is_some_and(|(n, u)| ids.contains(&(n.to_owned(), u.to_owned())))
                    } else {
                        matches_pod_filter(pf, uid, name, None)
                    }
                };
                if !matches(
                    src_node.as_deref(),
                    src_pod_uid.as_deref(),
                    src_pod_name.as_deref(),
                ) && !matches(
                    dst_node.as_deref(),
                    dst_pod_uid.as_deref(),
                    dst_pod_name.as_deref(),
                ) {
                    continue;
                }
            }
            let chain_id: String = r.get(0)?;
            let scope: String = r.get(1)?;
            if target.as_ref().is_some_and(|t| {
                !t.matches_kernel_row(
                    &chain_id,
                    scope == "cluster",
                    src_node.as_deref(),
                    src_pid,
                    src_pod_uid.as_deref(),
                ) && !t.matches_kernel_row(
                    &chain_id,
                    scope == "cluster",
                    dst_node.as_deref(),
                    dst_pid,
                    dst_pod_uid.as_deref(),
                )
            }) {
                continue;
            }
            let parsed_basis = r
                .get::<_, Option<String>>(26)?
                .map(|s| serde_json::from_str::<Value>(&s))
                .transpose();
            let basis = if kinds.is_empty() {
                parsed_basis.unwrap_or(None)
            } else {
                parsed_basis.with_context(|| {
                    format!("Invalid evidence JSON in chain {}", safe_text(&chain_id))
                })?
            };
            let stored_kind: String = r.get(2)?;
            if let Some(pid) = filter.pid {
                let event_pid = if stored_kind == "audited_file_change" {
                    basis.as_ref().and_then(|b| b["pid_at_event"].as_i64())
                } else {
                    None
                };
                if src_pid != Some(pid) && dst_pid != Some(pid) && event_pid != Some(pid) {
                    continue;
                }
            }
            let parent_snapshot = stored_kind == "parent_child_credential_snapshot"
                || stored_kind == "privilege_escalation_chain"
                    && basis.as_ref().is_some_and(|b| {
                        matches!(
                            b["transition_kind"].as_str(),
                            Some(
                                "parent_nonroot_to_root_child" | "parent_child_credential_snapshot"
                            )
                        )
                    });
            // Older databases used this label for ownership or a digest match alone.
            let legacy_build = stored_kind == "host_image_build_chain"
                && basis
                    .as_ref()
                    .and_then(|v| v.get("local_build_event"))
                    .is_none();
            let legacy_cron = stored_kind == "host_cron_chain"
                && !basis.as_ref().is_some_and(|v| {
                    v.get("source").and_then(Value::as_str) == Some("kernel_parent")
                        || v.pointer("/source/type").and_then(Value::as_str) == Some("cron_journal")
                });
            let chain_kind = if parent_snapshot {
                "parent_child_credential_snapshot".to_owned()
            } else if legacy_cron {
                "legacy_schedule_candidate".to_owned()
            } else if legacy_build {
                "legacy_image_artifact_link".to_owned()
            } else {
                stored_kind
            };

            if let Some(ref want_kind) = filter.kind {
                if !(parent_snapshot
                    && want_kind.eq_ignore_ascii_case("privilege_escalation_chain"))
                    && !chain_kind
                        .to_ascii_lowercase()
                        .contains(&want_kind.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let src_comm = r.get::<_, Option<String>>(8)?.map(|s| safe_text(&s));
            let dst_comm = r.get::<_, Option<String>>(18)?.map(|s| safe_text(&s));
            let src_runtime_actor = r.get::<_, Option<String>>(9)?.map(|s| safe_text(&s));
            let dst_runtime_actor = r.get::<_, Option<String>>(19)?.map(|s| safe_text(&s));
            let src_endpoint: Option<String> = r.get(11)?;
            let service_vip: Option<String> = r.get(12)?;
            let dst_endpoint: Option<String> = r.get(21)?;
            let data_artifacts: Vec<String> = r
                .get::<_, Option<String>>(22)?
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                .unwrap_or_default()
                .into_iter()
                .map(|s| safe_text(&s))
                .collect();
            let correlation_ids: Vec<String> = r
                .get::<_, Option<String>>(23)?
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                .unwrap_or_default()
                .into_iter()
                .map(|s| safe_text(&s))
                .collect();
            let mut payload_summary = r.get::<_, Option<String>>(24)?.map(|s| safe_text(&s));
            if legacy_cron {
                payload_summary =
                    Some("Legacy schedule candidate based on a shared command token".into());
            } else if legacy_build {
                payload_summary =
                    Some("Legacy artifact association; local build not verified".to_string());
            }
            if parent_snapshot {
                if let Some(b) = &basis {
                    payload_summary = Some(format!(
                        "At capture: parent pid={} euid={}, child pid={} euid={}",
                        b["parent_pid"], b["parent_euid"], b["child_pid"], b["child_euid"]
                    ));
                }
            }
            let stale_service = chain_kind == "host_service_chain"
                && dst_endpoint.as_deref().is_some_and(|path| {
                    let unit = basis
                        .as_ref()
                        .and_then(|b| b["cgroup_path"].as_str())
                        .and_then(crate::cross_layer::host_unit);
                    unit.is_none() || unit != crate::drift::service_file_name(path)
                });
            if stale_service {
                payload_summary =
                    Some("Legacy service file candidate; unit ownership was not verified".into());
            }
            let confidence: String = if parent_snapshot {
                "MEDIUM".into()
            } else if legacy_cron || stale_service {
                "LOW".into()
            } else {
                r.get(25)?
            };
            if let Some(ref q) = filter.query {
                let ql = q.to_ascii_lowercase();
                let hit = chain_id.to_ascii_lowercase().contains(&ql)
                    || chain_kind.to_ascii_lowercase().contains(&ql)
                    || matches_q(src_pod_name.as_deref(), &ql)
                    || matches_q(dst_pod_name.as_deref(), &ql)
                    || matches_q(src_comm.as_deref(), &ql)
                    || matches_q(dst_comm.as_deref(), &ql)
                    || matches_q(src_runtime_actor.as_deref(), &ql)
                    || matches_q(dst_runtime_actor.as_deref(), &ql)
                    || matches_q(service_vip.as_deref(), &ql)
                    || matches_q(src_endpoint.as_deref(), &ql)
                    || matches_q(dst_endpoint.as_deref(), &ql)
                    || matches_q(payload_summary.as_deref(), &ql)
                    || data_artifacts
                        .iter()
                        .any(|a| a.to_ascii_lowercase().contains(&ql))
                    || correlation_ids
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(&ql));
                if !hit {
                    continue;
                }
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            out.push(ChainView {
                chain_id,
                scope,
                chain_kind,
                src_node,
                src_pod_uid,
                src_pod_name,
                src_pod_state: r.get(6)?,
                src_pid,
                src_comm,
                src_runtime_actor,
                src_fd: r.get(10)?,
                src_endpoint,
                service_vip,
                dst_node,
                dst_pod_uid,
                dst_pod_name,
                dst_pod_state: r.get(16)?,
                dst_pid,
                dst_comm,
                dst_runtime_actor,
                dst_fd: r.get(20)?,
                dst_endpoint,
                data_artifacts,
                correlation_ids,
                payload_summary,
                confidence,
                basis,
            });
            if out.len() == filter.effective_limit() {
                break;
            }
        }
        Ok(out)
    }

    pub fn secrets(&self, filter: &QueryFilter) -> Result<Vec<SecretLineageView>> {
        let target = self.resolve_target_filter(filter)?;
        let target_procs: Option<Vec<ProcessView>> =
            if target.is_some() || filter.target_id.is_some() {
                Some(self.processes(&QueryFilter {
                    all: true,
                    target_id: filter.target_id.clone(),
                    node: filter.node.clone(),
                    pod: filter.pod.clone(),
                    pid: filter.pid,
                    ..Default::default()
                })?)
            } else {
                None
            };
        if !self.caps.has_table("secret_lineage") {
            return Ok(Vec::new());
        }
        let scoped = filter.pod.is_some()
            || filter.node.is_some()
            || filter.pid.is_some()
            || filter.target_id.is_some();
        let mut api = if filter.detail || scoped {
            Some(self.api_usage(
                &QueryFilter {
                    all: true,
                    offset: 0,
                    ..filter.clone()
                },
                filter.service_account.as_deref(),
                filter.token.as_deref(),
            )?)
        } else {
            None
        };
        let api_ids: HashSet<_> = api
            .as_ref()
            .into_iter()
            .flat_map(|v| v.tokens.iter().map(|t| t.id.clone()))
            .collect();
        let plain = !scoped
            && filter.kind.is_none()
            && !filter.mismatch_only
            && filter.service_account.is_none()
            && filter.token.is_none()
            && filter.query.is_none();
        let limit = if plain {
            i64::try_from(filter.effective_limit()).unwrap_or(i64::MAX)
        } else {
            -1
        };
        let offset = if plain {
            i64::try_from(filter.offset).unwrap_or(i64::MAX)
        } else {
            0
        };
        let mut skip = if plain { 0 } else { filter.offset };
        let lineage_page = "FROM secret_lineage ORDER BY cross_node_spread DESC, cross_pod_spread DESC, sighting_count DESC, secret_id LIMIT ?1 OFFSET ?2";
        let mut sightings_by_secret: HashMap<String, Vec<SecretSightingView>> = HashMap::new();
        if self.caps.has_table("secret_sightings") {
            let sql = format!(
                "SELECT secret_id, node_name, pod_uid, pod_name, pod_namespace, host_pid, comm,
                        location_kind, address_or_path, is_origin_pod, context_preview
                 FROM secret_sightings
                 WHERE secret_id IN (SELECT secret_id {lineage_page}) ORDER BY secret_id, is_origin_pod DESC, id");
            let mut s = self.conn.prepare(&sql)?;
            let mut rows = s.query(params![limit, offset])?;
            while let Some(r) = rows.next()? {
                let sid: String = r.get(0)?;
                sightings_by_secret
                    .entry(sid)
                    .or_default()
                    .push(SecretSightingView {
                        node_name: r.get(1)?,
                        pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref()),
                        pod_name: r.get(3)?,
                        pod_namespace: r.get(4)?,
                        host_pid: r.get(5)?,
                        comm: r.get::<_, Option<String>>(6)?.map(|x| safe_text(&x)),
                        location_kind: r.get(7)?,
                        address_or_path: r.get::<_, Option<String>>(8)?.map(|x| safe_text(&x)),
                        is_origin_pod: r.get::<_, i64>(9)? != 0,
                        context_preview: r.get::<_, Option<String>>(10)?.map(|x| safe_text(&x)),
                    });
            }
        }

        let mut out = Vec::new();
        let sql = format!(
            "SELECT secret_id, secret_kind, key_or_label, sha256_prefix, raw_value, jwt_issuer,
                    jwt_namespace, jwt_service_account, jwt_pod_name, jwt_pod_uid, jwt_exp,
                    origin_node, origin_pod_uid, origin_pod_name, origin_source,
                    sighting_count, cross_pod_spread, cross_node_spread, basis_json
             {lineage_page}"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query(params![limit, offset])?;
        while let Some(r) = rows.next()? {
            let secret_id: String = r.get(0)?;
            let secret_kind: String = r.get(1)?;
            let key_or_label = safe_text(&r.get::<_, String>(2)?);
            let sha256_prefix: String = r.get(3)?;
            let raw_value = r.get::<_, Option<String>>(4)?.map(|s| safe_text(&s));
            let jwt_issuer = r.get::<_, Option<String>>(5)?.map(|s| safe_text(&s));
            let jwt_namespace: Option<String> = r.get(6)?;
            let jwt_service_account: Option<String> = r.get(7)?;
            let jwt_pod_name: Option<String> = r.get(8)?;
            let jwt_pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(9)?.as_deref());
            let jwt_exp: Option<i64> = r.get(10)?;
            let origin_node: Option<String> = r.get(11)?;
            let origin_pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(12)?.as_deref());
            let origin_pod_name: Option<String> = r.get(13)?;
            let origin_source = r.get::<_, Option<String>>(14)?.map(|s| safe_text(&s));
            let sighting_count: i64 = r.get(15)?;
            let cross_pod_spread = r.get::<_, i64>(16)? != 0;
            let cross_node_spread = r.get::<_, i64>(17)? != 0;
            let basis = r
                .get::<_, Option<String>>(18)?
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            if filter.token.as_ref().is_some_and(|id| id != &secret_id)
                || filter.service_account.as_ref().is_some_and(|sa| {
                    format!(
                        "{}/{}",
                        jwt_namespace.as_deref().unwrap_or(""),
                        jwt_service_account.as_deref().unwrap_or("")
                    ) != *sa
                })
            {
                continue;
            }
            let canonical_scoped = scoped
                && secret_id.starts_with("api:token:")
                && self.caps.has_table("api_usage_records");
            if canonical_scoped && !api_ids.contains(&secret_id) {
                continue;
            }
            if let Some(ref want_kind) = filter.kind {
                if !secret_kind.eq_ignore_ascii_case(want_kind) {
                    continue;
                }
            }
            if filter.mismatch_only {
                let holder_mismatch = basis
                    .as_ref()
                    .and_then(|b| b.get("holder_mismatch"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !holder_mismatch && !cross_pod_spread {
                    continue;
                }
            }
            let sightings = sightings_by_secret.remove(&secret_id).unwrap_or_default();

            if !canonical_scoped {
                if let Some(ref tps) = target_procs {
                    let hit = tps.iter().any(|p| {
                        let puid = normalize_pod_uid(p.pod_uid.as_deref());
                        sightings.iter().any(|sg| {
                            sg.node_name == p.node_name
                                && (sg.host_pid == Some(p.host_pid)
                                    || (sg.pod_uid.is_some() && sg.pod_uid == puid))
                        }) || (puid.is_some() && origin_pod_uid == puid)
                    });
                    if !hit {
                        continue;
                    }
                }
                if let Some(ref nf) = filter.node {
                    let nl = nf.to_ascii_lowercase();
                    if !matches_q(origin_node.as_deref(), &nl)
                        && !sightings
                            .iter()
                            .any(|sg| sg.node_name.to_ascii_lowercase().contains(&nl))
                    {
                        continue;
                    }
                }
                if let Some(ref pf) = filter.pod {
                    let pl = pf.to_ascii_lowercase();
                    let pnorm = normalize_pod_uid(Some(pf)).unwrap_or_else(|| pl.clone());
                    let pod_hit = if let Some((ns, name)) = pf.split_once('/') {
                        sightings.iter().any(|sg| {
                            sg.pod_namespace.as_deref() == Some(ns)
                                && sg.pod_name.as_deref() == Some(name)
                        }) || (jwt_namespace.as_deref() == Some(ns)
                            && jwt_pod_name.as_deref() == Some(name))
                    } else {
                        matches_q(origin_pod_uid.as_deref(), &pnorm)
                            || matches_q(origin_pod_name.as_deref(), &pl)
                            || matches_q(jwt_pod_uid.as_deref(), &pnorm)
                            || matches_q(jwt_pod_name.as_deref(), &pl)
                            || matches_q(jwt_namespace.as_deref(), &pl)
                            || matches_q(jwt_service_account.as_deref(), &pl)
                            || sightings.iter().any(|sg| {
                                matches_q(sg.pod_uid.as_deref(), &pnorm)
                                    || matches_q(sg.pod_name.as_deref(), &pl)
                            })
                    };
                    if !pod_hit {
                        continue;
                    }
                }
                if let Some(fpid) = filter.pid {
                    if !sightings.iter().any(|sg| sg.host_pid == Some(fpid)) {
                        continue;
                    }
                }
            }
            if let Some(ref q) = filter.query {
                let ql = q.to_ascii_lowercase();
                let hit = secret_id.to_ascii_lowercase().contains(&ql)
                    || secret_kind.to_ascii_lowercase().contains(&ql)
                    || key_or_label.to_ascii_lowercase().contains(&ql)
                    || sha256_prefix.to_ascii_lowercase().contains(&ql)
                    || matches_q(raw_value.as_deref(), &ql)
                    || matches_q(jwt_namespace.as_deref(), &ql)
                    || matches_q(jwt_service_account.as_deref(), &ql)
                    || matches_q(jwt_pod_name.as_deref(), &ql)
                    || matches_q(origin_pod_name.as_deref(), &ql)
                    || matches_q(origin_node.as_deref(), &ql)
                    || matches_q(origin_source.as_deref(), &ql)
                    || sightings.iter().any(|sg| {
                        matches_q(sg.comm.as_deref(), &ql)
                            || sg.location_kind.to_ascii_lowercase().contains(&ql)
                            || matches_q(sg.address_or_path.as_deref(), &ql)
                            || matches_q(sg.context_preview.as_deref(), &ql)
                    });
                if !hit {
                    continue;
                }
            }

            if skip > 0 {
                skip -= 1;
                continue;
            }
            out.push(SecretLineageView {
                secret_id,
                secret_kind,
                key_or_label,
                sha256_prefix,
                raw_value,
                jwt_issuer,
                jwt_namespace,
                jwt_service_account,
                jwt_pod_name,
                jwt_pod_uid,
                jwt_exp,
                origin_node,
                origin_pod_uid,
                origin_pod_name,
                origin_source,
                sighting_count,
                cross_pod_spread,
                cross_node_spread,
                sightings,
                basis,
                api_usage: None,
            });
            if out.len() == filter.effective_limit() {
                break;
            }
        }
        if filter.detail {
            if let Some(view) = api.take() {
                let mut tokens: HashMap<_, _> =
                    view.tokens.into_iter().map(|t| (t.id.clone(), t)).collect();
                let mut requests: HashMap<String, Vec<crate::api_usage::ApiRequestRecord>> =
                    HashMap::new();
                for r in view.requests {
                    requests.entry(r.token_id.clone()).or_default().push(r);
                }
                for secret in &mut out {
                    if secret.secret_kind != "k8s_sa_jwt" {
                        continue;
                    }
                    let token = tokens.remove(&secret.secret_id);
                    let observed = requests.remove(&secret.secret_id).unwrap_or_default();
                    let status = if token.is_some() {
                        view.feature_status.clone()
                    } else {
                        "unavailable".into()
                    };
                    secret.api_usage = Some(crate::api_usage::ApiUsageView {
                        feature_status: status,
                        reasons: view.reasons.clone(),
                        total_tokens: usize::from(token.is_some()),
                        total_requests: observed.len(),
                        tokens: token.into_iter().collect(),
                        requests: observed,
                    });
                }
            }
        }
        Ok(out)
    }

    pub fn requests(&self, filter: &QueryFilter) -> Result<Vec<SessionBufferView>> {
        self.read_sessions(filter, true)
    }

    pub fn sessions(&self, filter: &QueryFilter) -> Result<Vec<SessionBufferView>> {
        self.read_sessions(filter, false)
    }

    fn read_sessions(
        &self,
        filter: &QueryFilter,
        typed_only: bool,
    ) -> Result<Vec<SessionBufferView>> {
        let target = self.resolve_target_filter(filter)?;
        if !self.caps.has_table("session_buffers") {
            return Ok(Vec::new());
        }
        let qualified_pods = self.qualified_pod_ids(filter)?;
        let mut out = Vec::new();
        let order = if typed_only {
            "node_name, host_pid, CASE WHEN json_valid(basis_json) THEN json_extract(basis_json,'$.request_state') END IS NOT 'current', address_or_offset, session_id"
        } else {
            "node_name, host_pid, session_id"
        };
        let mut skip = filter.offset;
        let sql = format!(
            "SELECT session_id, node_name, pod_uid, pod_name, pod_namespace, process_key, target_id,
                    host_pid, comm, protocol, direction, source_kind, fd, sock_address,
                    local_endpoint, remote_endpoint, peer_node, peer_pod_uid, peer_pod_name,
                    method_or_status, path_or_uri, host_header, correlation_ids_json,
                    byte_length, address_or_offset, preview_utf8, preview_hex, basis_json
             FROM session_buffers
             WHERE (source_kind IN ('go_http_request','go_http2_stream','go_grpc_stream','rust_h2_stream'))=?1 ORDER BY {order}");
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query([typed_only])?;
        while let Some(r) = rows.next()? {
            let session_id: String = r.get(0)?;
            let node_name: String = r.get(1)?;
            let pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
            let pod_name: Option<String> = r.get(3)?;
            let pod_namespace: Option<String> = r.get(4)?;
            let process_key: Option<String> = r.get(5)?;
            let target_id: Option<String> = r.get(6)?;
            let host_pid: Option<i64> = r.get(7)?;
            let peer_node: Option<String> = r.get(16)?;
            let peer_pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(17)?.as_deref());
            let peer_pod_name: Option<String> = r.get(18)?;
            if let Some(ref nf) = filter.node {
                let nl = nf.to_ascii_lowercase();
                if !node_name.to_ascii_lowercase().contains(&nl)
                    && !matches_q(peer_node.as_deref(), &nl)
                {
                    continue;
                }
            }
            if let Some(ref pf) = filter.pod {
                let local_match = matches_pod_filter(
                    pf,
                    pod_uid.as_deref(),
                    pod_name.as_deref(),
                    pod_namespace.as_deref(),
                );
                let peer_match = target.is_none()
                    && if let Some(ids) = &qualified_pods {
                        peer_node
                            .as_ref()
                            .zip(peer_pod_uid.as_ref())
                            .is_some_and(|(n, u)| ids.contains(&(n.clone(), u.clone())))
                    } else {
                        matches_pod_filter(
                            pf,
                            peer_pod_uid.as_deref(),
                            peer_pod_name.as_deref(),
                            None,
                        )
                    };
                if !local_match && !peer_match {
                    continue;
                }
            }
            if let Some(fpid) = filter.pid {
                if host_pid != Some(fpid) {
                    continue;
                }
            }
            if target
                .as_ref()
                .is_some_and(|t| !t.matches_target(&node_name, target_id.as_deref()))
            {
                continue;
            }
            let comm = r.get::<_, Option<String>>(8)?.map(|s| safe_text(&s));
            let protocol: String = r.get(9)?;
            let direction: Option<String> = r.get(10)?;
            let source_kind: String = r.get(11)?;
            if let Some(ref want_proto) = filter.protocol {
                let proto_ok = if want_proto.eq_ignore_ascii_case("tls") {
                    protocol.eq_ignore_ascii_case("tls") || protocol.eq_ignore_ascii_case("https")
                } else if want_proto.eq_ignore_ascii_case("http1") {
                    protocol.eq_ignore_ascii_case("http1")
                        || protocol.eq_ignore_ascii_case("http")
                        || protocol.eq_ignore_ascii_case("https")
                } else {
                    protocol.eq_ignore_ascii_case(want_proto)
                };
                if !proto_ok {
                    continue;
                }
            }
            if let Some(ref want_source) = filter.source {
                if !source_kind
                    .to_ascii_lowercase()
                    .contains(&want_source.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let local_endpoint: Option<String> = r.get(14)?;
            let remote_endpoint: Option<String> = r.get(15)?;
            let method_or_status = r.get::<_, Option<String>>(19)?.map(|s| safe_text(&s));
            let path_or_uri = r.get::<_, Option<String>>(20)?.map(|s| safe_text(&s));
            let host_header = r.get::<_, Option<String>>(21)?.map(|s| safe_text(&s));
            let correlation_ids: Vec<String> = r
                .get::<_, Option<String>>(22)?
                .as_deref()
                .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                .unwrap_or_default()
                .into_iter()
                .map(|s| safe_text(&s))
                .collect();
            let preview_utf8 = r.get::<_, Option<String>>(25)?.map(|s| safe_text(&s));
            let preview_hex: Option<String> = r.get(26)?;
            let basis = r
                .get::<_, Option<String>>(27)?
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            if let Some(ref q) = filter.query {
                let ql = q.to_ascii_lowercase();
                let hit = session_id.to_ascii_lowercase().contains(&ql)
                    || protocol.to_ascii_lowercase().contains(&ql)
                    || matches_q(direction.as_deref(), &ql)
                    || matches_q(pod_name.as_deref(), &ql)
                    || matches_q(peer_pod_name.as_deref(), &ql)
                    || matches_q(comm.as_deref(), &ql)
                    || matches_q(method_or_status.as_deref(), &ql)
                    || matches_q(path_or_uri.as_deref(), &ql)
                    || matches_q(host_header.as_deref(), &ql)
                    || matches_q(remote_endpoint.as_deref(), &ql)
                    || matches_q(local_endpoint.as_deref(), &ql)
                    || matches_q(preview_utf8.as_deref(), &ql)
                    || correlation_ids
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(&ql));
                if !hit {
                    continue;
                }
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            out.push(SessionBufferView {
                session_id,
                node_name,
                pod_uid,
                pod_name,
                pod_namespace,
                process_key,
                target_id,
                host_pid,
                comm,
                protocol,
                direction,
                source_kind,
                fd: r.get(12)?,
                sock_address: r.get(13)?,
                local_endpoint,
                remote_endpoint,
                peer_node,
                peer_pod_uid,
                peer_pod_name,
                method_or_status,
                path_or_uri,
                host_header,
                correlation_ids,
                byte_length: r.get(23)?,
                address_or_offset: r.get::<_, Option<String>>(24)?.map(|s| safe_text(&s)),
                preview_utf8,
                preview_hex,
                basis,
            });
            if out.len() == filter.effective_limit() {
                break;
            }
        }
        Ok(out)
    }

    pub fn controllers(&self, filter: &QueryFilter) -> Result<Vec<ControllerView>> {
        if !self.caps.has_table("carved_artifacts") {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT node_name,id,source,host_pid,text_preview,detail_json
            FROM carved_artifacts WHERE kind='k8s_controller_json'
            AND (?1 IS NULL OR node_name=?1 COLLATE NOCASE) AND (?2 IS NULL OR host_pid=?2)
            ORDER BY node_name,pod_namespace,pod_name,id LIMIT ?3 OFFSET ?4",
        )?;
        let rows = stmt.query_map(
            params![
                filter.node,
                filter.pid,
                i64::try_from(filter.effective_limit()).unwrap_or(i64::MAX),
                i64::try_from(filter.offset).unwrap_or(i64::MAX)
            ],
            |r| {
                let detail: Option<String> = r.get(5)?;
                Ok(ControllerView {
                    node_name: r.get(0)?,
                    id: r.get(1)?,
                    source: r.get(2)?,
                    host_pid: r.get(3)?,
                    summary: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    definition: detail
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                        .and_then(|v| serde_json::from_str(v["raw_json"].as_str()?).ok()),
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn drift(&self, filter: &QueryFilter) -> Result<Vec<DriftFileView>> {
        if !self.caps.has_table("container_drift_files") {
            return Ok(Vec::new());
        }
        self.read_drift(filter, false, None)
    }

    /// Rank narrow rows first. Large previews and decryption evidence are fetched only for the visible page.
    pub fn drift_summary_page(&self, filter: &QueryFilter) -> Result<(Vec<DriftFileView>, usize)> {
        let full = QueryFilter {
            all: true,
            offset: 0,
            ..filter.clone()
        };
        if filter.all || filter.query.is_some() {
            let ranked = drift_summary(self.read_drift(&full, false, None)?);
            let total = ranked.len();
            return Ok((slice_vec(ranked, filter), total));
        }
        let mut ranked = drift_summary(self.read_drift(&full, true, None)?);
        let total = ranked.len();
        let page: Vec<_> = ranked
            .drain(..)
            .skip(filter.offset)
            .take(filter.effective_limit())
            .collect();
        if page.is_empty() {
            return Ok((Vec::new(), total));
        }
        let ids: Vec<_> = page.iter().map(|r| &r.drift_id).collect();
        let selected = serde_json::to_string(&ids)?;
        let mut details: HashMap<_, _> = self
            .read_drift(
                &QueryFilter {
                    all: true,
                    ..Default::default()
                },
                false,
                Some(&selected),
            )?
            .into_iter()
            .map(|r| (r.drift_id.clone(), r))
            .collect();
        let mut out = Vec::with_capacity(page.len());
        for ranked in page {
            let mut row = details
                .remove(&ranked.drift_id)
                .context("Drift finding disappeared during read")?;
            row.fragment_locations = ranked.fragment_locations;
            out.push(row);
        }
        Ok((out, total))
    }

    fn read_drift(
        &self,
        filter: &QueryFilter,
        rank_only: bool,
        ids: Option<&str>,
    ) -> Result<Vec<DriftFileView>> {
        let target = self.resolve_target_filter(filter)?;
        let has_dec = self
            .caps
            .has_col("container_drift_files", "decrypted_status")
            && self
                .caps
                .has_col("container_drift_files", "decrypted_preview_utf8")
            && self
                .caps
                .has_col("container_drift_files", "decrypted_preview_hex")
            && self
                .caps
                .has_col("container_drift_files", "decrypted_basis_json");
        let compact = rank_only && filter.query.is_none();
        let dec_cols = if has_dec && compact {
            "decrypted_status, NULL, NULL, NULL"
        } else if has_dec {
            "decrypted_status, decrypted_preview_utf8, decrypted_preview_hex, decrypted_basis_json"
        } else {
            "NULL, NULL, NULL, NULL"
        };
        let mut out = Vec::new();
        let previews = if compact {
            "CASE WHEN backing_source='kernel_page_residual' THEN preview_text END, CASE WHEN backing_source='kernel_page_residual' THEN basis_json END"
        } else {
            "preview_text, basis_json"
        };
        let selection = if ids.is_some() {
            "drift_id IN (SELECT value FROM json_each(?1))"
        } else {
            "?1 IS NULL"
        };
        let mut skip = filter.offset;
        let sql = format!(
            "SELECT drift_id, node_name, pod_uid, pod_name, pod_namespace, container_id, host_pid,
                    comm, drift_kind, backing_source, path, file_id, inode_address, unlinked,
                    is_executable, elf_classification, size_bytes, recovered_bytes, sha256,
                    reconstructed_unit_count, {previews}, {dec_cols}
             FROM container_drift_files WHERE {selection}
             ORDER BY is_executable DESC, reconstructed_unit_count DESC, node_name, path, drift_id"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query([ids])?;
        while let Some(r) = rows.next()? {
            let drift_id: String = r.get(0)?;
            let node_name: String = r.get(1)?;
            let pod_uid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
            let pod_name: Option<String> = r.get(3)?;
            let pod_namespace: Option<String> = r.get(4)?;
            let host_pid: Option<i64> = r.get(6)?;
            if target.as_ref().is_some_and(|t| {
                !t.matches_kernel_row(
                    &drift_id,
                    false,
                    Some(&node_name),
                    host_pid,
                    pod_uid.as_deref(),
                )
            }) {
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
            if let Some(ref pf) = filter.pod {
                if !matches_pod_filter(
                    pf,
                    pod_uid.as_deref(),
                    pod_name.as_deref(),
                    pod_namespace.as_deref(),
                ) {
                    continue;
                }
            }
            if let Some(fpid) = filter.pid {
                if host_pid != Some(fpid) {
                    continue;
                }
            }
            let comm = r.get::<_, Option<String>>(7)?.map(|s| safe_text(&s));
            let drift_kind: String = r.get(8)?;
            if let Some(ref want_kind) = filter.kind {
                if !drift_kind.eq_ignore_ascii_case(want_kind) {
                    continue;
                }
            }
            let backing_source: String = r.get(9)?;
            let path = safe_text(&r.get::<_, String>(10)?);
            let file_id: Option<String> = r.get(11)?;
            let elf_classification: Option<String> = r.get(15)?;
            let sha256: Option<String> = r.get(18)?;
            let preview_text = r.get::<_, Option<String>>(20)?.map(|s| safe_text(&s));
            let basis = r
                .get::<_, Option<String>>(21)?
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            let decrypted_status: Option<String> = r.get(22)?;
            let decrypted_preview_utf8 = r.get::<_, Option<String>>(23)?.map(|s| safe_text(&s));
            let decrypted_preview_hex: Option<String> = r.get(24)?;
            let decrypted_basis = r
                .get::<_, Option<String>>(25)?
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            if let Some(ref q) = filter.query {
                let ql = q.to_ascii_lowercase();
                let hit = drift_id.to_ascii_lowercase().contains(&ql)
                    || drift_kind.to_ascii_lowercase().contains(&ql)
                    || backing_source.to_ascii_lowercase().contains(&ql)
                    || path.to_ascii_lowercase().contains(&ql)
                    || matches_q(file_id.as_deref(), &ql)
                    || matches_q(comm.as_deref(), &ql)
                    || matches_q(pod_name.as_deref(), &ql)
                    || matches_q(elf_classification.as_deref(), &ql)
                    || matches_q(sha256.as_deref(), &ql)
                    || matches_q(preview_text.as_deref(), &ql)
                    || matches_q(decrypted_status.as_deref(), &ql)
                    || matches_q(decrypted_preview_utf8.as_deref(), &ql);
                if !hit {
                    continue;
                }
            }
            if skip > 0 {
                skip -= 1;
                continue;
            }
            out.push(DriftFileView {
                drift_id,
                node_name,
                pod_uid,
                pod_name,
                pod_namespace,
                container_id: r.get(5)?,
                host_pid,
                comm,
                drift_kind,
                backing_source,
                path,
                file_id,
                inode_address: r.get(12)?,
                unlinked: r.get::<_, i64>(13)? != 0,
                is_executable: r.get::<_, i64>(14)? != 0,
                elf_classification,
                size_bytes: r.get(16)?,
                recovered_bytes: r.get(17)?,
                sha256,
                reconstructed_unit_count: r.get(19)?,
                preview_text,
                basis,
                decrypted_status,
                decrypted_preview_utf8,
                decrypted_preview_hex,
                decrypted_basis,
                fragment_locations: BTreeMap::new(),
            });
            if out.len() == filter.effective_limit() {
                break;
            }
        }
        Ok(out)
    }

    /// Resolve a drift selector (`drift_id`, `file_id`, or `path`) into `(node_out_dir, raw_file_id)`.
    pub fn resolve_drift_file_target(&self, selector: &str) -> Result<(PathBuf, String)> {
        self.resolve_export_target(selector, false)
    }

    pub fn resolve_export_target(
        &self,
        selector: &str,
        file_id_only: bool,
    ) -> Result<(PathBuf, String)> {
        let mut stmt = self.conn.prepare("SELECT file_id FROM kernel_files_dcache
            WHERE file_id = ?1 OR substr(file_id, -length(?1)-1) = ':' || ?1 OR (NOT ?2 AND path = ?1)
            ORDER BY (file_id = ?1) DESC, file_id")?;
        let mut ids = stmt
            .query_map(params![selector, file_id_only], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if ids.first().is_some_and(|id| id == selector) {
            ids.truncate(1);
        } else if !file_id_only {
            let rows = self.drift(&QueryFilter {
                all: true,
                ..Default::default()
            })?;
            if let Some(row) = rows.iter().find(|d| d.drift_id == selector) {
                ids = vec![row
                    .file_id
                    .clone()
                    .context("Drift finding has no cached file ID")?];
            } else {
                ids.extend(
                    rows.iter()
                        .filter(|d| d.path == selector)
                        .filter_map(|d| d.file_id.clone()),
                );
                if ids.is_empty() && !rows.iter().any(|d| d.path == selector) {
                    let query = selector.to_ascii_lowercase();
                    ids.extend(
                        rows.iter()
                            .filter(|d| {
                                d.path.to_ascii_lowercase().contains(&query)
                                    || d.drift_id
                                        .rsplit_once(':')
                                        .is_some_and(|(_, id)| id == selector)
                            })
                            .filter_map(|d| d.file_id.clone()),
                    );
                }
            }
        }
        ids.sort();
        ids.dedup();
        anyhow::ensure!(!ids.is_empty(), "No cached file matches '{selector}'");
        anyhow::ensure!(
            ids.len() == 1,
            "Multiple files match '{selector}': {}; specify the full file ID",
            ids.join(", ")
        );
        let fid = &ids[0];
        if self.caps.user_version < 10 && self.is_cluster() {
            if let Some(sub) = self
                .sub_nodes
                .iter()
                .find(|s| fid.starts_with(&format!("{}:", s.node_id)))
            {
                let bare_fid = fid
                    .split_once(':')
                    .and_then(|(prefix, rest)| {
                        if prefix == sub.node_id {
                            Some(rest.to_string())
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| fid.clone());
                return Ok((sub.dir.clone(), bare_fid));
            }
        }
        Ok((self.out_dir.clone(), fid.clone()))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TimelineMaterializedRow {
    pub entry: TimelineEntry,
    pub visibility_scope: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub host_pid: Option<i64>,
    pub host_tgid: Option<i64>,
}

fn compare_timestamps(left: &str, right: &str) -> std::cmp::Ordering {
    match (left.parse::<u64>(), right.parse::<u64>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        (Err(_), Err(_)) => left.cmp(right),
        (Ok(_), Err(_)) => std::cmp::Ordering::Less,
        (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
    }
}

fn filter_sort_timeline_rows(
    rows: Vec<TimelineMaterializedRow>,
    filter: &QueryFilter,
) -> Vec<TimelineEntry> {
    let mut entries = Vec::new();
    for r in rows {
        if let Some(ref nl) = filter.node {
            if !r
                .entry
                .node_name
                .to_ascii_lowercase()
                .contains(&nl.to_ascii_lowercase())
            {
                continue;
            }
        }
        if r.visibility_scope != "always" {
            match r.visibility_scope.as_str() {
                "default" => {}
                "node_only" => {
                    if filter.pod.is_some() || filter.pid.is_some() {
                        continue;
                    }
                }
                "no_pid" => {
                    if filter.pid.is_some() {
                        continue;
                    }
                }
                "pod_or_pid_only" => {
                    if filter.pid.is_none() && filter.pod.is_none() {
                        continue;
                    }
                }
                "all_or_filtered" => {
                    if !filter.all && filter.pid.is_none() && filter.pod.is_none() {
                        continue;
                    }
                }
                "all_or_pid" if !filter.all && filter.pid.is_none() => continue,
                _ => {}
            }
            if let Some(pid) = filter.pid {
                if r.host_pid != Some(pid) && r.host_tgid != Some(pid) {
                    continue;
                }
            }
            if let Some(ref pf) = filter.pod {
                let pf_low = pf.to_ascii_lowercase();
                let pod_match = matches_q(r.pod_uid.as_deref(), &pf_low)
                    || matches_q(r.pod_name.as_deref(), &pf_low)
                    || matches_pod_filter(pf, r.pod_uid.as_deref(), r.pod_name.as_deref(), None);
                if !pod_match {
                    continue;
                }
            }
        }
        entries.push(r.entry);
    }
    if let Some(ref kind_f) = filter.kind {
        let kl = kind_f.to_ascii_lowercase();
        entries.retain(|e| e.kind.to_ascii_lowercase().contains(&kl));
    }
    if let Some(query) = &filter.query {
        let q = query.to_lowercase();
        entries.retain(|e| {
            e.summary.to_lowercase().contains(&q) || e.kind.to_lowercase().contains(&q)
        });
    }
    entries.sort_by(|a, b| {
        (&a.clock_domain, &a.node_name)
            .cmp(&(&b.clock_domain, &b.node_name))
            .then_with(|| compare_timestamps(&a.timestamp_raw, &b.timestamp_raw))
            .then_with(|| a.kind.cmp(&b.kind))
    });
    slice_vec(entries, filter)
}

impl AnalysisReader {
    pub fn read_pod_diff_profiles(
        &self,
        namespace: Option<&str>,
        node: Option<&str>,
    ) -> Result<Vec<crate::diff::PodDiffProfile>> {
        if !self.caps.has_table("pod_diff_profiles") {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .conn
            .prepare("SELECT profile_json FROM pod_diff_profiles ORDER BY node_name, pod_uid")?;
        let mut out = Vec::new();
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let raw: String = r.get(0)?;
            let prof: crate::diff::PodDiffProfile = serde_json::from_str(&raw)?;
            if let Some(nf) = node {
                if !prof
                    .pod_ref
                    .node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            if let Some(ns) = namespace {
                let match_ns = prof
                    .pod_ref
                    .pod_namespace
                    .as_deref()
                    .is_some_and(|pns| pns.eq_ignore_ascii_case(ns));
                if !match_ns {
                    continue;
                }
            }
            out.push(prof);
        }
        Ok(out)
    }

    pub(crate) fn compute_timeline_rows(&self) -> Result<Vec<TimelineMaterializedRow>> {
        let mut rows = Vec::new();
        for w in self.summary()?.capture_windows {
            let (start_kind, end_kind, basis) = if w.clock_domain == "ANALYSIS_UTC" {
                (
                    "analysis_start",
                    "analysis_finish",
                    "analysis run record; capture time unavailable",
                )
            } else {
                (
                    "capture_start",
                    "capture_finish",
                    "collector capture record; sequential capture",
                )
            };
            if !w.started.is_empty() {
                rows.push(TimelineMaterializedRow {
                    entry: TimelineEntry {
                        clock_domain: w.clock_domain.clone(),
                        timestamp_raw: w.started_raw,
                        timestamp_display: w.started,
                        node_name: w.node_name.clone(),
                        kind: start_kind.to_string(),
                        summary: format!("policy={} kernel={}", w.capture_policy, w.kernel_release),
                        time_basis: basis.into(),
                    },
                    visibility_scope: "always".to_string(),
                    pod_uid: None,
                    pod_name: None,
                    host_pid: None,
                    host_tgid: None,
                });
            }
            if !w.finished.is_empty() {
                rows.push(TimelineMaterializedRow {
                    entry: TimelineEntry {
                        clock_domain: w.clock_domain,
                        timestamp_raw: w.finished_raw,
                        timestamp_display: w.finished,
                        node_name: w.node_name,
                        kind: end_kind.to_string(),
                        summary: if end_kind == "analysis_finish" {
                            "analysis completed"
                        } else {
                            "capture completed"
                        }
                        .to_string(),
                        time_basis: basis.into(),
                    },
                    visibility_scope: "always".to_string(),
                    pod_uid: None,
                    pod_name: None,
                    host_pid: None,
                    host_tgid: None,
                });
            }
        }
        let all_node_procs = self.processes(&QueryFilter {
            all: true,
            ..Default::default()
        })?;
        let mut sandbox_start_ns: HashMap<(String, String), i64> = HashMap::new();
        let mut min_core_start_ns: HashMap<String, i64> = HashMap::new();
        let mut live_comm_by_pid: HashMap<(String, i64), String> = HashMap::new();
        for p in &all_node_procs {
            live_comm_by_pid.insert((p.node_name.clone(), p.host_pid), p.comm.clone());
            if let Some(ticks) = p.starttime_ticks.filter(|t| *t > 0) {
                if let Some(ns) = ticks.checked_mul(10_000_000) {
                    if p.target_id.is_some() {
                        min_core_start_ns
                            .entry(p.node_name.clone())
                            .and_modify(|cur| *cur = (*cur).min(ns))
                            .or_insert(ns);
                    }
                    if let Some(ref uid) = p.pod_uid {
                        let key = (p.node_name.clone(), uid.clone());
                        if p.comm.eq_ignore_ascii_case("pause") {
                            sandbox_start_ns
                                .entry(key)
                                .and_modify(|cur| *cur = (*cur).min(ns))
                                .or_insert(ns);
                        } else {
                            sandbox_start_ns.entry(key).or_insert(ns);
                        }
                    }
                }
            }
        }

        type ThreadGroupKey = (String, Option<String>, Option<String>, i64, String);
        let mut exited_thread_groups: BTreeMap<ThreadGroupKey, (i64, usize)> = BTreeMap::new();

        for dt in self
            .slab(&QueryFilter {
                all: true,
                ..Default::default()
            })?
            .dead_tasks
        {
            let is_thread = match (dt.host_pid, dt.host_tgid) {
                (Some(pid), Some(tgid)) => pid != tgid,
                _ => false,
            };
            if let Some(ns) = dt.start_boottime_ns.filter(|v| *v > 0) {
                if is_thread {
                    let tgid = dt.host_tgid.unwrap_or(-1);
                    let comm = dt.comm.clone().unwrap_or_else(|| "-".into());
                    let key = (
                        dt.node_name.clone(),
                        dt.pod_uid.clone(),
                        dt.pod_name.clone(),
                        tgid,
                        comm,
                    );
                    let entry = exited_thread_groups.entry(key).or_insert((ns, 0));
                    entry.0 = entry.0.min(ns);
                    entry.1 += 1;
                } else {
                    let in_active_window = min_core_start_ns
                        .get(&dt.node_name)
                        .is_some_and(|min_ns| ns >= *min_ns);
                    let scope = if dt.pod_uid.is_some() || in_active_window {
                        "default"
                    } else {
                        "all_or_filtered"
                    };
                    rows.push(TimelineMaterializedRow {
                        entry: TimelineEntry {
                            clock_domain: "KERN_BOOT_NS".to_string(),
                            timestamp_raw: ns.to_string(),
                            timestamp_display: format!("+{:.3}s", ns as f64 / 1e9),
                            node_name: dt.node_name,
                            kind: "exited_proc_start".to_string(),
                            summary: format!(
                                "pid={} comm={} exit={} pod={} (exited before capture)",
                                dt.host_pid.unwrap_or(-1),
                                dt.comm.as_deref().unwrap_or("-"),
                                dt.exit_code.unwrap_or(-1),
                                dt.pod_name
                                    .as_deref()
                                    .or(dt.pod_uid.as_deref())
                                    .unwrap_or("host"),
                            ),
                            time_basis:
                                "task_struct.start_boottime from SLAB residual; exit time unknown"
                                    .into(),
                        },
                        visibility_scope: scope.to_string(),
                        pod_uid: dt.pod_uid,
                        pod_name: dt.pod_name,
                        host_pid: dt.host_pid,
                        host_tgid: dt.host_tgid,
                    });
                }
            } else {
                let scope = if is_thread || dt.pod_uid.is_none() {
                    "all_or_pid"
                } else {
                    "default"
                };
                rows.push(TimelineMaterializedRow {
                    entry: TimelineEntry {
                        clock_domain: "UNKNOWN_TIME".to_string(),
                        timestamp_raw: String::new(),
                        timestamp_display: "exit time unknown".to_string(),
                        node_name: dt.node_name,
                        kind: "slab_dead_task".to_string(),
                        summary: format!(
                            "pid={} comm={} exit={} pod={} task={}",
                            dt.host_pid.unwrap_or(-1),
                            dt.comm.as_deref().unwrap_or("-"),
                            dt.exit_code.unwrap_or(-1),
                            dt.pod_name
                                .as_deref()
                                .or(dt.pod_uid.as_deref())
                                .unwrap_or("unresolved"),
                            dt.task_address,
                        ),
                        time_basis: "SLAB residual observed in capture; not an exit timestamp"
                            .into(),
                    },
                    visibility_scope: scope.to_string(),
                    pod_uid: dt.pod_uid,
                    pod_name: dt.pod_name,
                    host_pid: dt.host_pid,
                    host_tgid: dt.host_tgid,
                });
            }
        }

        for ((node_name, pod_uid, pod_name, tgid, comm), (min_ns, count)) in exited_thread_groups {
            let leader_comm = live_comm_by_pid.get(&(node_name.clone(), tgid));
            let comm_diverges_or_leader_exited = leader_comm.is_none_or(|lc| lc != &comm);
            let show_by_default = pod_uid.is_some() && comm_diverges_or_leader_exited;
            let scope = if show_by_default {
                "default"
            } else {
                "all_or_pid"
            };
            let leader_note = match leader_comm {
                Some(lc) if lc != &comm => format!(" [live leader comm={lc}]"),
                None => " [leader exited]".to_string(),
                _ => String::new(),
            };
            rows.push(TimelineMaterializedRow {
                entry: TimelineEntry {
                    clock_domain: "KERN_BOOT_NS".to_string(),
                    timestamp_raw: min_ns.to_string(),
                    timestamp_display: format!("+{:.3}s", min_ns as f64 / 1e9),
                    node_name,
                    kind: "exited_threads_start".to_string(),
                    summary: format!(
                        "pod={} tgid={} comm={} ({} threads, exited before capture){}",
                        pod_name.as_deref().or(pod_uid.as_deref()).unwrap_or("host"),
                        tgid,
                        comm,
                        count,
                        leader_note,
                    ),
                    time_basis:
                        "earliest thread start_boottime from SLAB residual; exit time unknown"
                            .into(),
                },
                visibility_scope: scope.to_string(),
                pod_uid,
                pod_name,
                host_pid: Some(tgid),
                host_tgid: Some(tgid),
            });
        }

        for pk in self.printk(&QueryFilter {
            all: true,
            ..Default::default()
        })? {
            let low = pk.message.to_ascii_lowercase();
            let is_alert = low.contains("killed")
                || low.contains("oom")
                || low.contains("taint")
                || low.contains("segfault");
            let is_cni_fwd = low.contains("entered forwarding state");
            if is_alert || is_cni_fwd {
                rows.push(TimelineMaterializedRow {
                    entry: TimelineEntry {
                        clock_domain: "KERN_BOOT_NS".to_string(),
                        timestamp_raw: pk.ts_nsec,
                        timestamp_display: pk.ts_seconds,
                        node_name: pk.node_name,
                        kind: if is_cni_fwd { "printk_net" } else { "printk" }.to_string(),
                        summary: pk.message,
                        time_basis: "kernel printk timestamp; compare within this node".into(),
                    },
                    visibility_scope: "node_only".to_string(),
                    pod_uid: None,
                    pod_name: None,
                    host_pid: None,
                    host_tgid: None,
                });
            }
        }
        for p in all_node_procs {
            let id_rec = if p.pod_uid.is_some() || p.target_id.is_some() {
                self.lookup_process_identity(&p)
            } else {
                None
            };
            let is_shim_exec = id_rec
                .as_ref()
                .and_then(|v| v.get("is_shim_exec_child"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exe_unlinked = id_rec
                .as_ref()
                .and_then(|v| v.get("exe_unlinked"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let spoofed_comm = id_rec
                .as_ref()
                .and_then(|v| v.get("spoofed_comm"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exe_path = id_rec
                .as_ref()
                .and_then(|v| v.get("exe_path"))
                .and_then(Value::as_str);

            let notable_pod_proc =
                p.pod_uid.is_some() && (is_shim_exec || exe_unlinked || spoofed_comm);
            let scope = if p.target_id.is_some() || notable_pod_proc {
                "default"
            } else {
                "pod_or_pid_only"
            };
            if let Some(ticks) = p.starttime_ticks.filter(|t| *t > 0) {
                if let Some(ns) = ticks.checked_mul(10_000_000) {
                    let is_sandbox = p.pod_uid.is_some() && p.comm.eq_ignore_ascii_case("pause");
                    let kind = if is_sandbox {
                        "sandbox_start"
                    } else if is_shim_exec {
                        "shim_exec_start"
                    } else {
                        "process_start"
                    };
                    let delta_note = p
                        .pod_uid
                        .as_ref()
                        .and_then(|uid| sandbox_start_ns.get(&(p.node_name.clone(), uid.clone())))
                        .filter(|&&sb_ns| !is_sandbox && ns > sb_ns)
                        .map(|&sb_ns| {
                            format!(" (+{:.2}s after sandbox)", (ns - sb_ns) as f64 / 1e9)
                        })
                        .unwrap_or_default();
                    let exe_note = match exe_path {
                        Some(ep) if is_shim_exec || exe_unlinked => format!(" exe={ep}"),
                        _ => String::new(),
                    };
                    rows.push(TimelineMaterializedRow {
                        entry: TimelineEntry {
                            clock_domain: "KERN_BOOT_NS".into(),
                            timestamp_raw: ns.to_string(),
                            timestamp_display: format!("+{:.3}s", ns as f64 / 1e9),
                            node_name: p.node_name,
                            kind: kind.into(),
                            summary: format!(
                                "pod={} pid={} {}{}{}",
                                p.pod_name
                                    .as_deref()
                                    .or(p.pod_uid.as_deref())
                                    .unwrap_or("unresolved"),
                                p.host_pid,
                                p.comm,
                                delta_note,
                                exe_note,
                            ),
                            time_basis:
                                "start_boottime converted from stored 100 Hz ticks; 10 ms precision"
                                    .into(),
                        },
                        visibility_scope: scope.to_string(),
                        pod_uid: p.pod_uid,
                        pod_name: p.pod_name,
                        host_pid: Some(p.host_pid),
                        host_tgid: p.host_tgid,
                    });
                }
            }
        }
        for pod in self.pods(&QueryFilter {
            all: true,
            ..Default::default()
        })? {
            if pod.live_proc_count == 0
                && (pod.dead_slab_count > 0 || pod.state.eq_ignore_ascii_case("dead"))
            {
                let pod_label = pod.pod_name.as_deref().unwrap_or("unnamed Pod").to_string();
                let summary = format!(
                    "{} uid={} state={} dead_tasks={} confidence={}",
                    pod_label, pod.pod_uid, pod.state, pod.dead_slab_count, pod.confidence
                );
                rows.push(TimelineMaterializedRow {
                    entry: TimelineEntry {
                        clock_domain: "UNKNOWN_TIME".into(),
                        timestamp_raw: String::new(),
                        timestamp_display: "end time unknown".into(),
                        node_name: pod.node_name,
                        kind: "pod_residual".into(),
                        summary,
                        time_basis:
                            "Pod identity reconstructed from residual evidence; not an observed deletion event"
                                .into(),
                    },
                    visibility_scope: "no_pid".to_string(),
                    pod_uid: Some(pod.pod_uid),
                    pod_name: pod.pod_name,
                    host_pid: None,
                    host_tgid: None,
                });
            }
        }
        Ok(rows)
    }

    pub fn timeline(&self, filter: &QueryFilter) -> Result<Vec<TimelineEntry>> {
        if self.caps.has_table("timeline_events") {
            if filter.node.is_none()
                && filter.pod.is_none()
                && filter.pid.is_none()
                && filter.kind.is_none()
                && filter.query.is_none()
            {
                self.conn
                    .create_collation("capture_timestamp", compare_timestamps)?;
                let mut stmt = self.conn.prepare("SELECT clock_domain,timestamp_raw,timestamp_display,node_name,kind,summary,time_basis
                    FROM timeline_events WHERE visibility_scope <> 'pod_or_pid_only'
                    AND (?1 OR visibility_scope NOT IN ('all_or_filtered','all_or_pid'))
                    ORDER BY clock_domain,node_name,timestamp_raw COLLATE capture_timestamp,kind,id LIMIT ?2 OFFSET ?3")?;
                let rows = stmt.query_map(
                    params![
                        filter.all,
                        i64::try_from(filter.effective_limit()).unwrap_or(i64::MAX),
                        i64::try_from(filter.offset).unwrap_or(i64::MAX)
                    ],
                    |r| {
                        Ok(TimelineEntry {
                            clock_domain: r.get(0)?,
                            timestamp_raw: r.get(1)?,
                            timestamp_display: r.get(2)?,
                            node_name: r.get(3)?,
                            kind: r.get(4)?,
                            summary: r.get(5)?,
                            time_basis: r.get(6)?,
                        })
                    },
                )?;
                return Ok(rows.collect::<rusqlite::Result<_>>()?);
            }
            let mut stmt = self.conn.prepare(
                "SELECT clock_domain, timestamp_raw, timestamp_display, node_name,
                        pod_uid, pod_name, host_pid, host_tgid,
                        kind, visibility_scope, summary, time_basis
                 FROM timeline_events ORDER BY id",
            )?;
            let mut stored = Vec::new();
            let mut qrows = stmt.query([])?;
            while let Some(r) = qrows.next()? {
                stored.push(TimelineMaterializedRow {
                    entry: TimelineEntry {
                        clock_domain: r.get(0)?,
                        timestamp_raw: r.get(1)?,
                        timestamp_display: r.get(2)?,
                        node_name: r.get(3)?,
                        kind: r.get(8)?,
                        summary: r.get(10)?,
                        time_basis: r.get(11)?,
                    },
                    pod_uid: r.get(4)?,
                    pod_name: r.get(5)?,
                    host_pid: r.get(6)?,
                    host_tgid: r.get(7)?,
                    visibility_scope: r.get(9)?,
                });
            }
            return Ok(filter_sort_timeline_rows(stored, filter));
        }
        anyhow::bail!("No saved timeline. Run analyze in a new output directory.")
    }

    pub fn diagnostics(&self, filter: &QueryFilter) -> Result<Vec<DiagnosticView>> {
        let target = self.resolve_target_filter(filter)?;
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
            let identity_node = tid
                .as_deref()
                .and_then(|t| t.split_once(':'))
                .and_then(|(prefix, _)| self.sub_nodes.iter().find(|n| n.node_id == prefix))
                .map(|n| n.node_name.clone())
                .unwrap_or_else(|| def_node.clone());
            if target
                .as_ref()
                .is_some_and(|t| !t.matches_target(&identity_node, tid.as_deref()))
            {
                continue;
            }
            let node_name = if self.sub_nodes.is_empty() {
                def_node.clone()
            } else {
                tid.as_deref()
                    .and_then(|t| t.split_once(':').map(|(s, _)| s))
                    .filter(|s| !s.is_empty() && !s.chars().all(|c| c.is_ascii_digit()))
                    .map(str::to_string)
                    .unwrap_or_else(|| def_node.clone())
            };
            if let Some(ref nf) = filter.node {
                if !node_name
                    .to_ascii_lowercase()
                    .contains(&nf.to_ascii_lowercase())
                {
                    continue;
                }
            }
            let engine_name: String = r.get(0)?;
            let severity: String = r.get(1)?;
            let code: String = r.get(2)?;
            let message = safe_text(&r.get::<_, String>(4)?);
            if let Some(ref q) = filter.query {
                let ql = q.to_ascii_lowercase();
                if !engine_name.to_ascii_lowercase().contains(&ql)
                    && !severity.to_ascii_lowercase().contains(&ql)
                    && !code.to_ascii_lowercase().contains(&ql)
                    && !message.to_ascii_lowercase().contains(&ql)
                    && !matches_q(tid.as_deref(), &ql)
                {
                    continue;
                }
            }
            out.push(DiagnosticView {
                node_name,
                engine_name,
                severity,
                code,
                target_id: tid,
                message,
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

    pub fn diff(&self, opts: &crate::diff::DiffOptions) -> Result<crate::diff::DiffView> {
        anyhow::ensure!(
            self.caps.has_table("pod_comparisons"),
            "No saved Pod comparisons. Run analyze in a new output directory."
        );
        crate::diff::compute_diff(self, opts)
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
                    if let Some(val) = read_record_at(conn,base_dir, &p, Some(o), Some(l)) {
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
                    if let Ok(buf)=crate::result_store::read_range(conn,base_dir,&p,o.try_into()?,usize::try_from(l)?.min(4096)){
                        return Ok(json!({"blob_id":selector,"path":p,"byte_offset":o,"byte_length":l,"sha256":sha,
                            "preview_hex":hex::encode(&buf),"preview_text":safe_text(&String::from_utf8_lossy(&buf))}));
                    }
                }
            }
        }
        anyhow::bail!("No record or blob found matching '{selector}'")
    }

    pub fn inspect(&self, target: &str) -> Result<Value> {
        if target.starts_with("api:") {
            return self.inspect_api_usage(target);
        }
        if target.starts_with("isolation:") || target.starts_with("host-access:") {
            return self.inspect_isolation(target);
        }
        if target.starts_with("control:") {
            return self.inspect_control(target);
        }
        if let Ok(pd) = self.pod_detail(target) {
            return Ok(serde_json::to_value(pd)?);
        }
        if let Ok(proc_det) = self.process_detail(target) {
            return Ok(serde_json::to_value(proc_det)?);
        }
        if let Ok(nodes) = self.nodes() {
            if let Some(node) = nodes
                .into_iter()
                .find(|n| n.node_name.eq_ignore_ascii_case(target))
            {
                let pods = self
                    .pods(&QueryFilter {
                        all: true,
                        node: Some(node.node_name.clone()),
                        ..Default::default()
                    })
                    .unwrap_or_default();
                let inputs: Vec<InputEntry> = self
                    .artifacts()
                    .map(|a| {
                        a.inputs
                            .into_iter()
                            .filter(|i| {
                                i.input_id.starts_with(&format!("{}:", node.node_name))
                                    || !i.input_id.contains(':')
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                return Ok(json!({
                    "node": node,
                    "pods": pods,
                    "inputs": inputs,
                }));
            }
        }
        let mut exact_units = self.code(&QueryFilter {
            all: true,
            detail: true,
            query: Some(target.to_string()),
            ..Default::default()
        })?;
        exact_units.retain(|u| u.unit_id == target);
        if !exact_units.is_empty() {
            return Ok(serde_json::to_value(exact_units)?);
        }
        let mut exact_objs = self.objects(&QueryFilter {
            all: true,
            detail: true,
            query: Some(target.to_string()),
            ..Default::default()
        })?;
        exact_objs.retain(|o| o.object_id == target);
        if !exact_objs.is_empty() {
            return Ok(serde_json::to_value(exact_objs)?);
        }
        if let Ok(v) = self.raw_pointer(target) {
            return Ok(v);
        }
        // Fallback: function name match across code units
        let mut units = self.code(&QueryFilter {
            all: true,
            detail: true,
            query: Some(target.to_string()),
            ..Default::default()
        })?;
        units.retain(|u| u.name == target);
        if !units.is_empty() {
            return Ok(serde_json::to_value(units)?);
        }
        // Check file_id line
        if self.caps.has_table("kernel_files_dcache") {
            if let Ok((df, off, len, ln)) = self.conn.query_row(
                "SELECT detail_file, byte_offset, byte_length, line_number FROM kernel_files_dcache WHERE file_id = ?1 LIMIT 1",
                params![target],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i64>>(2)?, r.get::<_, Option<i64>>(3)?)),
            ) {
                if let Some(v) = read_record_at(&self.conn,&self.out_dir, &df, off, len) {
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
            "Inspect target '{target}' not found in {} (supports node, pod, PID/target_id, file_id, unit_id, object_id, record_id, blob_id)",
            self.out_dir.display()
        )
    }

    /// Return structured Section 01-08 forensic case dossier for a single pod.
    pub fn pod_case(&self, selector: &str) -> Result<PodCaseView> {
        self.pod_case_on_node(selector, None)
    }

    pub fn pod_case_on_node(&self, selector: &str, node: Option<&str>) -> Result<PodCaseView> {
        let key = selector.trim().to_ascii_lowercase();
        anyhow::ensure!(!key.is_empty(), "Empty Pod selector");
        let pods = self.pods(&QueryFilter {
            all: true,
            node: node.map(str::to_owned),
            ..Default::default()
        })?;
        let mut candidates = Vec::new();
        for pod in pods {
            if node.is_some_and(|n| !n.eq_ignore_ascii_case(&pod.node_name)) {
                continue;
            }
            let uid = pod.pod_uid.to_ascii_lowercase();
            let name = pod.pod_name.as_deref().unwrap_or("").to_ascii_lowercase();
            let qualified = format!(
                "{}/{}",
                pod.pod_namespace
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase(),
                name
            );
            let rank = if uid == key {
                0
            } else if qualified == key || name == key {
                1
            } else if uid.contains(&key) || name.contains(&key) {
                2
            } else {
                continue;
            };
            candidates.push((rank, pod));
        }
        let best = candidates
            .iter()
            .map(|(rank, _)| *rank)
            .min()
            .with_context(|| format!("No pod found matching '{selector}' in the selected scope"))?;
        candidates.retain(|(rank, _)| *rank == best);
        candidates.sort_by_key(|(_, p)| {
            (
                p.target_dump_count == 0,
                p.live_proc_count == 0,
                p.node_name.clone(),
                p.pod_uid.clone(),
            )
        });
        candidates.dedup_by(|a, b| a.1.node_name == b.1.node_name && a.1.pod_uid == b.1.pod_uid);
        anyhow::ensure!(
            candidates.len() == 1,
            "Ambiguous Pod '{}' ({} matches). Select a UID and node:\n{}{}",
            safe_text(selector),
            candidates.len(),
            candidates
                .iter()
                .take(8)
                .map(|(_, p)| format!(
                    "  {}/{} [{}; {} targets]  rrudrok show pod {} --node {}",
                    safe_text(p.pod_namespace.as_deref().unwrap_or("-")),
                    safe_text(p.pod_name.as_deref().unwrap_or("-")),
                    safe_text(&p.state),
                    p.target_dump_count,
                    safe_text(&p.pod_uid),
                    safe_text(&p.node_name)
                ))
                .collect::<Vec<_>>()
                .join("\n"),
            if candidates.len() > 8 {
                "\nMore matches: narrow the name or use --node."
            } else {
                ""
            }
        );
        let (_, pod) = candidates.pop().unwrap();
        if self.caps.has_table("pod_dossiers") {
            return self.stored_pod_case(&pod);
        }
        anyhow::bail!("No saved Pod dossier. Run analyze in a new output directory.")
    }

    fn stored_pod_case(&self, pod: &PodView) -> Result<PodCaseView> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT dossier_json FROM pod_dossiers WHERE node_name=?1 AND pod_uid=?2",
        )?;
        let raw: String = stmt
            .query_row(params![pod.node_name, pod.pod_uid], |r| r.get(0))
            .context("Stored Pod dossier unavailable")?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn cases(&self, filter: &QueryFilter) -> Result<Vec<PodCaseView>> {
        let pods = self.pods(filter)?;
        if self.caps.has_table("pod_dossiers") {
            return pods.iter().map(|p| self.stored_pod_case(p)).collect();
        }
        anyhow::bail!("No saved Pod dossiers. Run analyze in a new output directory.")
    }

    fn scope_for_node<'a>(
        &'a self,
        node_name: &str,
    ) -> (&'a Path, &'a Connection, &'a DbCapabilities) {
        if let Some(sub) = self.sub_nodes.iter().find(|s| s.node_name == node_name) {
            (sub.dir.as_path(), &sub.conn, &sub.caps)
        } else {
            (self.out_dir.as_path(), &self.conn, &self.caps)
        }
    }

    fn bare_process_key<'a>(&self, process_key: &'a str) -> &'a str {
        process_key
            .split_once(':')
            .and_then(|(slug, rest)| {
                if self.sub_nodes.iter().any(|s| s.node_id == slug) {
                    Some(rest)
                } else {
                    None
                }
            })
            .unwrap_or(process_key)
    }

    fn bare_target_id<'a>(&self, target_id: &'a str) -> &'a str {
        target_id
            .split_once(':')
            .and_then(|(slug, rest)| {
                if self.sub_nodes.iter().any(|s| s.node_id == slug) {
                    Some(rest)
                } else {
                    None
                }
            })
            .unwrap_or(target_id)
    }
}

/// Store Pod dossiers, timelines and comparison profiles. Version 10 also stores each
/// Pod comparison and the completed account and image correlations before publication.
pub fn materialize_schema_v9_views(out_dir: &Path, conn: &mut Connection) -> Result<()> {
    materialize_schema_v9_views_at(out_dir, &out_dir.join("analysis.db"), conn)
}

pub(crate) fn materialize_schema_v9_views_at(
    out_dir: &Path,
    db_path: &Path,
    conn: &mut Connection,
) -> Result<()> {
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    let (diff_profiles, timeline_rows, dossiers, account_chains, image_flows) = {
        let reader = AnalysisReader::open_staging_catalog(out_dir, db_path)?;
        let diff_profiles = crate::diff::extract_pod_diff_profiles(&reader)?;
        let timeline_rows = reader.compute_timeline_rows()?;
        let all_pods = reader.pods(&QueryFilter {
            all: true,
            ..Default::default()
        })?;
        let shared = PodCaseShared::load(&reader)?;
        let mut dossiers = Vec::with_capacity(all_pods.len());
        for pod in all_pods {
            let case = reader.build_pod_case(pod.clone(), Some(&shared))?;
            let dossier_json = serde_json::to_string(&case)?;
            dossiers.push((
                pod.node_name,
                pod.pod_uid,
                pod.pod_name,
                pod.pod_namespace,
                dossier_json,
            ));
        }
        let (account_chains, image_flows) = if reader.caps.user_version >= 10 {
            let filter = QueryFilter {
                all: true,
                detail: true,
                ..Default::default()
            };
            (
                reader.derive_account_chains(&filter)?,
                reader.derive_image_flows(&filter)?,
            )
        } else {
            (Vec::new(), Vec::new())
        };
        (
            diff_profiles,
            timeline_rows,
            dossiers,
            account_chains,
            image_flows,
        )
    };

    let tx = conn.transaction()?;
    let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version >= 10 {
        crate::diff::store_comparisons(&tx, &diff_profiles)?;
        tx.execute("DELETE FROM service_account_chains", [])?;
        let mut accounts = tx.prepare("INSERT INTO service_account_chains VALUES(?,?,?,?,?,?)")?;
        for (i, row) in account_chains.into_iter().enumerate() {
            accounts.execute(params![
                i,
                row.source_request.node_name,
                row.namespace,
                row.new_account_candidate,
                row.source_request.capture_id,
                serde_json::to_string(&row)?
            ])?;
        }
        tx.execute("DELETE FROM workload_image_flows", [])?;
        let mut images = tx.prepare("INSERT INTO workload_image_flows VALUES(?,?,?,?,?)")?;
        for (i, row) in image_flows.into_iter().enumerate() {
            images.execute(params![
                i,
                row.node_name,
                row.workload.pod_uid,
                row.workload.pod_name,
                serde_json::to_string(&row)?
            ])?;
        }
    }
    tx.execute("DELETE FROM pod_diff_profiles", [])?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO pod_diff_profiles(
                node_name, pod_uid, pod_name, pod_namespace, state, workload_stem, anomaly_score, profile_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for prof in diff_profiles {
            let profile_json = serde_json::to_string(&prof)?;
            stmt.execute(params![
                prof.pod_ref.node_name,
                prof.pod_ref.pod_uid,
                prof.pod_ref.pod_name,
                prof.pod_ref.pod_namespace,
                prof.pod_ref.state,
                prof.workload_stem,
                prof.anomaly_score as i64,
                profile_json,
            ])?;
        }
    }

    tx.execute("DELETE FROM timeline_events", [])?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO timeline_events(
                clock_domain, timestamp_raw, timestamp_display, node_name,
                pod_uid, pod_name, host_pid, host_tgid,
                kind, visibility_scope, summary, time_basis
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        for r in timeline_rows {
            stmt.execute(params![
                r.entry.clock_domain,
                r.entry.timestamp_raw,
                r.entry.timestamp_display,
                r.entry.node_name,
                r.pod_uid,
                r.pod_name,
                r.host_pid,
                r.host_tgid,
                r.entry.kind,
                r.visibility_scope,
                r.entry.summary,
                r.entry.time_basis,
            ])?;
        }
    }

    tx.execute("DELETE FROM pod_dossiers", [])?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR REPLACE INTO pod_dossiers(
                node_name, pod_uid, pod_name, pod_namespace, dossier_json
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for (node_name, pod_uid, pod_name, pod_ns, dossier_json) in dossiers {
            stmt.execute(params![node_name, pod_uid, pod_name, pod_ns, dossier_json])?;
        }
    }

    // Publish dashboard views independently of the ATT&CK evaluation on v10.
    if version != 10 {
        tx.execute_batch("INSERT OR REPLACE INTO storage_state(key,value) VALUES ('view_state','complete'),('catalog_complete','1')")?;
    } else {
        tx.execute_batch("INSERT OR REPLACE INTO storage_state(key,value) VALUES ('dashboard_view_state','complete')")?;
    }
    tx.commit()?;
    Ok(())
}

impl AnalysisReader {
    fn build_pod_case(&self, pod: PodView, shared: Option<&PodCaseShared>) -> Result<PodCaseView> {
        let owned_shared;
        let sh = match shared {
            Some(s) => s,
            None => {
                owned_shared = PodCaseShared::load(self)?;
                &owned_shared
            }
        };

        let (base_dir, conn, caps) = self.scope_for_node(&pod.node_name);

        // [01] Capture window & policy boundary
        let (capture_window_start, capture_window_end, clock_domain, mut capture_boundary) =
            read_capture_boundary(conn, caps, &self.conn, &self.caps, &pod);

        let pod_procs: Vec<ProcessView> = sh
            .processes
            .iter()
            .filter(|pr| {
                pr.node_name == pod.node_name && pr.pod_uid.as_deref() == Some(pod.pod_uid.as_str())
            })
            .cloned()
            .collect();

        let pod_pids: HashSet<i64> = pod_procs.iter().map(|p| p.host_pid).collect();
        let pod_pkeys: HashSet<String> = pod_procs
            .iter()
            .map(|p| self.bare_process_key(&p.process_key).to_string())
            .collect();
        let pod_tids: HashMap<String, (String, Option<String>)> = pod_procs
            .iter()
            .filter_map(|p| {
                p.target_id.as_deref().map(|t| {
                    (
                        self.bare_target_id(t).to_string(),
                        (p.comm.clone(), p.runtime_family.clone()),
                    )
                })
            })
            .collect();
        let pod_containers: HashSet<String> = pod_procs
            .iter()
            .filter_map(|p| p.container_id.clone())
            .collect();

        // Check kernel_thread_activities and kernel_code_anomalies for pod processes
        let mut activities_by_pk: HashMap<String, Vec<ThreadActivityDetail>> = HashMap::new();
        if caps.has_table("kernel_thread_activities") {
            let has_ext = caps.has_col("kernel_thread_activities", "vma_path");
            let sql = if has_ext {
                "SELECT process_key, tid, syscall_name, syscall_status, vma_path, backing_status, target_fd
                 FROM kernel_thread_activities ORDER BY tid"
            } else {
                "SELECT process_key, tid, syscall_name, syscall_status, NULL, NULL, target_fd
                 FROM kernel_thread_activities ORDER BY tid"
            };
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let pk: String = r.get(0).unwrap_or_default();
                        if !pod_pkeys.contains(&pk) {
                            continue;
                        }
                        activities_by_pk
                            .entry(pk)
                            .or_default()
                            .push(ThreadActivityDetail {
                                tid: r.get(1).unwrap_or(0),
                                syscall_name: r.get(2).unwrap_or(None),
                                syscall_status: r.get(3).unwrap_or(None),
                                vma_path: r
                                    .get::<_, Option<String>>(4)
                                    .unwrap_or(None)
                                    .map(|s| safe_text(&s)),
                                backing_status: r.get(5).unwrap_or(None),
                                target_fd: r.get(6).unwrap_or(None),
                            });
                    }
                }
            }
        }

        let mut anomalies_by_pid: HashMap<i64, Vec<CodeAnomalyEntry>> = HashMap::new();
        if caps.has_table("kernel_code_anomalies") {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT host_pid, comm, pod_uid, kind, vma_start, vma_end, perms, backing_path, COALESCE(modified_pages, 0), preview_hex, detail_json
                 FROM kernel_code_anomalies ORDER BY host_pid, vma_start",
            ) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let hpid: i64 = r.get(0).unwrap_or(0);
                        let row_uid: Option<String> = r.get(2).unwrap_or(None);
                        let matches = row_uid.as_deref() == Some(pod.pod_uid.as_str())
                            || pod_pids.contains(&hpid);
                        if !matches {
                            continue;
                        }
                        let detail_s: Option<String> = r.get(10).unwrap_or(None);
                        anomalies_by_pid.entry(hpid).or_default().push(CodeAnomalyEntry {
                            host_pid: hpid,
                            comm: safe_text(&r.get::<_, String>(1).unwrap_or_default()),
                            kind: r.get(3).unwrap_or_default(),
                            vma_start: r.get(4).unwrap_or_default(),
                            vma_end: r.get(5).unwrap_or_default(),
                            perms: r.get(6).unwrap_or_default(),
                            backing_path: r.get::<_, Option<String>>(7).unwrap_or(None).map(|s| safe_text(&s)),
                            modified_pages: r.get(8).unwrap_or(0),
                            preview_hex: r.get(9).unwrap_or(None),
                            detail: detail_s.as_deref().and_then(|s| serde_json::from_str(s).ok()),
                        });
                    }
                }
            }
        }

        // [03] Processes with unmasked (control-char escaped) cmdline / environ / syscalls / anomalies
        let mut case_processes = Vec::with_capacity(pod_procs.len());
        for pr in pod_procs {
            let bare_pk = self.bare_process_key(&pr.process_key).to_string();
            let id_rec = if caps.has_table("record_refs") {
                let rid = format!("kernel:proc:{bare_pk}:identity");
                conn.query_row(
                    "SELECT path, byte_offset, byte_length FROM record_refs WHERE record_id = ?1 LIMIT 1",
                    params![rid],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
                )
                .ok()
                .and_then(|(p, o, l)| read_record_at(conn,base_dir, &p, Some(o), Some(l)))
            } else {
                None
            };

            let exe_path = id_rec
                .as_ref()
                .and_then(|v| v.get("exe_path"))
                .and_then(|v| v.as_str())
                .map(safe_text);
            let strings = |field: &str| -> Vec<String> {
                id_rec
                    .as_ref()
                    .and_then(|v| v[field].as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(safe_text))
                    .collect()
            };
            let active_syscalls = activities_by_pk.remove(&bare_pk).unwrap_or_default();
            let code_anomalies = anomalies_by_pid.remove(&pr.host_pid).unwrap_or_default();
            case_processes.push(CaseProcessEntry {
                process: pr,
                exe_path,
                cmdline: strings("argv"),
                stack_argv: strings("stack_argv"),
                environ: strings("environ"),
                active_syscalls,
                code_anomalies,
            });
        }

        // [02] SLAB Decay Audit
        let slab_decay = load_pod_slab_decay(conn, caps, &pod, &pod_pids, &pod_containers);
        let mut all_dead_pids: HashSet<i64> = pod_pids.clone();
        for sd in &slab_decay {
            if let Some(pid) = sd.host_pid {
                all_dead_pids.insert(pid);
            }
        }

        let slab_namespaces: Vec<SlabNamespaceView> = sh
            .slab_namespaces
            .iter()
            .filter(|ns| {
                ns.node_name == pod.node_name
                    && ((pod.netns_inum.is_some() && ns.netns_inum == pod.netns_inum)
                        || (pod.mntns_inum.is_some() && ns.mntns_inum == pod.mntns_inum)
                        || pod
                            .pod_name
                            .as_deref()
                            .map(|pn| ns.nodename.as_deref() == Some(pn))
                            .unwrap_or(false))
            })
            .cloned()
            .collect();

        // [04] PTY / TTY + Syscall buffers
        let mut tty_buffers = Vec::new();
        if caps.has_table("kernel_tty_buffers") {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT tty_address, tty_name, driver_name, pgrp_pid, session_pid, owner_pids_json, pod_uid,
                        source, read_buf_utf8, echo_buf_utf8, flip_active_utf8, flip_free_residual_utf8, COALESCE(recovered_bytes, 0)
                 FROM kernel_tty_buffers ORDER BY id",
            ) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let owner_json: Option<String> = r.get(5).unwrap_or(None);
                        let owner_pids: Vec<i64> = owner_json
                            .as_deref()
                            .and_then(|s| serde_json::from_str(s).ok())
                            .unwrap_or_default();
                        let pgrp: Option<i64> = r.get(3).unwrap_or(None);
                        let sid: Option<i64> = r.get(4).unwrap_or(None);
                        let row_uid: Option<String> = r.get(6).unwrap_or(None);
                        let matches = row_uid.as_deref() == Some(pod.pod_uid.as_str())
                            || owner_pids.iter().any(|p| all_dead_pids.contains(p))
                            || pgrp.map(|p| all_dead_pids.contains(&p)).unwrap_or(false)
                            || sid.map(|p| all_dead_pids.contains(&p)).unwrap_or(false);
                        if !matches {
                            continue;
                        }
                        tty_buffers.push(TtyRecoveryEntry {
                            node_name: pod.node_name.clone(),
                            tty_address: r.get(0).unwrap_or_default(),
                            tty_name: safe_text(&r.get::<_, String>(1).unwrap_or_default()),
                            driver_name: r.get::<_, Option<String>>(2).unwrap_or(None).map(|s| safe_text(&s)),
                            pgrp_pid: pgrp,
                            session_pid: sid,
                            owner_pids,
                            source: r.get(7).unwrap_or_default(),
                            read_buf_utf8: r.get::<_, Option<String>>(8).unwrap_or(None).map(|s| safe_text(&s)),
                            echo_buf_utf8: r.get::<_, Option<String>>(9).unwrap_or(None).map(|s| safe_text(&s)),
                            flip_active_utf8: r.get::<_, Option<String>>(10).unwrap_or(None).map(|s| safe_text(&s)),
                            flip_free_residual_utf8: r.get::<_, Option<String>>(11).unwrap_or(None).map(|s| safe_text(&s)),
                            recovered_bytes: r.get(12).unwrap_or(0),
                        });
                    }
                }
            }
        }

        let mut syscall_buffers = Vec::new();
        if caps.has_table("kernel_syscall_buffers") {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT process_key, tid, fd, argument, role, requested_bytes, recovered_bytes, preview_utf8
                 FROM kernel_syscall_buffers ORDER BY id",
            ) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let pk: String = r.get(0).unwrap_or_default();
                        if !pod_pkeys.contains(&pk) {
                            continue;
                        }
                        syscall_buffers.push(SyscallBufferView {
                            node_name: pod.node_name.clone(),
                            process_key: pk,
                            tid: r.get(1).unwrap_or(0),
                            fd: r.get(2).unwrap_or(None),
                            argument: r.get(3).unwrap_or(None),
                            role: r.get(4).unwrap_or(None),
                            requested_bytes: r.get(5).unwrap_or(None),
                            recovered_bytes: r.get(6).unwrap_or(None),
                            preview_utf8: r.get::<_, Option<String>>(7).unwrap_or(None).map(|s| safe_text(&s)),
                        });
                    }
                }
            }
        }

        // [05] Runtime decoded state (Go `go_value`, Rust `HashMap`/`dyn`/`Tokio`, C/C++)
        let obj_links = load_object_links_index(conn, caps);
        let mut runtime_roots = Vec::new();
        let mut target_ids: Vec<_> = pod_tids.keys().collect();
        target_ids.sort_unstable();
        for t in target_ids {
            if let Some(rs) = obj_links.roots_by_target.get(t) {
                runtime_roots.extend(rs.iter().cloned());
            }
        }
        let mut evidence_links = Vec::new();
        if caps.has_table("evidence_links") && (!pod_tids.is_empty() || !pod_pkeys.is_empty()) {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT link_id, engine, source_id, target_id, relationship, status
                 FROM evidence_links ORDER BY source_id, link_id",
            ) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let sid: String = r.get(2).unwrap_or_default();
                        let tgt: String = r.get(3).unwrap_or_default();
                        if pod_tids.contains_key(&sid)
                            || pod_pkeys.contains(&sid)
                            || pod_tids.contains_key(&tgt)
                        {
                            evidence_links.push(json!({
                                "link_id": r.get::<_, String>(0).unwrap_or_default(),
                                "engine": r.get::<_, String>(1).unwrap_or_default(),
                                "source_id": sid,
                                "target_id": tgt,
                                "relationship": r.get::<_, String>(4).unwrap_or_default(),
                                "status": r.get::<_, String>(5).unwrap_or_default(),
                            }));
                        }
                    }
                }
            }
        }
        let mut runtime_objects = Vec::new();
        let mut filtered_boilerplate_objects = 0usize;
        if caps.has_table("runtime_objects") && !pod_tids.is_empty() {
            let join_records = caps.has_table("record_refs");
            let sql = if join_records {
                "SELECT ro.object_id, ro.target_id, ro.address, ro.type_name, ro.object_kind, ro.status, rr.path, rr.byte_offset, rr.byte_length
                 FROM runtime_objects ro
                 LEFT JOIN record_refs rr ON rr.record_id = ro.record_id
                 ORDER BY ro.target_id, ro.object_kind, ro.object_id"
            } else {
                "SELECT object_id, target_id, address, type_name, object_kind, status, NULL, NULL, NULL
                 FROM runtime_objects ORDER BY target_id, object_kind, object_id"
            };
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let oid: String = r.get(0).unwrap_or_default();
                        let tid: String = r.get(1).unwrap_or_default();
                        let Some((pcomm, prt_family)) = pod_tids.get(&tid) else {
                            continue;
                        };
                        let okind: String = r.get(4).unwrap_or_default();
                        let tname = r
                            .get::<_, Option<String>>(3)
                            .unwrap_or(None)
                            .map(|s| safe_text(&s));
                        if is_runtime_boilerplate_object(&okind, tname.as_deref()) {
                            filtered_boilerplate_objects += 1;
                            continue;
                        }
                        let detail = if let (Ok(Some(p)), Ok(Some(o)), Ok(Some(l))) = (
                            r.get::<_, Option<String>>(6),
                            r.get::<_, Option<i64>>(7),
                            r.get::<_, Option<i64>>(8),
                        ) {
                            read_record_at(conn, base_dir, &p, Some(o), Some(l))
                        } else {
                            None
                        };
                        let summary_text = summarize_runtime_object_detail(
                            &okind,
                            tname.as_deref(),
                            detail.as_ref(),
                        );
                        let roots = obj_links
                            .roots_by_target_obj
                            .get(&(tid.clone(), oid.clone()))
                            .cloned()
                            .unwrap_or_default();
                        let resource_bindings = obj_links
                            .bindings_by_target_obj
                            .get(&(tid.clone(), oid.clone()))
                            .cloned()
                            .unwrap_or_default();
                        runtime_objects.push(CaseRuntimeObjectEntry {
                            target_id: tid,
                            comm: Some(pcomm.clone()),
                            runtime_family: prt_family.clone(),
                            object_id: oid,
                            address: decode_be_u64_blob(r.get(2).unwrap_or(None)),
                            type_name: tname,
                            object_kind: okind,
                            status: r.get(5).unwrap_or_default(),
                            summary_text,
                            roots,
                            resource_bindings,
                            detail,
                        });
                    }
                }
            }
        }
        // Put structured recovered values first (Go `go_value` & Rust maps/dyn/tokio before raw string noise)
        runtime_objects.sort_by_key(|o| {
            let rank = match o.object_kind.as_str() {
                "go_value" => 0,
                "rust_hashmap" | "rust_box_dyn" | "rust_arc_dyn" | "rust_ref_dyn" => 1,
                "rust_tokio_task" => 2,
                "cpp_vtable_instance" => 3,
                "rust_vec" => 4,
                "rust_string" => 5,
                _ => 6,
            };
            (rank, o.target_id.clone(), o.object_id.clone())
        });

        let mut goroutines_total = 0usize;
        if caps.has_table("goroutines") && !pod_tids.is_empty() {
            if let Ok(mut stmt) = conn.prepare("SELECT target_id FROM goroutines") {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let Ok(tid) = r.get::<_, String>(0) {
                            if pod_tids.contains_key(&tid) {
                                goroutines_total += 1;
                            }
                        }
                    }
                }
            }
        }
        let mut code_units_total = 0usize;
        if caps.has_table("code_units") && !pod_tids.is_empty() {
            if let Ok(mut stmt) = conn.prepare("SELECT target_id FROM code_units") {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        if let Ok(tid) = r.get::<_, String>(0) {
                            if pod_tids.contains_key(&tid) {
                                code_units_total += 1;
                            }
                        }
                    }
                }
            }
        }

        // [06] Network sockets, TIME_WAIT & horizontal relations
        let mut sockets: Vec<SocketView> = sh
            .sockets
            .iter()
            .filter(|s| {
                s.node_name == pod.node_name
                    && (s.owner_pids.iter().any(|p| all_dead_pids.contains(p))
                        || (pod.netns_inum.is_some() && s.netns_inum == pod.netns_inum))
            })
            .cloned()
            .collect();
        sockets.sort_by(|a, b| a.sock_address.cmp(&b.sock_address));
        let timewait_sockets: Vec<TimewaitView> = sh
            .timewait_sockets
            .iter()
            .filter(|tw| {
                tw.node_name == pod.node_name
                    && ((pod.netns_inum.is_some() && tw.netns_inum == pod.netns_inum)
                        || (pod.pod_ip.is_some() && tw.src_ip == pod.pod_ip))
            })
            .cloned()
            .collect();
        let relations: Vec<HorizontalRelationView> = sh
            .relations
            .iter()
            .filter(|r| {
                r.src_pod_uid.as_deref() == Some(pod.pod_uid.as_str())
                    || r.dst_pod_uid.as_deref() == Some(pod.pod_uid.as_str())
                    || (r.src_node.as_deref() == Some(pod.node_name.as_str())
                        && r.src_pid
                            .map(|p| all_dead_pids.contains(&p))
                            .unwrap_or(false))
                    || (r.dst_node.as_deref() == Some(pod.node_name.as_str())
                        && r.dst_pid
                            .map(|p| all_dead_pids.contains(&p))
                            .unwrap_or(false))
            })
            .cloned()
            .collect();

        // [07] VFS / dcache residuals & carved artifacts (daemon core / OOM / loader)
        let uid_underscore = pod.pod_uid.replace('-', "_");
        let vfs_residuals: Vec<VfsView> = sh
            .vfs_residuals
            .iter()
            .filter(|v| {
                if v.node_name != pod.node_name {
                    return false;
                }
                let Some(ref path) = v.path else {
                    return false;
                };
                path.contains(&pod.pod_uid)
                    || path.contains(&uid_underscore)
                    || pod
                        .pod_name
                        .as_deref()
                        .filter(|n| n.len() >= 4)
                        .map(|n| path.contains(n))
                        .unwrap_or(false)
                    || pod_containers
                        .iter()
                        .filter(|c| c.len() >= 12)
                        .any(|c| path.contains(&c[..12]))
            })
            .cloned()
            .collect();

        let mut carved_artifacts = Vec::new();
        if caps.has_table("carved_artifacts") {
            if let Ok(mut stmt) = conn.prepare(
                "SELECT kind, source, pod_uid, pod_name, pod_namespace, container_id, host_pid, address_or_path, text_preview, detail_json
                 FROM carved_artifacts ORDER BY id",
            ) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(r)) = rows.next() {
                        let r_uid: Option<String> = r.get(2).unwrap_or(None);
                        let r_name: Option<String> = r.get(3).unwrap_or(None);
                        let r_ns: Option<String> = r.get(4).unwrap_or(None);
                        let r_cid: Option<String> = r.get(5).unwrap_or(None);
                        let r_pid: Option<i64> = r.get(6).unwrap_or(None);
                        let matches = r_uid.as_deref() == Some(pod.pod_uid.as_str())
                            || r_pid.map(|p| all_dead_pids.contains(&p)).unwrap_or(false)
                            || (pod.pod_name.is_some()
                                && r_name == pod.pod_name
                                && (r_ns.is_none() || r_ns == pod.pod_namespace))
                            || r_cid
                                .as_deref()
                                .map(|c| pod_containers.contains(c))
                                .unwrap_or(false);
                        if !matches {
                            continue;
                        }
                        let detail_s: Option<String> = r.get(9).unwrap_or(None);
                        carved_artifacts.push(CarvedArtifactView {
                            node_name: pod.node_name.clone(),
                            kind: r.get(0).unwrap_or_default(),
                            source: r.get(1).unwrap_or_default(),
                            pod_uid: r_uid,
                            pod_name: r_name.map(|s| safe_text(&s)),
                            pod_namespace: r_ns.map(|s| safe_text(&s)),
                            container_id: r_cid,
                            host_pid: r_pid,
                            address_or_path: r.get::<_, Option<String>>(7).unwrap_or(None).map(|s| safe_text(&s)),
                            text_preview: r.get::<_, Option<String>>(8).unwrap_or(None).map(|s| safe_text(&s)),
                            detail: detail_s.as_deref().and_then(|s| serde_json::from_str(s).ok()),
                        });
                    }
                }
            }
        }
        capture_boundary.carved_count = carved_artifacts.len();

        // [08] Evidence gaps & provenance
        let evidence_gaps = build_pod_evidence_gaps(
            &pod,
            &capture_boundary,
            &slab_decay,
            &tty_buffers,
            &relations,
            &pod_tids,
            conn,
            caps,
        );

        let norm_pod_uid =
            normalize_pod_uid(Some(&pod.pod_uid)).unwrap_or_else(|| pod.pod_uid.clone());
        let uid_eq = |opt: Option<&str>| -> bool {
            normalize_pod_uid(opt).as_deref() == Some(norm_pod_uid.as_str())
        };
        let chains: Vec<ChainView> = sh
            .chains
            .iter()
            .filter(|c| uid_eq(c.src_pod_uid.as_deref()) || uid_eq(c.dst_pod_uid.as_deref()))
            .cloned()
            .collect();
        let secrets: Vec<SecretLineageView> = sh
            .secrets
            .iter()
            .filter(|s| {
                uid_eq(s.origin_pod_uid.as_deref())
                    || uid_eq(s.jwt_pod_uid.as_deref())
                    || s.sightings.iter().any(|sg| uid_eq(sg.pod_uid.as_deref()))
            })
            .cloned()
            .collect();
        let sessions: Vec<SessionBufferView> = sh
            .sessions
            .iter()
            .filter(|s| uid_eq(s.pod_uid.as_deref()) || uid_eq(s.peer_pod_uid.as_deref()))
            .cloned()
            .collect();
        let drift_files: Vec<DriftFileView> = sh
            .drift_files
            .iter()
            .filter(|d| uid_eq(d.pod_uid.as_deref()))
            .cloned()
            .collect();

        let control = self.control_sockets(&QueryFilter {
            pod: Some(pod.pod_uid.clone()),
            node: Some(pod.node_name.clone()),
            all: true,
            detail: true,
            ..Default::default()
        })?;
        let isolation_filter = QueryFilter {
            pod: Some(pod.pod_uid.clone()),
            node: Some(pod.node_name.clone()),
            all: true,
            detail: true,
            ..Default::default()
        };
        let share_host = self.isolation(&isolation_filter)?;
        let host_access = self.host_access(&isolation_filter)?;
        let api = self.api_usage(&isolation_filter, None, None)?;
        Ok(PodCaseView {
            api,
            share_host,
            host_access,
            control,
            pod,
            capture_window_start,
            capture_window_end,
            clock_domain,
            capture_boundary,
            slab_decay,
            slab_namespaces,
            processes: case_processes,
            tty_buffers,
            syscall_buffers,
            runtime_objects,
            runtime_roots,
            evidence_links,
            goroutines_total,
            code_units_total,
            sockets,
            timewait_sockets,
            relations,
            vfs_residuals,
            carved_artifacts,
            evidence_gaps,
            filtered_boilerplate_objects,
            chains,
            secrets,
            sessions,
            drift_files,
        })
    }
}

struct PodCaseShared {
    processes: Vec<ProcessView>,
    relations: Vec<HorizontalRelationView>,
    slab_namespaces: Vec<SlabNamespaceView>,
    sockets: Vec<SocketView>,
    timewait_sockets: Vec<TimewaitView>,
    vfs_residuals: Vec<VfsView>,
    chains: Vec<ChainView>,
    secrets: Vec<SecretLineageView>,
    sessions: Vec<SessionBufferView>,
    drift_files: Vec<DriftFileView>,
}

impl PodCaseShared {
    fn load(reader: &AnalysisReader) -> Result<Self> {
        let all = QueryFilter {
            all: true,
            ..Default::default()
        };
        let net = reader.net(&all)?;
        let slab = reader.slab(&all)?;
        Ok(Self {
            processes: reader.processes(&all)?,
            relations: reader.between(&all)?.relations,
            slab_namespaces: slab.namespaces,
            sockets: net.sockets,
            timewait_sockets: net.timewait_sockets,
            vfs_residuals: reader.vfs(&all)?,
            chains: reader.chains(&all)?,
            secrets: reader.secrets(&all)?,
            sessions: reader.sessions(&all)?,
            drift_files: reader.drift(&all)?,
        })
    }
}

fn read_capture_boundary(
    node_conn: &Connection,
    node_caps: &DbCapabilities,
    root_conn: &Connection,
    root_caps: &DbCapabilities,
    pod: &PodView,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    CaptureBoundarySummary,
) {
    let mut start = None;
    let mut end = None;
    let mut domain = None;
    let mut summary = CaptureBoundarySummary {
        matched_cores: pod.target_dump_count.max(0) as usize,
        ..Default::default()
    };

    for (conn, caps) in [(node_conn, node_caps), (root_conn, root_caps)] {
        if !caps.has_table("capture_nodes") {
            continue;
        }
        let has_pol = caps.has_col("capture_nodes", "policy_summary_json");
        let sql = if has_pol {
            "SELECT capture_started_utc, capture_finished_utc, capture_policy, policy_summary_json
             FROM capture_nodes WHERE node_name = ?1 LIMIT 1"
        } else {
            "SELECT capture_started_utc, capture_finished_utc, capture_policy, NULL
             FROM capture_nodes WHERE node_name = ?1 LIMIT 1"
        };
        if let Ok((sraw, eraw, cpol, pjson)) = conn.query_row(sql, params![pod.node_name], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        }) {
            let (dom, sdisp) = format_capture_timestamp(sraw.as_deref());
            let (_, edisp) = format_capture_timestamp(eraw.as_deref());
            if start.is_none() && !sdisp.is_empty() {
                start = Some(sdisp);
            }
            if end.is_none() && !edisp.is_empty() {
                end = Some(edisp);
            }
            if domain.is_none() {
                domain = dom.map(str::to_string);
            }
            if let Some(ref pol_str) = pjson {
                if let Ok(v) = serde_json::from_str::<Value>(pol_str) {
                    let pstat = v
                        .get("policy_status")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default();
                    let prof = v
                        .get("profile")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default();
                    if summary.policy_mode.is_empty() {
                        summary.policy_mode = match (pstat.is_empty(), prof.is_empty()) {
                            (false, false) => format!("{pstat} ({prof})"),
                            (false, true) => pstat.to_string(),
                            (true, false) => prof.to_string(),
                            (true, true) => cpol.unwrap_or_else(|| "UNSPECIFIED".to_string()),
                        };
                    }
                    summary.excluded_anon_pages = v
                        .get("excluded_anon_pages")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(summary.excluded_anon_pages);
                    summary.excluded_buddy_free_pages = v
                        .get("excluded_buddy_free_pages")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(summary.excluded_buddy_free_pages);
                    summary.captured_slab_pages = v
                        .get("captured_slab_pages")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(summary.captured_slab_pages);
                    summary.captured_pagecache_pages = v
                        .get("captured_pagecache_pages")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(summary.captured_pagecache_pages);
                    if summary.policy_note.is_none() {
                        summary.policy_note = v
                            .get("policy_note")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                    }
                }
            } else if summary.policy_mode.is_empty() {
                if let Some(cp) = cpol {
                    if !cp.is_empty() {
                        summary.policy_mode = cp;
                    }
                }
            }
            if start.is_some() && !summary.policy_mode.is_empty() {
                break;
            }
        }
    }

    if summary.policy_mode.is_empty() {
        summary.policy_mode = if pod.sandbox_status.as_deref() == Some("POLICY_BOUNDARY_ONLY") {
            "POLICY_EXCLUDED".to_string()
        } else if node_caps.has_table("capture_nodes") {
            "STANDARD".to_string()
        } else {
            "v2_schema".to_string()
        };
    }

    if pod.sandbox_status.as_deref() == Some("POLICY_BOUNDARY_ONLY") {
        if let Some(ref ns) = pod.pod_namespace {
            if !summary.excluded_namespaces.contains(ns) {
                summary.excluded_namespaces.push(ns.clone());
            }
        }
    }

    if node_caps.has_table("inputs") {
        if let Ok(cnt) = node_conn.query_row(
            "SELECT COUNT(*) FROM inputs WHERE input_kind IN ('daemon_core', 'core_daemon')",
            [],
            |r| r.get::<_, i64>(0),
        ) {
            if cnt > 0 {
                summary.daemon_core_supplied = true;
            }
        }
    }
    if !summary.daemon_core_supplied && node_caps.has_table("carved_artifacts") {
        if let Ok(cnt) = node_conn.query_row(
            "SELECT COUNT(*) FROM carved_artifacts WHERE source = 'daemon_core'",
            [],
            |r| r.get::<_, i64>(0),
        ) {
            if cnt > 0 {
                summary.daemon_core_supplied = true;
            }
        }
    }

    (start, end, domain, summary)
}

fn load_pod_slab_decay(
    conn: &Connection,
    caps: &DbCapabilities,
    pod: &PodView,
    pod_pids: &HashSet<i64>,
    pod_containers: &HashSet<String>,
) -> Vec<SlabDecayEntry> {
    let mut out = Vec::new();
    if !caps.has_table("slab_dead_tasks") {
        return out;
    }
    let has_fields_json = caps.has_col("slab_dead_tasks", "fields_json");
    let sql = if has_fields_json {
        "SELECT node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns,
                parent_comm, pod_uid, pod_name, container_id, cgroup_path, COALESCE(spoofed_kthread, 0), fields_json
         FROM slab_dead_tasks ORDER BY start_boottime_ns, host_pid"
    } else {
        "SELECT node_name, task_address, host_pid, host_tgid, comm, state, exit_code, start_boottime_ns,
                parent_comm, pod_uid, pod_name, container_id, cgroup_path, COALESCE(spoofed_kthread, 0), NULL
         FROM slab_dead_tasks ORDER BY start_boottime_ns, host_pid"
    };
    let Ok(mut stmt) = conn.prepare(sql) else {
        return out;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return out;
    };

    const DECAY_KEYS: [&str; 9] = [
        "mm",
        "active_mm",
        "fs",
        "files",
        "nsproxy",
        "signal",
        "sighand",
        "cred",
        "real_parent",
    ];

    while let Ok(Some(r)) = rows.next() {
        let row_node: String = r.get(0).unwrap_or_default();
        if row_node != pod.node_name {
            continue;
        }
        let hpid: Option<i64> = r.get(2).unwrap_or(None);
        let row_uid: Option<String> = r.get(9).unwrap_or(None);
        let row_cid: Option<String> = r.get(11).unwrap_or(None);
        let row_cg: Option<String> = r.get(12).unwrap_or(None);
        let matches = row_uid.as_deref() == Some(pod.pod_uid.as_str())
            || hpid.map(|p| pod_pids.contains(&p)).unwrap_or(false)
            || row_cid
                .as_deref()
                .map(|c| pod_containers.contains(c))
                .unwrap_or(false)
            || row_cg
                .as_deref()
                .map(|cg| cg.contains(&pod.pod_uid) || cg.contains(&pod.pod_uid.replace('-', "_")))
                .unwrap_or(false);
        if !matches {
            continue;
        }

        let exit_code: Option<i64> = r.get(6).unwrap_or(None);
        let fields_raw: Option<String> = r.get(14).unwrap_or(None);
        let fields_val = fields_raw
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());

        let mut fields = Vec::with_capacity(DECAY_KEYS.len());
        let mut live_fields_mask = 0i64;
        let mut intact_count = 0usize;
        for (idx, k) in DECAY_KEYS.iter().enumerate() {
            let val_str = fields_val
                .as_ref()
                .and_then(|v| v.get(*k))
                .and_then(|v| v.as_str())
                .unwrap_or("UNKNOWN")
                .to_string();
            let intact = !val_str.is_empty() && val_str != "ZEROED" && val_str != "UNKNOWN";
            if intact {
                live_fields_mask |= 1i64 << idx;
                intact_count += 1;
            }
            fields.push(SlabDecayField {
                name: (*k).to_string(),
                intact,
                value: val_str,
            });
        }

        let term_signal = fields_val
            .as_ref()
            .and_then(|v| v.get("term_signal"))
            .and_then(|v| v.as_i64())
            .or_else(|| exit_code.map(|ec| ec & 0x7f).filter(|&s| s > 0));
        let exit_status = fields_val
            .as_ref()
            .and_then(|v| v.get("exit_status"))
            .and_then(|v| v.as_i64())
            .or_else(|| exit_code.map(|ec| (ec >> 8) & 0xff));
        let oom_score_adj = fields_val
            .as_ref()
            .and_then(|v| v.get("oom_score_adj"))
            .and_then(|v| v.as_i64());

        out.push(SlabDecayEntry {
            node_name: row_node,
            task_address: r.get(1).unwrap_or_default(),
            host_pid: hpid,
            host_tgid: r.get(3).unwrap_or(None),
            comm: r
                .get::<_, Option<String>>(4)
                .unwrap_or(None)
                .map(|s| safe_text(&s)),
            state: r.get(5).unwrap_or(None),
            exit_code,
            term_signal,
            exit_status,
            oom_score_adj,
            start_boottime_ns: r.get(7).unwrap_or(None),
            parent_comm: r
                .get::<_, Option<String>>(8)
                .unwrap_or(None)
                .map(|s| safe_text(&s)),
            cgroup_path: row_cg.map(|s| safe_text(&s)),
            spoofed_kthread: r.get(13).unwrap_or(0),
            live_fields_mask,
            intact_count,
            fields,
        });
    }
    out
}

fn summarize_runtime_object_detail(
    object_kind: &str,
    type_name: Option<&str>,
    detail: Option<&Value>,
) -> String {
    let Some(v) = detail else {
        return type_name.unwrap_or(object_kind).to_string();
    };
    if let Some(txt) = v.get("preview").and_then(|x| x.as_str()) {
        return safe_text(txt);
    }
    if let Some(txt) = v.get("text").and_then(|x| x.as_str()) {
        return safe_text(txt);
    }
    if let Some(txt) = v.get("value").and_then(|x| x.as_str()) {
        return safe_text(txt);
    }
    if object_kind == "go_value" {
        // Go decoded struct/map/chan/slice from `go_objects`
        if let Some(fields) = v.get("fields").and_then(|x| x.as_object()) {
            let parts: Vec<String> = fields
                .iter()
                .take(4)
                .map(|(k, val)| format!("{k}={}", safe_text(&val.to_string())))
                .collect();
            if !parts.is_empty() {
                return format!("{{ {} }}", parts.join(", "));
            }
        }
        if let Some(entries) = v.get("entries").and_then(|x| x.as_array()) {
            let parts: Vec<String> = entries
                .iter()
                .take(4)
                .map(|e| safe_text(&e.to_string()))
                .collect();
            return format!("map[{}]({})", entries.len(), parts.join(", "));
        }
        if let Some(items) = v.get("items").and_then(|x| x.as_array()) {
            return format!("len={} {:?}", items.len(), safe_text(&v.to_string()));
        }
    }
    if let Some(entries) = v.get("entries").and_then(|x| x.as_array()) {
        let preview: Vec<String> = entries
            .iter()
            .take(3)
            .map(|e| safe_text(&e.to_string()))
            .collect();
        return format!("entries({}): {}", entries.len(), preview.join("; "));
    }
    if let Some(obj) = v.as_object() {
        let mut parts = Vec::new();
        for (k, val) in obj {
            if matches!(
                k.as_str(),
                "object_id" | "target_id" | "object_kind" | "address" | "status"
            ) {
                continue;
            }
            if val.is_null() {
                continue;
            }
            let vs = match val {
                Value::String(s) => safe_text(s),
                other => safe_text(&other.to_string()),
            };
            parts.push(format!("{k}={vs}"));
            if parts.len() >= 4 {
                break;
            }
        }
        if !parts.is_empty() {
            return parts.join(" ");
        }
    }
    safe_text(&v.to_string())
}

#[allow(clippy::too_many_arguments)]
fn build_pod_evidence_gaps(
    pod: &PodView,
    boundary: &CaptureBoundarySummary,
    slab_decay: &[SlabDecayEntry],
    tty_buffers: &[TtyRecoveryEntry],
    relations: &[HorizontalRelationView],
    pod_tids: &HashMap<String, (String, Option<String>)>,
    conn: &Connection,
    caps: &DbCapabilities,
) -> Vec<EvidenceGapEntry> {
    let mut gaps = Vec::new();

    if pod.sandbox_status.as_deref() == Some("POLICY_BOUNDARY_ONLY")
        || boundary.policy_mode.contains("POLICY_EXCLUDED")
    {
        let mut msg =
            "Kernel/page capture policy excluded user-space anonymous pages for this scope"
                .to_string();
        if !boundary.daemon_core_supplied {
            msg.push_str("; --daemon-core was not provided");
        }
        gaps.push(EvidenceGapEntry {
            code: "POLICY_EXCLUDED".to_string(),
            severity: "BOUNDARY".to_string(),
            message: msg,
        });
    }

    if pod.dead_slab_count > 0 && pod.target_dump_count == 0 {
        gaps.push(EvidenceGapEntry {
            code: "NO_POD_COREDUMP".to_string(),
            severity: "WARN".to_string(),
            message: format!(
                "{} dead SLAB task(s) observed with 0 matched PodDump core dumps; heap/runtime objects unavailable from PodDump",
                pod.dead_slab_count
            ),
        });
    }

    if !slab_decay.is_empty() && tty_buffers.is_empty() {
        let sig_decayed = slab_decay
            .iter()
            .any(|s| s.fields.iter().any(|f| f.name == "signal" && !f.intact));
        if sig_decayed {
            gaps.push(EvidenceGapEntry {
                code: "TTY_UNRECOVERED".to_string(),
                severity: "INFO".to_string(),
                message: "signal_struct pointer was ZEROED in SLAB task_struct; TTY ring buffer not directly linked via dead task".to_string(),
            });
        }
    }

    let has_cross_node = relations
        .iter()
        .any(|r| r.src_node.is_some() && r.dst_node.is_some() && r.src_node != r.dst_node);
    if !has_cross_node {
        gaps.push(EvidenceGapEntry {
            code: "NO_CROSS_LINK".to_string(),
            severity: "INFO".to_string(),
            message: "No cross-node socket/conntrack/peer-RAM correlation found in capture windows; absence does not confirm network isolation".to_string(),
        });
    }

    if caps.has_table("diagnostics") && !pod_tids.is_empty() {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT severity, code, target_id, message FROM diagnostics WHERE severity IN ('warning', 'error')",
        ) {
            if let Ok(mut rows) = stmt.query([]) {
                while let Ok(Some(r)) = rows.next() {
                    let tid: Option<String> = r.get(2).unwrap_or(None);
                    if tid.as_deref().map(|t| pod_tids.contains_key(t)).unwrap_or(false) {
                        gaps.push(EvidenceGapEntry {
                            code: r.get::<_, String>(1).unwrap_or_else(|_| "DIAG".to_string()),
                            severity: r.get::<_, String>(0).unwrap_or_else(|_| "WARN".to_string()).to_ascii_uppercase(),
                            message: safe_text(&r.get::<_, String>(3).unwrap_or_default()),
                        });
                    }
                }
            }
        }
    }

    gaps
}
