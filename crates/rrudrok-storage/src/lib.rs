//! Storage, multi-node cluster orchestration, Schema v4/v2 queries, and file recovery.

pub mod account_chain;
pub mod api_usage;
pub mod attack;
mod attribution;
mod captured_file;
pub mod cluster;
pub mod control_socket;
mod core_inventory;
pub mod credentials;
mod elf_notes;
mod evidence;
pub mod flow_tree;
mod host_journal;
pub mod image_flow;
pub(crate) mod image_identity;
pub mod isolation;
mod kernel_inventory;
mod memory_resources;
pub mod observations;
mod pod_discovery;
pub use isolation::{HostAccessView, IsolationView};
pub(crate) mod cross_layer;
pub mod diff;
pub(crate) mod drift;
pub(crate) mod lineage;
pub mod net;
pub mod pod_inventory;
pub mod reader;
pub mod recovery;
pub(crate) mod target_filter;
pub mod writer;

pub use cluster::{
    analyze_and_write_cluster, analyze_and_write_cluster_with_progress,
    analyze_cluster_with_indicators, analyze_single_node, analyze_single_node_with_indicators,
    analyze_single_node_with_progress, correlate_existing_node_dirs, correlate_nodes,
    ClusterWriteSummary, ConntrackRow, CorrelatedRelation, NodeInputSpec, NodeNetworkEvidence,
    NodeRunSummary, PodRow, SocketRow, TimewaitRow,
};
pub use reader::{
    is_runtime_boilerplate_object, materialize_schema_v9_views, AnalysisReader, BetweenView,
    ChainView, DriftFileView, PodCaseView, QueryFilter, SecretLineageView, SecretSightingView,
    SessionBufferView, SummaryView,
};
pub use recovery::{save_file, save_file_with_limit, SaveFileResult};
pub use result_store::{blob_compression_enabled, set_blob_compression};
pub use writer::{
    new_run_id, resolve_isf_for_kernel, write_analysis_outputs, SingleNodeWriteSummary, WriteParams,
};

mod indicators;
mod lz4_block;
mod result_store;
mod v12_store;
mod v12_views;
pub use indicators::IndicatorCandidate;
