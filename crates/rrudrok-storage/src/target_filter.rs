//! Resolve a PodDump target through stored identity, never through a suffix or PID guess.
use crate::reader::{AnalysisReader, DbCapabilities, QueryFilter};
use anyhow::{ensure, Result};
use rrudrok_core::control_socket::CaptureScope;
use rusqlite::Connection;
use std::path::Path;

struct TargetIdentity {
    node: String,
    qualified_target: String,
    process: String,
    qualified_process: String,
    scope: Option<CaptureScope>,
    kernel_matched: bool,
    host_pid: Option<i64>,
    pod_uid: Option<String>,
    source_prefix: String,
    unique_node: bool,
}

/// Some(empty selection) is deliberately different from an absent target filter.
pub(crate) struct TargetFilter {
    selected: Option<TargetIdentity>,
}
impl TargetFilter {
    pub(crate) fn matches_target(&self, node: &str, target: Option<&str>) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|s| s.node == node && target == Some(s.qualified_target.as_str()))
    }
    pub(crate) fn source_target(&self) -> Option<(&str, &str)> {
        let entry = self.selected.as_ref()?;
        Some((
            entry.source_prefix.strip_suffix(':')?,
            entry.qualified_target.strip_prefix(&entry.source_prefix)?,
        ))
    }
    pub(crate) fn matches_pod(&self, node: &str, uid: &str) -> bool {
        self.selected.as_ref().is_some_and(|s| {
            s.node == node
                && s.pod_uid.as_ref().is_some_and(|want| {
                    crate::net::normalize_pod_uid(Some(uid)).as_ref() == Some(want)
                })
        })
    }

    pub(crate) fn matches_kernel_row(
        &self,
        id: &str,
        cluster_row: bool,
        node: Option<&str>,
        pid: Option<i64>,
        pod_uid: Option<&str>,
    ) -> bool {
        self.selected.as_ref().is_some_and(|s| {
            s.kernel_matched
                && node == Some(s.node.as_str())
                && pid.is_some()
                && pid == s.host_pid
                && pod_uid.is_none_or(|uid| s.pod_uid.as_deref() == Some(uid))
                && (s.source_prefix.is_empty()
                    || if cluster_row {
                        s.unique_node
                    } else {
                        id.starts_with(&s.source_prefix)
                    })
        })
    }
    pub(crate) fn matches_scope_target(&self, scope: &CaptureScope, target: Option<&str>) -> bool {
        self.matches_target(&scope.node_name, target)
            && self
                .selected
                .as_ref()
                .is_some_and(|s| s.scope.as_ref() == Some(scope))
    }
    pub(crate) fn matches_process(&self, scope: &CaptureScope, process: &str) -> bool {
        self.selected.as_ref().is_some_and(|s| {
            s.kernel_matched
                && self.matches_scope_target(scope, Some(&s.qualified_target))
                && (process == s.process || process == s.qualified_process)
        })
    }
}

impl AnalysisReader {
    /// Qualify local records by their source, since node names can repeat across captures.
    pub(crate) fn source_target_id(&self, dir: &Path, target: &str) -> String {
        match self.sub_nodes.iter().find(|s| s.dir == dir) {
            Some(source) => format!("{}:{target}", source.node_id),
            None => target.to_string(),
        }
    }

    pub(crate) fn resolve_target_filter(
        &self,
        filter: &QueryFilter,
    ) -> Result<Option<TargetFilter>> {
        let Some(wanted) = filter.target_id.as_deref() else {
            return Ok(None);
        };
        let default_node = self.default_node_name();
        let sources: Vec<(&str, &str, &Connection, &DbCapabilities)> = if self.sub_nodes.is_empty()
        {
            vec![("", default_node.as_str(), &self.conn, &self.caps)]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| (s.node_id.as_str(), s.node_name.as_str(), &s.conn, &s.caps))
                .collect()
        };
        let mut matches = Vec::new();
        for (prefix, node, conn, caps) in sources {
            if filter.node.as_ref().is_some_and(|n| n != node) || !caps.has_table("processes") {
                continue;
            }
            let qualified_prefix = format!("{prefix}:");
            let bare = if prefix.is_empty() {
                wanted
            } else {
                wanted.strip_prefix(&qualified_prefix).unwrap_or(wanted)
            };
            let column = |name| {
                if caps.has_col("processes", name) {
                    name
                } else {
                    "NULL"
                }
            };
            let sql = format!("SELECT target_id,process_key,match_status,{},{} FROM processes WHERE target_id=?1 OR target_id=?2", column("host_pid"), column("pod_uid"));
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([wanted, bare], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?;
            let scope = if caps.has_table("analysis_runs") {
                let cap_col = if caps.has_col("analysis_runs", "capture_id") {
                    "COALESCE(capture_id, run_id)"
                } else {
                    "run_id"
                };
                let mut stmt = conn.prepare(&format!(
                    "SELECT {cap_col},boot_id,node_name FROM analysis_runs LIMIT 2"
                ))?;
                let scopes = stmt
                    .query_map([], |r| {
                        Ok(CaptureScope {
                            capture_id: r.get(0)?,
                            boot_id: r.get(1)?,
                            node_name: r.get(2)?,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                if scopes.len() == 1
                    && scopes[0].node_name == node
                    && !scopes[0].capture_id.is_empty()
                    && !scopes[0].boot_id.is_empty()
                {
                    scopes.into_iter().next()
                } else {
                    None
                }
            } else {
                None
            };
            for row in rows {
                let (target, process, status, host_pid, pod_uid) = row?;
                let qualify = |value: &str| {
                    if prefix.is_empty() {
                        value.to_string()
                    } else {
                        format!("{prefix}:{value}")
                    }
                };
                matches.push(TargetIdentity {
                    node: node.into(),
                    qualified_target: qualify(&target),
                    qualified_process: qualify(&process),
                    process,
                    scope: scope.clone(),
                    kernel_matched: status == "matched",
                    host_pid,
                    pod_uid: crate::net::normalize_pod_uid(pod_uid.as_deref()),
                    source_prefix: if prefix.is_empty() {
                        String::new()
                    } else {
                        qualified_prefix.clone()
                    },
                    unique_node: self
                        .sub_nodes
                        .iter()
                        .filter(|s| s.node_name == node)
                        .count()
                        <= 1,
                });
            }
        }
        ensure!(
            matches.len() <= 1,
            "Ambiguous target ID '{wanted}'; use --node or the node-qualified target ID"
        );
        Ok(Some(TargetFilter {
            selected: matches.pop(),
        }))
    }
}
