//! Follow static call destinations within the same process and capture.
use crate::reader::{AnalysisReader, FunctionFlowView};
use anyhow::{ensure, Result};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

pub const MAX_FLOW_DEPTH: usize = 6;
const MAX_EXPANDED_SITES: usize = 128;

#[derive(Debug, Serialize)]
pub struct ExpandedCall {
    /// The instruction in the parent function, also used to find its CFG block.
    pub pc: String,
    pub target: Option<String>,
    pub status: &'static str,
    pub function: Option<FunctionFlowView>,
    pub children: Vec<ExpandedCall>,
}

#[derive(Debug, Default, Serialize)]
pub struct CallExpansion {
    pub calls: Vec<ExpandedCall>,
    /// The lookup budget was exhausted. Other calls remain in each function's local view.
    pub truncated: bool,
}

struct Walk<'a> {
    reader: &'a AnalysisReader,
    path: HashSet<u64>,
    // An address first reached near the depth limit may need expanding again at a
    // shallower call site. Retain the largest remaining depth, scoped to this root.
    visited: HashMap<u64, usize>,
    missing: HashSet<u64>,
    remaining: usize,
    truncated: bool,
}

fn address(text: &str) -> Option<u64> {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

impl AnalysisReader {
    /// Expand concrete call targets. Never join processes by a function name or
    /// consult a different capture that happens to have the same virtual address.
    pub fn expand_function_flow(
        &self,
        function: &FunctionFlowView,
        depth: usize,
    ) -> Result<CallExpansion> {
        ensure!(
            depth <= MAX_FLOW_DEPTH,
            "Maximum call depth is {MAX_FLOW_DEPTH}"
        );
        let mut walk = Walk {
            reader: self,
            path: function
                .start_addr
                .as_deref()
                .and_then(address)
                .into_iter()
                .collect(),
            visited: HashMap::new(),
            missing: HashSet::new(),
            remaining: MAX_EXPANDED_SITES,
            truncated: false,
        };
        let calls = walk.follow(function, depth)?;
        Ok(CallExpansion {
            calls,
            truncated: walk.truncated,
        })
    }
}

impl Walk<'_> {
    fn follow(&mut self, parent: &FunctionFlowView, depth: usize) -> Result<Vec<ExpandedCall>> {
        let mut calls = Vec::new();
        if depth == 0 {
            return Ok(calls);
        }
        for site in &parent.calls {
            if self.remaining == 0 {
                self.truncated = true;
                break;
            }
            self.remaining -= 1;
            let mut item = ExpandedCall {
                pc: site.pc.clone(),
                target: site.target.clone(),
                status: "unresolved",
                function: None,
                children: Vec::new(),
            };
            if matches!(
                site.reachability.as_str(),
                "unresolved" | "budget_exhausted"
            ) {
                item.status = "path_unconfirmed";
            } else if let Some(entry) = site.target.as_deref().and_then(address) {
                // Syscall numbers and computed targets do not identify a static callee.
                if matches!(site.kind.as_str(), "direct" | "tail_direct") {
                    if self.path.contains(&entry) {
                        item.status = "recursive";
                    } else if self.visited.get(&entry).is_some_and(|seen| *seen >= depth) {
                        item.status = "already_shown";
                    } else if self.missing.contains(&entry) {
                        item.status = "unavailable";
                    } else if let Some(child) = self.reader.function_flow_at(
                        &parent.node_name,
                        parent.source_node_id.as_deref(),
                        &parent.target_id,
                        &format!("0x{entry:x}"),
                    )? {
                        self.path.insert(entry);
                        self.visited.insert(entry, depth);
                        item.children = self.follow(&child, depth - 1)?;
                        self.path.remove(&entry);
                        item.function = Some(child);
                        item.status = "expanded";
                    } else {
                        self.missing.insert(entry);
                        item.status = "unavailable";
                    }
                }
            }
            calls.push(item);
        }
        Ok(calls)
    }
}
