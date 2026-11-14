//! Rust runtime state recovery: std objects (String/Vec/dyn vtables), Tokio tasks, and artifacts.

use crate::code_recon::{enrich_rust_signatures, reconstruct_code};
use crate::heap_glibc::{extract_printable_runs, recover_heap, HeapAllocation, HeapReport};
use crate::identify::{
    format_family_for_release, lookup_rust_profile, RuntimeIdentity, RustProfileData,
};
use crate::native_rt::unwind_thread_full;
use crate::{
    make_code_records, make_identity_observation, CapabilityRecord, EvidenceRecordItem,
    RuntimeObjectRecord, TargetAnalysisResult, TargetObservationRecord,
};
use regex::bytes::Regex as BytesRegex;
use rrudrok_core::elf_core::{ElfCore, PodTarget};
use rrudrok_core::elf_image::ElfAnalysisContext;
use std::collections::{BTreeMap, HashMap, HashSet};

const TASK_STATE_BITS: &[(u64, &str)] = &[
    (1, "RUNNING"),
    (2, "COMPLETE"),
    (4, "NOTIFIED"),
    (8, "JOIN_INTEREST"),
    (16, "JOIN_WAKER"),
    (32, "CANCELLED"),
];

pub fn analyze_rust(
    target: &PodTarget,
    core: &ElfCore,
    identity: &RuntimeIdentity,
) -> TargetAnalysisResult {
    let mut ctx = ElfAnalysisContext::build(core);
    let prefix = format!("runtime:core:{}", target.target_id);
    let core_input_id = format!("core:{}", target.target_id);
    let mut issues: Vec<String> = Vec::new();

    let profile_entry = lookup_rust_profile(
        identity.rustc_release.as_deref(),
        identity.rustc_commit.as_deref(),
    );
    let profile: Option<&'static RustProfileData> = profile_entry.map(|(_, p)| p);
    if let Some(p) = profile {
        enrich_rust_signatures(&mut ctx, core, &p.signatures);
    } else {
        issues.push("no exact rustc std layout profile found for this commit/release".to_string());
    }

    // 1. Thread stack unwinding (CFI + stack_scan + Rust demangling).
    let mut threads_json: Vec<serde_json::Value> = core
        .prstatus
        .iter()
        .map(|pr| unwind_thread_full(core, &ctx, pr))
        .collect();

    let mut frame_seed_pcs = Vec::new();
    for pr in &core.prstatus {
        frame_seed_pcs.push(pr.rip);
    }
    for tj in &threads_json {
        if let Some(frames) = tj.get("frames").and_then(|v| v.as_array()) {
            for f in frames {
                if let Some(pc_hex) = f.get("pc").and_then(|v| v.as_str()) {
                    if let Ok(pc) = u64::from_str_radix(pc_hex.trim_start_matches("0x"), 16) {
                        frame_seed_pcs.push(pc);
                    }
                }
            }
        }
    }

    // 2. Machine code reconstruction with Rust (ptr, len) &str ABI handling.
    let code = reconstruct_code(core, &ctx, true, &frame_seed_pcs);
    issues.extend(code.issues.clone());

    // 3. glibc heap census (plus note foreign allocator if present).
    let mut heap = recover_heap(core);
    for m in &identity.markers {
        if let Some(alloc_name) = m.strip_prefix("alloc_") {
            heap.main_allocator = alloc_name.to_string();
            issues.push(format!(
                "heap: global allocator marker {alloc_name}; glibc blocks walked where present"
            ));
        }
    }
    issues.extend(heap.issues.iter().map(|s| format!("heap: {s}")));

    // 4. Rust std typed objects & dyn vtables.
    let fn_starts: HashSet<u64> = ctx.functions.iter().map(|f| f.0).collect();
    let vtables = find_dyn_vtables(core, &fn_starts);
    let std_objects = infer_rust_objects(core, &heap, profile);

    // 5. Tokio tasks recovery.
    let tasks = recover_tokio_tasks(core, &ctx, &heap, &fn_starts);

    // 6. Rust artifacts (envp, URLs, endpoints, typed strings, live/freed heap strings).
    let artifacts = extract_rust_artifacts(core, &heap, &std_objects);

    let mut records: Vec<EvidenceRecordItem> = Vec::new();
    let mut observations: Vec<TargetObservationRecord> = Vec::new();
    let mut code_units = Vec::new();
    let mut code_reps = Vec::new();
    let mut blobs = Vec::new();
    let mut runtime_objects: Vec<RuntimeObjectRecord> = Vec::new();

    let mut seen_issues = HashSet::new();
    let unique_issues: Vec<String> = issues
        .into_iter()
        .filter(|i| seen_issues.insert(i.clone()))
        .collect();
    let state_status = if unique_issues.is_empty() {
        "complete"
    } else {
        "partial"
    };

    let format_family = identity
        .rustc_release
        .as_deref()
        .map(format_family_for_release)
        .unwrap_or("unknown");

    let ident_payload = serde_json::json!({
        "runtime": "rust",
        "identification": identity,
        "rust_version": identity.version,
        "backend": "elf_resident_cfi_rust",
        "status": state_status,
        "capture_status": target.capture_status,
        "routing": {
            "status": identity.routing_status,
            "version": identity.version,
            "profile": identity.profile_key,
            "format_family": format_family,
        },
        "profile": identity.profile_key,
        "toolchains": identity.toolchains,
        "crates": identity.crates.iter().take(200).collect::<Vec<_>>(),
        "libc": identity.libc_family,
        "issues": unique_issues,
        "execution_history": false,
    });
    make_identity_observation(
        target,
        &prefix,
        &core_input_id,
        ident_payload,
        "available",
        &mut records,
        &mut observations,
    );

    make_code_records(
        target,
        &prefix,
        &core_input_id,
        "rust_function",
        "rust_runtime_analyzer",
        "0.1.0",
        &code,
        &mut records,
        &mut code_units,
        &mut code_reps,
        &mut blobs,
    );

    let decoded_starts: HashSet<String> = code
        .functions
        .iter()
        .map(|f| format!("{:#x}", f.start))
        .collect();
    for (idx, tj) in threads_json.iter_mut().enumerate() {
        if let Some(frames) = tj.get_mut("frames").and_then(|v| v.as_array_mut()) {
            for f in frames.iter_mut() {
                let fa = f
                    .get("function_address")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if let Some(addr_hex) = fa {
                    if decoded_starts.contains(&addr_hex) {
                        let raw_hex = addr_hex.trim_start_matches("0x");
                        if let Some(obj) = f.as_object_mut() {
                            obj.insert(
                                "code_unit".to_string(),
                                serde_json::json!(format!("{prefix}:function:{raw_hex}")),
                            );
                        }
                    }
                }
            }
        }
        let rec_id = format!("{prefix}:frames:{idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "frames".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/threads/{idx}")),
            payload: tj.clone(),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "frames".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    let heap_rec_id = format!("{prefix}:heap");
    records.push(EvidenceRecordItem {
        record_id: heap_rec_id.clone(),
        target_id: target.target_id.clone(),
        input_id: core_input_id.clone(),
        kind: "memory".to_string(),
        detail_file: Some("runtime-state.json".to_string()),
        json_pointer: Some("/heap".to_string()),
        payload: serde_json::json!({ "heap": heap.summary_json() }),
    });
    observations.push(TargetObservationRecord {
        target_id: target.target_id.clone(),
        section: "memory".to_string(),
        record_id: heap_rec_id,
        status: "available".to_string(),
    });

    // Emit typed std objects + heap blocks holding printable text.
    let mut type_counts: BTreeMap<String, (&str, &str, usize)> = BTreeMap::new();
    let mut typed_targets = HashSet::new();
    for (idx, item) in std_objects.iter().enumerate() {
        typed_targets.insert(item.target);
        let obj_id = format!("{prefix}:object:std:{idx}:{:x}", item.location);
        let payload = serde_json::json!({
            "id": format!("std_{idx}"),
            "location": format!("{:#x}", item.location),
            "target": format!("{:#x}", item.target),
            "type": item.type_name,
            "kind": item.kind,
            "holder": item.holder,
            "value": item.value,
            "len": item.len,
            "cap": item.cap,
            "rule": "profile_vec_string_layout",
        });
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/objects/{idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(item.location),
            type_name: item.type_name.clone(),
            object_kind: format!("rust_{}", item.kind),
            status: "candidate".to_string(),
        });
        let entry = type_counts
            .entry(item.type_name.clone())
            .or_insert(("rust", "typed_std", 0));
        entry.2 += 1;
    }

    // Also expose live heap blocks containing meaningful strings (covers Arc<Mutex<String>> or interior buffers)
    for (h_idx, alloc) in heap.allocations.iter().take(3000).enumerate() {
        let len = alloc.size.min(4096);
        let Some(bytes) = core.read_virt(alloc.address, len) else {
            continue;
        };
        let runs = extract_printable_runs(&bytes, 6, 8);
        if runs.is_empty() {
            continue;
        }
        let preview: String = runs[0].text.chars().take(48).collect();
        let obj_id = format!("{prefix}:object:heap:{:x}", alloc.address);
        let payload = serde_json::json!({
            "address": format!("{:#x}", alloc.address),
            "size": alloc.size,
            "arena": alloc.arena,
            "text": runs,
            "kind": "heap_block",
        });
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/heap_blocks/{h_idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id,
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(alloc.address),
            type_name: format!("heap block {} bytes \"{preview}\"", alloc.size),
            object_kind: "heap_block".to_string(),
            status: "observed".to_string(),
        });
    }

    // Tokio tasks -> runtime_objects + target_observations(section="tasks")
    for (idx, task) in tasks.iter().enumerate() {
        let obj_id = format!("{prefix}:task:{:x}", task.address);
        let payload = serde_json::json!({
            "address": format!("{:#x}", task.address),
            "task_id": task.task_id,
            "state": task.state,
            "flags": task.flags,
            "references": task.references,
            "vtable": format!("{:#x}", task.vtable),
            "poll": {
                "address": format!("{:#x}", task.poll_addr),
                "name": task.poll_name,
            },
            "future_bytes": task.future_bytes,
            "strings": task.strings,
            "kind": "tokio_task",
            "status": "heuristic",
            "execution_history": false,
        });
        records.push(EvidenceRecordItem {
            record_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "runtime_object".to_string(),
            detail_file: Some("runtime-state.json".to_string()),
            json_pointer: Some(format!("/tasks/{idx}")),
            payload,
        });
        runtime_objects.push(RuntimeObjectRecord {
            object_id: obj_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            address: Some(task.address),
            type_name: "tokio::runtime::task".to_string(),
            object_kind: "rust_tokio_task".to_string(),
            status: "candidate".to_string(),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "tasks".to_string(),
            record_id: obj_id,
            status: "available".to_string(),
        });
    }

    // Types summary (std types + dyn vtables)
    let mut type_idx = 0usize;
    for (tname, (lang, kind, count)) in &type_counts {
        let rec_id = format!("{prefix}:type:{type_idx}");
        type_idx += 1;
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "types".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: serde_json::json!({
                "type_name": tname,
                "language": lang,
                "kind": kind,
                "instances": count,
                "basis": "std layout from the embedded profile",
            }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "types".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }
    for vt in vtables.iter().take(200) {
        let rec_id = format!("{prefix}:type:{type_idx}");
        type_idx += 1;
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "types".to_string(),
            detail_file: None,
            json_pointer: None,
            payload: serde_json::json!({
                "type_name": format!("dyn vtable {:#x}", vt.address),
                "language": "rust",
                "kind": "dyn_vtable",
                "vtable": format!("{:#x}", vt.address),
                "size": vt.size,
                "align": vt.align,
                "methods": vt.methods.iter().map(|m| format!("{m:#x}")).collect::<Vec<_>>(),
                "basis": "drop/size/align header followed by code pointers",
            }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "types".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    // Artifacts
    for (idx, art) in artifacts.iter().enumerate() {
        let rec_id = format!("{prefix}:artifacts:{idx}");
        records.push(EvidenceRecordItem {
            record_id: rec_id.clone(),
            target_id: target.target_id.clone(),
            input_id: core_input_id.clone(),
            kind: "memory".to_string(),
            detail_file: Some("artifacts.json".to_string()),
            json_pointer: Some(format!("/artifacts/{idx}")),
            payload: serde_json::json!({ "artifact": art }),
        });
        observations.push(TargetObservationRecord {
            target_id: target.target_id.clone(),
            section: "memory".to_string(),
            record_id: rec_id,
            status: "available".to_string(),
        });
    }

    let decoded_count = code
        .functions
        .iter()
        .filter(|f| !f.instructions.is_empty())
        .count();
    let frame_count: usize = threads_json
        .iter()
        .filter_map(|t| t.get("frames").and_then(|v| v.as_array()).map(|a| a.len()))
        .sum();
    let total_objects = std_objects.len() + tasks.len();
    let total_types = type_counts.len() + vtables.len();

    let mut capabilities = vec![
        CapabilityRecord {
            feature: "code".to_string(),
            status: crate::availability(&code.status, decoded_count, &code.issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "objects".to_string(),
            status: crate::availability(state_status, total_objects, &unique_issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "goroutines".to_string(),
            status: "unsupported".to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "frames".to_string(),
            status: crate::availability(state_status, frame_count, &unique_issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "types".to_string(),
            status: crate::availability(state_status, total_types, &unique_issues).to_string(),
            target_id: target.target_id.clone(),
        },
        CapabilityRecord {
            feature: "tasks".to_string(),
            status: if tasks.is_empty() {
                "no_match".to_string()
            } else {
                "available".to_string()
            },
            target_id: target.target_id.clone(),
        },
    ];
    let _ = &mut capabilities;

    TargetAnalysisResult {
        target_id: target.target_id.clone(),
        engine: "runtime".to_string(),
        runtime: "rust".to_string(),
        version: identity.version.clone(),
        status: state_status.to_string(),
        records,
        observations,
        code_units,
        code_reps,
        blobs,
        runtime_objects,
        goroutines: Vec::new(),
        capabilities,
        runtime_issues: crate::build_warnings(
            &target.target_id,
            "rust_analysis_incomplete",
            &unique_issues,
        ),
    }
}

struct DynVtable {
    address: u64,
    size: u64,
    align: u64,
    methods: Vec<u64>,
}

fn find_dyn_vtables(core: &ElfCore, fn_starts: &HashSet<u64>) -> Vec<DynVtable> {
    if fn_starts.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);
    for m in &core.mappings {
        if m.is_executable() || !m.is_readable() || m.path.starts_with('[') {
            continue;
        }
        let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
        if !main_clean.is_empty() && clean != main_clean {
            continue;
        }
        let span = (m.end - m.start).min(8 << 20) as usize;
        let Some(bytes) = core.read_virt(m.start, span) else {
            continue;
        };
        let nwords = bytes.len() / 8;
        if nwords < 4 {
            continue;
        }
        let word_at = |idx: usize| -> u64 {
            u64::from_le_bytes(bytes[idx * 8..idx * 8 + 8].try_into().unwrap())
        };
        for i in 0..nwords - 3 {
            let drop = word_at(i);
            let size = word_at(i + 1);
            let align = word_at(i + 2);
            let first = word_at(i + 3);
            if !matches!(align, 1 | 2 | 4 | 8 | 16 | 32 | 64)
                || size % align != 0
                || size > (1 << 24)
            {
                continue;
            }
            if !fn_starts.contains(&first) || (drop != 0 && !fn_starts.contains(&drop)) {
                continue;
            }
            let mut methods = Vec::new();
            let mut j = i + 3;
            while j < nwords && fn_starts.contains(&word_at(j)) && methods.len() < 32 {
                methods.push(word_at(j));
                j += 1;
            }
            out.push(DynVtable {
                address: m.start + (i as u64) * 8,
                size,
                align,
                methods,
            });
            if out.len() >= 1000 {
                return out;
            }
        }
    }
    out
}

struct StdObject {
    location: u64,
    target: u64,
    type_name: String,
    kind: String,
    holder: String,
    value: serde_json::Value,
    len: u64,
    cap: u64,
}

fn infer_rust_objects(
    core: &ElfCore,
    heap: &HeapReport,
    profile: Option<&RustProfileData>,
) -> Vec<StdObject> {
    let mut out = Vec::new();
    let (cap_i, ptr_i, len_i) = if let Some(p) = profile {
        (
            p.layouts.get("vec.cap").copied().unwrap_or(0) / 8,
            p.layouts.get("vec.ptr").copied().unwrap_or(8) / 8,
            p.layouts.get("vec.len").copied().unwrap_or(16) / 8,
        )
    } else {
        (0, 1, 2)
    };
    let width = cap_i.max(ptr_i).max(len_i) + 1;
    let alloc_by_ptr: HashMap<u64, &HeapAllocation> =
        heap.allocations.iter().map(|a| (a.address, a)).collect();
    if alloc_by_ptr.is_empty() {
        return out;
    }

    let mut seen_targets = HashSet::new();

    // Scan live heap allocations + writable stacks + main data segments
    let mut scan_regions: Vec<(u64, String, Vec<u8>)> = Vec::new();
    for alloc in heap.allocations.iter().take(4000) {
        if let Some(data) = core.read_virt(alloc.address, alloc.size.min(64 << 10)) {
            scan_regions.push((alloc.address, format!("alloc:{:#x}", alloc.address), data));
        }
    }
    for m in &core.mappings {
        if !m.is_writable() || !m.is_readable() {
            continue;
        }
        if m.path == "[heap]" {
            continue;
        }
        let span = (m.end - m.start).min(4 << 20) as usize;
        if let Some(data) = core.read_virt(m.start, span) {
            let label = if m.path.is_empty() {
                format!("anon:{:#x}", m.start)
            } else {
                format!("region:{}", m.path)
            };
            scan_regions.push((m.start, label, data));
        }
    }

    for (base_va, holder, data) in &scan_regions {
        let skip = ((*base_va as usize).wrapping_neg()) % 8;
        if skip + width * 8 > data.len() {
            continue;
        }
        let usable = (data.len() - skip) / 8 * 8;
        let words: Vec<u64> = data[skip..skip + usable]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let n = words.len();
        for i in 0..n {
            if i < ptr_i {
                continue;
            }
            let base = i - ptr_i;
            if base + width > n {
                continue;
            }
            let ptr = words[i];
            let Some(block) = alloc_by_ptr.get(&ptr) else {
                continue;
            };
            let cap = words[base + cap_i];
            let len = words[base + len_i];
            if cap == 0 || len > cap || cap > block.size as u64 {
                continue;
            }
            if !seen_targets.insert((ptr, len)) {
                continue;
            }
            let location = base_va + (skip as u64) + (base as u64) * 8;
            if let Some(payload) = core.read_virt(ptr, (len as usize).min(4096)) {
                if let Ok(text) = std::str::from_utf8(&payload) {
                    if !text.is_empty()
                        && text
                            .chars()
                            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
                    {
                        out.push(StdObject {
                            location,
                            target: ptr,
                            type_name: "alloc::string::String".to_string(),
                            kind: "string".to_string(),
                            holder: holder.clone(),
                            value: serde_json::json!(text),
                            len,
                            cap,
                        });
                        if out.len() >= 2000 {
                            return out;
                        }
                        continue;
                    }
                }
                out.push(StdObject {
                    location,
                    target: ptr,
                    type_name: "alloc::vec::Vec<u8>".to_string(),
                    kind: "vec".to_string(),
                    holder: holder.clone(),
                    value: serde_json::json!(String::from_utf8_lossy(
                        &payload[..payload.len().min(256)]
                    )),
                    len,
                    cap,
                });
                if out.len() >= 2000 {
                    return out;
                }
            }
        }
    }
    out
}

struct TaskVtable {
    address: u64,
    poll_fn: u64,
    trailer_offset: usize,
    scheduler_offset: usize,
    id_offset: usize,
}

struct RecoveredTask {
    address: u64,
    task_id: Option<u64>,
    state: u64,
    flags: Vec<String>,
    references: u64,
    vtable: u64,
    poll_addr: u64,
    poll_name: Option<String>,
    future_bytes: usize,
    strings: Vec<String>,
}

fn recover_tokio_tasks(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    heap: &HeapReport,
    fn_starts: &HashSet<u64>,
) -> Vec<RecoveredTask> {
    if fn_starts.is_empty() {
        return Vec::new();
    }
    let mut vtables: HashMap<u64, TaskVtable> = HashMap::new();
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);

    for m in &core.mappings {
        if m.is_executable() || !m.is_readable() || m.path.starts_with('[') {
            continue;
        }
        let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
        if !main_clean.is_empty() && clean != main_clean {
            continue;
        }
        let span = (m.end - m.start).min(8 << 20) as usize;
        let Some(bytes) = core.read_virt(m.start, span) else {
            continue;
        };
        let skip = (m.start as usize).wrapping_neg() % 8;
        if skip + 80 > bytes.len() {
            continue;
        }
        let usable = (bytes.len() - skip) / 8 * 8;
        let words: Vec<u64> = bytes[skip..skip + usable]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        // Scan 7 function pointers followed by (trailer_offset, scheduler_offset, id_offset) OR newer Tokio layouts (trailer, scheduler, id)
        for i in 0..words.len().saturating_sub(10) {
            if !fn_starts.contains(&words[i]) || !fn_starts.contains(&words[i + 6]) {
                continue;
            }
            let fns = &words[i..i + 7];
            if !fns.iter().all(|f| fn_starts.contains(f)) {
                continue;
            }
            let unique: HashSet<u64> = fns.iter().copied().collect();
            if unique.len() < 4 {
                continue;
            }
            let trailer = words[i + 7] as usize;
            let scheduler = words[i + 8] as usize;
            let id = words[i + 9] as usize;
            if scheduler >= 24
                && scheduler < id
                && id < trailer
                && trailer < (1 << 16)
                && scheduler % 8 == 0
                && id % 8 == 0
                && trailer % 8 == 0
            {
                let vt_va = m.start + (skip as u64) + (i as u64) * 8;
                vtables.insert(
                    vt_va,
                    TaskVtable {
                        address: vt_va,
                        poll_fn: fns[0],
                        trailer_offset: trailer,
                        scheduler_offset: scheduler,
                        id_offset: id,
                    },
                );
            }
        }
    }

    let mut tasks = Vec::new();
    if vtables.is_empty() {
        return tasks;
    }

    for alloc in &heap.allocations {
        // Tokio Header::vtable sits at offset 16 (or offset 8 in some feature flags)
        let (vt_va, state_off) = if let Some(v) = core
            .read_u64(alloc.address + 16)
            .filter(|v| vtables.contains_key(v))
        {
            (v, 0u64)
        } else if let Some(v) = core
            .read_u64(alloc.address + 8)
            .filter(|v| vtables.contains_key(v))
        {
            (v, 0u64)
        } else {
            continue;
        };
        let Some(table) = vtables.get(&vt_va) else {
            continue;
        };
        let state = core.read_u64(alloc.address + state_off).unwrap_or(0);
        let references = state / 64;
        if references == 0 || references >= (1 << 20) || alloc.size < table.trailer_offset {
            continue;
        }
        let task_id = core.read_u64(alloc.address + table.id_offset as u64);
        let flags: Vec<String> = TASK_STATE_BITS
            .iter()
            .filter(|&&(bit, _)| (state & bit) != 0)
            .map(|&(_, name)| name.to_string())
            .collect();
        let poll_name = ctx.resolve_address(table.poll_fn).map(|(n, _, _)| n);
        let strings: Vec<String> = core
            .read_virt(alloc.address, alloc.size.min(4096))
            .map(|b| {
                extract_printable_runs(&b, 6, 16)
                    .into_iter()
                    .map(|r| r.text)
                    .collect()
            })
            .unwrap_or_default();
        let _ = (table.address, table.scheduler_offset);
        tasks.push(RecoveredTask {
            address: alloc.address,
            task_id,
            state,
            flags,
            references,
            vtable: vt_va,
            poll_addr: table.poll_fn,
            poll_name,
            future_bytes: table.trailer_offset.saturating_sub(table.id_offset + 8),
            strings,
        });
    }
    tasks
}

fn extract_rust_artifacts(
    core: &ElfCore,
    heap: &HeapReport,
    std_objects: &[StdObject],
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // 1. Initial stack environment variables (unmasked).
    let env_re = BytesRegex::new(r"([A-Za-z_][A-Za-z0-9_]{0,127})=([^\x00]{1,4096})\x00").unwrap();
    if let Some(stack) = core.mappings.iter().find(|m| m.path == "[stack]") {
        let tail_start = stack.start.max(stack.end.saturating_sub(256 << 10));
        if let Some(bytes) = core.read_virt(tail_start, (stack.end - tail_start) as usize) {
            for caps in env_re.captures_iter(&bytes) {
                let name = String::from_utf8_lossy(&caps[1]).to_string();
                let value = String::from_utf8_lossy(&caps[2]).to_string();
                if seen.insert(("environment", format!("{name}={value}"))) {
                    out.push(serde_json::json!({
                        "kind": "environment",
                        "value": { "name": name, "value": value },
                        "source": "bytes",
                    }));
                }
            }
        }
    }

    let url_re = regex::Regex::new(
        r"(?:https?|wss?|ftp|grpc|redis|postgres(?:ql)?|mysql|mongodb|amqp|s3)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,1024}",
    )
    .unwrap();
    let endpoint_re = regex::Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}").unwrap();

    // 2. Typed std String values -> direct URL/endpoint/text
    for obj in std_objects {
        if let Some(s) = obj.value.as_str() {
            for m in url_re.find_iter(s) {
                let u = m
                    .as_str()
                    .trim_end_matches(&['.', ',', ';', ')', '"', '\''][..]);
                if seen.insert(("url", u.to_string())) {
                    out.push(serde_json::json!({
                        "kind": "url",
                        "value": u,
                        "source": "typed_candidate",
                    }));
                }
            }
            for m in endpoint_re.find_iter(s) {
                if seen.insert(("endpoint", m.as_str().to_string())) {
                    out.push(serde_json::json!({
                        "kind": "endpoint",
                        "value": m.as_str(),
                        "source": "typed_candidate",
                    }));
                }
            }
            if seen.insert(("typed_string", s.to_string())) {
                out.push(serde_json::json!({
                    "kind": "heap_text",
                    "value": { "text": s, "object_type": obj.type_name },
                    "source": "typed_candidate",
                }));
            }
        }
    }

    // 3. Scan live + freed heap blocks + main non-exec segments (.rodata/.data/.bss) + writable mappings
    let mut scan_chunks: Vec<(&str, Vec<u8>)> = Vec::new();
    for alloc in heap.allocations.iter().take(4000) {
        if let Some(b) = core.read_virt(alloc.address, alloc.size.min(8192)) {
            scan_chunks.push(("bytes", b));
        }
    }
    for free_alloc in heap.free.iter().take(2000) {
        if free_alloc.state == "top" || free_alloc.size <= 16 {
            continue;
        }
        if let Some(b) = core.read_virt(
            free_alloc.address + 16,
            free_alloc.size.saturating_sub(16).min(8192),
        ) {
            scan_chunks.push(("freed", b));
        }
    }
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);
    for m in &core.mappings {
        if m.path == "[heap]" || m.is_executable() || !m.is_readable() {
            continue;
        }
        let clean = m.path.strip_suffix(" (deleted)").unwrap_or(&m.path);
        let is_main_img = !main_clean.is_empty() && clean == main_clean;
        if !m.is_writable() && !is_main_img {
            continue;
        }
        let limit = if is_main_img { 8 << 20 } else { 4 << 20 };
        let span = (m.end - m.start).min(limit) as usize;
        if let Some(b) = core.read_virt(m.start, span) {
            scan_chunks.push(("bytes", b));
        }
    }

    let text_re = BytesRegex::new(r"[ -~]{6,2048}").unwrap();
    for (src, bytes) in scan_chunks {
        if out.len() >= 3000 {
            break;
        }
        for mat in text_re.find_iter(&bytes) {
            if out.len() >= 3000 {
                break;
            }
            let raw = mat.as_bytes();
            let maybe_url = crate::identify::memmem(raw, b"://").is_some();
            let maybe_tok = crate::identify::memmem(raw, b"KKUDROK_").is_some()
                || crate::identify::memmem(raw, b"-token-").is_some()
                || crate::identify::memmem(raw, b"-secret-").is_some();
            let maybe_ep = raw.contains(&b':') && raw.contains(&b'.');
            if !maybe_url && !maybe_tok && !maybe_ep {
                continue;
            }
            let run_text = String::from_utf8_lossy(raw);
            if maybe_url {
                for m in url_re.find_iter(&run_text) {
                    let u = m
                        .as_str()
                        .trim_end_matches(&['.', ',', ';', ')', '"', '\''][..]);
                    if seen.insert(("url", u.to_string())) {
                        out.push(serde_json::json!({
                            "kind": "url",
                            "value": u,
                            "source": src,
                        }));
                    }
                }
            }
            if maybe_ep {
                for m in endpoint_re.find_iter(&run_text) {
                    if seen.insert(("endpoint", m.as_str().to_string())) {
                        out.push(serde_json::json!({
                            "kind": "endpoint",
                            "value": m.as_str(),
                            "source": src,
                        }));
                    }
                }
            }
            if maybe_tok && seen.insert(("heap_text", run_text.to_string())) {
                out.push(serde_json::json!({
                    "kind": "heap_text",
                    "value": { "text": run_text.as_ref() },
                    "source": src,
                }));
            }
        }
    }
    out
}
