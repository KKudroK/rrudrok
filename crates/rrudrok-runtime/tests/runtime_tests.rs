use rrudrok_core::elf_core::{load_pod_manifest_detailed, ElfCore};
use rrudrok_runtime::analyze_target;
use rrudrok_runtime::heap_glibc::recover_heap;
use rrudrok_runtime::identify::{format_family_for_release, identify_runtime, lookup_rust_profile};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "rrudrok_runtime_test_{name}_{}_{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SegSpec<'a> {
    vaddr: u64,
    flags: u32,
    path: &'a str,
    data: Vec<u8>,
}

#[test]
fn rust_pointer_graph_keeps_interior_offsets_without_claiming_ownership() {
    use rrudrok_runtime::heap_glibc::{HeapReport, HeapAllocation};
    use rrudrok_core::elf_image::ElfAnalysisContext;
    let td=TempDir::new("pointer_graph");
    let mut words=vec![0u8;64];
    words[0..8].copy_from_slice(&0x100020u64.to_le_bytes());
    words[8..16].copy_from_slice(&0x200000u64.to_le_bytes());
    words[16..24].copy_from_slice(&0x999999u64.to_le_bytes());
    let bytes=build_synthetic_elf_core(&[SegSpec{vaddr:0x100000,flags:6,path:"[heap]",data:words}]);
    let path=td.path.join("graph.core");fs::write(&path,bytes).unwrap();let core=ElfCore::open(&path).unwrap();
    let heap=HeapReport {allocations:vec![HeapAllocation{address:0x100000,size:64,chunk:0xffff0,arena:"test".into(),state:"live".into()}],free:vec![],unknown:vec![],arenas:vec![],issues:vec![],status:"complete".into(),foreign_heap:false,main_allocator:"glibc".into()};
    let mut ctx=ElfAnalysisContext::build(&core);ctx.functions.push((0x200000,0x200010,"test_fn".into(),"/test".into()));
    let graph=rrudrok_runtime::rust_scope::reference_graph(&core,&heap,&ctx);
    assert_eq!(graph["edges"].as_array().unwrap().len(),2);
    assert_eq!(graph["edges"][0]["interior_offset"],32);
    assert_eq!(graph["ownership_proven"],false);
    assert_eq!(graph["function_roots"][0],0x200000u64);
    let selected=rrudrok_runtime::rust_scope::selected_functions(&ctx,&[0x200004,0x999999],5);
    assert_eq!(selected,std::collections::HashSet::from([0x200000]));
}

#[test]
fn strict_elf_layout_is_required_only_for_rust_analysis() {
    let dir = TempDir::new("strict_elf_layout");
    for (name, data) in [
        ("native", vec![0; 4096]),
        ("rust", b"/rustc/051478957371ee0084a7c0913941d2a8c4757bb9/library/std/src/panicking.rs\0".to_vec()),
    ] {
        let mut bytes = build_synthetic_elf_core(&[
            SegSpec { vaddr: 0x400000, flags: 5, path: "/app/sample_bin", data },
            SegSpec { vaddr: 0x500000, flags: 6, path: "[heap]", data: vec![0; 64] },
        ]);
        bytes.truncate(bytes.len() - 8);
        let target = make_target(&dir, &format!("{name}.core"), &bytes);
        let core = ElfCore::open(&target.core_path).unwrap();
        assert_eq!(identify_runtime(&core).kind, name);
        assert!(core.validate_x86_64_layout().is_err());
        let result = analyze_target(&target);
        if name == "rust" {
            assert_eq!(result.status, "unavailable");
            assert!(result.runtime_issues[0].message.contains("truncated ELF segment"));
        } else {
            assert_eq!(result.runtime, "native");
            assert_ne!(result.status, "unavailable");
            assert!(result.records.iter().all(|record| record.kind != "input_validation"));
        }
    }
}

#[test]
fn explicit_code_selection_includes_shared_library_function_without_stack_seed() {
    use rrudrok_core::elf_image::ElfAnalysisContext;
    let td=TempDir::new("shared_selected");
    let bytes=build_synthetic_elf_core(&[
        SegSpec{vaddr:0x400000,flags:5,path:"/app/main",data:vec![0xc3;16]},
        SegSpec{vaddr:0x500000,flags:5,path:"/lib/test.so",data:vec![0xc3;16]}]);
    let path=td.path.join("selected.core");fs::write(&path,bytes).unwrap();let core=ElfCore::open(&path).unwrap();
    let mut ctx=ElfAnalysisContext::build(&core);
    ctx.functions=vec![(0x400000,0x400001,"sub_400000".into(),"/app/main".into()),(0x500000,0x500001,"sub_500000".into(),"/lib/test.so".into())];
    let selected=std::collections::HashSet::from([0x500000]);
    let report=rrudrok_runtime::code_recon::reconstruct_code_scoped(&core,&ctx,true,&[],Some(&selected));
    assert_eq!(report.functions.len(),1);assert_eq!(report.functions[0].start,0x500000);
}

#[test]
fn input_audit_preserves_pid_namespace_uncertainty_and_thread_mismatch() {
    let td=TempDir::new("input_audit");
    let bytes=build_synthetic_elf_core(&[
        SegSpec{vaddr:0x400000,flags:5,path:"/app/sample_bin",data:b"/rustc/051478957371ee0084a7c0913941d2a8c4757bb9/library/std/src/panicking.rs\0".to_vec()},
        SegSpec{vaddr:0x100000,flags:6,path:"[heap]",data:vec![0;64]},
    ]);
    let target=make_target(&td,"input.core",&bytes);
    let mut manifest:serde_json::Value=serde_json::from_slice(&fs::read(&target.manifest_path).unwrap()).unwrap();
    manifest["processes"][0]["details"]["threads"]=json!([1234,1235]);
    fs::write(&target.manifest_path,serde_json::to_vec(&manifest).unwrap()).unwrap();
    let mut core=ElfCore::open(&target.core_path).unwrap();
    core.prpsinfo=Some(rrudrok_core::elf_core::PrPsInfo{pid:1,..Default::default()});
    core.prstatus=vec![rrudrok_core::elf_core::PrStatus{pid:1,rsp:0x100010,..Default::default()}];
    let result=rrudrok_runtime::analyze_elf_core_with_target(&target,&core,&rrudrok_core::progress::Reporter::default());
    let audit=&result.records.iter().find(|r|r.kind=="input_validation").unwrap().payload;
    assert_eq!(audit["pid_status"],"different_pid_namespace_or_input_mismatch");
    assert_eq!(audit["thread_list_match"],"different_pid_namespace_or_thread_mismatch");
    assert_eq!(audit["stack_pointers_outside_mappings"],0);
}

/// Build a minimal valid ELF64 ET_CORE image with PT_NOTE (NT_FILE) and PT_LOAD segments.
fn build_synthetic_elf_core(segments: &[SegSpec<'_>]) -> Vec<u8> {
    const EHDR_SIZE: usize = 64;
    const PHDR_SIZE: usize = 56;
    const PT_LOAD: u32 = 1;
    const PT_NOTE: u32 = 4;
    const NT_FILE: u32 = 0x46494c45;

    // Build NT_FILE descriptor: [count: u64, page_size: u64, (start, end, page_off)*count, paths...]
    let mapped: Vec<&SegSpec<'_>> = segments.iter().filter(|s| !s.path.is_empty()).collect();
    let mut desc = Vec::new();
    desc.extend_from_slice(&(mapped.len() as u64).to_le_bytes());
    desc.extend_from_slice(&4096u64.to_le_bytes());
    for s in &mapped {
        desc.extend_from_slice(&s.vaddr.to_le_bytes());
        desc.extend_from_slice(&(s.vaddr + s.data.len() as u64).to_le_bytes());
        desc.extend_from_slice(&0u64.to_le_bytes());
    }
    for s in &mapped {
        desc.extend_from_slice(s.path.as_bytes());
        desc.push(0);
    }

    // Build ELF64 note: [namesz: u32, descsz: u32, type: u32, name ("CORE\0" padded to 8), desc (padded to 4)]
    let name = b"CORE\0";
    let mut note_bytes = Vec::new();
    note_bytes.extend_from_slice(&(name.len() as u32).to_le_bytes());
    note_bytes.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    note_bytes.extend_from_slice(&NT_FILE.to_le_bytes());
    note_bytes.extend_from_slice(name);
    while note_bytes.len() % 4 != 0 {
        note_bytes.push(0);
    }
    note_bytes.extend_from_slice(&desc);
    while note_bytes.len() % 4 != 0 {
        note_bytes.push(0);
    }

    let phnum = 1 + segments.len();
    let headers_end = EHDR_SIZE + phnum * PHDR_SIZE;
    let note_offset = (headers_end + 15) & !15;
    let mut cur_offset = (note_offset + note_bytes.len() + 15) & !15;
    let mut seg_offsets = Vec::with_capacity(segments.len());
    for s in segments {
        seg_offsets.push(cur_offset);
        cur_offset = (cur_offset + s.data.len() + 15) & !15;
    }

    let mut buf = vec![0u8; cur_offset];
    // Ehdr
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes()); // e_phnum

    let write_phdr = |out: &mut [u8],
                      idx: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64,
                      p_memsz: u64| {
        let base = EHDR_SIZE + idx * PHDR_SIZE;
        out[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        out[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        out[base + 24..base + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        out[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&p_memsz.to_le_bytes());
        out[base + 48..base + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };

    write_phdr(
        &mut buf,
        0,
        PT_NOTE,
        4,
        note_offset as u64,
        0,
        note_bytes.len() as u64,
        0,
    );
    buf[note_offset..note_offset + note_bytes.len()].copy_from_slice(&note_bytes);

    for (i, s) in segments.iter().enumerate() {
        let off = seg_offsets[i];
        let sz = s.data.len() as u64;
        write_phdr(
            &mut buf,
            1 + i,
            PT_LOAD,
            s.flags,
            off as u64,
            s.vaddr,
            sz,
            sz,
        );
        buf[off..off + s.data.len()].copy_from_slice(&s.data);
    }

    buf
}

fn make_target(
    dir: &TempDir,
    core_name: &str,
    core_bytes: &[u8],
) -> rrudrok_core::elf_core::PodTarget {
    let core_path = dir.path.join(core_name);
    fs::write(&core_path, core_bytes).unwrap();
    let manifest_path = dir.path.join("manifest.json");
    let manifest = json!({
        "schema_version": 2,
        "node": "test-node",
        "boot_id": "boot-1",
        "pod_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "pod_name": "test-pod",
        "pod_namespace": "default",
        "processes": [{
            "identity": {
                "pid": 1234,
                "starttime": 555,
                "comm": "sample_bin",
                "exe_path": "/app/sample_bin",
                "cgroup": "/kubepods/podaaaaaaaa_bbbb_cccc_dddd_eeeeeeeeeeee/cid1",
                "pod_name": "test-pod",
                "pod_namespace": "default",
                "pod_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "container_id": "cid1",
                "container_name": "app"
            },
            "file": core_name,
            "details": { "status": "complete" }
        }]
    });
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let loaded =
        load_pod_manifest_detailed(&manifest_path, std::slice::from_ref(&dir.path), false).unwrap();
    loaded.targets.into_iter().next().unwrap()
}

#[test]
fn rust_profiles_lookup_and_format_family() {
    let entry = lookup_rust_profile(Some("1.88.0"), None);
    assert!(entry.is_some(), "expected embedded 1.88.0 Rust profile");
    let (key, prof) = entry.unwrap();
    assert_eq!(key, "rust-1.88.0-x86_64-unknown-linux-gnu");
    assert_eq!(prof.release, "1.88.0");
    assert!(!format_family_for_release("1.88.0").is_empty());
    assert!(!format_family_for_release("1.90.0").is_empty());
}

#[test]
fn glibc_tcache_safe_linking_decoding_recovers_freed_chunks() {
    let td = TempDir::new("glibc_safe_link");
    let mut main_code = vec![0xc3u8; 0x1000];
    main_code[1] = 0x90;

    let heap_base: u64 = 0x0100_0000;
    let mut heap = vec![0u8; 0x1000];
    // Chunk 0: tcache_perthread_struct, total size 0x290 (usable 0x288 => a.size + 8 == 0x290 == TCACHE_CHUNK)
    heap[8..16].copy_from_slice(&0x291u64.to_le_bytes());
    // counts[0] = 2 at user offset chunk0 + 16 = 0x10
    heap[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
    // entries[0] at 0x10 + 64 * 2 = 0x90 -> points to chunk1 user (heap_base + 0x290 + 16)
    let chunk1_user = heap_base + 0x290 + 16;
    heap[0x90..0x98].copy_from_slice(&chunk1_user.to_le_bytes());

    // Chunk 1 at 0x290: size 0x40 (PREV_INUSE)
    heap[0x298..0x2a0].copy_from_slice(&0x41u64.to_le_bytes());
    // Chunk 1 user payload at 0x2a0: safe-linked pointer to chunk2_user = next ^ (pos >> 12)
    let chunk2_user = heap_base + 0x2d0 + 16;
    let encoded_next = chunk2_user ^ (chunk1_user >> 12);
    heap[0x2a0..0x2a8].copy_from_slice(&encoded_next.to_le_bytes());

    // Chunk 2 at 0x2d0: size 0x40 (PREV_INUSE), next = 0
    heap[0x2d8..0x2e0].copy_from_slice(&0x41u64.to_le_bytes());

    // Chunk 3 (top) at 0x310: remainder to end of 0x1000 region (0xcf0 | PREV_INUSE)
    heap[0x318..0x320].copy_from_slice(&0xcf1u64.to_le_bytes());

    let core_bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: 0x400_000,
            flags: 5,
            path: "/app/sample_bin",
            data: main_code,
        },
        SegSpec {
            vaddr: heap_base,
            flags: 6,
            path: "[heap]",
            data: heap,
        },
    ]);
    let core_path = td.path.join("tcache.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let core = ElfCore::open(&core_path).unwrap();
    let report = recover_heap(&core);

    let free_tcache_chunks: Vec<u64> = report
        .free
        .iter()
        .filter(|a| a.state == "free_tcache")
        .map(|a| a.chunk)
        .collect();
    assert!(
        free_tcache_chunks.contains(&(heap_base + 0x290)),
        "expected chunk1 at {:#x} in free_tcache, got {:?}",
        heap_base + 0x290,
        report.free
    );
    assert!(
        free_tcache_chunks.contains(&(heap_base + 0x2d0)),
        "expected safe-linked chunk2 at {:#x} in free_tcache, got {:?}",
        heap_base + 0x2d0,
        report.free
    );
}

#[test]
fn partial_runtime_status_is_reported_after_tls_scan() {
    use rrudrok_core::progress::Reporter;
    use std::sync::{Arc, Mutex};

    let td = TempDir::new("runtime_progress");
    let bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x400000,
        flags: 5,
        path: "/app/main",
        data: vec![0xc3; 16],
    }]);
    let target = make_target(&td, "progress.core", &bytes);
    let events = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&events);
    let reporter = Reporter::new(move |event| recorded.lock().unwrap().push(event));

    let result = rrudrok_runtime::analyze_target_with_progress(&target, &reporter);

    assert_eq!(result.runtime, "native");
    assert_eq!(result.status, "partial");
    let events = events.lock().unwrap();
    let target_end: Vec<_> = events.iter().rev().take(2).collect();
    assert_eq!(target_end[0].stage, "native analysis");
    assert_eq!(target_end[0].status, result.status);
    assert_eq!(target_end[1].stage, "TLS key schedule / cipher state carving");
    assert_eq!(target_end[1].status, "complete");
}

#[test]
fn go_122_unsupported_gate_blocks_private_decoding() {
    let td = TempDir::new("go122");
    let mut main_data = vec![0u8; 0x1000];
    // Place "\xff Go buildinf:" at 16-byte aligned offset 0x100 inside main executable
    main_data[0x100..0x10e].copy_from_slice(b"\xff Go buildinf:");
    main_data[0x10e] = 8; // ptrSize = 8
    main_data[0x10f] = 2; // flags = 2 (inline varint version)
    let ver = b"go1.22.2";
    main_data[0x120] = ver.len() as u8; // varint length
    main_data[0x121..0x121 + ver.len()].copy_from_slice(ver);

    let core_bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x400_000,
        flags: 5,
        path: "/app/go_legacy",
        data: main_data,
    }]);
    let target = make_target(&td, "go122.core", &core_bytes);
    let core = ElfCore::open(&target.core_path).unwrap();
    let ident = identify_runtime(&core);
    assert_eq!(ident.kind, "go");
    assert_eq!(ident.version.as_deref(), Some("go1.22.2"));
    assert_eq!(ident.routing_status, "unsupported");

    let res = analyze_target(&target);
    assert_eq!(res.runtime, "go");
    assert_eq!(res.status, "unsupported");
    assert!(res.goroutines.is_empty());
    assert!(
        res.capabilities.iter().all(|c| c.status == "unsupported"),
        "expected all capabilities unsupported, got {:?}",
        res.capabilities
            .iter()
            .map(|c| (&c.feature, &c.status))
            .collect::<Vec<_>>()
    );
}

#[test]
fn rust_version_reads_captured_mapping_pieces_and_leaves_conflicts_unassigned() {
    let td = TempDir::new("rust_version_evidence");
    let first = 0x400000;
    let second = first + 0x3000;
    let evidence = b"/rustc/051478957371ee0084a7c0913941d2a8c4757bb9/library/std/src/panicking.rs\0";
    let other = b"/rustc/3f5fd8dd41153bc5fdca9427e9e05be2c767ba23/library/core/src/option.rs\0";
    let path = td.path.join("partial-rust.core");
    let mut first_page = vec![0u8; 4096];
    let split = 35;
    first_page[4096 - split..].copy_from_slice(&evidence[..split]);

    for (later_bytes, expected) in [
        (vec![0u8; 4096], Some("1.80.0")),
        (other.to_vec(), None),
    ] {
        let bytes = build_synthetic_elf_core(&[
            SegSpec { vaddr: first, flags: 4, path: "/app/test", data: first_page.clone() },
            SegSpec { vaddr: first + 4096, flags: 4, path: "/app/test", data: evidence[split..].to_vec() },
            SegSpec { vaddr: second, flags: 4, path: "/app/test", data: later_bytes },
        ]);
        fs::write(&path, bytes).unwrap();
        let mut core = ElfCore::open(&path).unwrap();
        let mut mapping = core.mappings[0].clone();
        mapping.end = core.mappings.last().unwrap().end;
        core.mappings = vec![mapping];
        assert!(core.read_virt(first, (second - first + 1) as usize).is_none());

        let identity = identify_runtime(&core);
        assert_eq!(identity.kind, "rust");
        assert_eq!(identity.rustc_release.as_deref(), expected);
        if expected.is_none() {
            assert!(identity.profile_key.is_none());
            assert!(identity.basis.iter().any(|reason| reason.contains("conflicting")));
        }
    }
}

#[test]
fn rust_runtime_identifies_and_recovers_heap_string_objects() {
    let td = TempDir::new("rust_obj");
    let mut main_data = vec![0u8; 0x1000];
    let markers = b"/rustc/17067e9ac6d7ecb70e50f92c1944e545188d2359/library/std/src/ panicked at called `Option::unwrap()` on a `None` value";
    main_data[0x80..0x80 + markers.len()].copy_from_slice(markers);

    let heap_base: u64 = 0x0100_0000;
    let mut heap = vec![0u8; 0x1000];
    // Chunk 0 (0x40 bytes): string payload
    heap[8..16].copy_from_slice(&0x41u64.to_le_bytes());
    let msg = b"rust-synthetic-secret-value-42";
    heap[16..16 + msg.len()].copy_from_slice(msg);
    let str_ptr = heap_base + 16;

    // Chunk 1 (0x40 bytes): String / Vec<u8> struct matching default/1.88 layout (cap, ptr, len)
    heap[0x48..0x50].copy_from_slice(&0x41u64.to_le_bytes());
    heap[0x50..0x58].copy_from_slice(&0x38u64.to_le_bytes()); // cap = 56
    heap[0x58..0x60].copy_from_slice(&str_ptr.to_le_bytes()); // ptr = str_ptr
    heap[0x60..0x68].copy_from_slice(&(msg.len() as u64).to_le_bytes()); // len = 30

    // Top chunk covering remaining 0x1000 - 0x80 = 0xf80
    heap[0x88..0x90].copy_from_slice(&0xf81u64.to_le_bytes());

    let core_bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: 0x400_000,
            flags: 5,
            path: "/app/rust_probe",
            data: main_data,
        },
        SegSpec {
            vaddr: heap_base,
            flags: 6,
            path: "[heap]",
            data: heap,
        },
    ]);
    let target = make_target(&td, "rust.core", &core_bytes);
    let core = ElfCore::open(&target.core_path).unwrap();
    let ident = identify_runtime(&core);
    assert_eq!(ident.kind, "rust");
    assert_eq!(ident.language_hint, "rust");

    let res = analyze_target(&target);
    assert_eq!(res.runtime, "rust");
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.type_name == "String or Vec<u8> (printable bytes)"),
        "expected an ambiguous String/Vec runtime candidate, got {:?}",
        res.runtime_objects
            .iter()
            .map(|o| (&o.type_name, &o.object_kind))
            .collect::<Vec<_>>()
    );
    assert!(
        res.records.iter().any(|r| r
            .payload
            .to_string()
            .contains("rust-synthetic-secret-value-42")),
        "expected String record payload containing 'rust-synthetic-secret-value-42'"
    );
    let string_record=res.records.iter().find(|r|r.payload.get("kind").and_then(|v|v.as_str())==Some("string")).unwrap();
    assert_eq!(string_record.payload["semantic_type_proven"],false);
    assert_eq!(string_record.payload["type_candidates"].as_array().unwrap().len(),2);
}

#[test]
fn go_126_recovers_struct_swissmap_and_hchan_objects() {
    fn write_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_i32(buf: &mut [u8], off: usize, v: i32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn write_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn write_abi_name(buf: &mut [u8], off: usize, exported: bool, s: &str) {
        buf[off] = u8::from(exported);
        buf[off + 1] = s.len() as u8;
        buf[off + 2..off + 2 + s.len()].copy_from_slice(s.as_bytes());
    }
    #[allow(clippy::too_many_arguments)]
    fn write_abi_type_hdr(
        buf: &mut [u8],
        off: usize,
        size: u64,
        ptr_bytes: u64,
        tflag: u8,
        align: u8,
        kind: u8,
        str_off: u32,
    ) {
        write_u64(buf, off, size);
        write_u64(buf, off + 8, ptr_bytes);
        buf[off + 20] = tflag;
        buf[off + 21] = align;
        buf[off + 22] = align;
        buf[off + 23] = kind;
        write_u32(buf, off + 40, str_off);
    }

    // Part 1: Standalone synthetic Go 1.26.10 ELF Core (always runs, CI-safe).
    let td = TempDir::new("go126_synth");
    let text_base: u64 = 0x40_0000;
    let mut text_seg = vec![0u8; 0x1000];
    text_seg[0x100..0x10e].copy_from_slice(b"\xff Go buildinf:");
    text_seg[0x10e] = 8; // ptrSize = 8
    text_seg[0x10f] = 2; // flags = 2 (inline varint version)
    let go_ver = b"go1.26.10";
    text_seg[0x120] = go_ver.len() as u8;
    text_seg[0x121..0x121 + go_ver.len()].copy_from_slice(go_ver);
    // Function body stub (`main.main`): ret
    text_seg[0x200] = 0xc3;

    let types_base: u64 = 0x48_0000;
    let mut rodata_seg = vec![0u8; 0x2000];
    // AbiNames inside `.types`
    let str_order_off = 0x080usize;
    let str_string_off = 0x0a0usize;
    let str_map_off = 0x0c0usize;
    let str_chan_off = 0x0f0usize;
    let str_f_id_off = 0x110usize;
    let str_f_tags_off = 0x120usize;
    let str_f_queue_off = 0x130usize;
    write_abi_name(&mut rodata_seg, str_order_off, true, "main.Order");
    write_abi_name(&mut rodata_seg, str_string_off, true, "string");
    write_abi_name(&mut rodata_seg, str_map_off, false, "map[string]string");
    write_abi_name(&mut rodata_seg, str_chan_off, false, "chan string");
    write_abi_name(&mut rodata_seg, str_f_id_off, true, "ID");
    write_abi_name(&mut rodata_seg, str_f_tags_off, true, "Tags");
    write_abi_name(&mut rodata_seg, str_f_queue_off, true, "Queue");

    let ty_string_off = 0x200usize;
    let ty_string_va = types_base + ty_string_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_string_off,
        16,
        8,
        0x07,
        8,
        24, // KIND_STRING
        str_string_off as u32,
    );

    let ty_map_off = 0x280usize;
    let ty_map_va = types_base + ty_map_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_map_off,
        8,
        8,
        0x20, // TFLAG_DIRECT_IFACE
        8,
        21, // KIND_MAP
        str_map_off as u32,
    );
    write_u64(&mut rodata_seg, ty_map_off + 48, ty_string_va); // Key
    write_u64(&mut rodata_seg, ty_map_off + 56, ty_string_va); // Elem
    write_u64(&mut rodata_seg, ty_map_off + 64, ty_string_va); // Group (unused for decode)
    write_u64(&mut rodata_seg, ty_map_off + 80, 264); // GroupSize: 8 + 8 * 32
    write_u64(&mut rodata_seg, ty_map_off + 88, 32); // SlotSize (go1.26)
    write_u64(&mut rodata_seg, ty_map_off + 96, 16); // ElemOff (go1.26)
    write_u32(&mut rodata_seg, ty_map_off + 104, 1); // Flags (NeedKeyUpdate, direct k/v)

    let ty_chan_off = 0x320usize;
    let ty_chan_va = types_base + ty_chan_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_chan_off,
        8,
        8,
        0x20, // TFLAG_DIRECT_IFACE
        8,
        18, // KIND_CHAN
        str_chan_off as u32,
    );
    write_u64(&mut rodata_seg, ty_chan_off + 48, ty_string_va);

    let fields_off = 0x400usize;
    let fields_va = types_base + fields_off as u64;
    // Field 0: ID string (+0)
    write_u64(
        &mut rodata_seg,
        fields_off,
        types_base + str_f_id_off as u64,
    );
    write_u64(&mut rodata_seg, fields_off + 8, ty_string_va);
    write_u64(&mut rodata_seg, fields_off + 16, 0);
    // Field 1: Tags map[string]string (+16)
    write_u64(
        &mut rodata_seg,
        fields_off + 24,
        types_base + str_f_tags_off as u64,
    );
    write_u64(&mut rodata_seg, fields_off + 32, ty_map_va);
    write_u64(&mut rodata_seg, fields_off + 40, 16);
    // Field 2: Queue chan string (+24)
    write_u64(
        &mut rodata_seg,
        fields_off + 48,
        types_base + str_f_queue_off as u64,
    );
    write_u64(&mut rodata_seg, fields_off + 56, ty_chan_va);
    write_u64(&mut rodata_seg, fields_off + 64, 24);

    let ty_order_off = 0x3a0usize;
    let ty_order_va = types_base + ty_order_off as u64;
    write_abi_type_hdr(
        &mut rodata_seg,
        ty_order_off,
        712,
        32,
        0x07,
        8,
        25, // KIND_STRUCT
        str_order_off as u32,
    );
    write_u64(&mut rodata_seg, ty_order_off + 56, fields_va);
    write_u64(&mut rodata_seg, ty_order_off + 64, 3);

    // typelinks array at +0xf00
    let typelinks_off = 0xf00usize;
    let typelinks_va = types_base + typelinks_off as u64;
    for (idx, &t_off) in [ty_order_off, ty_map_off, ty_chan_off, ty_string_off]
        .iter()
        .enumerate()
    {
        write_i32(&mut rodata_seg, typelinks_off + idx * 4, t_off as i32);
    }

    // Minimal go1.26 pcHeader at +0x1000
    let pch_off = 0x1000usize;
    let pch_va = types_base + pch_off as u64;
    rodata_seg[pch_off..pch_off + 8]
        .copy_from_slice(&[0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x01, 0x08]);
    write_u64(&mut rodata_seg, pch_off + 8, 1); // nfunc = 1
    write_u64(&mut rodata_seg, pch_off + 32, 0x100); // funcnameOffset
    write_u64(&mut rodata_seg, pch_off + 56, 0x140); // pctabOffset
    write_u64(&mut rodata_seg, pch_off + 64, 0x180); // pclnOffset
    rodata_seg[pch_off + 0x100..pch_off + 0x10a].copy_from_slice(b"main.main\0");
    // ftab[0] = (0, 0x20), ftab[1] = (0x10, 0)
    write_u32(&mut rodata_seg, pch_off + 0x180, 0);
    write_u32(&mut rodata_seg, pch_off + 0x184, 0x20);
    write_u32(&mut rodata_seg, pch_off + 0x188, 0x10);
    write_u32(&mut rodata_seg, pch_off + 0x18c, 0);
    // _func at pcln_base + 0x20: nameOff = 0 at +4

    // Segment 2 (.data + .bss): moduledata + allspans + mspan
    let data_base: u64 = 0x54_0000;
    let mut data_seg = vec![0u8; 0x2000];
    let mod_va = data_base;
    write_u64(&mut data_seg, 0, pch_va);
    write_u64(&mut data_seg, 176, text_base + 0x200);
    write_u64(&mut data_seg, 184, text_base + 0x210);
    write_u64(&mut data_seg, 208, data_base);
    write_u64(&mut data_seg, 216, data_base + 0x400);
    write_u64(&mut data_seg, 224, data_base + 0x400);
    write_u64(&mut data_seg, 232, data_base + 0x2000);
    write_u64(&mut data_seg, 296, types_base);
    write_u64(&mut data_seg, 304, types_base + 0x1000);
    write_u64(&mut data_seg, 312, types_base);
    write_u64(&mut data_seg, 320, pch_va);
    write_u64(&mut data_seg, 360, typelinks_va);
    write_u64(&mut data_seg, 368, 4);

    // mheap.allspans slice header in .bss at +0x500 -> [0x54_0600] -> mspan at 0x54_0700
    let aslr_heap_va: u64 = 0x0290_0000_0000;
    write_u64(&mut data_seg, 0x500, data_base + 0x600);
    write_u64(&mut data_seg, 0x508, 1);
    write_u64(&mut data_seg, 0x510, 1);
    write_u64(&mut data_seg, 0x600, data_base + 0x700);
    let mspan_off = 0x700usize;
    write_u64(&mut data_seg, mspan_off + 24, aslr_heap_va); // startAddr
    write_u64(&mut data_seg, mspan_off + 32, 1); // npages = 1 (8192 B)
    write_u16(&mut data_seg, mspan_off + 48, 1); // freeindex = 1
    write_u16(&mut data_seg, mspan_off + 50, 10); // nelems = 10
    data_seg[mspan_off + 98] = 30 << 1; // spanclass = cls 30, !noscan
    data_seg[mspan_off + 99] = 1; // state = mSpanInUse
    data_seg[mspan_off + 101] = 0; // isUserArenaChunk = 0
    write_u64(&mut data_seg, mspan_off + 104, 768); // elemsize = 768 (> 512)
    write_u64(&mut data_seg, mspan_off + 112, aslr_heap_va + 7680); // limit

    // Segment 3: ASLR Go heap mapping at 0x0290_0000_0000 (malloc_header + Order + SwissMap + hchan)
    let mut go_heap = vec![0u8; 0x2000];
    let order_id_va = aslr_heap_va + 0x1000;
    let map_key_va = aslr_heap_va + 0x1020;
    let map_val_va = aslr_heap_va + 0x1040;
    let chan_msg_va = aslr_heap_va + 0x1060;
    go_heap[0x1000..0x1008].copy_from_slice(b"ORD-9001");
    go_heap[0x1020..0x1025].copy_from_slice(b"route");
    go_heap[0x1040..0x1048].copy_from_slice(b"exfil-gw");
    go_heap[0x1060..0x106a].copy_from_slice(b"queued-msg");

    let map_va = aslr_heap_va + 0x1100;
    let group_va = aslr_heap_va + 0x1200;
    let hchan_va = aslr_heap_va + 0x1300;
    let chbuf_va = aslr_heap_va + 0x1400;

    // Slot 0: 8-byte malloc_header (ty_order_va), payload starts at +8
    write_u64(&mut go_heap, 0, ty_order_va);
    // ID string @ payload+0 = go_heap+8
    write_u64(&mut go_heap, 8, order_id_va);
    write_u64(&mut go_heap, 16, 8);
    // Tags *Map @ payload+16 = go_heap+24
    write_u64(&mut go_heap, 24, map_va);
    // Queue *hchan @ payload+24 = go_heap+32
    write_u64(&mut go_heap, 32, hchan_va);

    // Small SwissMap header at +0x1100
    write_u64(&mut go_heap, 0x1100, 1); // used = 1
    write_u64(&mut go_heap, 0x1110, group_va); // dirPtr = single group
    write_u64(&mut go_heap, 0x1118, 0); // dirLen = 0 (small map)

    // SwissMap group at +0x1200: ctrl[0] = 0x11 (h2 match), ctrl[1..8] = 0x80 (empty)
    go_heap[0x1200] = 0x11;
    go_heap[0x1201..0x1208].fill(0x80);
    // slot 0 key string at +0x1208, value string at +0x1208+16 = +0x1218
    write_u64(&mut go_heap, 0x1208, map_key_va);
    write_u64(&mut go_heap, 0x1210, 5);
    write_u64(&mut go_heap, 0x1218, map_val_va);
    write_u64(&mut go_heap, 0x1220, 8);

    // hchan at +0x1300
    write_u64(&mut go_heap, 0x1300, 1); // qcount = 1
    write_u64(&mut go_heap, 0x1308, 4); // dataqsiz = 4
    write_u64(&mut go_heap, 0x1310, chbuf_va); // buf
    write_u16(&mut go_heap, 0x1318, 16); // elemsize
    write_u32(&mut go_heap, 0x131c, 0); // closed = 0
    write_u64(&mut go_heap, 0x1328, ty_string_va); // elemtype
    write_u64(&mut go_heap, 0x1330, 1); // sendx = 1
    write_u64(&mut go_heap, 0x1338, 0); // recvx = 0
                                        // channel buffer slot 0 at +0x1400: string("queued-msg")
    write_u64(&mut go_heap, 0x1400, chan_msg_va);
    write_u64(&mut go_heap, 0x1408, 10);

    let core_bytes = build_synthetic_elf_core(&[
        SegSpec {
            vaddr: text_base,
            flags: 5,
            path: "/app/go_app",
            data: text_seg,
        },
        SegSpec {
            vaddr: types_base,
            flags: 4,
            path: "/app/go_app",
            data: rodata_seg,
        },
        SegSpec {
            vaddr: data_base,
            flags: 6,
            path: "/app/go_app",
            data: data_seg,
        },
        SegSpec {
            vaddr: aslr_heap_va,
            flags: 6,
            path: "",
            data: go_heap,
        },
    ]);
    let target = make_target(&td, "go126_synth.core", &core_bytes);
    let core = ElfCore::open(&target.core_path).unwrap();
    let ident = identify_runtime(&core);
    assert_eq!(ident.kind, "go");
    assert_eq!(ident.version.as_deref(), Some("go1.26.10"));
    assert_eq!(ident.routing_status, "selected");

    let res = analyze_target(&target);
    assert_ne!(res.status, "unsupported");
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.object_kind == "go_value" && o.type_name == "main.Order"),
        "expected main.Order go_value in runtime_objects, got {:?}",
        res.runtime_objects
            .iter()
            .map(|o| (&o.object_kind, &o.type_name))
            .collect::<Vec<_>>()
    );
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.object_kind == "go_value" && o.type_name == "map[string]string"),
        "expected promoted SwissMap go_value"
    );
    assert!(
        res.runtime_objects
            .iter()
            .any(|o| o.object_kind == "go_value" && o.type_name.contains("chan string")),
        "expected hchan go_value"
    );
    let rec_dump = serde_json::to_string(&res.records).unwrap();
    assert!(
        rec_dump.contains("ORD-9001"),
        "expected ORD-9001 in records"
    );
    assert!(
        rec_dump.contains("exfil-gw"),
        "expected exfil-gw in SwissMap records"
    );
    assert!(
        rec_dump.contains("queued-msg"),
        "expected queued-msg in hchan records"
    );
    let _ = mod_va;

    // Part 2: Compiler-emitted Go 1.26.10 ELF (`go_order_12610`) if present on D:
    let real_bin = PathBuf::from(
        r"D:\BoB\Project\KKudroK\experiments\advanced_slides_full_20261114\assets\go_order_12610",
    );
    if real_bin.exists() {
        let elf = fs::read(&real_bin).unwrap();
        let phoff = u64::from_le_bytes(elf[32..40].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(elf[54..56].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(elf[56..58].try_into().unwrap()) as usize;
        let mut specs = Vec::new();
        for idx in 0..phnum {
            let p = phoff + idx * phentsize;
            let p_type = u32::from_le_bytes(elf[p..p + 4].try_into().unwrap());
            if p_type != 1 {
                continue;
            }
            let p_flags = u32::from_le_bytes(elf[p + 4..p + 8].try_into().unwrap());
            let p_offset = u64::from_le_bytes(elf[p + 8..p + 16].try_into().unwrap()) as usize;
            let p_vaddr = u64::from_le_bytes(elf[p + 16..p + 24].try_into().unwrap());
            let p_filesz = u64::from_le_bytes(elf[p + 32..p + 40].try_into().unwrap()) as usize;
            let p_memsz = u64::from_le_bytes(elf[p + 40..p + 48].try_into().unwrap()) as usize;
            let mut seg_data = vec![0u8; p_memsz];
            let copy_len = p_filesz
                .min(elf.len().saturating_sub(p_offset))
                .min(p_memsz);
            seg_data[..copy_len].copy_from_slice(&elf[p_offset..p_offset + copy_len]);
            specs.push(SegSpec {
                vaddr: p_vaddr,
                flags: p_flags,
                path: "/app/go_order_12610",
                data: seg_data,
            });
        }

        // Inject one real `main.Order` (`0x49fd00`) + `map[string]*main.Order` (`0x495aa0`) into an ASLR mspan.
        let rw_seg = specs.iter_mut().find(|s| (s.flags & 2) != 0).unwrap();
        let rw_base = rw_seg.vaddr;
        let inject_off = rw_seg.data.len().saturating_sub(0x2000) & !7;
        let span_va = rw_base + inject_off as u64 + 0x100;
        let heap_va: u64 = 0x0290_0000_0000;
        // Slice header in .bss -> 1-element array -> mspan
        write_u64(
            &mut rw_seg.data,
            inject_off,
            rw_base + inject_off as u64 + 0x20,
        );
        write_u64(&mut rw_seg.data, inject_off + 8, 1);
        write_u64(&mut rw_seg.data, inject_off + 16, 1);
        write_u64(&mut rw_seg.data, inject_off + 0x20, span_va);
        let mo = inject_off + 0x100;
        write_u64(&mut rw_seg.data, mo + 24, heap_va); // startAddr
        write_u64(&mut rw_seg.data, mo + 32, 1); // npages = 1
        write_u16(&mut rw_seg.data, mo + 48, 1); // freeindex = 1
        write_u16(&mut rw_seg.data, mo + 50, 10); // nelems = 10
        rw_seg.data[mo + 98] = 30 << 1; // spanclass
        rw_seg.data[mo + 99] = 1; // state = mSpanInUse
        rw_seg.data[mo + 101] = 0; // user_arena = 0
        write_u64(&mut rw_seg.data, mo + 104, 768); // elemsize = 768
        write_u64(&mut rw_seg.data, mo + 112, heap_va + 7680);

        let mut heap = vec![0u8; 0x2000];
        let real_ty_order: u64 = 0x49_fd00;
        let real_ty_str_ptr_order_elem: u64 = 0x49_3620;
        write_u64(&mut heap, 0, real_ty_order); // malloc_header
        heap[0x1000..0x1009].copy_from_slice(b"REAL-ORD1");
        heap[0x1010..0x1019].copy_from_slice(b"alice-bob");
        heap[0x1020..0x1024].copy_from_slice(b"OPEN");
        // Order fields at payload = heap_va + 8
        write_u64(&mut heap, 8, heap_va + 0x1000); // ID.ptr
        write_u64(&mut heap, 16, 9); // ID.len
        write_u64(&mut heap, 24, heap_va + 0x1010); // Customer.ptr
        write_u64(&mut heap, 32, 9); // Customer.len
        write_u64(&mut heap, 40, heap_va + 0x1020); // Status.ptr
        write_u64(&mut heap, 48, 4); // Status.len
        write_u64(&mut heap, 56, 777); // Total = 777
        write_u64(&mut heap, 64, heap_va + 0x1100); // ByID *Map
        write_u64(&mut heap, 72, heap_va + 0x1300); // Pending *hchan
                                                    // SwissMap at +0x1100 (gsz=200, slotSz=24, elemOff=16): key=string, val=*main.Order
        write_u64(&mut heap, 0x1100, 1);
        write_u64(&mut heap, 0x1110, heap_va + 0x1200);
        write_u64(&mut heap, 0x1118, 0);
        heap[0x1200] = 0x22;
        heap[0x1201..0x1208].fill(0x80);
        write_u64(&mut heap, 0x1208, heap_va + 0x1000);
        write_u64(&mut heap, 0x1210, 9);
        write_u64(&mut heap, 0x1218, heap_va + 8); // *main.Order -> Order payload
                                                   // hchan at +0x1300: elemtype = *main.Order (0x493620), qcount=1, dataqsiz=2
        write_u64(&mut heap, 0x1300, 1);
        write_u64(&mut heap, 0x1308, 2);
        write_u64(&mut heap, 0x1310, heap_va + 0x1400);
        write_u16(&mut heap, 0x1318, 8);
        write_u64(&mut heap, 0x1328, real_ty_str_ptr_order_elem);
        write_u64(&mut heap, 0x1330, 1);
        write_u64(&mut heap, 0x1400, heap_va + 8);

        specs.push(SegSpec {
            vaddr: heap_va,
            flags: 6,
            path: "",
            data: heap,
        });

        let td2 = TempDir::new("go126_real");
        let core2_bytes = build_synthetic_elf_core(&specs);
        let target2 = make_target(&td2, "go_order_12610.core", &core2_bytes);
        let res2 = analyze_target(&target2);
        assert_eq!(res2.runtime, "go");
        assert_ne!(res2.status, "unsupported");
        assert!(
            res2.runtime_objects
                .iter()
                .any(|o| o.object_kind == "go_value" && o.type_name == "main.Order"),
            "expected main.Order from real go_order_12610 ELF descriptors, got {:?}",
            res2.runtime_objects
                .iter()
                .map(|o| (&o.object_kind, &o.type_name))
                .collect::<Vec<_>>()
        );
        let rec2 = serde_json::to_string(&res2.records).unwrap();
        assert!(
            rec2.contains("REAL-ORD1"),
            "expected REAL-ORD1 decoded from real descriptors"
        );
        assert!(
            rec2.contains("alice-bob"),
            "expected alice-bob decoded from real descriptors"
        );
    }
}

#[test]
fn pseudocode_lifter_materializes_deep_straight_line_arithmetic_without_oom() {
    // 100 chained iterations of cross-register arithmetic + scaled lea in one basic block
    // without intermediate branches previously grew Expr::text as O(2^n) until OOM.
    let mut code = Vec::with_capacity(100 * 10 + 1);
    for _ in 0..100 {
        code.extend_from_slice(&[0x48, 0x01, 0xc8]); // add rax, rcx
        code.extend_from_slice(&[0x48, 0x31, 0xc1]); // xor rcx, rax
        code.extend_from_slice(&[0x48, 0x8d, 0x04, 0x48]); // lea rax, [rax + rcx*2]
    }
    code.push(0xc3); // ret

    let core_bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x400_000,
        flags: 5,
        path: "/app/sample_bin",
        data: code.clone(),
    }]);
    let td = TempDir::new("deep_expr_bound");
    let core_path = td.path.join("deep.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let core = ElfCore::open(&core_path).unwrap();

    let mut ctx = rrudrok_core::elf_image::ElfAnalysisContext::build(&core);
    ctx.functions.push((
        0x400_000,
        0x400_000 + code.len() as u64,
        "unrolled_hash_block".to_string(),
        "/app/sample_bin".to_string(),
    ));

    let report = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, false, &[]);
    assert_eq!(report.functions.len(), 1);
    assert!(report.functions[0].rust_view.is_none());
    let rust_report = rrudrok_runtime::code_recon::reconstruct_code(&core, &ctx, true, &[]);
    let rust_view = rust_report.functions[0].rust_view.as_ref().unwrap();
    assert!(rust_report.functions[0].pseudocode.is_none(), "Rust must not emit a C body");
    assert!(rust_view.complete);
    assert_eq!(rust_view.total_instructions, 301);
    assert!(rust_view.text.contains("pub unsafe fn reconstructed_"));
    assert!(rust_view.text.len() < 200_000, "Rust output must remain linear in instructions");
    let pseudo = report.functions[0]
        .pseudocode
        .as_ref()
        .expect("expected structured pseudocode");
    assert_eq!(pseudo.mode, "structured");
    assert!(
        pseudo.text.contains("rax = "),
        "expected materialized rax assignment in bounded pseudocode"
    );
    assert!(
        pseudo.text.len() < 65_536,
        "expected bounded pseudocode output, got {} bytes",
        pseudo.text.len()
    );
}

#[test]
fn rust_source_selection_keeps_external_native_frames_in_the_existing_path() {
    let td = TempDir::new("rust_native_scope");
    let code = vec![0xb8,7,0,0,0,0xc3];
    let bytes = build_synthetic_elf_core(&[
        SegSpec {vaddr:0x400000,flags:5,path:"/app/rust_main",data:code.clone()},
        SegSpec {vaddr:0x500000,flags:5,path:"/lib/libc.so.6",data:code.clone()},
    ]);
    let target=make_target(&td,"mixed.core",&bytes);
    let core=ElfCore::open(&target.core_path).unwrap();
    let mut ctx=rrudrok_core::elf_image::ElfAnalysisContext::build(&core);
    ctx.functions=vec![
        (0x400000,0x400006,"sub_400000".into(),"/app/rust_main".into()),
        (0x500000,0x500006,"libc_frame".into(),"/lib/libc.so.6".into()),
    ];
    let native=rrudrok_runtime::code_recon::reconstruct_code(&core,&ctx,false,&[0x500000]);
    let rust=rrudrok_runtime::code_recon::reconstruct_code(&core,&ctx,true,&[0x500000]);
    assert_eq!(rust.functions.len(),2);
    assert!(rust.functions[0].rust_view.is_some());
    assert!(rust.functions[0].pseudocode.is_none());
    assert!(rust.functions[1].rust_view.is_none());
    assert_eq!(serde_json::to_value(&native.functions[1].pseudocode).unwrap(),
               serde_json::to_value(&rust.functions[1].pseudocode).unwrap());

    // A shared Rust function can have an already demangled frame display name.
    ctx.symbols_by_addr.insert(0x500000, rrudrok_core::elf_image::SymbolInfo {
        addr: 0x500000,
        size: 6,
        raw_name: "_ZN4demo3run17h0123456789abcdefE".into(),
        name: "demo::run".into(),
        image_path: "/lib/librust_plugin.so".into(),
        is_plt: false,
    });
    let shared = rrudrok_runtime::code_recon::reconstruct_code(&core,&ctx,true,&[0x500000]);
    assert!(shared.functions[1].rust_view.is_some());
    assert!(shared.functions[1].pseudocode.is_none());
    ctx.symbols_by_addr.get_mut(&0x500000).unwrap().is_plt = true;
    let plt = rrudrok_runtime::code_recon::reconstruct_code(&core,&ctx,true,&[0x500000]);
    assert!(plt.functions[1].rust_view.is_none());
    assert!(plt.functions[1].pseudocode.is_some());
}

#[test]
fn inspect_elf_bytes_and_reconstruct_elf_image_handle_valid_vs_spoofed() {
    use rrudrok_core::elf_core::{inspect_elf_bytes, ElfByteClassification};
    use rrudrok_runtime::reconstruct_elf_image_bytes;

    // 1. Plain non-ELF and spoofed ELF magic payloads
    assert_eq!(
        inspect_elf_bytes(b"hello world"),
        ElfByteClassification::NonElf
    );
    match inspect_elf_bytes(b"\x7fELF\n#!/bin/sh\necho payload_only_test\n") {
        ElfByteClassification::ElfMagicPayloadOnly { printable_runs, .. } => {
            assert!(
                printable_runs
                    .iter()
                    .any(|r| r.contains("payload_only_test")),
                "expected printable run extraction from spoofed ELF bytes"
            );
        }
        other => panic!("expected ElfMagicPayloadOnly, got {other:?}"),
    }

    // 2. Minimal valid ELF64 ET_EXEC x86-64 image with PT_LOAD + .symtab + .strtab
    let mut img = vec![0u8; 512];
    let text_off = 0x80usize;
    let text_vaddr = 0x400_080u64;
    // x86-64: push rbp; mov rbp, rsp; mov eax, 42; pop rbp; ret
    let code = [
        0x55u8, 0x48, 0x89, 0xe5, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    img[text_off..text_off + code.len()].copy_from_slice(&code);

    let strtab_off = 0xa0usize;
    let strtab = b"\0drift_entry\0";
    img[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);

    let symtab_off = 0xc0usize;
    // Elf64_Sym[0] (24B null) + Elf64_Sym[1] (`drift_entry`, STT_FUNC=2, st_shndx=1)
    let sym1 = symtab_off + 24;
    img[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name
    img[sym1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    img[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx
    img[sym1 + 8..sym1 + 16].copy_from_slice(&text_vaddr.to_le_bytes()); // st_value
    img[sym1 + 16..sym1 + 24].copy_from_slice(&(code.len() as u64).to_le_bytes()); // st_size

    // 3 Section headers at offset 0x100: [0] SHT_NULL, [1] SHT_STRTAB, [2] SHT_SYMTAB
    let shoff = 0x100usize;
    // [1] SHT_STRTAB (sh_type=3)
    let sh1 = shoff + 64;
    img[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes());
    img[sh1 + 24..sh1 + 32].copy_from_slice(&(strtab_off as u64).to_le_bytes());
    img[sh1 + 32..sh1 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
    // [2] SHT_SYMTAB (sh_type=2, sh_link=1, sh_entsize=24)
    let sh2 = shoff + 128;
    img[sh2 + 4..sh2 + 8].copy_from_slice(&2u32.to_le_bytes());
    img[sh2 + 24..sh2 + 32].copy_from_slice(&(symtab_off as u64).to_le_bytes());
    img[sh2 + 32..sh2 + 40].copy_from_slice(&(48u64).to_le_bytes());
    img[sh2 + 40..sh2 + 44].copy_from_slice(&1u32.to_le_bytes());
    img[sh2 + 56..sh2 + 64].copy_from_slice(&24u64.to_le_bytes());

    // Program header at 64 (56 bytes): PT_LOAD covering [0..0x200] -> vaddr 0x400_000
    let phoff = 64usize;
    img[phoff..phoff + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[phoff + 4..phoff + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[phoff + 8..phoff + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    img[phoff + 16..phoff + 24].copy_from_slice(&0x400_000u64.to_le_bytes()); // p_vaddr
    let img_len = img.len() as u64;
    img[phoff + 32..phoff + 40].copy_from_slice(&img_len.to_le_bytes()); // p_filesz
    img[phoff + 40..phoff + 48].copy_from_slice(&img_len.to_le_bytes()); // p_memsz

    // ELF64 header
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&text_vaddr.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&(phoff as u64).to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    img[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum

    match inspect_elf_bytes(&img) {
        ElfByteClassification::ValidElf64X86_64 {
            e_type,
            e_entry,
            phnum,
            shnum,
        } => {
            assert_eq!(e_type, 2);
            assert_eq!(e_entry, text_vaddr);
            assert_eq!(phnum, 1);
            assert_eq!(shnum, 3);
        }
        other => panic!("expected ValidElf64X86_64, got {other:?}"),
    }

    let recon =
        reconstruct_elf_image_bytes("lime:primary", "kernel_drift:test1", "/tmp/drift_bin", &img)
            .unwrap()
            .expect("expected ELF reconstruction output");
    assert_eq!(recon.engine, "kernel_elf");
    assert!(
        !recon.code_units.is_empty(),
        "expected at least 1 code unit from .symtab fallback"
    );
    assert!(
        recon
            .code_units
            .iter()
            .any(|u| u.name.contains("drift_entry")),
        "expected `drift_entry` unit from .symtab fallback, got {:?}",
        recon.code_units.iter().map(|u| &u.name).collect::<Vec<_>>()
    );
}

#[test]
fn core_scan_decodes_k8s_jwt_and_filters_http_printf_templates() {
    use rrudrok_runtime::core_scan::{scan_elf_core_generic, try_decode_jwt};

    // URL-safe base64 header {"alg":"RS256"} -> eyJhbGciOiJSUzI1NiJ9
    // Claims: {"iss":"kubernetes/serviceaccount","kubernetes.io":{"namespace":"prod","pod":{"name":"web-1","uid":"uid-abc"},"serviceaccount":{"name":"api-sa"}},"exp":1900000000}
    // {"alg":"RS256"} = e y J h b G c i O i J S U z I 1 N i J 9
    // Let's encode cleanly using standard base64url alphabet manually:
    fn b64url(raw: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for chunk in raw.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            s.push(T[((n >> 18) & 63) as usize] as char);
            s.push(T[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                s.push(T[((n >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                s.push(T[(n & 63) as usize] as char);
            }
        }
        s
    }

    let hdr = b64url(br#"{"alg":"RS256"}"#);
    let pay = b64url(
        br#"{"iss":"kubernetes/serviceaccount","kubernetes.io":{"namespace":"prod","pod":{"name":"web-1","uid":"uid-abc"},"serviceaccount":{"name":"api-sa"}},"exp":1900000000}"#,
    );
    let jwt = format!("{hdr}.{pay}.sigbytes123456");

    let decoded = try_decode_jwt(&jwt, "unit_test", Some(0x5000), "[anon]")
        .expect("expected JWT claims decode");
    assert_eq!(decoded.k8s_namespace.as_deref(), Some("prod"));
    assert_eq!(decoded.k8s_pod_name.as_deref(), Some("web-1"));
    assert_eq!(decoded.k8s_pod_uid.as_deref(), Some("uid-abc"));
    assert_eq!(decoded.k8s_serviceaccount.as_deref(), Some("api-sa"));
    assert_eq!(decoded.exp, Some(1900000000));

    let mut rw_data = Vec::new();
    rw_data.extend_from_slice(b"POST /collect HTTP/1.1\r\nHost: 10.244.2.9:8080\r\nX-Request-ID: EXPLOIT-REQ-001\r\n\r\n{\"ok\":true}\0");
    rw_data.extend_from_slice(b"POST %s HTTP/1.1\r\nHost: %s\r\n\0");
    rw_data.extend_from_slice(
        format!("Bearer {jwt}\0API_TOKEN=supersecret123\0API_TOKEN=%s\0").as_bytes(),
    );

    let core_bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x600_000,
        flags: 6, // PF_R | PF_W
        path: "[heap]",
        data: rw_data,
    }]);
    let td = TempDir::new("core_scan_http_jwt");
    let core_path = td.path.join("scan.core");
    fs::write(&core_path, &core_bytes).unwrap();
    let core = ElfCore::open(&core_path).unwrap();

    let scan = scan_elf_core_generic(&core);
    assert!(
        scan.jwts
            .iter()
            .any(|j| j.k8s_serviceaccount.as_deref() == Some("api-sa")),
        "expected K8s SA JWT in generic scan"
    );
    assert!(
        scan.session_hits.iter().any(|h| {
            h.method_or_status.as_deref() == Some("POST")
                && h.path_or_uri.as_deref() == Some("/collect")
                && h.correlation_ids.contains(&"EXPLOIT-REQ-001".to_string())
        }),
        "expected real HTTP POST /collect hit with EXPLOIT-REQ-001"
    );
    assert!(
        !scan
            .session_hits
            .iter()
            .any(|h| h.preview_utf8.contains("POST %s")),
        "printf HTTP template must be filtered out"
    );
    assert!(
        !scan.secret_kvs.iter().any(|kv| kv.value == "%s"),
        "printf format secret template must be filtered out"
    );
}
#[test]
fn correlation_candidates_accept_arbitrary_request_ids_without_fixture_names() {
    use rrudrok_runtime::core_scan::extract_correlation_ids;
    let ids = extract_correlation_ids(
        "X-Request-ID: checkout-781239\n{\"trace_id\":\"a92bc7\"}\nvalue=PAYMENT_VALUE_48291",
    );
    assert_eq!(
        ids,
        vec!["checkout-781239", "a92bc7", "PAYMENT_VALUE_48291"]
    );
    assert!(extract_correlation_ids("runtime.stack-grow linux-vdso std::vector").is_empty());
    assert!(extract_correlation_ids("BILLING_SERVICE_PORT_18443_TCP_ADDR=10.0.0.1").is_empty());
}

#[test]
fn environment_jwt_evidence_points_to_value_and_preserves_assignment_address() {
    let token="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6dGVhbTpyZWFkZXIifQ.c2lnbmF0dXJl";
    let mut stack = vec![0u8; 32];
    stack.extend_from_slice(format!("SA_TOKEN={token}\0").as_bytes());
    let bytes = build_synthetic_elf_core(&[SegSpec {
        vaddr: 0x700000,
        flags: 6,
        path: "[stack]",
        data: stack,
    }]);
    let td = TempDir::new("env_jwt_address");
    let path = td.path.join("env.core");
    fs::write(&path, bytes).unwrap();
    let core = ElfCore::open(&path).unwrap();
    let scan = rrudrok_runtime::core_scan::scan_elf_core_generic(&core);
    let env = scan.env_vars.iter().find(|e| e.name == "SA_TOKEN").unwrap();
    assert_eq!(env.va, 0x700020);
    let hit = scan
        .jwts
        .iter()
        .find(|j| j.source_kind == "process_environ")
        .unwrap();
    assert_eq!(hit.va, Some(0x700029));
    assert_eq!(
        core.read_virt(hit.va.unwrap(), token.len()).unwrap(),
        token.as_bytes()
    );
}
