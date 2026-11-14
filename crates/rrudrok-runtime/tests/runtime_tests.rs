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
            .any(|o| o.type_name == "alloc::string::String"),
        "expected alloc::string::String runtime_object, got {:?}",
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
}
