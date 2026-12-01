//! Preserve Linux ELF64 little-endian Core notes and interpret fields with a known ABI.
use crate::core_inventory::ProgramHeader;
use anyhow::Result;
use rusqlite::{params, Connection};
use std::fs::File;

pub(crate) const CHUNK: usize = 256 * 1024;

pub(crate) fn word(data: &[u8], at: usize, len: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes[..len].copy_from_slice(&data[at..at + len]);
    u64::from_le_bytes(bytes)
}

pub(crate) struct DecodedField {
    pub(crate) descriptor_offset: usize,
    pub(crate) name: String,
    pub(crate) encoding: &'static str,
    pub(crate) value: String,
    pub(crate) byte_length: usize,
}

pub(crate) struct DecodedFileMapping {
    pub(crate) ordinal: usize,
    pub(crate) descriptor_offset: usize,
    pub(crate) start_va: [u8; 8],
    pub(crate) end_va: [u8; 8],
    pub(crate) page_offset: String,
    pub(crate) path: Vec<u8>,
    pub(crate) path_offset: usize,
}

pub(crate) struct DecodedNoteData {
    pub(crate) decode_state: &'static str,
    pub(crate) fields: Vec<DecodedField>,
    pub(crate) thread_pos: Option<(u64, [u8; 8], [u8; 8])>,
    pub(crate) file_mappings: Vec<DecodedFileMapping>,
}

pub(crate) fn decode_note_descriptor(kind: &str, data: &[u8]) -> DecodedNoteData {
    let mut out = DecodedNoteData {
        decode_state: "decoded",
        fields: Vec::new(),
        thread_pos: None,
        file_mappings: Vec::new(),
    };
    let push_field = |out: &mut DecodedNoteData,
                      at: usize,
                      name: &str,
                      size: usize,
                      encoding: &'static str,
                      value: String| {
        out.fields.push(DecodedField {
            descriptor_offset: at,
            name: name.to_string(),
            encoding,
            value,
            byte_length: size,
        });
    };
    let push_num = |out: &mut DecodedNoteData, at: usize, name: &str, size: usize| {
        push_field(
            out,
            at,
            name,
            size,
            "uint_le",
            word(data, at, size).to_string(),
        );
    };
    match kind {
        "NT_PRSTATUS" if data.len() >= 336 => {
            push_num(&mut out, 12, "current_signal", 2);
            push_num(&mut out, 32, "tid", 4);
            for (i, name) in [
                "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
                "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base",
                "gs_base", "ds", "es", "fs", "gs",
            ]
            .iter()
            .enumerate()
            {
                push_num(&mut out, 112 + i * 8, name, 8);
            }
            out.thread_pos = Some((
                word(data, 32, 4),
                word(data, 240, 8).to_be_bytes(),
                word(data, 264, 8).to_be_bytes(),
            ));
        }
        "NT_PRPSINFO" if data.len() >= 136 => {
            for (at, name, size) in [
                (0, "state", 1),
                (2, "zombie", 1),
                (8, "flags", 8),
                (16, "uid", 4),
                (20, "gid", 4),
                (24, "pid", 4),
                (28, "parent_pid", 4),
                (32, "process_group", 4),
                (36, "session", 4),
            ] {
                push_num(&mut out, at, name, size);
            }
            for (at, size, name) in [(40, 16, "comm"), (56, 80, "arguments")] {
                let text = data[at..at + size]
                    .split(|b| *b == 0)
                    .next()
                    .unwrap_or_default();
                push_field(
                    &mut out,
                    at,
                    name,
                    size,
                    "text_lossy",
                    String::from_utf8_lossy(text).into_owned(),
                );
            }
        }
        "NT_FPREGSET" | "NT_X86_XSTATE" if data.len() >= 512 => {
            for (at, name, size) in [
                (0, "x87_control", 2),
                (2, "x87_status", 2),
                (4, "x87_tag", 1),
                (6, "x87_opcode", 2),
                (24, "mxcsr", 4),
                (28, "mxcsr_mask", 4),
            ] {
                push_num(&mut out, at, name, size);
            }
            for i in 0..16 {
                let at = 160 + i * 16;
                push_field(
                    &mut out,
                    at,
                    &format!("xmm{i}"),
                    16,
                    "raw_hex",
                    hex::encode(&data[at..at + 16]),
                );
            }
            if kind == "NT_X86_XSTATE" {
                if data.len() < 576 {
                    out.decode_state = "partial";
                    return out;
                }
                push_num(&mut out, 512, "xstate_bv", 8);
                push_num(&mut out, 520, "xcomp_bv", 8);
            }
        }
        "NT_AUXV" => {
            for at in (0..data.len() / 16).map(|i| i * 16) {
                push_num(&mut out, at, "auxv_type", 8);
                push_num(&mut out, at + 8, "auxv_value", 8);
                if word(data, at, 8) == 0 {
                    out.decode_state = "decoded";
                    return out;
                }
            }
            out.decode_state = "partial";
        }
        "NT_FILE" if data.len() >= 16 => {
            push_num(&mut out, 0, "mapping_count", 8);
            push_num(&mut out, 8, "page_size", 8);
            let count = word(data, 0, 8);
            if count > ((data.len() - 16) / 24) as u64 {
                out.decode_state = "partial";
                return out;
            }
            let mut path_at = 16 + count as usize * 24;
            for i in 0..count as usize {
                let at = 16 + i * 24;
                let Some(len) = data[path_at..].iter().position(|b| *b == 0) else {
                    out.decode_state = "partial";
                    return out;
                };
                let start = word(data, at, 8);
                let end = word(data, at + 8, 8);
                if end <= start {
                    out.decode_state = "partial";
                    return out;
                }
                out.file_mappings.push(DecodedFileMapping {
                    ordinal: i,
                    descriptor_offset: at,
                    start_va: start.to_be_bytes(),
                    end_va: end.to_be_bytes(),
                    page_offset: word(data, at + 16, 8).to_string(),
                    path: data[path_at..path_at + len].to_vec(),
                    path_offset: path_at,
                });
                path_at += len + 1;
            }
        }
        "unknown" => out.decode_state = "raw",
        _ => out.decode_state = "partial",
    }
    out
}

#[cfg_attr(not(test), allow(dead_code))]
struct Fields<'a> {
    db: &'a Connection,
    note: i64,
    data: &'a [u8],
}

impl Fields<'_> {
    fn decode(&self, kind: &str) -> Result<&'static str> {
        let decoded = decode_note_descriptor(kind, self.data);
        let mut put_field = self
            .db
            .prepare_cached("INSERT INTO elf_note_fields VALUES(?,?,?,?,?,?)")?;
        for f in &decoded.fields {
            put_field.execute(params![
                self.note,
                f.descriptor_offset,
                f.name,
                f.encoding,
                f.value,
                f.byte_length
            ])?;
        }
        if let Some((tid, rip, rsp)) = decoded.thread_pos {
            self.db.execute(
                "INSERT INTO elf_thread_positions VALUES(?,?,?,?)",
                params![self.note, tid, rip, rsp],
            )?;
        }
        if !decoded.file_mappings.is_empty() {
            let mut put_map = self
                .db
                .prepare_cached("INSERT INTO elf_file_mappings VALUES(?,?,?,?,?,?,?,?)")?;
            for m in &decoded.file_mappings {
                put_map.execute(params![
                    self.note,
                    m.ordinal,
                    m.descriptor_offset,
                    m.start_va,
                    m.end_va,
                    m.page_offset,
                    m.path,
                    m.path_offset
                ])?;
            }
        }
        Ok(decoded.decode_state)
    }
}

pub(crate) fn note_kind(owner: &[u8], ty: u64, machine: u16) -> &'static str {
    match (owner.strip_suffix(&[0]).unwrap_or(owner), ty, machine) {
        (b"CORE", 1, 62) => "NT_PRSTATUS",
        (b"CORE", 2, 62) => "NT_FPREGSET",
        (b"CORE", 3, 62) => "NT_PRPSINFO",
        (b"CORE", 6, _) => "NT_AUXV",
        (b"CORE", 0x46494c45, _) => "NT_FILE",
        (b"LINUX", 0x202, 62) => "NT_X86_XSTATE",
        _ => "unknown",
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn parse_segment(
    db: &Connection,
    input: &str,
    header: &ProgramHeader,
    machine: u16,
    data: &[u8],
) -> Result<Option<&'static str>> {
    let mut cursor = 0;
    let mut ordinal = 0;
    while cursor < data.len() {
        let tail = &data[cursor..];
        if tail.len() < 12 {
            return Ok(Some("incomplete_note_header"));
        }
        let name_size = word(tail, 0, 4) as usize;
        let desc_size = word(tail, 4, 4) as usize;
        let ty = word(tail, 8, 4);
        let desc_start = 12 + name_size.next_multiple_of(4);
        let next = desc_start + desc_size.next_multiple_of(4);
        if next > tail.len() {
            return Ok(Some("incomplete_note_record"));
        }
        let owner = &tail[12..12 + name_size];
        let kind = note_kind(owner, ty, machine);
        // The full owner and padding are in the segment chunks even for unrecognized producers.
        let owner_label = (owner.len() <= 256)
            .then(|| String::from_utf8_lossy(owner.strip_suffix(&[0]).unwrap_or(owner)));
        db.prepare_cached("INSERT INTO elf_notes(input_id,segment_index,ordinal,header_offset,owner,note_type,kind,descriptor_offset,descriptor_size,decode_state) VALUES(?,?,?,?,?,?,?,?,?,'raw')")?
            .execute(params![input,header.index,ordinal,header.offset+cursor as u64,owner_label,ty,kind,
                header.offset+(cursor+desc_start) as u64,desc_size])?;
        let note = db.last_insert_rowid();
        let fields = Fields {
            db,
            note,
            data: &tail[desc_start..desc_start + desc_size],
        };
        let state = fields.decode(kind)?;
        db.prepare_cached("UPDATE elf_notes SET decode_state=?1 WHERE note_id=?2")?
            .execute(params![state, note])?;
        ordinal += 1;
        cursor += next;
    }
    Ok(None)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn store(
    db: &Connection,
    input: &str,
    file: &mut File,
    file_len: u64,
    machine: u16,
    entries: &[ProgramHeader],
) -> Result<()> {
    if !entries.iter().any(|h| h.kind == 4) {
        return Ok(());
    }
    // Input captures are opened read-only for the duration of analysis. Pages are faulted on demand.
    let map = unsafe { memmap2::Mmap::map(&*file)? };
    for header in entries.iter().filter(|h| h.kind == 4) {
        if header
            .offset
            .checked_add(header.filesz)
            .is_none_or(|end| end > i64::MAX as u64)
        {
            db.execute("INSERT INTO diagnostics(engine_name,severity,code,target_id,message)
                SELECT 'memory_inventory','warning','invalid_note_segment',target_id,? FROM memory_sources WHERE input_id=?",
                params![format!("Invalid PT_NOTE geometry at program header {}",header.index),input])?;
            db.execute("UPDATE memory_sources SET inventory_status='partial',detail=coalesce(detail,'Invalid PT_NOTE geometry') WHERE input_id=?",[input])?;
            continue;
        }
        let have = header
            .filesz
            .min(file_len.min(map.len() as u64).saturating_sub(header.offset));
        let data = if have > 0 {
            &map[header.offset as usize..(header.offset + have) as usize]
        } else {
            &[]
        };
        db.execute(
            "INSERT INTO elf_note_segments VALUES(?,?,?,?,?,NULL)",
            params![input, header.index, header.offset, header.filesz, have],
        )?;
        for (index, chunk) in data.chunks(CHUNK).enumerate() {
            db.prepare_cached("INSERT INTO elf_note_chunks VALUES(?,?,?,?)")?
                .execute(params![input, header.index, index * CHUNK, chunk])?;
        }
        let parsed = parse_segment(db, input, header, machine, data)?;
        let issue = if have < header.filesz {
            Some("truncated_segment")
        } else {
            parsed
        };
        if let Some(reason) = issue {
            db.execute(
                "UPDATE elf_note_segments SET parse_issue=? WHERE input_id=? AND segment_index=?",
                params![reason, input, header.index],
            )?;
            db.execute("UPDATE memory_sources SET inventory_status='partial',detail=coalesce(detail,?) WHERE input_id=?",params![reason,input])?;
        }
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn link_execution(db: &Connection) -> Result<()> {
    db.execute_batch("
    WITH positions AS (
        SELECT note_id,'rip' AS reg,instruction_va AS addr FROM elf_thread_positions
        UNION ALL SELECT note_id,'rsp',stack_va FROM elf_thread_positions
    )
    INSERT INTO elf_thread_files
    SELECT t.note_id,t.reg,m.note_id,m.ordinal FROM positions t
    JOIN elf_notes n ON n.note_id=t.note_id JOIN elf_notes f ON f.input_id=n.input_id AND f.kind='NT_FILE'
    JOIN elf_file_mappings m ON m.note_id=f.note_id AND m.start_va<=t.addr AND t.addr<m.end_va;
    INSERT INTO elf_thread_code
    SELECT t.note_id,r.unit_id,r.ordinal FROM elf_thread_positions t JOIN elf_notes n ON n.note_id=t.note_id
    JOIN memory_sources s ON s.input_id=n.input_id JOIN code_units u ON u.input_id=s.input_id AND u.target_id=s.target_id
    JOIN code_ranges r ON r.unit_id=u.unit_id AND r.address_space='virtual'
    WHERE r.start_addr<=t.instruction_va AND t.instruction_va<r.end_addr;
    INSERT INTO elf_thread_go_stacks
    SELECT t.note_id,g.id FROM elf_thread_positions t JOIN elf_notes n USING(note_id)
    JOIN memory_sources s ON s.input_id=n.input_id JOIN goroutines g ON g.target_id=s.target_id
    WHERE substr(lower(g.stack_lo),1,2)='0x' AND substr(lower(g.stack_hi),1,2)='0x'
    AND length(g.stack_lo) BETWEEN 3 AND 18 AND length(g.stack_hi) BETWEEN 3 AND 18
    AND substr(lower(g.stack_lo),3) NOT GLOB '*[^0-9a-f]*' AND substr(lower(g.stack_hi),3) NOT GLOB '*[^0-9a-f]*'
    AND substr('0000000000000000'||substr(upper(g.stack_lo),3),-16)<=hex(t.stack_va)
    AND hex(t.stack_va)<substr('0000000000000000'||substr(upper(g.stack_hi),3),-16);
    ")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn vendor_note_and_truncated_tail_remain_byte_exact_without_relations() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = crate::writer::create_catalog(dir.path(), true)?;
        db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES('r','t','partial','b','n');
            INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status) VALUES('c','r','core','x','fixture',30,'partial');
            INSERT INTO memory_sources VALUES('c','process_virtual','p','complete',NULL);")?;
        let mut data = Vec::from([
            4, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, b'O', b'E', b'M', 0, 0, 255, 9, 0,
        ]);
        data.extend_from_slice(&[7, 8]);
        let mut file = tempfile::tempfile()?;
        file.write_all(&data)?;
        let segment = ProgramHeader {
            index: 1,
            kind: 4,
            flags: 0,
            offset: 0,
            vaddr: 0,
            filesz: 30,
            memsz: 0,
        };
        store(&db, "c", &mut file, data.len() as u64, 62, &[segment])?;
        let (kind, state): (String, String) =
            db.query_row("SELECT kind,decode_state FROM elf_notes", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        assert_eq!((kind.as_str(), state.as_str()), ("unknown", "raw"));
        assert_eq!(
            data,
            db.query_row("SELECT data FROM elf_note_chunks", [], |r| r
                .get::<_, Vec<u8>>(0))?
        );
        assert_eq!(
            db.query_row("SELECT parse_issue FROM elf_note_segments", [], |r| r
                .get::<_, String>(0))?,
            "truncated_segment"
        );
        link_execution(&db)?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM elf_thread_code", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        Ok(())
    }
}
