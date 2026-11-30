-- Applied only to the freshly reserved output catalog. Previously published databases stay read-only.
PRAGMA user_version = 11;
DROP VIEW attack_chain_records;
DROP VIEW attack_finding_records;
DROP TABLE attack_chain_stages;
DROP TABLE attack_behavior_chains;
DROP TABLE attack_condition_checks;
DROP TABLE attack_finding_evidence;
DROP TABLE attack_findings;
DROP TABLE attack_techniques;
DROP TABLE attack_evaluations;

CREATE TABLE elf_note_segments (
    input_id TEXT NOT NULL REFERENCES memory_sources, segment_index INTEGER NOT NULL,
    file_offset INTEGER NOT NULL CHECK(file_offset>=0), declared_size INTEGER NOT NULL CHECK(declared_size>=0),
    stored_size INTEGER NOT NULL CHECK(stored_size BETWEEN 0 AND declared_size),
    parse_issue TEXT, PRIMARY KEY(input_id,segment_index)
) STRICT, WITHOUT ROWID;
CREATE TABLE elf_note_chunks (
    input_id TEXT NOT NULL, segment_index INTEGER NOT NULL, relative_offset INTEGER NOT NULL CHECK(relative_offset>=0),
    data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 262144), PRIMARY KEY(input_id,segment_index,relative_offset),
    FOREIGN KEY(input_id,segment_index) REFERENCES elf_note_segments
) STRICT, WITHOUT ROWID;
CREATE TABLE elf_notes (
    note_id INTEGER PRIMARY KEY, input_id TEXT NOT NULL, segment_index INTEGER NOT NULL, ordinal INTEGER NOT NULL,
    header_offset INTEGER NOT NULL, owner TEXT, note_type INTEGER NOT NULL, kind TEXT NOT NULL,
    descriptor_offset INTEGER NOT NULL, descriptor_size INTEGER NOT NULL CHECK(descriptor_size>=0),
    decode_state TEXT NOT NULL CHECK(decode_state IN ('decoded','raw','partial')),
    UNIQUE(input_id,segment_index,ordinal), FOREIGN KEY(input_id,segment_index) REFERENCES elf_note_segments
) STRICT;
CREATE TABLE elf_note_fields (
    note_id INTEGER NOT NULL REFERENCES elf_notes, descriptor_offset INTEGER NOT NULL CHECK(descriptor_offset>=0),
    name TEXT NOT NULL, encoding TEXT NOT NULL, value TEXT NOT NULL, byte_length INTEGER NOT NULL CHECK(byte_length>0),
    PRIMARY KEY(note_id,descriptor_offset)
) STRICT, WITHOUT ROWID;
CREATE TABLE elf_file_mappings (
    note_id INTEGER NOT NULL REFERENCES elf_notes, ordinal INTEGER NOT NULL, descriptor_offset INTEGER NOT NULL,
    start_va BLOB NOT NULL CHECK(length(start_va)=8), end_va BLOB NOT NULL CHECK(length(end_va)=8 AND end_va>start_va),
    page_offset TEXT NOT NULL, path BLOB NOT NULL, path_offset INTEGER NOT NULL,
    PRIMARY KEY(note_id,ordinal)
) STRICT, WITHOUT ROWID;
CREATE INDEX elf_mapping_address ON elf_file_mappings(note_id,start_va,end_va);
CREATE TABLE elf_thread_positions (
    note_id INTEGER PRIMARY KEY REFERENCES elf_notes, tid INTEGER NOT NULL,
    instruction_va BLOB NOT NULL CHECK(length(instruction_va)=8), stack_va BLOB NOT NULL CHECK(length(stack_va)=8)
) STRICT;
-- All matches are kept. A scope is one Core input, even if PIDs or addresses recur.
CREATE TABLE elf_thread_files (
    note_id INTEGER NOT NULL REFERENCES elf_thread_positions, register_name TEXT NOT NULL CHECK(register_name IN ('rip','rsp')),
    mapping_note_id INTEGER NOT NULL, mapping_ordinal INTEGER NOT NULL,
    PRIMARY KEY(note_id,register_name,mapping_note_id,mapping_ordinal),
    FOREIGN KEY(mapping_note_id,mapping_ordinal) REFERENCES elf_file_mappings
) STRICT, WITHOUT ROWID;
CREATE TABLE elf_thread_code (
    note_id INTEGER NOT NULL REFERENCES elf_thread_positions, unit_id TEXT NOT NULL,
    range_ordinal INTEGER NOT NULL, PRIMARY KEY(note_id,unit_id,range_ordinal),
    FOREIGN KEY(unit_id,range_ordinal) REFERENCES code_ranges(unit_id,ordinal)
) STRICT, WITHOUT ROWID;
CREATE TABLE elf_thread_go_stacks (
    note_id INTEGER NOT NULL REFERENCES elf_thread_positions, goroutine_id INTEGER NOT NULL REFERENCES goroutines,
    PRIMARY KEY(note_id,goroutine_id)
) STRICT, WITHOUT ROWID;
