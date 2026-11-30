-- Kernel virtual addresses and pointer values belong to this node's dump.
CREATE TABLE kernel_field_reads (
    owner_type TEXT NOT NULL, owner_address TEXT NOT NULL, member TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('observed','partial','unreadable','layout_missing','unsupported_layout')),
    field_address TEXT, bit_offset INTEGER, bit_width INTEGER,
    value_kind TEXT, value_text TEXT, inline_bytes BLOB, target_type TEXT, target_address TEXT,
    detail TEXT,
    CHECK(length(owner_address)=16 AND owner_address NOT GLOB '*[^0123456789abcdef]*'),
    CHECK(field_address IS NULL OR (length(field_address)=16 AND field_address NOT GLOB '*[^0123456789abcdef]*')),
    CHECK(target_address IS NULL OR (length(target_address)=16 AND target_address NOT GLOB '*[^0123456789abcdef]*')),
    CHECK(bit_offset IS NULL OR bit_offset>=0), CHECK(bit_width IS NULL OR bit_width>=0),
    CHECK(inline_bytes IS NULL OR (status='observed' AND length(inline_bytes)<=32)),
    CHECK(status='observed' OR (target_address IS NULL AND value_text IS NULL)),
    PRIMARY KEY(owner_type,owner_address,member)
) STRICT, WITHOUT ROWID;
CREATE INDEX kernel_fields_by_member ON kernel_field_reads(owner_type,member,status,owner_address);
CREATE INDEX kernel_fields_by_target ON kernel_field_reads(target_type,target_address) WHERE target_address IS NOT NULL;

-- Offsets are relative to the first storage byte of the field. Gaps have no source bytes.
CREATE TABLE kernel_field_spans (
    owner_type TEXT NOT NULL, owner_address TEXT NOT NULL, member TEXT NOT NULL,
    relative_offset INTEGER NOT NULL CHECK(relative_offset>=0),
    physical_address TEXT NOT NULL CHECK(length(physical_address)=16 AND physical_address NOT GLOB '*[^0123456789abcdef]*'),
    source_offset INTEGER NOT NULL CHECK(source_offset>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    PRIMARY KEY(owner_type,owner_address,member,relative_offset),
    FOREIGN KEY(owner_type,owner_address,member) REFERENCES kernel_field_reads
) STRICT, WITHOUT ROWID;
