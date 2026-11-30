-- Keys are local to one node's capture. Fixed-width address text preserves u64 ordering.
CREATE TABLE memory_sources (
    input_id TEXT PRIMARY KEY REFERENCES inputs(input_id),
    address_space TEXT NOT NULL CHECK(address_space IN ('process_virtual','physical')),
    target_id TEXT,
    inventory_status TEXT NOT NULL CHECK(inventory_status IN ('complete','partial','unavailable')),
    detail TEXT,
    CHECK((address_space='process_virtual')=(target_id IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE INDEX memory_sources_target ON memory_sources(target_id,input_id);

CREATE TABLE memory_manifest_gaps (
    input_id TEXT NOT NULL REFERENCES memory_sources(input_id),
    manifest_input_id TEXT NOT NULL REFERENCES inputs(input_id),
    entry_index INTEGER NOT NULL CHECK(entry_index>=0),
    start_address TEXT NOT NULL CHECK(length(start_address)=16 AND start_address NOT GLOB '*[^0123456789abcdef]*'),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    status TEXT NOT NULL CHECK(status IN ('policy_excluded','read_error')),
    reason TEXT,
    errno INTEGER,
    PRIMARY KEY(input_id,manifest_input_id,entry_index)
) STRICT, WITHOUT ROWID;
CREATE INDEX memory_manifest_gap_address ON memory_manifest_gaps(input_id,start_address);

CREATE TABLE memory_regions (
    input_id TEXT NOT NULL REFERENCES memory_sources(input_id),
    region_index INTEGER NOT NULL CHECK(region_index>=0),
    start_address TEXT NOT NULL CHECK(length(start_address)=16 AND start_address NOT GLOB '*[^0123456789abcdef]*'),
    byte_length INTEGER NOT NULL CHECK(byte_length>=0),
    file_offset INTEGER CHECK(file_offset>=0),
    file_size INTEGER CHECK(file_size>=0),
    flags INTEGER CHECK(flags>=0),
    region_kind TEXT NOT NULL,
    PRIMARY KEY(input_id,region_index)
) STRICT, WITHOUT ROWID;
CREATE INDEX memory_regions_address ON memory_regions(input_id,start_address,region_index);
CREATE INDEX memory_regions_length ON memory_regions(input_id,byte_length DESC);

CREATE TABLE memory_extents (
    input_id TEXT NOT NULL,
    region_index INTEGER NOT NULL,
    relative_offset INTEGER NOT NULL CHECK(relative_offset>=0),
    byte_length INTEGER NOT NULL CHECK(byte_length>0),
    status TEXT NOT NULL CHECK(status IN ('stored','zero','not_captured','truncated','read_error',
        'policy_excluded','unsafe_pfn','unmapped','unprocessed','unavailable')),
    source_offset INTEGER CHECK(source_offset>=0),
    data BLOB,
    PRIMARY KEY(input_id,region_index,relative_offset),
    FOREIGN KEY(input_id,region_index) REFERENCES memory_regions(input_id,region_index),
    CHECK((status='stored')=(data IS NOT NULL)),
    CHECK(data IS NULL OR (length(data)=byte_length AND byte_length<=262144))
) STRICT, WITHOUT ROWID;

-- Producers insert chunks in logical order, including explicit gaps. The index
-- probes also work for out-of-order writes; disjoint PT_LOADs keep separate keys.
CREATE TRIGGER memory_extent_bounds BEFORE INSERT ON memory_extents BEGIN
    SELECT CASE WHEN NEW.byte_length > (
        SELECT byte_length-NEW.relative_offset FROM memory_regions
        WHERE input_id=NEW.input_id AND region_index=NEW.region_index
    ) THEN RAISE(ABORT,'Memory extent outside region') END;
    SELECT CASE WHEN NEW.relative_offset < (
        SELECT relative_offset+byte_length FROM memory_extents
        WHERE input_id=NEW.input_id AND region_index=NEW.region_index AND relative_offset<=NEW.relative_offset
        ORDER BY relative_offset DESC LIMIT 1
    ) OR NEW.relative_offset+NEW.byte_length > (
        SELECT relative_offset FROM memory_extents
        WHERE input_id=NEW.input_id AND region_index=NEW.region_index AND relative_offset>NEW.relative_offset
        ORDER BY relative_offset LIMIT 1
    ) THEN RAISE(ABORT,'Overlapping memory extents') END;
END;
