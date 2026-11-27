CREATE TABLE case_info (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    case_key TEXT NOT NULL UNIQUE,
    design_version INTEGER NOT NULL CHECK (design_version > 0)
) STRICT;
CREATE TABLE capture (
    capture_id INTEGER PRIMARY KEY,
    case_slot INTEGER NOT NULL DEFAULT 1 REFERENCES case_info(singleton),
    capture_key TEXT NOT NULL UNIQUE,
    node_key TEXT NOT NULL,
    boot_id TEXT,
    started_utc TEXT, ended_utc TEXT
) STRICT;
CREATE TABLE source_input (
    input_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES capture,
    input_key TEXT NOT NULL, role TEXT NOT NULL,
    relative_locator TEXT NOT NULL,
    byte_size INTEGER CHECK (byte_size >= 0),
    sha256 BLOB CHECK (length(sha256) = 32),
    availability TEXT NOT NULL CHECK (availability IN ('available','not_retained','missing','unknown')),
    started_utc TEXT, ended_utc TEXT,
    UNIQUE (capture_id,input_key), UNIQUE (capture_id,input_id)
) STRICT;
-- file offsets address a source_input. An original VA or PA, if known, is independent.
CREATE TABLE source_span (
    span_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL, input_id INTEGER NOT NULL,
    span_key TEXT NOT NULL,
    form TEXT NOT NULL CHECK (form IN ('bytes','record')),
    file_offset INTEGER CHECK (file_offset >= 0),
    byte_length INTEGER CHECK (byte_length > 0),
    record_locator TEXT,
    address_space TEXT, address_be BLOB CHECK (length(address_be) = 8),
    CHECK ((file_offset IS NULL) = (byte_length IS NULL)),
    CHECK ((address_space IS NULL) = (address_be IS NULL)),
    CHECK ((form='bytes' AND file_offset IS NOT NULL) OR
           (form='record' AND length(coalesce(record_locator,'')) > 0)),
    UNIQUE (input_id,span_key), UNIQUE (capture_id,span_id),
    FOREIGN KEY (capture_id,input_id) REFERENCES source_input(capture_id,input_id)
) STRICT;
CREATE TRIGGER bound_source_span BEFORE INSERT ON source_span
WHEN NEW.file_offset IS NOT NULL AND EXISTS (
 SELECT 1 FROM source_input i WHERE i.input_id=NEW.input_id AND i.byte_size IS NOT NULL
 AND NEW.byte_length > i.byte_size - NEW.file_offset)
BEGIN SELECT RAISE(ABORT,'source span outside input'); END;
-- Retained payload bytes may live in a shared content-addressed pack.
CREATE TABLE stored_blob (
    digest BLOB PRIMARY KEY NOT NULL CHECK (length(digest)=32),
    pack_path TEXT NOT NULL, pack_offset INTEGER NOT NULL CHECK (pack_offset>=0),
    byte_length INTEGER NOT NULL CHECK (byte_length>0),
    UNIQUE (pack_path,pack_offset)
) STRICT;
CREATE TRIGGER bound_stored_blob BEFORE INSERT ON stored_blob
WHEN (SELECT NEW.pack_offset-b.pack_offset<b.byte_length FROM stored_blob b WHERE b.pack_path=NEW.pack_path
      AND b.pack_offset<=NEW.pack_offset ORDER BY b.pack_offset DESC LIMIT 1)
 OR (SELECT b.pack_offset-NEW.pack_offset<NEW.byte_length FROM stored_blob b WHERE b.pack_path=NEW.pack_path
      AND b.pack_offset>NEW.pack_offset ORDER BY b.pack_offset LIMIT 1)
BEGIN SELECT RAISE(ABORT,'overlapping pack extent'); END;
CREATE TABLE span_piece (
    span_id INTEGER NOT NULL REFERENCES source_span,
    relative_offset INTEGER NOT NULL CHECK (relative_offset>=0),
    digest BLOB NOT NULL REFERENCES stored_blob,
    blob_offset INTEGER NOT NULL CHECK (blob_offset>=0),
    byte_length INTEGER NOT NULL CHECK (byte_length>0),
    PRIMARY KEY (span_id,relative_offset)
) STRICT;
CREATE TRIGGER check_piece BEFORE INSERT ON span_piece
BEGIN
 SELECT CASE WHEN NEW.byte_length>(SELECT byte_length-NEW.blob_offset FROM stored_blob WHERE digest=NEW.digest)
 OR NOT EXISTS (SELECT 1 FROM source_span WHERE span_id=NEW.span_id AND byte_length IS NOT NULL
                AND NEW.byte_length<=byte_length-NEW.relative_offset)
 OR EXISTS (SELECT 1 FROM span_piece s WHERE s.span_id=NEW.span_id
            AND s.relative_offset<NEW.relative_offset+NEW.byte_length
            AND NEW.relative_offset<s.relative_offset+s.byte_length)
 THEN RAISE(ABORT,'invalid retained byte extent') END;
END;
