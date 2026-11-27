-- A sealed node extraction is sufficient input for projection and cluster replay.
PRAGMA application_id = 1381125954;
PRAGMA user_version = 1;
CREATE TABLE extraction (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    metadata TEXT NOT NULL CHECK(json_valid(metadata)),
    digest BLOB NOT NULL CHECK(length(digest)=32)
) STRICT;
CREATE TABLE record_family (
    family TEXT PRIMARY KEY, count INTEGER NOT NULL CHECK(count >= 0)
) WITHOUT ROWID, STRICT;
CREATE TABLE observed_record (
    family TEXT NOT NULL REFERENCES record_family, ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    data TEXT NOT NULL CHECK(json_valid(data)), digest BLOB NOT NULL CHECK(length(digest)=32),
    PRIMARY KEY(family, ordinal)
) WITHOUT ROWID, STRICT;
CREATE TABLE payload (
    digest BLOB PRIMARY KEY CHECK(length(digest)=32), length INTEGER NOT NULL CHECK(length>0),
    bytes BLOB CHECK(bytes IS NULL OR length(bytes)=length)
) WITHOUT ROWID, STRICT;
-- NULL bytes represent an observed all-zero chunk. Missing ranges have no row.
CREATE TABLE physical_span (
    address INTEGER PRIMARY KEY CHECK(address>=0), source_offset INTEGER NOT NULL CHECK(source_offset>=0),
    digest BLOB NOT NULL REFERENCES payload
) STRICT;
CREATE TABLE translated_page (
    virtual_page BLOB PRIMARY KEY CHECK(length(virtual_page)=8),
    physical_page INTEGER NOT NULL CHECK(physical_page>=0 AND physical_page%4096=0)
) WITHOUT ROWID, STRICT;
CREATE TABLE core_image (
    target TEXT PRIMARY KEY, layout TEXT, original_length INTEGER NOT NULL CHECK(original_length>=0), error TEXT,
    CHECK((layout IS NULL)=(error IS NOT NULL)), CHECK(layout IS NULL OR json_valid(layout))
) WITHOUT ROWID, STRICT;
CREATE TABLE core_span (
    target TEXT NOT NULL REFERENCES core_image, file_offset INTEGER NOT NULL CHECK(file_offset>=0),
    digest BLOB NOT NULL REFERENCES payload, PRIMARY KEY(target,file_offset)
) WITHOUT ROWID, STRICT;
CREATE TABLE record_bytes (
    family TEXT NOT NULL, ordinal INTEGER NOT NULL, part INTEGER NOT NULL CHECK(part>=0),
    digest BLOB NOT NULL REFERENCES payload, PRIMARY KEY(family,ordinal,part),
    FOREIGN KEY(family,ordinal) REFERENCES observed_record
) WITHOUT ROWID, STRICT;
CREATE TABLE input_identity (
    path TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, length INTEGER NOT NULL CHECK(length>=0)
) WITHOUT ROWID, STRICT;

CREATE TABLE observation_seal (singleton INTEGER PRIMARY KEY CHECK(singleton=1), digest BLOB NOT NULL CHECK(length(digest)=32)) STRICT;
