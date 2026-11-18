PRAGMA user_version = 8;

ALTER TABLE runtime_roots ADD COLUMN root_kind TEXT;
ALTER TABLE runtime_roots ADD COLUMN symbol_name TEXT;
ALTER TABLE runtime_roots ADD COLUMN section_name TEXT;
ALTER TABLE runtime_roots ADD COLUMN target_object_id TEXT;
ALTER TABLE runtime_roots ADD COLUMN type_name TEXT;
ALTER TABLE runtime_roots ADD COLUMN detail_json TEXT;
CREATE INDEX IF NOT EXISTS idx_runtime_roots_obj ON runtime_roots(target_id, target_object_id);

ALTER TABLE code_units ADD COLUMN source_file TEXT;
ALTER TABLE code_units ADD COLUMN source_line INTEGER;
ALTER TABLE code_units ADD COLUMN dialect TEXT;

ALTER TABLE container_drift_files ADD COLUMN decrypted_status TEXT;
ALTER TABLE container_drift_files ADD COLUMN decrypted_preview_utf8 TEXT;
ALTER TABLE container_drift_files ADD COLUMN decrypted_preview_hex TEXT;
ALTER TABLE container_drift_files ADD COLUMN decrypted_basis_json TEXT;
