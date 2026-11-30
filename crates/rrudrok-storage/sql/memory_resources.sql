-- Older FD displays can use a PID fallback. These paths require the extractor's original process key.
ALTER TABLE kernel_fds ADD COLUMN observed_process_key TEXT;
CREATE INDEX kernel_fds_observed_owner ON kernel_fds(observed_process_key,process_key,fd,file_address);
CREATE TABLE memory_resource_files (
    fd_row_id INTEGER PRIMARY KEY REFERENCES kernel_fds(id),
    input_id TEXT NOT NULL REFERENCES memory_sources(input_id),
    fd_number INTEGER NOT NULL,
    file_key TEXT NOT NULL,
    resource_id TEXT REFERENCES resources(resource_id),
    status TEXT NOT NULL CHECK(status IN ('typed_private_data','file_observed','ambiguous_fd')),
    target_type TEXT, target_address TEXT, f_op_symbol TEXT,
    CHECK((status='typed_private_data')=(target_type IS NOT NULL)),
    CHECK((target_type IS NULL)=(target_address IS NULL)),
    CHECK((target_type IS NULL)=(f_op_symbol IS NULL))
) STRICT;
CREATE INDEX memory_resource_file_input ON memory_resource_files(input_id,fd_number,fd_row_id);
CREATE TABLE memory_resource_objects (
    fd_row_id INTEGER NOT NULL REFERENCES memory_resource_files(fd_row_id),
    binding_id TEXT NOT NULL REFERENCES runtime_resource_bindings(binding_id),
    object_id TEXT NOT NULL REFERENCES runtime_objects(object_id),
    PRIMARY KEY(fd_row_id,binding_id)
) STRICT, WITHOUT ROWID;
