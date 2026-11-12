-- Additive schema: old search rows and evidence pointers retain their meaning.
PRAGMA user_version = 2;
CREATE INDEX idx_files_order ON kernel_files_dcache(CAST(file_id AS INTEGER));
CREATE INDEX idx_fds_owner ON kernel_fds(process_key,fd,id);
CREATE TABLE record_refs (
 record_id TEXT PRIMARY KEY, kind TEXT NOT NULL, engine TEXT NOT NULL,
 target_id TEXT, input_id TEXT REFERENCES inputs(input_id),
 path TEXT NOT NULL, byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),
 byte_length INTEGER NOT NULL CHECK(byte_length>0), sha256 TEXT NOT NULL,
 source_file TEXT, source_pointer TEXT, schema_version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_records_target ON record_refs(target_id,kind,record_id);
CREATE TABLE file_records (
 file_id TEXT PRIMARY KEY REFERENCES kernel_files_dcache(file_id),
 record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE TABLE capabilities (
 engine TEXT NOT NULL, feature TEXT NOT NULL, target_id TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL, record_id TEXT REFERENCES record_refs(record_id),
 PRIMARY KEY(engine,feature,target_id)
);
CREATE TABLE process_sections (
 process_key TEXT NOT NULL REFERENCES processes(process_key), section TEXT NOT NULL,
 engine TEXT NOT NULL, record_id TEXT NOT NULL REFERENCES record_refs(record_id), status TEXT NOT NULL,
 PRIMARY KEY(process_key,section,engine)
);
CREATE TABLE target_observations (
 target_id TEXT NOT NULL, section TEXT NOT NULL, engine TEXT NOT NULL,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id), status TEXT NOT NULL,
 PRIMARY KEY(target_id,section,engine,record_id)
);
CREATE TABLE storage_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- Optional CRI index v1; absence in older v2 bundles means unavailable, not zero.
CREATE TABLE cri_observations (
 observation_id TEXT PRIMARY KEY, method TEXT NOT NULL, message_type TEXT NOT NULL,
 decode_status TEXT NOT NULL, mapping_status TEXT NOT NULL,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id),
 detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL
);
CREATE TABLE cri_pod_links (
 observation_id TEXT NOT NULL REFERENCES cri_observations(observation_id),
 pod_uid TEXT NOT NULL, status TEXT NOT NULL,
 PRIMARY KEY(observation_id,pod_uid)
);
CREATE INDEX idx_cri_pod ON cri_pod_links(pod_uid,status,observation_id);
CREATE TABLE cri_pod_metadata (
 observation_id TEXT NOT NULL REFERENCES cri_observations(observation_id),
 pod_uid TEXT NOT NULL, pod_name TEXT, pod_namespace TEXT
);
CREATE INDEX idx_cri_metadata_pod ON cri_pod_metadata(pod_uid);
CREATE TABLE resources (
 resource_id TEXT PRIMARY KEY, engine TEXT NOT NULL, kind TEXT, label TEXT,
 file_address TEXT, inode_address TEXT, sock_address TEXT,
 detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL
);
CREATE TABLE resource_owners (
 resource_id TEXT NOT NULL REFERENCES resources(resource_id),
 process_key TEXT NOT NULL REFERENCES processes(process_key), fd INTEGER NOT NULL,
 binding_pointer TEXT NOT NULL, observation_pointer TEXT NOT NULL,
 PRIMARY KEY(resource_id,process_key,fd,observation_pointer)
);
CREATE INDEX idx_resource_owners_process ON resource_owners(process_key,fd,resource_id);
CREATE TABLE socket_owners (
 socket_id INTEGER NOT NULL REFERENCES kernel_sockets(id), host_pid INTEGER NOT NULL,
 PRIMARY KEY(socket_id,host_pid)
);
CREATE INDEX idx_socket_owners_pid ON socket_owners(host_pid,socket_id);
CREATE TABLE code_units (
 unit_id TEXT PRIMARY KEY, engine TEXT NOT NULL, target_id TEXT NOT NULL,
 input_id TEXT NOT NULL REFERENCES inputs(input_id), module_id TEXT NOT NULL,
 name TEXT NOT NULL, kind TEXT NOT NULL, record_id TEXT REFERENCES record_refs(record_id)
);
CREATE INDEX idx_code_target ON code_units(target_id,name,unit_id);
CREATE TABLE code_ranges (
 unit_id TEXT NOT NULL REFERENCES code_units(unit_id), ordinal INTEGER NOT NULL,
 address_space TEXT NOT NULL, start_addr BLOB NOT NULL CHECK(length(start_addr)=8),
 end_addr BLOB NOT NULL CHECK(length(end_addr)=8 AND end_addr>=start_addr),
 PRIMARY KEY(unit_id,ordinal)
);
CREATE INDEX idx_code_ranges_address ON code_ranges(address_space,start_addr,end_addr);
CREATE TABLE code_representations (
 representation_id TEXT PRIMARY KEY, unit_id TEXT NOT NULL REFERENCES code_units(unit_id),
 kind TEXT NOT NULL, producer TEXT NOT NULL, producer_version TEXT NOT NULL,
 status TEXT NOT NULL, record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE INDEX idx_code_representations_unit ON code_representations(unit_id,kind);
CREATE TABLE blob_refs (
 blob_id TEXT PRIMARY KEY, engine TEXT NOT NULL, input_id TEXT NOT NULL REFERENCES inputs(input_id),
 address_space TEXT NOT NULL, address BLOB NOT NULL CHECK(length(address)=8),
 source_file_offset INTEGER NOT NULL CHECK(source_file_offset>=0),
 path TEXT NOT NULL, byte_offset INTEGER NOT NULL CHECK(byte_offset>=0),
 byte_length INTEGER NOT NULL CHECK(byte_length>0), sha256 TEXT NOT NULL
);
CREATE TABLE runtime_objects (
 object_id TEXT PRIMARY KEY, engine TEXT NOT NULL, target_id TEXT NOT NULL,
 input_id TEXT NOT NULL REFERENCES inputs(input_id), address BLOB NOT NULL CHECK(length(address)=8),
 type_name TEXT, object_kind TEXT NOT NULL, status TEXT NOT NULL,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE INDEX idx_runtime_objects_target ON runtime_objects(target_id,type_name,object_id);
CREATE TABLE evidence_links (
 link_id TEXT PRIMARY KEY, engine TEXT NOT NULL, source_id TEXT NOT NULL,
 target_id TEXT NOT NULL, relationship TEXT NOT NULL, status TEXT NOT NULL,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE INDEX idx_links_source ON evidence_links(source_id,relationship);
CREATE INDEX idx_links_target ON evidence_links(target_id,relationship);
