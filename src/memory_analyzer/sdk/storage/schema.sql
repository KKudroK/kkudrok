PRAGMA foreign_keys = ON;
PRAGMA user_version = 1;
CREATE TABLE analysis_runs (
 run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, ended_at TEXT,
 overall_status TEXT NOT NULL, boot_id TEXT NOT NULL, node_name TEXT NOT NULL,
 kernel_release TEXT, translation_json TEXT,
 post_analysis_hash_verified INTEGER NOT NULL DEFAULT 0, summary_json_path TEXT
);
CREATE TABLE inputs (
 input_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES analysis_runs(run_id),
 input_kind TEXT NOT NULL, file_path TEXT NOT NULL, sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
 captured_started_at TEXT, captured_ended_at TEXT, capture_status TEXT NOT NULL
);
CREATE TABLE engine_runs (
 engine_name TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES analysis_runs(run_id), status TEXT NOT NULL,
 started_at TEXT NOT NULL, ended_at TEXT, error_count INTEGER NOT NULL DEFAULT 0,
 warning_count INTEGER NOT NULL DEFAULT 0, detail_manifest_json TEXT
);
CREATE TABLE processes (
 process_key TEXT PRIMARY KEY, target_id TEXT, task_address TEXT, host_pid INTEGER NOT NULL,
 host_tgid INTEGER, ppid INTEGER, comm TEXT, starttime_ticks INTEGER, pod_name TEXT,
 pod_namespace TEXT, pod_uid TEXT, container_id TEXT, container_name TEXT, cgroup_path TEXT,
 core_input_id TEXT, match_status TEXT NOT NULL, runtime_family TEXT, runtime_version TEXT,
 detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL
);
CREATE INDEX idx_processes_pid ON processes(host_pid, starttime_ticks);
CREATE INDEX idx_processes_target ON processes(target_id);
CREATE INDEX idx_processes_pod ON processes(pod_uid, container_id);
CREATE TABLE kernel_fds (
 id INTEGER PRIMARY KEY, process_key TEXT NOT NULL REFERENCES processes(process_key), host_pid INTEGER NOT NULL,
 fd INTEGER NOT NULL, file_address TEXT NOT NULL, kind TEXT, path TEXT, inode_address TEXT,
 inode_number TEXT, sk_address TEXT, detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL,
 binding_pointer TEXT NOT NULL
);
CREATE INDEX idx_fds_pid ON kernel_fds(host_pid, fd);
CREATE TABLE kernel_sockets (
 id INTEGER PRIMARY KEY, sock_address TEXT, file_address TEXT, inode_number TEXT, netns_inum INTEGER,
 family TEXT, protocol TEXT, state TEXT, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
 unix_path TEXT, owner_pids_json TEXT, detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL
);
CREATE INDEX idx_sockets_addr ON kernel_sockets(sock_address);
CREATE INDEX idx_sockets_endpoint ON kernel_sockets(src_port, dst_ip, dst_port);
CREATE TABLE kernel_files_dcache (
 file_id TEXT PRIMARY KEY, path TEXT, inode_address TEXT, inode_number TEXT, size_bytes INTEGER,
 cached_pages INTEGER, cached_bytes INTEGER, status TEXT, detail_file TEXT NOT NULL,
 line_number INTEGER NOT NULL, byte_offset INTEGER NOT NULL, byte_length INTEGER NOT NULL
);
CREATE INDEX idx_files_path ON kernel_files_dcache(path);
CREATE INDEX idx_files_inode ON kernel_files_dcache(inode_address);
CREATE TABLE kernel_threads (
 id INTEGER PRIMARY KEY, process_key TEXT NOT NULL REFERENCES processes(process_key), tid INTEGER NOT NULL,
 task_address TEXT, comm TEXT, rip TEXT, rsp TEXT, rbp TEXT, source TEXT NOT NULL,
 detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL
);
CREATE INDEX idx_threads_process ON kernel_threads(process_key, tid);
CREATE TABLE printk_events (
 id INTEGER PRIMARY KEY, seq TEXT, ts_nsec TEXT, level INTEGER, facility INTEGER, caller TEXT,
 message TEXT NOT NULL, detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL
);
CREATE TABLE goroutines (
 id INTEGER PRIMARY KEY, target_id TEXT NOT NULL, goid TEXT NOT NULL, g_address TEXT,
 atomicstatus INTEGER, status_label TEXT, waitreason TEXT, top_func_name TEXT, top_pc TEXT,
 stack_lo TEXT, stack_hi TEXT, frame_count INTEGER NOT NULL DEFAULT 0,
 detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL
);
CREATE INDEX idx_goroutines_target ON goroutines(target_id, status_label);
CREATE TABLE diagnostics (
 id INTEGER PRIMARY KEY, engine_name TEXT NOT NULL, severity TEXT NOT NULL,
 code TEXT NOT NULL, target_id TEXT, address TEXT, message TEXT NOT NULL, detail_json TEXT
);
CREATE TABLE artifacts (
 path TEXT PRIMARY KEY, kind TEXT NOT NULL, sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL
);
CREATE TABLE memory_reads (
 id INTEGER PRIMARY KEY, input_id TEXT NOT NULL, address_space TEXT NOT NULL,
 address TEXT NOT NULL, length INTEGER NOT NULL, status TEXT NOT NULL,
 detail_file TEXT NOT NULL, json_pointer TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_memory_reads ON memory_reads(input_id, address_space, address);
