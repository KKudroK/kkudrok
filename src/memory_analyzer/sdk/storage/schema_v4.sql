-- Schema v4: unifies v3 kernel network/runtime correlation with multi-node Kubernetes Pod & SLAB recovery.
PRAGMA user_version = 4;

ALTER TABLE processes ADD COLUMN node_name TEXT;
ALTER TABLE processes ADD COLUMN runtime_kind TEXT;

ALTER TABLE kernel_fds ADD COLUMN filesystem_magic INTEGER;
ALTER TABLE kernel_fds ADD COLUMN unlinked INTEGER;
ALTER TABLE kernel_fds ADD COLUMN superblock_address TEXT;
ALTER TABLE kernel_fds ADD COLUMN mapping_address TEXT;

ALTER TABLE capabilities ADD COLUMN completeness TEXT;

ALTER TABLE evidence_links ADD COLUMN member_name TEXT;
ALTER TABLE evidence_links ADD COLUMN element_index INTEGER;

CREATE TABLE kernel_conntrack (
 id INTEGER PRIMARY KEY,
 sock_address TEXT,
 file_address TEXT,
 ct_address TEXT,
 netns_address TEXT,
 zone INTEGER,
 status_bits INTEGER,
 protocol TEXT,
 orig_src_ip TEXT,
 orig_src_port INTEGER,
 orig_dst_ip TEXT,
 orig_dst_port INTEGER,
 reply_src_ip TEXT,
 reply_src_port INTEGER,
 reply_dst_ip TEXT,
 reply_dst_port INTEGER,
 owner_pids_json TEXT,
 peer_sk_addresses_json TEXT,
 detail_file TEXT NOT NULL,
 json_pointer TEXT NOT NULL
);
CREATE INDEX idx_conntrack_sock ON kernel_conntrack(sock_address);
CREATE INDEX idx_conntrack_orig ON kernel_conntrack(orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port);
CREATE INDEX idx_conntrack_reply ON kernel_conntrack(reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port);

CREATE TABLE kernel_socket_states (
 id INTEGER PRIMARY KEY,
 sock_address TEXT,
 file_address TEXT,
 protocol TEXT,
 state TEXT,
 netns_inum INTEGER,
 src_ip TEXT,
 src_port INTEGER,
 dst_ip TEXT,
 dst_port INTEGER,
 receive_unread_bytes INTEGER,
 send_not_sent_bytes INTEGER,
 send_unacknowledged_bytes INTEGER,
 peer_receive_window_bytes INTEGER,
 queued_bytes INTEGER,
 copied_seq INTEGER,
 rcv_nxt INTEGER,
 write_seq INTEGER,
 snd_nxt INTEGER,
 snd_una INTEGER,
 snd_wnd INTEGER,
 packets_out INTEGER,
 payload_recovered_bytes INTEGER,
 payload_status TEXT,
 payload_preview_utf8 TEXT,
 payload_preview_hex TEXT,
 detail_file TEXT NOT NULL,
 json_pointer TEXT NOT NULL
);
CREATE INDEX idx_socket_states_sock ON kernel_socket_states(sock_address);
CREATE INDEX idx_socket_states_file ON kernel_socket_states(file_address);

CREATE TABLE kernel_timewait_sockets (
 id INTEGER PRIMARY KEY,
 sk_address TEXT NOT NULL,
 family TEXT,
 state TEXT,
 src_ip TEXT,
 src_port INTEGER,
 dst_ip TEXT,
 dst_port INTEGER,
 netns_address TEXT,
 netns_inum INTEGER,
 tw_substate INTEGER,
 tw_rcv_nxt INTEGER,
 tw_snd_nxt INTEGER,
 detail_file TEXT NOT NULL,
 json_pointer TEXT NOT NULL
);
CREATE INDEX idx_timewait_tuple ON kernel_timewait_sockets(src_ip, src_port, dst_ip, dst_port);

CREATE TABLE kernel_arp_neighbors (
 id INTEGER PRIMARY KEY,
 neighbour_address TEXT,
 ip_address TEXT,
 mac_address TEXT,
 nud_state TEXT,
 interface TEXT,
 net_device_address TEXT,
 detail_file TEXT NOT NULL,
 json_pointer TEXT NOT NULL
);
CREATE INDEX idx_arp_ip ON kernel_arp_neighbors(ip_address);

CREATE TABLE kernel_thread_activities (
 id INTEGER PRIMARY KEY,
 process_key TEXT NOT NULL REFERENCES processes(process_key),
 tid INTEGER NOT NULL,
 task_address TEXT,
 syscall_name TEXT,
 syscall_status TEXT,
 saved_rip TEXT,
 saved_rsp TEXT,
 vma_path TEXT,
 vma_perms TEXT,
 is_anonymous_exec INTEGER,
 exe_path TEXT,
 exe_unlinked INTEGER,
 backing_status TEXT,
 target_fd INTEGER,
 target_file_address TEXT,
 source TEXT NOT NULL,
 detail_file TEXT NOT NULL,
 json_pointer TEXT NOT NULL
);
CREATE INDEX idx_thread_act_proc ON kernel_thread_activities(process_key, tid);

CREATE TABLE kernel_syscall_buffers (
 id INTEGER PRIMARY KEY,
 process_key TEXT NOT NULL REFERENCES processes(process_key),
 tid INTEGER NOT NULL,
 fd INTEGER,
 current_file_address TEXT,
 argument TEXT,
 role TEXT,
 buffer_va TEXT,
 requested_bytes INTEGER,
 recovered_bytes INTEGER,
 source TEXT,
 preview_utf8 TEXT,
 preview_hex TEXT,
 detail_file TEXT NOT NULL,
 json_pointer TEXT NOT NULL
);
CREATE INDEX idx_syscall_buf_proc ON kernel_syscall_buffers(process_key, fd);

CREATE TABLE runtime_artifacts (
 artifact_id TEXT PRIMARY KEY,
 engine TEXT NOT NULL,
 target_id TEXT NOT NULL,
 input_id TEXT NOT NULL REFERENCES inputs(input_id),
 artifact_kind TEXT NOT NULL,
 source_object_id TEXT,
 status TEXT NOT NULL,
 value_summary TEXT,
 complete INTEGER,
 fd_number INTEGER,
 laddr TEXT,
 raddr TEXT,
 path TEXT,
 url TEXT,
 method TEXT,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE INDEX idx_runtime_artifacts_target ON runtime_artifacts(target_id, artifact_kind);
CREATE INDEX idx_runtime_artifacts_obj ON runtime_artifacts(source_object_id);

CREATE TABLE runtime_roots (
 root_id TEXT PRIMARY KEY,
 engine TEXT NOT NULL,
 target_id TEXT NOT NULL,
 input_id TEXT NOT NULL REFERENCES inputs(input_id),
 kind TEXT NOT NULL,
 goroutine_address TEXT,
 frame_index INTEGER,
 slot_address BLOB NOT NULL CHECK(length(slot_address)=8),
 value_address BLOB CHECK(value_address IS NULL OR length(value_address)=8),
 func_name TEXT,
 raw_pc BLOB CHECK(raw_pc IS NULL OR length(raw_pc)=8),
 argp BLOB CHECK(argp IS NULL OR length(argp)=8),
 frame_identity TEXT,
 status TEXT NOT NULL,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE INDEX idx_runtime_roots_target ON runtime_roots(target_id, goroutine_address);
CREATE INDEX idx_runtime_roots_val ON runtime_roots(target_id, value_address);

CREATE TABLE runtime_handles (
 handle_id TEXT PRIMARY KEY,
 engine TEXT NOT NULL,
 target_id TEXT NOT NULL,
 input_id TEXT NOT NULL REFERENCES inputs(input_id),
 handle_kind TEXT NOT NULL,
 fd_number INTEGER,
 path TEXT,
 laddr TEXT,
 raddr TEXT,
 status TEXT NOT NULL,
 complete INTEGER,
 object_id TEXT,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE INDEX idx_runtime_handles_target ON runtime_handles(target_id, handle_kind, fd_number);

CREATE TABLE runtime_resource_bindings (
 binding_id TEXT PRIMARY KEY,
 engine TEXT NOT NULL,
 target_id TEXT NOT NULL,
 process_key TEXT NOT NULL REFERENCES processes(process_key),
 resource_id TEXT REFERENCES resources(resource_id),
 fd_number INTEGER,
 binding_kind TEXT NOT NULL,
 status TEXT NOT NULL,
 confidence TEXT,
 reason TEXT,
 artifact_id TEXT,
 object_id TEXT,
 record_id TEXT NOT NULL REFERENCES record_refs(record_id)
);
CREATE INDEX idx_runtime_bindings_target ON runtime_resource_bindings(target_id, fd_number, status);
CREATE INDEX idx_runtime_bindings_proc ON runtime_resource_bindings(process_key, resource_id);

-- Schema v4 Kubernetes multi-node & SLAB dead-pod recovery tables.
CREATE TABLE capture_nodes (
 node_id TEXT PRIMARY KEY,
 node_name TEXT NOT NULL,
 boot_id TEXT,
 kernel_release TEXT,
 capture_started_utc TEXT,
 capture_finished_utc TEXT,
 capture_policy TEXT,
 atomic INTEGER NOT NULL DEFAULT 0,
 poddump_count INTEGER NOT NULL DEFAULT 0,
 sub_output_dir TEXT
);
CREATE INDEX idx_capture_nodes_name ON capture_nodes(node_name, boot_id);

CREATE TABLE pod_inventory (
 node_name TEXT NOT NULL,
 pod_uid TEXT NOT NULL,
 pod_name TEXT,
 pod_namespace TEXT,
 pod_ip TEXT,
 state TEXT NOT NULL,
 sandbox_status TEXT,
 pause_pid INTEGER,
 netns_inum INTEGER,
 mntns_inum INTEGER,
 live_proc_count INTEGER NOT NULL DEFAULT 0,
 dead_slab_count INTEGER NOT NULL DEFAULT 0,
 target_dump_count INTEGER NOT NULL DEFAULT 0,
 death_cause TEXT,
 confidence TEXT NOT NULL,
 basis_json TEXT NOT NULL,
 PRIMARY KEY(node_name, pod_uid)
);
CREATE INDEX idx_pod_inventory_uid ON pod_inventory(pod_uid, state);

CREATE TABLE slab_dead_tasks (
 node_name TEXT NOT NULL,
 task_address TEXT NOT NULL,
 host_pid INTEGER,
 host_tgid INTEGER,
 comm TEXT,
 state TEXT,
 exit_code INTEGER,
 start_boottime_ns INTEGER,
 parent_comm TEXT,
 pod_uid TEXT,
 pod_name TEXT,
 container_id TEXT,
 cgroup_path TEXT,
 spoofed_kthread INTEGER NOT NULL DEFAULT 0,
 fields_json TEXT,
 PRIMARY KEY(node_name, task_address)
);
CREATE INDEX idx_slab_dead_pod ON slab_dead_tasks(pod_uid, host_pid);

CREATE TABLE slab_namespaces (
 node_name TEXT NOT NULL,
 nsproxy_address TEXT NOT NULL,
 nodename TEXT,
 netns_inum INTEGER,
 mntns_inum INTEGER,
 status TEXT,
 live_owners_json TEXT,
 PRIMARY KEY(node_name, nsproxy_address)
);
CREATE INDEX idx_slab_ns_netns ON slab_namespaces(netns_inum, nodename);

CREATE TABLE vfs_residual_files (
 node_name TEXT NOT NULL,
 inode_address TEXT NOT NULL,
 inode_number TEXT,
 fs_kind TEXT,
 path TEXT,
 nlink INTEGER,
 unlinked INTEGER,
 size_bytes INTEGER,
 cached_pages INTEGER,
 is_elf INTEGER,
 vfs_state TEXT,
 preview TEXT,
 PRIMARY KEY(node_name, inode_address)
);
CREATE INDEX idx_vfs_res_state ON vfs_residual_files(vfs_state, unlinked);

CREATE TABLE horizontal_relations (
 relation_id TEXT PRIMARY KEY,
 relation_kind TEXT NOT NULL,
 tier TEXT,
 src_node TEXT,
 src_pod_uid TEXT,
 src_pod_name TEXT,
 src_pid INTEGER,
 src_endpoint TEXT,
 dst_node TEXT,
 dst_pod_uid TEXT,
 dst_pod_name TEXT,
 dst_pid INTEGER,
 dst_endpoint TEXT,
 service_vip TEXT,
 observed_clock_domain TEXT,
 observed_at TEXT,
 confidence TEXT NOT NULL,
 basis_json TEXT NOT NULL
);
CREATE INDEX idx_horiz_pods ON horizontal_relations(src_pod_uid, dst_pod_uid);
