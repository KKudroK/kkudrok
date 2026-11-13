"""Transactional index with immutable, hashed detail references."""

import json
import sqlite3
from importlib.resources import files
from itertools import groupby, islice
from pathlib import Path

from ..engine_contracts import address_bytes
from ..util import SDKError, atomic_json, jsonable, now, sha256
from .batch_validation import TABLE_ORDER, BatchValidator
from .records import RecordWriter

TABLES = frozenset(
    (
        "processes",
        "kernel_fds",
        "kernel_sockets",
        "kernel_files_dcache",
        "kernel_threads",
        "printk_events",
        "goroutines",
        "memory_reads",
        "kernel_conntrack",
        "kernel_socket_states",
        "kernel_timewait_sockets",
        "kernel_arp_neighbors",
        "kernel_thread_activities",
        "kernel_syscall_buffers",
        "capture_nodes",
        "pod_inventory",
        "slab_dead_tasks",
        "slab_namespaces",
        "vfs_residual_files",
        "horizontal_relations",
    )
)


class StorageWriter:
    def __init__(self, output_dir, context=None):
        self.output_dir = Path(output_dir).resolve()
        self.conn = sqlite3.connect(self.output_dir / "analysis.db", timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.columns = {}
        self.records = RecordWriter(self.output_dir, self.conn)
        if context is not None:
            self.conn.executescript(files(__package__).joinpath("schema.sql").read_text(encoding="utf-8"))
            self.conn.executescript(files(__package__).joinpath("schema_v2.sql").read_text(encoding="utf-8"))
            self.conn.executescript(files(__package__).joinpath("schema_v4.sql").read_text(encoding="utf-8"))
            with self.conn:
                self.conn.execute(
                    "INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES(?,?,?,?,?)",
                    (context.run_id, now(), "running", context.boot_id, context.node_name),
                )
                for record in context.inputs:
                    self._insert("inputs", {**jsonable(record), "run_id": context.run_id})
                for warning in context.warnings:
                    self.diagnostic("ingest", "warning", warning)

    def _insert(self, table, row):
        columns = self._columns(table)
        if not set(row) <= columns:
            raise SDKError("unknown_record_fields", f"{table}에 없는 항목: {set(row) - columns}")
        keys = list(row)
        self.conn.execute(
            f"INSERT INTO {table} ({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})", [row[k] for k in keys]
        )

    def _columns(self, table):
        if table not in self.columns:
            self.columns[table] = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})")}
        return self.columns[table]

    def insert_records(self, records):
        for table, rows in records.items():
            if table not in TABLES:
                raise SDKError("unknown_result_table", f"등록하지 않은 결과 종류: {table}")
            self._insert_many(table, rows)

    def _insert_many(self, table, rows):
        columns = self._columns(table)
        # Consecutive groups preserve assigned row IDs and omitted/default fields.
        for keys, group in groupby(rows, key=lambda row: tuple(row)):
            if not keys or not set(keys) <= columns:
                raise SDKError("unknown_record_fields", f"{table}: unknown or empty fields")
            sql = f"INSERT INTO {table} ({','.join(keys)}) VALUES ({','.join('?' for _ in keys)})"
            while batch := list(islice(group, 1000)):
                self.conn.executemany(sql, ([row[k] for k in keys] for row in batch))

    def write_batch(self, batch, engine):
        if self.conn.execute("SELECT overall_status FROM analysis_runs").fetchone()[0] != "running":
            raise SDKError("finished_bundle", "Submit adapter batches during analysis; use a new bundle for reanalysis")
        allowed = set(TABLE_ORDER)
        if not set(batch.tables) <= allowed:
            raise SDKError("unknown_result_table", str(set(batch.tables) - allowed))
        if len(batch.records) + len(batch.blobs) + sum(map(len, batch.tables.values())) > 10000:
            raise SDKError("batch_size_limit", "Deliver at most 10,000 items per batch")
        validator = BatchValidator(self, engine)
        before = self.records.written_bytes
        for item in batch.records:
            validator.record(item)
            self.records.record(item, engine)
            if self.records.written_bytes - before > 128 * 1024 * 1024:
                raise SDKError("batch_size_limit", "Deliver at most 128 MiB per batch")
        for item in batch.blobs:
            validator.blob(item)
            self.records.blob(item, engine)
            if self.records.written_bytes - before > 128 * 1024 * 1024:
                raise SDKError("batch_size_limit", "Deliver at most 128 MiB per batch")
        for item in batch.records:
            if isinstance(item.payload, dict):
                for blob_id in item.payload.get("blob_ids", []):
                    blob = self.conn.execute(
                        "SELECT engine,input_id FROM blob_refs WHERE blob_id=?", (blob_id,)
                    ).fetchone()
                    if blob is None or blob["engine"] != engine or blob["input_id"] != item.input_id:
                        raise SDKError("wrong_blob_origin", "Saved bytes must match the record's engine and input")
        for table in TABLE_ORDER:
            for original in batch.tables.get(table, ()):
                row = dict(original)
                if "engine" in self._columns(table):
                    if row.get("engine", engine) != engine:
                        raise SDKError("wrong_engine", "Observation cannot impersonate another engine")
                    row["engine"] = engine
                validator.row(table, row)
                for field in ("address", "start_addr", "end_addr"):
                    if field in row:
                        row[field] = address_bytes(row[field])
                if table == "code_representations" and row.get("kind") not in (
                    "machine_code",
                    "bytecode",
                    "disassembly",
                    "pseudocode",
                    "captured_source",
                    "control_flow",
                    "region_inspection",
                ):
                    raise SDKError("invalid_representation", "Unknown code representation")
                self._insert(table, row)

    def diagnostic(self, engine, severity, row):
        self.conn.execute(
            "INSERT INTO diagnostics(engine_name,severity,code,target_id,address,message,detail_json) VALUES(?,?,?,?,?,?,?)",
            (
                engine,
                severity,
                row.get("code", "engine_diagnostic"),
                row.get("target_id"),
                row.get("address"),
                row.get("message", row.get("error", str(row))),
                json.dumps(jsonable(row), ensure_ascii=False),
            ),
        )

    def start_engine(self, name, run_id):
        with self.conn:
            self.conn.execute(
                "INSERT INTO engine_runs(engine_name,run_id,status,started_at) VALUES(?,?,?,?)",
                (name, run_id, "running", now()),
            )

    def register_artifact(self, path, kind):
        path = Path(path).resolve(strict=True)
        if not path.is_relative_to(self.output_dir) or not path.is_file():
            raise SDKError("unsafe_artifact", "상세 결과는 결과 폴더 안에 있어야 합니다.")
        rel = path.relative_to(self.output_dir).as_posix()
        digest = sha256(path)
        old = self.conn.execute("SELECT sha256 FROM artifacts WHERE path=?", (rel,)).fetchone()
        if old and old["sha256"] != digest:
            raise SDKError("artifact_changed", f"이미 등록한 상세 결과가 바뀌었습니다: {rel}")
        self.conn.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?)", (rel, kind, digest, path.stat().st_size))
        return rel

    def write_engine_result(self, result):
        with self.records.transaction(), self.conn:
            registered = {kind: self.register_artifact(path, kind) for kind, path in result.detail_files.items()}
            self.insert_records(result.summary_records)
            if self.conn.execute("PRAGMA user_version").fetchone()[0] >= 2:
                for batch in result.batches:
                    self.write_batch(batch, result.engine_name)
                validator = BatchValidator(self, result.engine_name) if result.capabilities else None
                for capability in result.capabilities:
                    validator.capability(capability)
                    self.conn.execute(
                        "INSERT INTO capabilities(engine,feature,target_id,status) VALUES(?,?,?,?)",
                        (result.engine_name, capability.feature, capability.target_id, capability.status),
                    )
                self.records.flush()
            for row in result.errors:
                self.diagnostic(result.engine_name, "error", row)
            for row in result.warnings:
                self.diagnostic(result.engine_name, "warning", row)
            self.conn.execute(
                "UPDATE engine_runs SET status=?,ended_at=?,error_count=?,warning_count=?,detail_manifest_json=? WHERE engine_name=?",
                (
                    result.status,
                    result.ended_at,
                    len(result.errors),
                    len(result.warnings),
                    json.dumps(registered),
                    result.engine_name,
                ),
            )

    def write_links(self, batches, engine):
        """Commit optional cross-engine references without rewriting observations."""
        with self.records.transaction(), self.conn:
            for batch in batches:
                if set(batch.tables) - {"evidence_links"} or batch.blobs:
                    raise SDKError("invalid_link_batch", "Link phase only accepts evidence records and links")
                self.write_batch(batch, engine)
            self.records.flush()

    def finalize_run(self, status, hash_verified):
        with self.conn:
            if self.conn.execute("PRAGMA user_version").fetchone()[0] >= 2 and status != "failed":
                from .catalog import build_catalog

                build_catalog(self)
                self.records.flush()
                packs = []
                for directory in ("records", "blobs"):
                    for path in sorted((self.output_dir / directory).glob("*")):
                        if path.is_file():
                            packs.append(
                                {
                                    "path": path.relative_to(self.output_dir).as_posix(),
                                    "size_bytes": path.stat().st_size,
                                    "sha256": sha256(path),
                                }
                            )
                atomic_json(
                    self.output_dir / "manifest.json",
                    {
                        "storage_version": 2,
                        "packs": packs,
                        "record_count": self.conn.execute("SELECT count(*) FROM record_refs").fetchone()[0],
                    },
                )
                self.register_artifact(self.output_dir / "manifest.json", "storage_manifest")
            self.conn.execute(
                "UPDATE analysis_runs SET ended_at=?,overall_status=?,post_analysis_hash_verified=?,summary_json_path=?",
                (now(), status, int(hash_verified), "details/result.json"),
            )
        if self.conn.execute("PRAGMA user_version").fetchone()[0] >= 2:
            self.conn.execute("PRAGMA optimize")

    def close(self):
        self.records.close()
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
