"""Validate adapter ownership and input scope before committing search rows."""

from ..util import SDKError
from .catalog import saved_json

TABLE_ORDER = (
    "code_units",
    "code_ranges",
    "code_representations",
    "runtime_objects",
    "goroutines",
    "target_observations",
    "evidence_links",
)
SPACES = {"process_virtual", "physical", "kernel_virtual", "user_virtual_via_kernel"}
CAPABILITY_STATES = {
    "available",
    "unconnected",
    "unsupported",
    "not_captured",
    "not_run",
    "read_error",
    "parse_error",
    "limit_reached",
    "no_match",
    "failed",
}


class BatchValidator:
    def __init__(self, writer, engine):
        self.db, self.engine = writer.conn, engine
        self.inputs = {r["input_id"]: dict(r) for r in self.db.execute("SELECT * FROM inputs")}
        self.targets = {
            k: v["core_input_id"] for k, v in saved_json(writer, "details/context.json")["processes"].items()
        }

    def scope(self, target, input_id):
        if target is not None and target not in self.targets:
            raise SDKError("unknown_target", "Result target was not validated")
        if input_id is not None:
            source = self.inputs.get(input_id)
            if source is None or source["input_kind"] not in ("poddump_core", "kernel_lime"):
                raise SDKError("invalid_evidence_input", "Use a registered Core or LiME input")
            if target and source["input_kind"] == "poddump_core" and self.targets[target] != input_id:
                raise SDKError("wrong_target_input", "Core belongs to a different process execution")

    def record(self, item):
        if not item.record_id or not item.kind or type(item.schema_version) is not int or item.schema_version < 1:
            raise SDKError("invalid_evidence_record", "Record ID, kind and positive version are required")
        self.scope(item.target_id, item.input_id)

    def blob(self, item):
        self.scope(None, item.input_id)
        if item.address_space not in SPACES or type(item.source_file_offset) is not int or item.source_file_offset < 0:
            raise SDKError("invalid_blob", "Invalid source offset or address space")
        source = self.inputs[item.input_id]
        if (item.address_space == "process_virtual") != (
            source["input_kind"] == "poddump_core"
        ) or item.source_file_offset + len(item.data) > source["size_bytes"]:
            raise SDKError("invalid_blob", "Captured bytes exceed their input scope")

    def reference(self, record_id, target=None, input_id=None):
        row = self.db.execute("SELECT * FROM record_refs WHERE record_id=?", (record_id,)).fetchone()
        if row is None or row["engine"] != self.engine:
            raise SDKError("wrong_evidence_owner", "Evidence must belong to the submitting engine")
        if target is not None and row["target_id"] != target:
            raise SDKError("wrong_evidence_target", "Evidence belongs to a different process execution")
        if input_id is not None and row["input_id"] != input_id:
            raise SDKError("wrong_evidence_input", "Evidence belongs to a different input")

    def row(self, table, row):
        if table == "goroutines":
            if self.engine != "runtime":
                raise SDKError("wrong_evidence_owner", "Goroutines belong to the runtime engine")
            if not row.get("target_id"):
                raise SDKError("unknown_target", "Goroutines require a validated process target")
            self.scope(row["target_id"], None)
            path = row.get("detail_file", "")
            if not path.startswith("details/runtime/") or not self.db.execute(
                "SELECT 1 FROM artifacts WHERE path=?", (path,)
            ).fetchone():
                raise SDKError("wrong_artifact_owner", "Register runtime goroutine details before indexing")
            if not isinstance(row.get("json_pointer"), str) or not row["json_pointer"].startswith("/"):
                raise SDKError("invalid_json_pointer", "Goroutine detail needs an explicit JSON pointer")
        if table in ("code_units", "runtime_objects", "target_observations"):
            self.scope(row.get("target_id"), row.get("input_id"))
            if row.get("record_id"):
                self.reference(row["record_id"], row.get("target_id"), row.get("input_id"))
        if table in ("code_ranges", "code_representations"):
            unit = self.db.execute("SELECT * FROM code_units WHERE unit_id=?", (row.get("unit_id"),)).fetchone()
            if unit is None or unit["engine"] != self.engine:
                raise SDKError("wrong_code_owner", "Code unit belongs to a different engine")
            if table == "code_representations":
                self.reference(row.get("record_id"), unit["target_id"], unit["input_id"])
            elif row.get("address_space") not in SPACES:
                raise SDKError("invalid_address_space", "Unknown code address space")
        if table == "target_observations" and row.get("status") not in CAPABILITY_STATES:
            raise SDKError("invalid_capability_status", "Use a specific observation availability state")
        if table == "evidence_links":
            self.reference(row.get("record_id"))
            for field in ("source_id", "target_id"):
                entity = row.get(field)
                owner = self.db.execute(
                    "SELECT engine FROM code_units WHERE unit_id=? UNION ALL "
                    "SELECT engine FROM runtime_objects WHERE object_id=? UNION ALL "
                    "SELECT engine FROM resources WHERE resource_id=?",
                    (entity, entity, entity),
                ).fetchall()
                if not owner or (field == "source_id" and not any(r[0] == self.engine for r in owner)):
                    raise SDKError("unknown_link_entity", "Link endpoints need an explicit saved entity")
            if row.get("status") not in ("candidate", "confirmed", "rejected"):
                raise SDKError("invalid_link_status", "Distinguish candidate, confirmed and rejected links")

    def capability(self, item):
        if not item.feature or item.status not in CAPABILITY_STATES:
            raise SDKError("invalid_capability_status", "Use a specific feature availability state")
        self.scope(item.target_id or None, None)
