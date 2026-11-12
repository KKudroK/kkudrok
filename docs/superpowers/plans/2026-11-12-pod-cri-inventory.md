# Pod CRI Inventory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Use checkbox steps.

**Goal:** Add saved Pod inventory with evidence-bounded CRI counts.
**Architecture:** Aggregate existing processes; build optional CRI observation/link
indexes at finalization; expose one read-only SDK/CLI view.
**Tech Stack:** Python, sqlite3, existing CRI Protobuf decoder, pytest.
**Spec:** docs/superpowers/specs/2026-11-12-pod-cri-inventory-design.md

## Global Constraints

- Commit/push only on user request; do not merge into main. Keep tests and captures out of Git.
- Keep memory analysis logic/scope unchanged, inputs and previous bundles read-only.
- Schema 1/2 compatibility; null differs from observed zero.
- Exact identifiers, evidence-backed response links; no PID/name ownership inference.

## Review Focus

- Same Pod name/different UID, PID reuse and conflicting membership.
- Multi-Pod list responses, unknown IDs, duplicated evidence, conflicting associations.
- Absent response context, truncated protobuf and identifier-like user strings.
- Missing/partial/empty network results and old bundles without optional indexes.
- Stable filtering/pagination, terminal escaping, no original-input reads.

### Task 1: Index, query and render Pod inventory

**Files:** new sdk/pods.py identity aggregation, sdk/storage/cri.py and cri_mapping.py,
sdk/query/pods.py; modify schema_v2.sql, storage/catalog.py, query/reader.py,
cli.py, presentation/browse.py; add tests/test_pods.py.

**Interfaces:** saved_pods(process_rows) provides UID-keyed inventory and proven
container membership; build_cri_catalog(writer) writes optional feature indexes;
query_pods(reader, filter) returns QueryResult. Original protobuf/transport evidence
remains unchanged and is referenced by registered path/pointer.

- [x] Write inventory/CLI and decoder-to-index regression tests; confirm RED.
- [x] Implement canonical process grouping and optional CRI mapping/indexes.
- [x] Connect finalization, saved query, filter, pagination and terminal output.
- [x] Verify missing versus zero, legacy bundles and hostile evidence text.
- [x] Run full tests, lint and real saved cri_a_analysis read-only command preview.
- [x] Perform Ponytail and one independent review, fix material findings with tests.
- [x] Record evidence and leave changes uncommitted.

### Task 2: Deduplicate CRI observations and resolve request aliases

**Files:** sdk/storage/cri.py and cri_mapping.py; local tests/test_pods.py.

- [x] Reproduce duplicate observations and missing response links with failing tests.
- [x] Project message byte ranges to saved skb provenance and preserve all representations.
- [x] Resolve request aliases to canonical observations while preserving actual ambiguity.
- [x] Keep equal content at different locations distinct and reject transformed TLS provenance.
- [x] Complete independent correctness and Ponytail reviews and fix the TLS boundary finding.
- [x] Verify the existing capture yields 12 representations, 6 observations and 3 response links.
- [x] Verify original captures/results and all kernel analyzer sources remain unchanged.

Validation: 1,114 tests and 579 subtests passed; Ruff and whitespace checks passed.
The real capture was reanalyzed in kernel relations/network modes. Network evidence
was complete; the overall run retained partial relations coverage. Runtime memory
analysis was not needed for this CRI verification.
