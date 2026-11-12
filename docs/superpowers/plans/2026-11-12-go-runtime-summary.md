# Go Runtime Completion Summary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add the user-approved Go Runtime block below Kernel counts.
**Architecture:** Aggregate saved runtime indexes and small identity/function records.
Render the resulting dictionary without rerunning analyzers or changing stored states.
**Tech Stack:** Python, sqlite3, pytest.
**Spec:** docs/superpowers/specs/2026-11-12-go-runtime-summary-design.md

## Global Constraints

- No `[PARTIAL]` badges; actual failure and input-integrity warnings stay visible.
- Preserve existing input data, native reports, schema version, and exit codes.
- Work in the existing isolated worktree on `feat/go-runtime-summary`.
- No README edits or dependency additions. Commit/push only when requested.

## Review Focus

- Split representations and empty instruction lists must not inflate function counts.
- Input targets differ from kernel-related processes and include unrecognized Go targets.
- Legacy schema/results and unconnected or absent runtime must remain readable.
- Multiple versions, zero counts, candidate labels, and control characters need accurate rendering.
- Summary reads must not load original dumps or huge native reports.

### Task 1: Saved runtime summary and terminal rendering

**Files:**
- Create: src/memory_analyzer/sdk/query/runtime_summary.py
- Modify: src/memory_analyzer/sdk/query/reader.py
- Modify: src/memory_analyzer/sdk/integrations/go_runtime/projection.py
- Modify: src/memory_analyzer/presentation/renderers.py
- Test: tests/test_go_runtime_views.py, tests/test_go_result_contract.py, tests/test_presentation.py

**Interfaces:**
- Consumes: ResultReader SQLite connection and integrity-checked record(record_id).
- Produces: summary.detail_payload.runtime with analyzed/input counts, version counts,
  goroutines, frames, objects/candidates/types, functions/disassembly/pseudocode, and skipped targets.

- [x] Write failing tests for saved summary counts, split/empty code, legacy fallback,
      absent runtime, version/skip rendering, and unchanged partial/failure semantics.
- [x] Run focused tests and confirm failures describe missing summary behavior.
- [x] Add instruction_count to Go function records; implement runtime_summary(reader)
      and attach its result to ResultReader.summary only when Go observations exist.
- [x] Render Kernel and Go Runtime blocks with safe terminal text and grouped counts.
- [x] Run focused tests and the full Python suite; inspect all failures.
- [x] Render the user's existing cri_a_analysis bundle read-only and compare counts.
- [x] Perform Ponytail review and one independent final review; fix material findings.
- [x] Record outcomes in the ledger. Leave work on this task branch without merging.

## Validation outcome

- Full suite: 1048 passed, 571 subtests passed (21.52 seconds).
- Focused summary/projection/presentation suite: 57 passed.
- Ruff on all touched Python files and git diff --check passed.
- Read-only cri_a_analysis preview matched all agreed counts; summary query took
  0.600 seconds and analysis.db SHA-256 remained unchanged.
- One independent review identified profile-conflict classification and hidden
  retained results. Added regression tests, observed failures, then corrected both.
- Also corrected misleading Kernel counts in runtime-only runs and the not_found
  reason, with regression tests. No findings remain deferred.
- Original dumps were not recollected or reanalyzed for this display change.
- The user subsequently requested commit/push of the summary changes on
  feat/go-runtime-summary. Keep this separate from the upstream function-budget update.
