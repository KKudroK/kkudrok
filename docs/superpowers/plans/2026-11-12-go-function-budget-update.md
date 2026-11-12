# Go Function Budget Update Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** Incorporate the user's function-local recovery budget update without losing kkudrok integration behavior.
**Architecture:** Adapt upstream imports, retain the callback boundary, project budget evidence into saved records.
**Tech Stack:** Python, SQLite, pytest, Capstone.
**Spec:** docs/superpowers/specs/2026-11-12-go-function-budget-update-design.md

## Global Constraints

- Keep published e58c5f7 summary behavior and all existing input/platform fixes.
- Upstream f0e1263 is read-only; no native terminal redesign, database migration or dependency additions.
- Keep existing captured inputs, outputs and uv.lock untouched.
- Commit messages are Korean; do not merge to main.

## Review Focus

- Function-local exhaustion must not stop peers; global total-work exhaustion must still bound work.
- Reanalysis and cached calls must not reset budgets or mismatch summary/dataflow revisions.
- Native budget scopes/events must survive saved querying and record splitting.
- Function provenance must identify the updated source; older saved bundles remain readable.
- Preserve Windows input handling, integration callbacks and no-PARTIAL summary display.

### Task 1: Update recovery, projection and regression evidence

**Files:** src/go_runtime_analyzer/code_reconstruction (13 changed upstream files),
runtime_analyzer/__main__.py, UPSTREAM.txt, SDK go_runtime/projection.py,
tests/go_runtime/test_code_function_budgets.py and four updated upstream tests,
tests/test_go_runtime_views.py, tests/test_go_runtime_equivalence.py and source-derived oracle.

**Interfaces:** CodeBudget.for_function(key), function_report(key), to_dict();
existing CodeLimits callers use max_total_work=20_000_000 by default.
Saved control_flow representation adds budget and budget_events.

- [x] Import upstream regression tests and add saved-query budget coverage; observe RED.
- [x] Adapt the exact upstream files and related CLI; preserve local integration fixes.
- [x] Project budget evidence and update producer/source provenance.
- [x] Generate five-report oracle from upstream; compare bundled synthetic and bounded real captures.
- [x] Run full suite, lint touched integration files and inspect diffs.
- [x] Perform Ponytail and one independent final review; fix material findings with regression tests.
- [x] Record verification and leave the update on its separate task branch.

## Verification outcome

- Full project suite: 1065 tests and 579 subtests passed (21.28 seconds).
- Independent reviewer: no findings; 46 tests and 4 subtests passed, including
  forced component splitting and retained platform behavior.
- Real captures: Go 1.26.10 and Go 1.27.3, five native reports each, all SHA-256
  hashes equal to independently run upstream f0e1263; original inputs unchanged.
- Synthetic captures: 4 cases / 20 reports match source-generated oracle.
- Recovery files: all 13 match upstream after namespace normalization.
- Ruff on changed integration tests/code and git diff --check passed.
- Existing Windows stdout OSError fix was restored after the full suite caught
  an overwritten local patch; its regression test failed first then passed.
- No default-budget performance, peak-memory or native Windows execution claim.
- Prior completion-summary commit e58c5f7 is pushed and remote-verified on
  feat/go-runtime-summary. The user subsequently authorized commit/push of this
  function-budget update on feat/go-function-budget-update, without merging to main.
