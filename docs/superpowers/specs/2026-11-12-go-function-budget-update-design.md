# Upstream Go function-budget update

The user requested inspection and integration of the updated upstream function
recovery code, then separately authorized pushing the prior completion summary.
That summary is published as e58c5f7 on feat/go-runtime-summary.

Import the function-recovery changes from Runtime-Analyzer-Integrate f0e1263
into the bundled namespace. Per-function instruction, CFG, semantic and
pseudocode limits accumulate across revisions; one exhausted function must not
stop unrelated functions. Preserve global read/function limits and the new
20,000,000 total-work cap, accurate scope/reason accounting and matching retained
summary/dataflow revisions. This cap is work units, not a time or RSS guarantee.

Approach: update the thirteen changed code_reconstruction files and the related
native CLI options. Preserve kkudrok callbacks, portable input fixes, saved view
contracts, and the newly published completion summary. Copying the entire upstream
tree would overwrite integration fixes; rewriting budget algorithms would drift
from the user's implementation. The unrelated native terminal change is outside
this function-recovery update.

Expose per-function budget usage and detailed budget events in the existing
chunked control-flow representation. Update source
hashes and producer version. Native five-report output must match upstream for
identical inputs/limits. No database migration or new kkudrok CLI options.

Work in the existing worktree on feat/go-function-budget-update. Preserve source
checkout, captures, existing output and uv.lock. Source-generated oracle updates
must be distinguished from output copied from the bundled implementation.
