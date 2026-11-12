# Saved Pod inventory and CRI counts

Implement the approved `kkudrok show pods --out ...` view.

List Pod UIDs present in saved process observations, with optional namespace/name,
distinct observed Container IDs, distinct process identities and distinct matched
CRI message observations. Container IDs are not a count of application containers;
sandbox role is not inferred. Requests and responses count separately. Missing
names render as a dash. Names never determine identity. PID reuse and contradictory
process identities must not merge evidence or create confident CRI membership.

Reuse current result storage and CRI decoder output. At finalization, build optional
SQLite CRI indexes from registered, integrity-checked network evidence. Store
message identity, method/type, decoded identifiers, mapping status and evidence
references. Match exact Pod UID, exact container identity or an evidenced sandbox
association. A verified request/response link may transfer target identity for a
single-target method. List response entries remain separate; conflicting identity
components do not map confidently. Never infer a target from a transport owner.
Do not interpret arbitrary strings, schema defaults or truncated identifier fields.

Deduplicate direct plaintext messages by their registered network artifact,
socket, queue, skb byte ranges, stream, method/type and message hash. Project
the gRPC envelope and body through saved HTTP/2 DATA spans. Preserve every
original evidence ID and source pointer as a representation of the observation.
Resolve response request IDs through these representations before checking for
a unique request observation. Different memory locations or genuinely multiple
request candidates remain separate or unresolved. Unknown/incomplete provenance
and decrypted TLS content retain the existing representation-based identity;
ciphertext locations cannot establish plaintext byte offsets.

Optional feature tables and a versioned storage_state marker extend schema 2;
older schema 1/2 bundles remain readable and are never migrated on query. A missing
CRI index/source is null, while a completed empty index is zero within its saved
scope. Partial observations keep counts plus an explicit incomplete-coverage note.
No host socket discovery expansion, decoder changes, runtime changes, new collection,
or new `show cri`/`show pod` command is included.

Use existing pagination, --json and --pod-uid. Query only saved DB/records; do not
reopen original inputs or reanalyze memory. Preserve uv.lock and existing captures.
Work on feat/pod-cri-inventory in the existing linked worktree.
Keep tests and captured data local and excluded from Git.
