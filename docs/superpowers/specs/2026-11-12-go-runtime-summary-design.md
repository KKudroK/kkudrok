# Go runtime completion summary

The user approved the terminal mockup and requested implementation after removing
`[PARTIAL]` from the Kernel and Go Runtime headings.

- Keep execution completion, actual failures, exit codes, and stored statuses.
- Show Kernel counts followed by Go Runtime counts, without partial badges.
- Go: analyzed/input process counts, version(s), goroutines, summed stack frames,
  object candidates versus other object records, types, identified functions,
  functions with decoded instructions, and functions with pseudocode.
- Include host PIDs and short reasons for targets not analyzed. No Go identification
  does not establish that a process is non-Go.
- Count unique functions, never representation chunks; exclude kernel code entries.
- Read saved indexes and bounded records, not original dumps or multi-gigabyte reports.
- Preserve older saved bundles and outputs without Go observations.
- Do not alter analysis policies, schema versions, database statuses, or input files.

Approach: extend the existing summary query and completion renderer. Add an
instruction count to small Go function records for efficient new-result queries;
older function records use completion evidence and bounded disassembly records.
Writing a second summary file or scanning native reports would duplicate evidence.
