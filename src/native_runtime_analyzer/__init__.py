"""Native (C/C++) process memory analysis for Linux x86-64 PodDump captures.

Layers mirror go_runtime_analyzer: runtime_metadata, runtime_state,
code_reconstruction, artifact_extraction, runtime_analyzer. The PodDump input
layer is shared with go_runtime_analyzer.memory_input. The generic ELF layers
here (unwinding, glibc heap, machine code) are also used by rust_runtime_analyzer.
"""
