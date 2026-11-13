"""Rust process memory analysis for Linux x86-64 PodDump captures.

Layers mirror go_runtime_analyzer: memory_input, runtime_metadata,
runtime_state, code_reconstruction, artifact_extraction, runtime_analyzer.
Generic ELF layers (unwinding, glibc heap, machine code) live in
native_runtime_analyzer because C and C++ processes use them too.
"""
