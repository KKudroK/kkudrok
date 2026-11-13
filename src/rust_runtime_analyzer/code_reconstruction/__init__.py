"""Rust code recovery.

Two results are produced for one process:

* machine code recovery shared with the C/C++ analyzer: every function of the
  main image is decoded, split into blocks and written as pseudocode, with
  Rust std functions named by the embedded signatures;
* the Rust analyzer's own byte-level observations (calls and string literals
  per function), which link artifacts such as URLs to the functions that
  reference them.
"""
from native_runtime_analyzer.code_reconstruction import CodeLimits, CodeReport, recover_code as recover_machine_code

from .observations import link_artifacts, recover_code as observe_code

__all__ = ['CodeLimits', 'CodeReport', 'interesting_functions', 'link_artifacts', 'observe_code', 'recover_code']


def interesting_functions(state):
    """Functions worth decoding first, with the reason: stacks, trait object methods, task polls."""
    interesting = {}
    for thread in state.threads:
        for frame in thread.frames:
            if frame.function.end > frame.function.start:
                interesting.setdefault(frame.function.start, set()).add(f'stack:{thread.tid}')
    for item in state.objects:
        for method in item.fields.get('methods') or []:
            if method:
                interesting.setdefault(method['address'], set()).add(f'vtable method of {item.type_name}')
    for task in state.tasks:
        interesting.setdefault(task.poll['address'], set()).add('tokio task poll')
    return interesting


def recover_code(state, interesting, *, imports=None, limits=None, progress=None):
    """Decode and render the main image. Rust returns pairs in rax:rdx, so both are shown."""
    reader = state.functions.reader
    return recover_machine_code(reader, state.functions, imports=imports, interesting=interesting,
                                limits=limits, rust_abi=True, progress=progress)
