"""Decide which runtime analyzer reads one PodDump target: Go, Rust, managed, or native (C/C++).

The decision uses only what the captured memory shows:

* Go      a readable Go build-information record in the program;
* Rust    rustc source paths or Rust runtime messages compiled into the program;
* Managed Python / JVM / Node.js / .NET / PyPy shared libraries (identified; unsupported for deep analysis);
* native  any other ELF program. Native is not a claim that the source is C or
          C++; the native analyzer reports the C++ evidence it finds.

Identification and analysis support are separate. A Go or managed program
without an analyzer profile is reported as unsupported instead of falling back
to native heuristics.
"""

from pathlib import PurePosixPath

from go_runtime_analyzer.memory_input import prepare_input as prepare_go
from rust_runtime_analyzer.memory_input import prepare_input as prepare_rust


def _detect_managed_runtime(images):
    names = [PurePosixPath(img.path.removesuffix(" (deleted)")).name.lower() for img in images.images]
    for lib_list, kind, label in (
        (("libpython3", "libpython2", "python3", "python"), "python", "Python runtime (unsupported)"),
        (("libjvm.so",), "jvm", "Java Virtual Machine (libjvm.so)"),
        (("libnode.so", "node"), "nodejs", "Node.js / V8 runtime"),
        (("libcoreclr.so", "libclrjit.so"), "dotnet", ".NET CoreCLR"),
        (("libpypy3-c.so", "libpypy-c.so", "pypy3"), "pypy", "PyPy runtime"),
    ):
        matched = [n for n in names if any(n == lib or n.startswith(lib + ".") for lib in lib_list)]
        if matched:
            return {
                "kind": kind,
                "version": None,
                "routing_status": "unsupported",
                "basis": [f"resident managed runtime image: {matched[0]} ({label})"],
            }
    return None


def identify_runtime(target):
    """Return {'kind': ..., 'basis': [...], ...} for one validated target."""
    with prepare_go(target.core_path, target.manifest_path) as prepared:
        main = prepared.images.main_image_id
        valid = [c for c in prepared.buildinfo.candidates
                 if c.version_status == "valid" and (main is None or c.image_id == main)]
        go_routing = prepared.routing
        if valid:
            return {
                "kind": "go", "version": go_routing.version, "routing_status": go_routing.status,
                "basis": [f"Go build information at {c.address:#x}: {c.raw_version}" for c in valid[:4]],
            }
        managed = _detect_managed_runtime(prepared.images)
    with prepare_rust(target.core_path, target.manifest_path) as prepared:
        main = prepared.images.main_image_id
        rust = prepared.rustinfo
        toolchains = [t for t in rust.toolchains if main is None or t.image_id == main]
        markers = sorted({m.marker for m in rust.markers if main is None or m.image_id == main})
        runtime_markers = [m for m in markers if not m.startswith("alloc_")]
        # One message alone could be ordinary data; a rustc path or two messages are compiled-in Rust.
        if toolchains or len(runtime_markers) >= 2:
            basis = [f"rustc source path, commit {t.commit_hash[:12]}"
                     + (f" (release {t.release})" if t.release else "") + f", seen {t.occurrences} times"
                     for t in toolchains[:4]]
            if runtime_markers:
                basis.append("Rust runtime messages: " + ", ".join(runtime_markers[:8]))
            return {
                "kind": "rust", "version": prepared.routing.version,
                "routing_status": prepared.routing.status, "basis": basis,
            }
        libc = rust.libc.family
    if managed is not None:
        return managed
    return {
        "kind": "native", "version": None, "routing_status": "native_selected",
        "basis": ["no Go or Rust toolchain evidence in the program image",
                  f"C library: {libc}"],
        "go_search": go_routing.status, "go_search_reasons": list(go_routing.reasons),
    }
