"""Embedded profile selection

Backend availability is determined by the embedded profile catalog.
"""
from rust_runtime_analyzer.memory_input.models import RoutingDecision
from rust_runtime_analyzer.runtime_metadata.profile_data import _embedded_profiles


TARGET = 'x86_64-unknown-linux-gnu'


def registered_backends():
    """Available backends are the profiles embedded in this script."""
    backends = []
    for key in sorted(_embedded_profiles()):
        if not key.endswith(f'-{TARGET}'):
            continue
        release = key[len('rust-'):-len(TARGET) - 1]
        backends.append((f'rust{release}-linux-gnu-x86_64', key, frozenset({release})))
    return tuple(backends)


BACKENDS = None   # Optional override; otherwise use embedded profiles.
SUPPORTED_LIBC = frozenset({'glibc'})


def select_backend(capture, images, rust):
    main = images.main_image_id
    in_main = [t for t in rust.toolchains if main is not None and t.image_id == main]
    elsewhere = [t for t in rust.toolchains if t.image_id != main]
    hashes = {t.commit_hash for t in in_main}
    commit = next(iter(hashes)) if len(hashes) == 1 else None
    release = next((t.release for t in in_main if t.commit_hash == commit), None)
    addresses = tuple(e.address for t in in_main for e in t.evidence)
    version = (f'rustc-{commit[len("distro:"):]} (distro)' if commit and commit.startswith('distro:')
               else f'rustc-{release}' if release else (f'rustc@{commit[:9]}' if commit else None))

    def result(status, *reasons, backend=None, layout=None):
        return RoutingDecision(status, backend, layout, main, version, addresses, tuple(reasons))

    if images.main_status == 'conflict':
        return result('conflict', 'main image evidence conflicts')
    if len(hashes) > 1:
        return result('conflict', 'main image holds std paths from more than one rustc commit')
    if rust.libc.family == 'conflict':
        return result('conflict', 'both glibc and musl images are resident')
    if capture.input_changed:
        return result('incomplete', 'input changed during inspection')
    if not images.inventory_complete:
        return result('incomplete', 'image inventory incomplete')
    if main is None:
        if rust.toolchains:
            return result('unbound', 'rustc evidence is not bound to an identified main image')
        return result('incomplete' if images.main_status == 'incomplete' else 'unbound',
                      'no identified main image')
    if not commit:
        if not (rust.main_scan_complete and rust.main_search_coverage_complete):
            return result('incomplete', 'main image search incomplete')
        markers = sorted({m.marker for m in rust.markers if m.image_id == main})
        notes = ['no rustc std path in main image; this does not establish a non-Rust program']
        if markers:
            notes.append('Rust runtime messages present: ' + ', '.join(markers))
        if elsewhere:
            notes.append('rustc evidence only in other images: ' +
                         ', '.join(sorted({t.image_id or 'unbound' for t in elsewhere})))
        return result('unknown', *notes)
    if any(t.release_status == 'distro_build' for t in in_main):
        return result('unsupported', f'distribution-built rustc {commit[len("distro:"):]}: its codegen differs '
                      'from the official release; build a profile from that distribution package')
    if release is None:
        return result('unsupported', f'unregistered rustc commit {commit}; update the embedded RELEASES table')
    if capture.architecture != 'x86_64':
        return result('unsupported', f'architecture {capture.architecture} has no backend')
    if rust.libc.family not in SUPPORTED_LIBC:
        return result('unsupported', f'libc {rust.libc.family} has no backend in this phase')
    for backend, layout, releases in (BACKENDS if BACKENDS is not None else registered_backends()):
        if release in releases:
            return result('selected', 'registered release; profile and runtime validation not run',
                          backend=backend, layout=layout)
    return result('unsupported', f'rustc {release} has no embedded profile')
