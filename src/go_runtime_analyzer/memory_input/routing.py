"""Pure backend selection. A registered version is not a validated runtime layout."""
from .models import RoutingDecision

BACKENDS = (
    ('go126-linux-amd64', 'go1.26.0-linux-amd64', frozenset(f'go1.26.{p}' for p in range(11))),
    ('go127-linux-amd64', 'go1.27-metadata-linux-amd64-candidate', frozenset(f'go1.27.{p}' for p in range(4))),
)
ROUTING_SETTINGS = frozenset(('GOOS', 'GOARCH', 'GOAMD64', 'CGO_ENABLED', 'GOEXPERIMENT'))


def select_backend(capture, images, builds):
    main = images.main_image_id
    target = [c for c in builds.candidates if main is None or c.image_id == main]
    valid = [c for c in target if c.version_status == 'valid']
    versions = {c.raw_version for c in valid}
    version = next(iter(versions)) if len(versions) == 1 else None
    addresses = tuple(c.address for c in valid)

    def result(status, *reasons, backend=None, layout=None):
        return RoutingDecision(status, backend, layout, main, version, addresses, tuple(reasons))

    if images.main_status == 'conflict':
        return result('conflict', 'main image evidence conflicts')
    if main:
        if len(versions) > 1:
            return result('conflict', 'main image has conflicting Go versions')
        values = {}
        for candidate in target:
            if candidate.settings_image_id != main:
                continue
            for key, value in candidate.settings:
                if key in ROUTING_SETTINGS:
                    values.setdefault(key, set()).add(value)
        conflicts = sorted(k for k, v in values.items() if len(v) > 1)
        if conflicts:
            return result('conflict', 'conflicting routing settings: ' + ', '.join(conflicts))
        if values.get('GOOS', {'linux'}) != {'linux'} or values.get('GOARCH', {'amd64'}) != {'amd64'}:
            return result('conflict', 'build settings disagree with Linux amd64 input')
    if capture.input_changed:
        return result('incomplete', 'input changed during inspection')
    if not images.inventory_complete:
        return result('incomplete', 'image inventory incomplete')
    if main:
        complete = builds.main_scan_complete and builds.main_search_coverage_complete
    else:
        complete = builds.scan_complete and capture.capture_complete and all(
            c.version_status in ('valid', 'rejected') for c in target)
    if not complete:
        return result('incomplete', 'target search or version decoding incomplete')
    if not valid:
        return result('unknown', 'no readable target Go version; this does not establish a non-Go program')
    if main is None:
        return result('unbound', 'readable versions are not bound to an identified main image')
    release = valid[0].release
    if capture.architecture == 'x86_64':
        for backend, layout, releases in BACKENDS:
            if release in releases:
                return result('selected', 'registered release; metadata and runtime validation not run',
                              backend=backend, layout=layout)
    return result('unsupported', 'observed version or architecture has no registered backend')
