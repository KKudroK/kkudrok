"""Rust toolchain and crate evidence
"""
import re
from dataclasses import replace
from pathlib import PurePosixPath
from rust_runtime_analyzer.memory_input.models import CrateObservation, EvidenceRange, LibcEvidence, RustEvidenceReport, RustMarker, ScanRange, ScanUsage, ToolchainCandidate
from go_runtime_analyzer.memory_input.images import build_scan_ranges
from rust_runtime_analyzer.memory_input.releases import release_for


RUSTC = re.compile(rb'/rustc/([0-9a-f]{40})/')
REGISTRY = re.compile(rb'/registry/src/([A-Za-z0-9._-]{1,128})/'
                      rb'([A-Za-z0-9_-]{1,64}?)-(\d{1,9}\.\d{1,9}\.\d{1,9}'
                      rb'(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?)/')
# Distribution-built toolchains remap std to their source tree, e.g. Ubuntu's
# /build/rustc-XXXX/rustc-1.73.0+dfsg0ubuntu1/library/...: a release, no commit.
DISTRO = re.compile(rb'/rustc-(\d{1,3}\.\d{1,3}\.\d{1,3})((?:[+~][0-9A-Za-z.~+-]{1,64})?)/library/')
# Debian/Ubuntu package crates under /usr/share/cargo/registry/<crate>-<version>/.
VENDORED = re.compile(rb'/share/cargo/registry/([A-Za-z0-9_-]{1,64}?)-(\d{1,9}\.\d{1,9}\.\d{1,9}'
                      rb'(?:-[0-9A-Za-z.-]{1,64})?)/')
GIT = re.compile(rb'/git/checkouts/([A-Za-z0-9_-]{1,64})-[0-9a-f]{16}/([0-9a-f]{7,40})/')
# Messages std/core format at runtime; they survive stripping because they are data.
MARKERS = {
    'core_unwrap_none': b'called `Option::unwrap()` on a `None` value',
    'core_result_unwrap': b'called `Result::unwrap()` on an `Err` value',
    'std_panicked_at': b'panicked at ',
    'std_rust_backtrace': b'RUST_BACKTRACE',
    'std_library_path': b'library/std/src/',
    # Global allocators linked into the program (their configuration/message strings).
    'alloc_jemalloc': b'_RJEM_MALLOC_CONF',
    'alloc_jemalloc_plain': b'<jemalloc>: ',
    'alloc_mimalloc': b'mimalloc: ',
}
OVERLAP = 512           # longer than any pattern above; joins matches across chunks
MAX_EVIDENCE = 8        # positions kept per candidate; occurrences keep counting


def _image_of(address, images):
    for image in images.images:
        if any(r.start <= address < r.end for r in image.load_ranges):
            return image.image_id
    return None


def detect_libc(images):
    """Classify by resident loader/libc images; a static binary stays unidentified."""
    names = {PurePosixPath(i.path.removesuffix(' (deleted)')).name: i.path for i in images.images}
    glibc = sorted(p for n, p in names.items() if n in ('libc.so.6', 'ld-linux-x86-64.so.2'))
    musl = sorted(p for n, p in names.items() if n.startswith('ld-musl-') or n == 'libc.musl-x86_64.so.1')
    if glibc and musl:
        return LibcEvidence('conflict', tuple(glibc + musl))
    if glibc:
        return LibcEvidence('glibc', tuple(glibc))
    if musl:
        return LibcEvidence('musl', tuple(musl))
    return LibcEvidence('unidentified', ('no resident libc or dynamic loader image',))


class _RustEvidenceCollector:
    def __init__(self, images, limits):
        self.images, self.limits = images, limits
        self.toolchains, self.crates, self.markers = {}, {}, {}
        self.seen = set()
        self.limited = False

    def _slot(self, table, key, make):
        if key not in table:
            if len(self.toolchains) + len(self.crates) >= self.limits.max_candidates:
                self.limited = True
                return None
            table[key] = make()
        return table[key]

    def add(self, kind, key, address, size, file_offset, make):
        if (kind, key, address) in self.seen:
            return
        self.seen.add((kind, key, address))
        table = self.toolchains if kind == 'rustc' else self.crates
        item = self._slot(table, key, make)
        if item is None:
            return
        item['occurrences'] += 1
        if len(item['evidence']) < MAX_EVIDENCE:
            item['evidence'].append(EvidenceRange(address, size, file_offset, kind))

    def marker(self, name, image_id, address):
        if ('marker', name, image_id, address) in self.seen:
            return
        self.seen.add(('marker', name, image_id, address))
        entry = self.markers.setdefault((name, image_id), [0, address])
        entry[0] += 1
        entry[1] = min(entry[1], address)

    def scan(self, data, address, offset_of):
        for match in RUSTC.finditer(data):
            at = address + match.start()
            image_id = _image_of(at, self.images)
            commit = match[1].decode()
            self.add('rustc', (commit, image_id), at, match.end() - match.start(),
                     offset_of(at),
                     lambda: dict(commit_hash=commit, image_id=image_id, occurrences=0, evidence=[]))
        for match in REGISTRY.finditer(data):
            at = address + match.start()
            image_id = _image_of(at, self.images)
            index, name, version = (g.decode() for g in match.groups())
            self.add('crate', ('registry', name, version, image_id), at, match.end() - match.start(),
                     offset_of(at),
                     lambda: dict(name=name, version=version, source='registry', registry=index,
                                  image_id=image_id, occurrences=0, evidence=[]))
        for match in DISTRO.finditer(data):
            at = address + match.start()
            image_id = _image_of(at, self.images)
            release, suffix = match[1].decode(), match[2].decode()
            commit = f'distro:{release}{suffix}'
            self.add('rustc', (commit, image_id), at, match.end() - match.start(), offset_of(at),
                     lambda: dict(commit_hash=commit, image_id=image_id, occurrences=0, evidence=[],
                                  distro_release=release))
        for match in VENDORED.finditer(data):
            at = address + match.start()
            image_id = _image_of(at, self.images)
            name, version = (g.decode() for g in match.groups())
            self.add('crate', ('vendored', name, version, image_id), at, match.end() - match.start(),
                     offset_of(at),
                     lambda: dict(name=name, version=version, source='distro-vendored', registry=None,
                                  image_id=image_id, occurrences=0, evidence=[]))
        for match in GIT.finditer(data):
            at = address + match.start()
            image_id = _image_of(at, self.images)
            name, revision = (g.decode() for g in match.groups())
            self.add('crate', ('git', name, revision, image_id), at, match.end() - match.start(),
                     offset_of(at),
                     lambda: dict(name=name, version=revision, source='git', registry=None,
                                  image_id=image_id, occurrences=0, evidence=[]))
        for name, needle in MARKERS.items():
            start = data.find(needle)
            while start >= 0:
                at = address + start
                self.marker(name, _image_of(at, self.images), at)
                start = data.find(needle, start + 1)

    def results(self):
        toolchains = []
        for item in self.toolchains.values():
            if 'distro_release' in item:
                release, status = item['distro_release'], 'distro_build'
            else:
                release = release_for(item['commit_hash'])
                status = 'registered' if release else 'unregistered'
            toolchains.append(ToolchainCandidate(
                item['commit_hash'], item['image_id'], release, status, item['occurrences'],
                tuple(item['evidence'])))
        crates = [CrateObservation(i['name'], i['version'], i['source'], i['image_id'], i['registry'],
                                   i['occurrences'], tuple(i['evidence'])) for i in self.crates.values()]
        markers = [RustMarker(name, image_id, count, first)
                   for (name, image_id), (count, first) in self.markers.items()]
        return (tuple(sorted(toolchains, key=lambda t: (t.image_id or '', t.commit_hash))),
                tuple(sorted(crates, key=lambda c: (c.image_id or '', c.name, c.version))),
                tuple(sorted(markers, key=lambda m: (m.image_id or '', m.marker))))


def scan_rust_evidence(memory, images, *, limits):
    """Scan captured image bytes once, main image first, within limits.max_scan_bytes."""
    collector = _RustEvidenceCollector(images, limits)
    scanned = 0
    unscanned, issues = [], []
    main_complete = images.main_image_id is not None
    for scan_range in build_scan_ranges(memory, images):
        if scan_range.purpose == 'unbound' and images.main_image_id is not None:
            unscanned.append(replace(scan_range, purpose='not_image'))
            continue
        cursor = scan_range.start
        tail, tail_end, tail_spans = b'', None, ()
        while cursor < scan_range.end:
            if scanned >= limits.max_scan_bytes:
                break
            size = min(scan_range.end - cursor, limits.scan_chunk_bytes,
                       limits.max_scan_bytes - scanned, limits.max_read_bytes)
            result = memory.read_va_partial(cursor, size)
            for fragment in result.fragments:
                spans = ((fragment.address, fragment.address + len(fragment.data), fragment.file_offset),)
                if tail and tail_end == fragment.address:
                    data, base = tail + fragment.data, fragment.address - len(tail)
                    spans = tail_spans + spans
                else:
                    data, base = fragment.data, fragment.address
                # Virtually adjacent bytes need not be adjacent in the core file.
                collector.scan(data, base, lambda at, spans=spans: next(
                    off + at - lo for lo, hi, off in spans if lo <= at < hi))
                tail = data[-OVERLAP:]
                tail_end = fragment.address + len(fragment.data)
                tail_spans = tuple((max(lo, tail_end - len(tail)), hi, off + max(0, tail_end - len(tail) - lo))
                                   for lo, hi, off in spans if hi > tail_end - len(tail))
                scanned += len(fragment.data)
            for gap in result.gaps:
                unscanned.append(ScanRange(gap.start, gap.end, scan_range.image_id, f'gap:{gap.reason}'))
                tail = b''
                if scan_range.image_id == images.main_image_id:
                    main_complete = False
            cursor += size
        if cursor < scan_range.end:
            unscanned.append(ScanRange(cursor, scan_range.end, scan_range.image_id, 'scan_limit'))
            if scan_range.image_id == images.main_image_id:
                main_complete = False
    if scanned >= limits.max_scan_bytes:
        issues.append('scan byte limit reached')
    if collector.limited:
        issues.append('candidate limit reached; later toolchains/crates were not recorded')
        main_complete = False
    toolchains, crates, markers = collector.results()
    image_unscanned = [r for r in unscanned if r.purpose != 'not_image']
    return RustEvidenceReport(
        toolchains, crates, markers, detect_libc(images),
        scan_complete=not image_unscanned and not collector.limited,
        main_scan_complete=main_complete,
        main_search_coverage_complete=images.main_image_id is not None and not images.search_coverage,
        usage=ScanUsage(scan_bytes=scanned, candidates=len(toolchains) + len(crates)),
        unscanned_ranges=tuple(unscanned), issues=tuple(issues))
