"""Bounded byte-pattern scans over selected-image captured virtual addresses."""
from dataclasses import replace

from go_runtime_analyzer.memory_input.models import PreparedInput, ScanRange

from .models import MetadataBudget, ScanResult


def _merge(ranges):
    merged = []
    for region in sorted(ranges, key=lambda r: (r.start, r.end)):
        if merged and region.start <= merged[-1].end:
            merged[-1] = replace(merged[-1], end=max(merged[-1].end, region.end))
        else:
            merged.append(region)
    return tuple(merged)


def selected_scan_ranges(prepared: PreparedInput) -> tuple[ScanRange, ...]:
    """Full selected-image file-backed scope, including excluded/missing bytes.

    Eligibility constrains reads in scan_bytes, never the scope whose coverage
    must be reported. This does not establish ownership of anonymous data.
    """
    image = next((image for image in prepared.images.images
                  if image.image_id == prepared.routing.image_id), None)
    if image is None or prepared.routing.status != 'selected':
        return ()
    return _merge(ScanRange(load.start, load.end, image.image_id, 'metadata')
                  for load in image.load_ranges)


def _eligible_captures(memory):
    """Intersect captured bytes with selected mappings without losing scope."""
    mappings = iter(memory.mappings)
    mapping = next(mappings, None)
    for captured in memory.captured_ranges:
        while mapping is not None and mapping.end <= captured.start:
            mapping = next(mappings, None)
        while mapping is not None and mapping.start < captured.end:
            start, end = max(mapping.start, captured.start), min(mapping.end, captured.end)
            if mapping.selected and start < end:
                yield replace(captured, start=start, end=end,
                              file_offset=captured.file_offset + start - captured.start)
            if mapping.end > captured.end:
                break
            mapping = next(mappings, None)


def scan_bytes(memory, ranges: tuple[ScanRange, ...], needle: bytes, *,
               budget: MetadataBudget) -> ScanResult:
    """Scan a VA-ordered union, charging unique read bytes and examined matches.

    All matches, including later-invalid structure candidates, cost one candidate.
    Missing captured bytes and unexamined tails remain explicit. No pattern may
    bridge a VA gap. Every invocation appends its result to budget.scan_results.
    """
    if not isinstance(needle, bytes) or not needle:
        raise ValueError('scan needle must be nonempty bytes')
    memory.verify_unchanged()
    desired = _merge(ranges)
    pieces, unscanned = [], []
    captures = iter(_eligible_captures(memory))
    captured = next(captures, None)
    for region in desired:
        cursor = region.start
        while captured is not None and captured.end <= cursor:
            captured = next(captures, None)
        while cursor < region.end:
            if captured is None or captured.start >= region.end:
                unscanned.append(replace(region, start=cursor))
                break
            if cursor < captured.start:
                stop = min(region.end, captured.start)
                unscanned.append(replace(region, start=cursor, end=stop))
                cursor = stop
            else:
                stop = min(region.end, captured.end)
                pieces.append(replace(region, start=cursor, end=stop))
                cursor = stop
                if cursor == captured.end:
                    captured = next(captures, None)
    matches, issues = [], []
    if not desired:
        issues.append('scan scope unavailable')
    if unscanned:
        issues.append('selected scan ranges contain uncaptured or excluded bytes')
    tail, tail_end = b'', None
    stopped = False
    for index, region in enumerate(pieces):
        cursor = region.start
        while cursor < region.end:
            remaining = budget.remaining('scan_bytes')
            if not remaining:
                budget.consume('scan_bytes', 1)
                issues.append('scan_bytes budget exhausted')
                unscanned.append(replace(region, start=cursor))
                stopped = True
                break
            size = min(budget.limits.scan_chunk_bytes, memory.limits.max_read_bytes,
                       region.end - cursor, remaining)
            budget.consume('scan_bytes', size)
            memory.verify_unchanged()
            result = memory.read_va_partial(cursor, size)
            for gap in result.gaps:
                unscanned.append(replace(region, start=gap.start, end=gap.end))
                issues.append(f'scan gap at {gap.start:#x}: {gap.reason}')
            for fragment in result.fragments:
                if tail_end != fragment.address:
                    tail = b''
                data = tail + fragment.data
                base = fragment.address - len(tail)
                position = 0
                while (found := data.find(needle, position)) >= 0:
                    address = base + found
                    position = found + 1
                    if not budget.consume('candidates', 1):
                        issues.append('candidates budget exhausted')
                        unscanned.append(replace(region, start=address))
                        stopped = True
                        break
                    matches.append(address)
                if stopped:
                    break
                tail = data[-(len(needle) - 1):] if len(needle) > 1 else b''
                tail_end = fragment.address + len(fragment.data)
            cursor += size
            if result.gaps:
                # Never retry a captured read error indefinitely. Preserve every
                # successfully examined match, and report all remaining work.
                stopped = True
                memory.verify_unchanged()
            if stopped:
                if cursor < region.end:
                    unscanned.append(replace(region, start=cursor))
                break
        if stopped:
            unscanned.extend(pieces[index + 1:])
            break
    memory.verify_unchanged()
    result = ScanResult(tuple(matches), bool(desired) and not unscanned, _merge(unscanned), tuple(dict.fromkeys(issues)))
    budget.scan_results.append(result)
    return result
