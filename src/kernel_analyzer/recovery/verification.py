"""Check scan plans and saved fragments against their captured physical sources."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

from kernel_analyzer.common.capture import DumpCase, EvidenceError, require, sha256_file
from kernel_analyzer.recovery.file_selection import contained, load_catalog, read_json, source_plans
from kernel_analyzer.recovery.mapped_file_recovery import save_json


def verify_plan(case, image, plan, output=None, prefix_limit=0):
    """Check every byte, including a plan whose payload has not been saved yet."""
    start, length = plan['file_offset'], plan['bytes']
    require(type(start) is int and type(length) is int and start >= 0 and length > 0,
            'Invalid planned extent')
    cursor, digest = start, hashlib.sha256()
    prefix = bytearray()
    for chunk in plan['source_chunks']:
        count = chunk['bytes']
        require(chunk['file_offset'] == cursor and type(count) is int and 0 < count <= start + length - cursor,
                'Source gap, overlap or invalid length')
        physical = int(chunk['physical_address'], 16)
        chunk_digest = hashlib.sha256()
        for displacement in range(0, count, 1024 * 1024):
            for span in case.spans(physical + displacement, min(1024 * 1024, count - displacement)):
                require(span['status'] == 'selected', 'Source bytes were not captured')
                image.seek(int(span['file_offset'], 16))
                raw = image.read(span['bytes'])
                require(len(raw) == span['bytes'], 'Truncated source image')
                if output is not None:
                    require(output.read(len(raw)) == raw, 'Saved bytes differ from the recorded source')
                if len(prefix) < prefix_limit:
                    prefix.extend(raw[:prefix_limit-len(prefix)])
                digest.update(raw)
                chunk_digest.update(raw)
        if chunk.get('sha256'):
            require(chunk_digest.hexdigest() == chunk['sha256'], 'Source chunk hash mismatch')
        cursor += count
    require(cursor == start + length and digest.hexdigest() == plan['sha256'],
            'Planned content size/hash differs from the source')
    if output is not None:
        require(output.read(1) == b'', 'Saved file has unaccounted bytes')
    return bytes(prefix)


def verify(case, root):
    root = root.resolve(strict=True)
    receipt = root / 'save-report.json'
    report_path = receipt if receipt.is_file() else root / 'report.json'
    report = read_json(report_path)
    for field in ('lime_sha256', 'manifest_sha256', 'ranges_sha256'):
        require(report['input'].get(field) == case.provenance()[field], 'Report belongs to a different capture')
    saved = receipt.is_file() or report.get('content_saved', True)
    if receipt.is_file():
        require(report['status'] == 'saved', 'Selection save did not complete')
        rows = [(row, row['exports']) for row in report['files']]
    else:
        rows = [(row, source_plans(root, row)) for row in load_catalog(root) if row['save_plan']]
    counts = Counter(extents=0, bytes=0, source_spans=0)
    with case.image.open('rb') as image:
        for row, plans in rows:
            for plan in plans:
                require(row.get('size') is None or plan['file_offset'] + plan['bytes'] <= row['size'],
                        'Extent exceeds the observed file size')
                if saved:
                    path = contained(root, plan['output'])
                    with path.open('rb') as output:
                        verify_plan(case, image, plan, output)
                else:
                    verify_plan(case, image, plan)
                counts['extents'] += 1
                counts['bytes'] += plan['bytes']
                counts['source_spans'] += len(plan['source_chunks'])
    result = {'status': 'passed' if counts['extents'] else 'nothing_to_verify',
              'scope': 'saved_content' if saved else 'scan_plans', 'counts': dict(counts),
              'image_sha256': case.manifest['lime_sha256'], 'report_sha256': sha256_file(report_path),
              'verifier_sha256': sha256_file(Path(__file__)),
              'meaning': 'Bytes match recorded physical sources; ownership, disk equality and missing bytes are not verified.'}
    if (root / 'files.jsonl').is_file():
        result['catalog_sha256'] = sha256_file(root / 'files.jsonl')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', type=Path, required=True)
    parser.add_argument('--result', type=Path, required=True, help='Scan directory or selected-save directory')
    args = parser.parse_args(argv)
    try:
        case = DumpCase(args.case)
        root = args.result.resolve(strict=True)
        require(not root.is_relative_to(case.directory), 'Verification output must stay outside evidence')
        result = verify(case, root)
        save_json(root / 'verification.json', result)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result['status'] == 'passed' else 2
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f'Content verification failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
