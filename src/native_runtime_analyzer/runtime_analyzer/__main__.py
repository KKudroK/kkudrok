"""Stand-alone native (C/C++) analysis: python -m native_runtime_analyzer.runtime_analyzer."""
import argparse
import json
from pathlib import Path
import sys
import time

from native_runtime_analyzer.code_reconstruction import CodeLimits

from . import analyze


def main(argv=None):
    parser = argparse.ArgumentParser(description='Analyze one PodDump native ELF Core with its manifest')
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path, help='new output directory')
    parser.add_argument('--max-functions', type=int, default=CodeLimits().max_functions)
    parser.add_argument('--hash-core', action='store_true')
    parser.add_argument('--format', choices=('text', 'json'), default='text')
    args = parser.parse_args(argv)
    if not 0 < args.max_functions <= 200000:
        parser.error('--max-functions must be in 1..200000')
    started = time.monotonic()

    def progress(stage, status, details):
        if args.format == 'text':
            extra = ' '.join(f'{key}={value}' for key, value in details.items())
            print(f'[{stage}] {status} {extra}'.rstrip(), file=sys.stderr)

    try:
        report = analyze(args.core, args.manifest, args.out, hash_core=args.hash_core, progress=progress,
                         code_limits=CodeLimits(max_functions=args.max_functions))
    except Exception as exc:  # noqa: BLE001 -- the command line reports every failure with its type
        print(json.dumps(dict(status='failed', error_type=type(exc).__name__, error=str(exc)),
                         ensure_ascii=False), file=sys.stderr)
        return 1
    result = report.to_dict()
    result['elapsed_ms'] = round((time.monotonic() - started) * 1000, 2)
    if args.format == 'json':
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"Native analysis: {result['status']} / {result['language_hint']} / {result['elapsed_ms']} ms")
        for key, value in result['counts'].items():
            print(f'  {key}: {value}')
        for issue in result['issues'][:12]:
            print('  issue:', issue)
        print('  Output:', args.out)
    return 0 if result['status'] == 'complete' else 2


if __name__ == '__main__':
    raise SystemExit(main())
