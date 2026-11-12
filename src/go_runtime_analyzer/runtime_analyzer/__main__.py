"""The sole user CLI: five layers, progress, and one final summary."""
import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import sys
import time

from go_runtime_analyzer.memory_input import InputFormatError, InputLimits, MemoryReadError
from go_runtime_analyzer.runtime_state import RuntimeLimits
from go_runtime_analyzer.code_reconstruction import CodeLimits
from go_runtime_analyzer.artifact_extraction import ArtifactLimits
from . import analyze
from .terminal import TerminalProgress, render_summary, safe


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Analyze PodDump Go memory through all five layers')
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path, help='new output directory; never overwritten')
    parser.add_argument('--format', choices=('text', 'json'), default='text',
                        help='text: progress and final summary (default); json: one machine summary')
    parser.add_argument('--hash-core', action='store_true')
    parser.add_argument('--scan-mib', type=int, default=512, help='input BuildInfo scan MiB')
    parser.add_argument('--runtime-scan-mib', type=int, default=512)
    parser.add_argument('--runtime-decode-mib', type=int, default=256)
    parser.add_argument('--runtime-depth', type=int, default=24)
    parser.add_argument('--code-read-mib', type=int, default=256)
    parser.add_argument('--code-functions', type=int, default=200_000)
    parser.add_argument('--code-ir-nodes', type=int, default=2_000_000,
                        help='cumulative semantic work units per function, including reanalysis')
    parser.add_argument('--code-expression-nodes', type=int, default=1_000_000,
                        help='pseudocode presentation work units per function')
    parser.add_argument('--code-total-work', type=int, default=20_000_000,
                        help='total code work units across functions and shared indexes')
    parser.add_argument('--artifact-records', type=int, default=10_000)
    parser.add_argument('--artifact-bytes-mib', type=int, default=16)
    args = parser.parse_args(argv)
    try:
        input_limits = InputLimits(max_scan_bytes=args.scan_mib << 20)
        runtime_limits = RuntimeLimits(max_scan_bytes=args.runtime_scan_mib << 20,
                                       max_decode_bytes=args.runtime_decode_mib << 20,
                                       max_depth=args.runtime_depth)
        code_limits = CodeLimits(max_read_bytes=args.code_read_mib << 20, max_functions=args.code_functions,
                                 max_ir_nodes=args.code_ir_nodes,
                                 max_expression_nodes=args.code_expression_nodes,
                                 max_total_work=args.code_total_work)
        artifact_limits = ArtifactLimits(max_records=args.artifact_records, max_bytes=args.artifact_bytes_mib << 20)
    except ValueError as exc:
        parser.error(str(exc))
    writing_summary = False
    try:
        started = time.monotonic()
        presentation = (TerminalProgress(sys.stderr, args.core, args.manifest, args.out)
                        if args.format == 'text' else nullcontext())
        with presentation as progress:
            options = dict(input_limits=input_limits, runtime_limits=runtime_limits,
                           code_limits=code_limits, artifact_limits=artifact_limits,
                           hash_core=args.hash_core)
            if progress is not None:
                options['progress'] = progress
            report = analyze(args.core, args.manifest, args.out, **options)
        writing_summary = True
        if args.format == 'json':
            sys.stdout.write(json.dumps(report.to_dict(), ensure_ascii=True, allow_nan=False) + '\n')
        else:
            render_summary(report, time.monotonic() - started, sys.stdout)
        sys.stdout.flush()
    except (OSError, InputFormatError, MemoryReadError, ValueError) as exc:
        if writing_summary and isinstance(exc, OSError):
            # Discard the buffered summary so interpreter shutdown cannot flush
            # the closed pipe again and replace our explicit failure exit code.
            with open(os.devnull, 'wb') as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())
        _error(args.format, type(exc).__name__, str(exc))
        return 1
    except KeyboardInterrupt:
        _error(args.format, 'KeyboardInterrupt', '분석이 중단되었습니다.')
        return 130
    return 0 if report.status == 'complete' else 1 if report.status == 'failed' else 2


def _error(output_format, kind, message):
    text = (json.dumps(dict(status='failed', error=dict(type=kind, message=message)), ensure_ascii=True)
            if output_format == 'json' else f'[ERROR] {safe(kind)}: {safe(message)}')
    try:
        sys.stderr.write(text + '\n')
        sys.stderr.flush()
    except OSError:
        pass  # The diagnostic stream may itself be a closed pipe.


if __name__ == '__main__':
    raise SystemExit(main())
