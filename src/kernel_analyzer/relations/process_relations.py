"""Process-centred KernelDump analysis: public API and command line."""
from __future__ import annotations
import argparse
import json
import struct
import sys
import tempfile
from pathlib import Path
from kernel_analyzer.relations.process_identity import AnalysisError, load_manifests, match_manifest, acquisition_metadata, MissingBytes
from kernel_analyzer.relations.analysis_pipeline import analyze_dump
from kernel_analyzer.relations.kernel_io import RelationLayout, Reader
from kernel_analyzer.relations.process_network import normalize_ip, tuple_key, reverse_key, endpoint, namespace_compatible
from kernel_analyzer.relations.process_output import (build_data, resolve_pointer, resolve_file, resolve_call,
                            resolve_fd, resolve_resource, resolve_thread, resolve_fields,
                            resolve_resource_links, resolve_contents, content_spans, socket_streams,
                            find_memory_regions, render_tree)


# ---- Command line ----


FEATURES = ('all', 'identity', 'network', 'files', 'memory', 'activity', 'pending', 'execution')


def _run_cli(argv=None, *, analyze, feature=None):
    parser = argparse.ArgumentParser(description=__doc__ if feature is None else f'KernelDump {feature} analysis only')
    if feature is None:
        parser.add_argument('--feature', choices=FEATURES, default='all', help='Run only this feature (default: all)')
    else:
        parser.set_defaults(feature=feature)
    parser.add_argument('-s', '--symbols', type=Path, required=True)
    parser.add_argument('-f', '--file', type=Path, required=True)
    parser.add_argument('-m', '--manifest', type=Path, nargs='+', help='PodDump manifest(s), or directory containing them')
    parser.add_argument('--pid', type=int, nargs='+', help='Host PID filter; with -m only verified manifest targets')
    parser.add_argument('-o', '--output', type=Path, help='JSON path (default stdout)')
    parser.add_argument('--tree', action='store_true', help='Print process relationship branches to stdout; -o still saves JSON')
    parser.add_argument('--raw', action='store_true', help='Full reader result including internal kernel evidence (schema 1)')
    parser.add_argument('--evidence-output', type=Path, help='Also save internal reader evidence for reproduction')
    parser.add_argument('--depth', type=int, default=0, help='Explicitly expand related process details (default 0: targets only; target relationships are always included)')
    parser.add_argument('--max-processes', type=int, default=10000)
    parser.add_argument('--max-fds', type=int, default=1_048_576)
    parser.add_argument('--clock-ticks', type=int, default=100)
    parser.add_argument('--no-paths', action='store_true', help='Skip display-only VFS paths')
    parser.add_argument('--no-conntrack', action='store_true')
    parser.add_argument('--no-activity', action='store_true', help='Skip thread waits and kernel data progress')
    parser.add_argument('--no-memory', action='store_true', help='Skip node mapping ownership and shared address-space analysis')
    parser.add_argument('--physical-sharing', action='store_true',
                        help='Additionally walk user page tables and compare all present physical pages (off by default)')
    parser.add_argument('--no-execution', action='store_true', help='Skip executable backing, retained mappings and established ptrace links')
    parser.add_argument('--no-pending', action='store_true', help='Skip queued SCM_RIGHTS and io_uring registered files')
    parser.add_argument('--max-pending-nodes', type=int, default=4096, help='Bound each queue and registered file table')
    parser.add_argument('--max-memory-pages', type=int, default=4_000_000, help='Global present mapping page budget (4KiB units)')
    parser.add_argument('--max-shared-ranges', type=int, default=20000, help='Shared mapping range limit per detailed PID')
    parser.add_argument('--max-activity-nodes', type=int, default=4096, help='Bound each activity list/tree/queue traversal')
    parser.add_argument('--no-contents', action='store_true', help='Skip file cache, socket/pipe queues and current IO buffer contents')
    parser.add_argument('--max-content-bytes', type=int, default=1024 * 1024, help='Attempted content bytes per resource (default 1 MiB)')
    parser.add_argument('--max-total-content-bytes', type=int, default=32 * 1024 * 1024, help='Shared attempted content byte budget (default 32 MiB)')
    parser.add_argument('--max-content-nodes', type=int, default=4096, help='Bound each content tree/queue walk')
    parser.add_argument('--no-cache', action='store_true')
    parser.add_argument('--cache-dir', type=Path, default=Path(tempfile.gettempdir()) / 'kkudrok_process_relations')
    parser.add_argument('--stats', action='store_true')
    args = parser.parse_args(argv)
    disabled = {'activity': args.no_activity, 'memory': args.no_memory,
                'pending': args.no_pending, 'execution': args.no_execution}
    if disabled.get(args.feature):
        parser.error('Cannot disable the selected analysis feature')
    if args.physical_sharing and args.feature not in ('all', 'files', 'memory', 'activity'):
        parser.error('--physical-sharing requires a feature with memory analysis')
    if args.physical_sharing and args.no_memory:
        parser.error('--physical-sharing cannot be combined with --no-memory')
    if not 0 <= args.depth <= 16 or min(args.max_processes, args.max_fds, args.clock_ticks) <= 0:
        parser.error('Invalid depth/positive limit')
    if args.pid and any(p <= 0 for p in args.pid):
        parser.error('PIDs must be positive')
    if not 1 <= args.max_activity_nodes <= 1000000:
        parser.error('Invalid activity node limit')
    if min(args.max_memory_pages, args.max_shared_ranges) <= 0:
        parser.error('Memory page/range limits must be positive')
    if not 1 <= args.max_pending_nodes <= 1_000_000:
        parser.error('Invalid pending resource limit')
    if min(args.max_content_bytes, args.max_total_content_bytes, args.max_content_nodes) <= 0 or args.max_content_nodes > 1_000_000:
        parser.error('Invalid content byte/node limit')
    if not args.manifest and not args.pid:
        parser.error('Provide -m PodDump manifest(s) or --pid host PID(s)')
    if args.raw and args.evidence_output:
        parser.error('--raw and --evidence-output cannot be used together')
    if args.tree and args.raw:
        parser.error('--tree requires the normal JSON contract; cannot be combined with --raw')
    if args.output or args.evidence_output:
        inputs = {args.file.resolve(), (args.file.parent / 'manifest.json').resolve(),
                  (args.file.parent / 'collection.json').resolve()}
        if args.symbols.is_file():
            inputs.add(args.symbols.resolve())
        for path in args.manifest or []:
            inputs.update(p.resolve() for p in path.rglob('manifest.json')) if path.is_dir() else inputs.add(path.resolve())
        outputs = [path.resolve() for path in (args.output, args.evidence_output) if path]
        if len(outputs) != len(set(outputs)):
            parser.error('JSON and evidence outputs must have different paths')
        if any(path in inputs for path in outputs):
            parser.error('Output must not overwrite an input or acquisition record')
    try:
        selection = {'feature': args.feature} if args.feature != 'all' else {}
        result = analyze(args.file, args.symbols, args.manifest, args.pid,
                              None if args.no_cache else args.cache_dir, args.clock_ticks,
                              args.depth, args.max_processes, not args.no_paths, args.max_fds,
                              not args.no_conntrack, not args.no_activity,
                              0, args.max_activity_nodes, not args.no_memory,
                              args.max_memory_pages, args.max_shared_ranges, not args.no_pending,
                              args.max_pending_nodes, not args.no_execution, args.physical_sharing,
                              not args.no_contents, args.max_content_bytes,
                              args.max_total_content_bytes, args.max_content_nodes, **selection)
        displayed = result
        if not args.raw:
            from kernel_analyzer.relations.process_output import build_data
            displayed = build_data(result)
            if args.evidence_output:
                evidence = {'schema_version': 1, 'format': 'kernel_relations_evidence', 'analysis': result}
                args.evidence_output.parent.mkdir(parents=True, exist_ok=True)
                args.evidence_output.write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        encoded = json.dumps(displayed, ensure_ascii=args.raw, indent=2) + '\n'
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(encoded, encoding='utf-8')
        elif not args.tree:
            print(encoded, end='')
        if args.tree:
            from kernel_analyzer.relations.process_output import render_tree
            tree = render_tree(displayed)
            encoding = sys.stdout.encoding or 'utf-8'
            print(tree.encode(encoding, errors='backslashreplace').decode(encoding), end='')
        if args.stats:
            print(json.dumps({'stats': result['stats'], 'scope': {k: v for k, v in result['scope'].items()
                  if k not in ('conntrack', 'uncovered')}}), file=sys.stderr)
        return 2 if result['status'] == 'partial' else 0
    except (AnalysisError, OSError, ValueError, KeyError, struct.error) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1


# ---- Public API ----
def main(argv=None, *, feature=None):
    return _run_cli(argv, analyze=analyze_dump, feature=feature)


if __name__ == '__main__':
    raise SystemExit(main())
