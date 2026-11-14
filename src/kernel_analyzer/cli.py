"""Common offline entry point with explicit analysis scopes and result envelopes."""
import argparse
import contextlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import traceback

from .common.limits import CODE_LIMITS, PEEK_LIMITS, add_limits
from .common.capture import DumpCase, EvidenceError, require, sha256_file
from .common.provenance import source_hashes


def _emit_kernel_progress(progress_file, **payload):
    if not progress_file:
        return
    try:
        path = Path(progress_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        tmp.write_text(
            json.dumps({**payload, "updated_at": datetime.now(timezone.utc).isoformat()}, ensure_ascii=False),
            encoding="utf-8",
        )
        os.replace(tmp, path)
    except OSError:
        pass


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    parser = argparse.ArgumentParser(description='프로세스 관계·네트워크 증거·파일 복구·비런타임 프로세스 메모리를 모듈별로 분석합니다.')
    parser.add_argument('mode', choices=('relations', 'network', 'files', 'peek', 'forensics', 'terminal', 'printk', 'slab', 'all'))
    parser.add_argument('--case', type=Path, help='KernelDump schema 2 수집 폴더')
    parser.add_argument('-f', '--file', type=Path, help='LiME 파일 (relations/peek/forensics/terminal/printk/slab 모드)')
    parser.add_argument('-s', '--symbols', type=Path, required=True)
    parser.add_argument('-m', '--manifest', type=Path, nargs='+', help='PodDump 수집 기록 (relations 대상)')
    parser.add_argument('--core-dir', '--poddump', dest='core_dir', type=Path, nargs='+', help='PodDump Core 폴더 또는 manifest.json (peek/forensics 보조 메모리)')
    parser.add_argument('--pid', type=int, nargs='+', help='관계·네트워크·심층검사 대상의 노드 PID; 파일 복구 목록은 전역')
    parser.add_argument('-o', '--output', type=Path, required=True, help='아직 없는 새 결과 폴더')
    parser.add_argument('--feature', choices=('all','identity','network','files','memory','activity','pending','execution'), default='all')
    parser.add_argument('--carve-tls', action='store_true', help='구조 참조에 더해 물리 메모리의 TLS 후보도 탐색')
    parser.add_argument('--max-carve-bytes', type=int, default=4*1024**3)
    parser.add_argument('--no-contents', action='store_true', help='관계 분석의 내용 읽기만 생략')
    parser.add_argument('--max-mapped-file-bytes', type=int, default=256*1024**2)
    parser.add_argument('--max-mapped-bytes', type=int, default=2*1024**3)
    add_limits(parser, dict(CODE_LIMITS, **PEEK_LIMITS))
    args = parser.parse_args(argv)
    if args.mode in ('relations','peek','forensics') and not (args.pid or args.manifest):
        parser.error(f'{args.mode}에는 --pid 또는 --manifest가 필요합니다.')
    if args.pid and any(p <= 0 for p in args.pid):
        parser.error('PID는 양수여야 합니다.')
    if args.max_carve_bytes <= 0:
        parser.error('--max-carve-bytes는 양수여야 합니다.')
    if min(args.max_mapped_file_bytes,args.max_mapped_bytes) <= 0:
        parser.error('매핑 읽기 한도는 양수여야 합니다.')
    if args.mode not in ('relations','peek','forensics','terminal','printk','slab') and (not args.case or args.file):
        parser.error('network/files/all에는 --case를 사용합니다.')
    if args.mode in ('relations','peek','forensics','terminal','printk','slab') and bool(args.case) == bool(args.file):
        parser.error(f'{args.mode}에는 --case 또는 --file 중 하나를 지정합니다.')
    if args.mode != 'relations' and args.feature != 'all':
        parser.error('--feature는 relations 모드에 사용합니다.')
    if args.mode in ('network','files','printk') and args.manifest:
        parser.error('--manifest는 relations/all 모드에 사용합니다.')
    if args.mode in ('files','printk') and args.pid:
        parser.error(f'{args.mode}는 전역 분석입니다. 프로세스별 파일은 relations --feature files를 사용합니다.')
    if args.no_contents and args.mode not in ('relations', 'all'):
        parser.error('--no-contents는 relations/all의 관계 분석에 사용합니다.')
    if args.carve_tls and args.mode not in ('network', 'all'):
        parser.error('--carve-tls는 network/all 모드에 사용합니다.')
    try:
        out = args.output.resolve()
        require(not out.exists(), 'Output directory already exists')
        symbols = args.symbols.resolve(strict=True)
        verify_hashes = os.environ.get('KKUDROK_SKIP_HASH_VERIFY', '').lower() not in ('1', 'true', 'yes')
        symbol_sha256 = sha256_file(symbols) if (verify_hashes and symbols.is_file()) else None
        inputs = [symbols if symbols.is_dir() else symbols.parent]
        if args.case:
            case = DumpCase(args.case, verify_hashes=verify_hashes)
            image = case.image
            inputs.append(case.directory)
            capture = case.provenance()
        else:
            image = args.file.resolve(strict=True)
            inputs.append(image.parent)
            capture = {'image': str(image), 'lime_sha256': sha256_file(image) if verify_hashes else None, 'atomic': False}
        if symbol_sha256 is not None:
            capture['symbols_sha256'] = symbol_sha256
        initial_stats = {}
        for key_name, target_path in (
            ('image', image),
            ('manifest', case.directory / 'manifest.json' if args.case else None),
            ('ranges', case.ledger if args.case else None),
            ('symbols', symbols if symbols.is_file() else None),
        ):
            if target_path is not None:
                st = target_path.stat()
                initial_stats[key_name] = (target_path, (st.st_size, st.st_mtime_ns))
        for path in args.manifest or []:
            inputs.append(path.resolve() if path.is_dir() else path.resolve().parent)
        require(not any(out == p or out.is_relative_to(p) for p in inputs), 'Output must be outside input directories')
        out.mkdir(parents=True)
        cache_dir = Path(os.environ.get('KERNEL_ANALYZER_CACHE_DIR') or (out / 'cache'))
        cache_dir.mkdir(parents=True, exist_ok=True)
        progress_file = os.environ.get('KKUDROK_KERNEL_PROGRESS_FILE')
        if args.mode == 'all':
            modes = ('relations', 'network', 'files', 'terminal', 'printk', 'slab') if (args.pid or args.manifest) else ('network', 'files', 'terminal', 'printk', 'slab')
        else:
            modes = (args.mode,)
        envelope = {'schema_version': 1, 'tool': 'kernel_analyzer', 'mode': args.mode,
                    'capture': capture, 'status': 'complete', 'modules': {}, 'errors': [],
                    'source_sha256': source_hashes()}
        for mode in modes:
            _emit_kernel_progress(progress_file, stage=args.mode, submode=mode, status='running')
            try:
                with (out/(mode+'.log')).open('w', encoding='utf-8') as log, \
                        contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                    if mode == 'relations':
                        from .relations.process_relations import main as run
                        options = ['-f',str(image),'-s',str(symbols),'-o',str(out/'relations.json'),
                                   '--cache-dir',str(cache_dir),'--feature',args.feature]
                        if args.pid: options += ['--pid', *map(str,args.pid)]
                        if args.manifest: options += ['-m', *map(str,args.manifest)]
                        if args.no_contents: options += ['--no-contents']
                        code = run(options)
                        report = 'relations.json'
                    elif mode == 'network':
                        from .network.output import main as run
                        selected_pids = args.pid
                        if args.mode == 'all' and args.manifest:
                            require((out/'relations.json').is_file(), 'Cannot select manifest targets without relationship results')
                            targets = json.loads((out/'relations.json').read_text(encoding='utf-8'))
                            excluded = set(targets.get('coverage',{}).get('identity_rejected_pids',[]))
                            excluded.update(targets.get('coverage',{}).get('missing_pids',[]))
                            selected_pids = [pid for pid in targets.get('target_pids',[]) if pid not in excluded]
                            require(bool(selected_pids), 'No verified manifest targets; network scope was not expanded')
                        options = ['--case',str(args.case),'--symbols',str(symbols),'--output',str(out/'network'),
                                   '--cache-dir',str(cache_dir),'--max-carve-bytes',str(args.max_carve_bytes),'--limit','1','--body-lines','1']
                        if not args.carve_tls: options += ['--no-carve']
                        for pid in selected_pids or []: options += ['--pid',str(pid)]
                        code = run(options)
                        report = 'network/evidence.json'
                    elif mode == 'terminal':
                        from .terminal.recovery import main as run
                        selected_pids = args.pid
                        if args.manifest:
                            target_path = out/'relations.json'
                            if args.mode != 'all':
                                from .relations.process_relations import main as select_targets
                                target_path = out/'terminal_targets.json'
                                select_targets(['-f',str(image),'-s',str(symbols),'-o',str(target_path),
                                                '-m',*map(str,args.manifest),'--feature','identity',
                                                '--cache-dir',str(cache_dir)])
                            require(target_path.is_file(), 'Target identity report unavailable')
                            targets = json.loads(target_path.read_text(encoding='utf-8'))
                            excluded = set(targets.get('coverage',{}).get('identity_rejected_pids',[]))
                            excluded.update(targets.get('coverage',{}).get('missing_pids',[]))
                            selected_pids = [pid for pid in targets.get('target_pids',[]) if pid not in excluded]
                            if args.pid:
                                selected_pids = [pid for pid in selected_pids if pid in args.pid]
                            require(bool(selected_pids), 'No verified manifest targets; terminal scope was not expanded')
                        options = ['-f',str(image),'-s',str(symbols),'--output',str(out/'terminal')]
                        if selected_pids: options += ['--pid',*map(str,selected_pids)]
                        code = run(options)
                        report = 'terminal/analysis.json'
                    elif mode == 'printk':
                        from .system.printk import main as run
                        options = ['-f', str(image), '-s', str(symbols), '-o', str(out/'system/printk.json'),
                                   '--cache-dir', str(cache_dir)]
                        code = run(options)
                        report = 'system/printk.json'
                    elif mode == 'slab':
                        from .slab.scanner import main as run
                        options = (['--case', str(args.case)] if args.case else ['-f', str(image)]) + [
                            '-s', str(symbols), '-o', str(out/'slab.json')]
                        if args.mode == 'all':
                            options += ['--no-network', '--no-printk']
                        code = run(options)
                        report = 'slab.json'
                    elif mode in ('peek', 'forensics'):
                        from .forensics.process_peek import main as run_peek
                        from .forensics.code import main as run_code
                        from .forensics.memfd import main as run_memfd
                        from .forensics.isolation import main as run_isolation
                        target_pids = list(args.pid or [])
                        if not target_pids and args.manifest:
                            from .relations.process_identity import load_manifests
                            _, manifest_targets = load_manifests(args.manifest)
                            target_pids = sorted(manifest_targets.keys())
                        require(bool(target_pids), 'No process targets in supplied PodDump manifests')
                        manifest_validation = None
                        if args.manifest:
                            identity_result = None
                            rel_candidates = [
                                os.environ.get('KKUDROK_RELATIONS_REPORT'),
                                out.parent / 'kernel/relations.json',
                                out.parent / 'kernel/identity/relations.json',
                                out.parent / 'kernel/relations/relations.json',
                            ]
                            for cand in rel_candidates:
                                if not cand:
                                    continue
                                cp = Path(cand)
                                if not cp.is_file():
                                    continue
                                try:
                                    parsed = json.loads(cp.read_text(encoding='utf-8'))
                                except (OSError, ValueError):
                                    continue
                                cov = parsed.get('coverage') if isinstance(parsed, dict) else None
                                rel_cap = parsed.get('capture') if isinstance(parsed, dict) else None
                                if (
                                    isinstance(cov, dict)
                                    and (not rel_cap or not capture.get('lime_sha256') or rel_cap.get('lime_sha256') == capture.get('lime_sha256'))
                                    and set(target_pids) <= (
                                        set(parsed.get('target_pids') or [])
                                        | set(cov.get('missing_pids') or [])
                                        | set(cov.get('identity_rejected_pids') or [])
                                    )
                                ):
                                    identity_result = parsed
                                    break
                            if identity_result is None:
                                from .relations.analysis_pipeline import analyze_dump as analyze_relations
                                identity_result = analyze_relations(
                                    image, symbols, args.manifest, target_pids,
                                    cache_dir, feature='identity')
                            scope = identity_result['scope'] if 'scope' in identity_result else identity_result['coverage']
                            skipped = sorted(set(scope['missing_pids']) |
                                             set(scope['identity_rejected_pids']))
                            manifest_validation = {'requested_pids': target_pids,
                                                   'skipped_pids': skipped,
                                                   'basis': 'same_dump_PodDump_identity_match'}
                            target_pids = [pid for pid in target_pids if pid not in skipped]
                        core_opts = []
                        for cdir in (args.core_dir or args.manifest or []):
                            core_opts += ['--core-dir', str(cdir)]
                        sub_results = {}
                        worst = 2 if manifest_validation and manifest_validation['skipped_pids'] else 0
                        (out / mode).mkdir(parents=True, exist_ok=True)
                        for idx, pid in enumerate(target_pids, 1):
                            _emit_kernel_progress(
                                progress_file,
                                stage=args.mode,
                                submode=mode,
                                pid=pid,
                                pid_index=idx,
                                pid_total=len(target_pids),
                                status='running',
                            )
                            pid_dir = out / mode / f'pid_{pid}'
                            pid_dir.mkdir(parents=True, exist_ok=True)
                            checks_to_run = (('peek', run_peek, True),) if mode == 'peek' else (
                                ('code', run_code, True),
                                ('memfd', run_memfd, True),
                                ('isolation', run_isolation, False),
                                ('peek', run_peek, True),
                            )
                            pid_entry = {}
                            for cname, runner, takes_core in checks_to_run:
                                cfile = pid_dir / f'{cname}.json'
                                copts = ['-f', str(image), '-s', str(symbols), '-p', str(pid), '--output', str(cfile)]
                                if takes_core:
                                    copts += core_opts
                                limits = CODE_LIMITS if cname == 'code' else PEEK_LIMITS if cname == 'peek' else {}
                                for name in limits:
                                    copts += ['--' + name.replace('_', '-'), str(getattr(args, name))]
                                try:
                                    rc = runner(copts)
                                except Exception as exc:
                                    traceback.print_exc()
                                    rc = 1
                                    envelope['errors'].append({'stage': cname, 'pid': pid,
                                        'error': str(exc), 'error_type': type(exc).__name__})
                                worst = max(worst, 1 if rc == 1 else (2 if rc == 2 else 0))
                                pid_entry[cname] = str(cfile.relative_to(out)) if cfile.is_file() else None
                            sub_results[str(pid)] = pid_entry
                        report = f'{mode}/summary.json'
                        save(out / report, {'mode': mode, 'pids': target_pids,
                                            'manifest_validation': manifest_validation,
                                            'outputs': sub_results})
                        code = worst
                    else:
                        from .recovery.file_selection import cli as run
                        code = run(['--case',str(args.case),'--symbols',str(symbols),'--output',str(out/'files'),
                                    '--cache-dir',str(cache_dir),'--no-interactive',
                                    '--max-mapped-file-bytes',str(args.max_mapped_file_bytes),
                                    '--max-mapped-bytes',str(args.max_mapped_bytes)])
                        report = 'files/report.json'
                require(code in (0,1,2), 'Unexpected module exit code')
                require(code == 1 or (out/report).is_file(), 'Module returned without its required report')
                envelope['modules'][mode] = {'status': {0:'complete',1:'failed',2:'partial'}[code],
                    'report': report if (out/report).is_file() else None,
                    'log': mode+'.log',
                    'scope': 'global_file_catalog' if mode == 'files' else 'global_printk_ringbuffer' if mode == 'printk' else 'selected_processes' if args.pid or args.manifest or mode == 'relations' else 'reachable_processes'}
                _emit_kernel_progress(
                    progress_file,
                    stage=args.mode,
                    submode=mode,
                    status=envelope['modules'][mode]['status'],
                )
            except Exception as exc:
                with (out/(mode+'.log')).open('a', encoding='utf-8') as log:
                    traceback.print_exc(file=log)
                envelope['modules'][mode] = {'status':'failed','report':None,'error':str(exc),
                                            'error_type':type(exc).__name__,'log':mode+'.log'}
                _emit_kernel_progress(progress_file, stage=args.mode, submode=mode, status='failed')
        if args.mode in ('relations', 'all') and (out/'relations.json').is_file() and args.feature == 'all':
            from .runtime_bridge import build_runtime_bridge_bundle
            try:
                save(out/'runtime_bridge.json', build_runtime_bridge_bundle(out))
                envelope['runtime_bridge'] = 'runtime_bridge.json'
            except Exception as exc:
                envelope['errors'].append({'stage':'runtime_bridge','error':str(exc)})
        if args.mode == 'all' and (out/'relations.json').is_file():
            from .links import join_results
            try:
                relations = json.loads((out/'relations.json').read_text(encoding='utf-8'))
                network = json.loads((out/'network/evidence.json').read_text(encoding='utf-8')) if (out/'network/evidence.json').is_file() else None
                files_jsonl = out / 'files/files.jsonl'
                catalog = []
                if files_jsonl.is_file():
                    with files_jsonl.open(encoding='utf-8') as stream:
                        catalog = [json.loads(line) for line in stream if line.strip()]
                save(out/'links.json',join_results(relations,network,catalog,capture['lime_sha256']))
                envelope['links'] = 'links.json'
            except Exception as exc:
                envelope['errors'].append({'stage':'resource_links','error':str(exc)})
        input_hash_valid = False
        input_stat_valid = False
        try:
            for key_name, (target_path, before_sig) in initial_stats.items():
                after = target_path.stat()
                require((after.st_size, after.st_mtime_ns) == before_sig,
                        f'Input {key_name} changed during analysis')
            input_stat_valid = True
            if verify_hashes:
                require(sha256_file(image) == capture['lime_sha256'], 'Input dump changed during analysis')
                if args.case:
                    require(sha256_file(case.directory / 'manifest.json') == capture['manifest_sha256'],
                            'KernelDump manifest changed during analysis')
                    require(sha256_file(case.ledger) == capture['ranges_sha256'],
                            'KernelDump range ledger changed during analysis')
                if symbol_sha256 is not None:
                    require(sha256_file(symbols) == symbol_sha256, 'ISF changed during analysis')
                input_hash_valid = True
        except (EvidenceError, OSError) as exc:
            envelope['errors'].append({'stage':'input_integrity','error':str(exc)})
        capture['post_analysis_stat_verified'] = input_stat_valid
        capture['post_analysis_hash_verified'] = input_hash_valid
        input_valid = input_hash_valid if verify_hashes else input_stat_valid
        states = [item['status'] for item in envelope['modules'].values()]
        envelope['status'] = 'failed' if not input_valid or all(s == 'failed' for s in states) else 'partial' if envelope['errors'] or any(s != 'complete' for s in states) else 'complete'
        save(out/'result.json',envelope)
        print(json.dumps({'status':envelope['status'],'result':str(out/'result.json')},ensure_ascii=False))
        return {'complete':0,'partial':2,'failed':1}[envelope['status']]
    except (EvidenceError,OSError,ValueError,KeyError) as exc:
        print(str(exc),file=sys.stderr)
        return 1
