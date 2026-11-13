"""14. CLI  (was rust_runtime/__main__.py)

python3 rust_analyzer.py --core CORE --manifest MANIFEST --out DIRECTORY
"""
import argparse
import sys
from pathlib import Path
from rust_runtime_analyzer.memory_input.errors import InputChangedError, InputFormatError
from rust_runtime_analyzer.runtime_analyzer.session import analyze


STAGES = {'input': '입력 및 버전 판별', 'runtime': '런타임 상태 복원', 'code': '코드 관찰', 'artifacts': '아티팩트 추출'}
STAGES['pseudocode'] = '함수 동작 의사 코드'


def _short(value, limit=96):
    text = str(value)
    return text if len(text) <= limit else text[:limit - 1] + '…'


def _owner_line(artifact):
    contexts = [e.get('context') for e in artifact.evidence if isinstance(e, dict) and e.get('context')]
    if not contexts:
        return None
    best = next((c for c in contexts if c['status'] == 'reachable_candidate'), contexts[0])
    if best['status'] == 'freed':
        return f"해제된 블록 ({best['allocator_state']})"
    if best['status'] == 'not_observed':
        return '검사 범위에서 루트 경로 미발견'
    if best['status'] in ('unknown', 'path_limit'):
        return '참조 경로 미확인: ' + best.get('reason', best['status'])
    if best['status'] == 'direct':
        return best['root']
    steps = [best['root']] + [(' / '.join(step['types']) or step['block']) for step in best['chain']]
    return ' → '.join(steps)


def summarize(report, out):
    w = out.write
    routing, counts, display = report.routing, report.counts, report.display or {}
    w(f'\n상태        {report.status}\n')
    w(f'rustc       {report.rust_version or "미식별"}  (라우팅: {routing["status"]}, '
      f'백엔드: {routing["backend_key"] or "-"})\n')
    for reason in routing['reasons']:
        w(f'            {reason}\n')
    w('계층        ' + ', '.join(f'{k}={v}' for k, v in report.layers.items()) + '\n')
    w(f'규모        스레드 {counts["threads"]}, 프레임 {counts["frames"]}(이름 {counts["named_frames"]}), '
      f'힙 블록 {counts["live_blocks"]}, 타입 후보 {counts["objects"]}, tokio task 후보 {counts["tasks"]}, '
      f'루트 경로 미발견 블록 {counts["unreachable_blocks"]}\n')
    w('\n스레드\n')
    for t in display.get('threads', []):
        chain = [f.function.label for f in t.frames if f.function.name_source != 'dynsym'][:3]
        w(f'  {t.tid:<7} {(t.name or "-"):<18} {(t.syscall or "running"):<16} {_short(" ← ".join(chain), 90)}\n')
    state = display.get('state')
    if state and state.tasks:
        w('\ntokio task (heuristic)\n')
        for task in state.tasks[:20]:
            w(f'  id={task.task_id} {"|".join(task.flags) or "IDLE"} refs={task.references} '
              f'poll={task.poll["name"] or hex(task.poll["address"])}\n')
    artifacts = display.get('artifacts', [])
    order = ('process', 'socket', 'file', 'url', 'http_request', 'http_response', 'host', 'endpoint',
             'credential', 'environment')
    w('\n아티팩트\n')
    for kind in order:
        items = [a for a in artifacts if a.kind == kind]
        if not items:
            continue
        w(f'  [{kind}] {len(items)}\n')
        for a in items[:8 if kind != 'environment' else 3]:
            value = a.value
            if kind == 'socket':
                value = f'fd={value["fd"]} {value.get("protocol")} {value.get("local", "")} -> ' \
                        f'{value.get("remote", "")} {value.get("state", "")}'
            elif kind in ('http_request', 'http_response'):
                value = (f'{value.get("method")} {value.get("target")} host={value.get("host")}'
                         if kind == 'http_request' else f'{value["status"]} {value.get("reason")}')
            elif kind == 'process':
                value = f'pid={value["pid"]} {" ".join(value.get("argv") or [])}'
            reach = {e.get('reachable') for e in a.evidence if isinstance(e, dict)}
            note = ' (루트 경로 미발견)' if reach == {False} else ''
            code = f'  ← 코드 {a.code[0]["label"]}' if a.code else ''
            flag = ' [민감]' if a.sensitive else ''
            source = {'freed': '해제된 메모리'}.get(a.source, a.source)
            w(f'    {_short(value)}{flag}{note} ({source}){code}\n')
            owner = _owner_line(a)
            if owner:
                w(f'        참조 후보: {_short(owner, 110)}\n')
    if state and state.graph['unreachable']:
        w('\n루트 경로를 찾지 못한 힙 블록 (누수 확정 아님)\n')
        reader = state.functions.reader
        for address in state.graph['unreachable'][:10]:
            block = state.heap.find(address)
            data = (reader.read(address, min(64, block.size)) or b'').split(b'\0', 1)[0]
            text = data.decode('latin-1') if data and all(32 <= c < 127 for c in data) else data[:16].hex()
            w(f'  {address:#x} {block.size}B  {_short(text, 70)}\n')
    if report.issues:
        w('\n이슈\n')
        for issue in report.issues[:20]:
            w(f'  {_short(issue, 120)}\n')


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python rust_analyzer.py',
                                     description='Rust process memory analysis from a PodDump capture')
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True, help='new directory for JSON reports')
    parser.add_argument('--hash-core', action='store_true', help='record the core file SHA-256')
    parser.add_argument('--pseudocode', choices=('auto', 'on', 'off'), default='auto',
                        help='Rust-like behavior view: auto uses optional Capstone 5; on requires it; off skips it')
    parser.add_argument('--code-scope', choices=('observed', 'main'), default='observed',
                        help='observed stack/object/artifact functions, or all discovered main-image functions')
    parser.add_argument('--pseudocode-functions', type=int, default=128,
                        help='maximum functions for pseudocode (1..4096, byte budget still applies)')
    args = parser.parse_args(argv)
    if not 1 <= args.pseudocode_functions <= 4096:
        parser.error('--pseudocode-functions must be in 1..4096')

    def progress(stage, status):
        sys.stderr.write(f'  {STAGES.get(stage, stage)}: {status}\n')

    try:
        report = analyze(args.core, args.manifest, args.out, hash_core=args.hash_core, progress=progress,
                         pseudocode=args.pseudocode, code_scope=args.code_scope,
                         pseudocode_functions=args.pseudocode_functions)
    except FileExistsError:
        sys.stderr.write(f'output directory already exists: {args.out}\n')
        return 2
    except (InputFormatError, InputChangedError) as exc:
        sys.stderr.write(f'input rejected: {exc}\n')
        return 1
    summarize(report, sys.stdout)
    print(f'\n보고서      {args.out}/ (analysis, input, runtime, code, artifacts .json)')
    print(f'동작 분석   {args.out}/reconstructed.rs, pseudocode.txt, behavior.json ({report.layers["pseudocode"]})')
    return 0


# Embedded profile data: JSON compressed with zlib, then encoded as Base64.
# These are data only. No code is evaluated and no files are extracted.
# The decoded mapping retains every layout, signature and provenance field.
