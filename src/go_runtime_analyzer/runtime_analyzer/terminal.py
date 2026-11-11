"""Terminal-only presentation; analysis models and saved evidence stay untouched."""
import os
import threading
import time
import unicodedata


STAGES = {
    'memory_input': (1, '메모리 입력 처리 · Go 버전 식별'),
    'metadata': (2, '메타데이터 복원 · 함수 식별'),
    'runtime_state': (3, '런타임 상태 · 객체 복원'),
    'code_reconstruction': (4, '코드 복원'),
    'artifacts': (5, '아티팩트 추출 · 증거 연결'),
}
DETAILS = {'go_version': 'Go', 'modules': '모듈', 'functions': '식별 함수',
           'goroutines': '고루틴', 'objects': '객체', 'restored_functions': '코드 복원 함수',
           'artifacts': '아티팩트', 'files': '저장 파일'}
RULE = '-' * 72


def safe(value):
    """Do not let recovered strings or paths execute terminal control sequences."""
    text = str(value) if value is not None else '미복원'
    escapes = {'\n': r'\n', '\r': r'\r', '\t': r'\t'}
    return ''.join(escapes.get(c) or
                   (f'\\x{ord(c):02x}' if ord(c) < 256 else f'\\u{ord(c):04x}')
                   if unicodedata.category(c).startswith('C') or c in '\u2028\u2029'
                   else c for c in text)


def _interactive(stream):
    return stream.isatty() and os.environ.get('TERM') != 'dumb'


def _paint(stream, text, color):
    if _interactive(stream) and 'NO_COLOR' not in os.environ:
        return f'\x1b[{color}m{text}\x1b[0m'
    return text


class TerminalProgress:
    """Append stage results and animate only the active line on a terminal."""
    def __init__(self, stream, core, manifest, output):
        self.stream = stream
        self.core, self.manifest, self.output = core, manifest, output
        self.thread = None
        self.stop = threading.Event()
        self.started = 0.0
        self.write_error = None

    def _line(self, text):
        self.stream.write(text + '\n')
        self.stream.flush()

    def __enter__(self):
        self._line(_paint(self.stream, 'Go Runtime Analyzer · PodDump Memory Forensics', '36'))
        self._line(RULE)
        for label, path in (('Core', self.core), ('Manifest', self.manifest), ('Output', self.output)):
            self._line(f'  {label}: {safe(path)}')
        self._line(RULE)
        return self

    def _spin(self):
        index = 0
        try:
            while not self.stop.wait(0.12):
                glyph = '|/-\\'[index % 4]
                self.stream.write(f'\r\x1b[2K  {glyph} 처리 중... {time.monotonic() - self.started:.1f}s')
                self.stream.flush()
                index += 1
        except OSError as exc:
            # Surface output failures on the caller thread at the next boundary.
            self.write_error = exc

    def _stop_spinner(self):
        if self.thread is not None:
            self.stop.set()
            self.thread.join()
            self.thread = None
            if self.write_error is None:
                self.stream.write('\r\x1b[2K')
                self.stream.flush()

    def __call__(self, stage, status, details):
        self._stop_spinner()
        if self.write_error is not None:
            raise self.write_error
        if status == 'running':
            self.started = time.monotonic()
            if stage in STAGES:
                number, label = STAGES[stage]
                title = f'[*] Step {number}/5: {label}'
            else:
                title = '[*] 계층별 JSON 저장'
            self._line(_paint(self.stream, title, '36'))
            if _interactive(self.stream):
                self.stop.clear()
                self.thread = threading.Thread(target=self._spin, daemon=True)
                self.thread.start()
        else:
            marker = '[+]' if status == 'complete' else '[!]' if status != 'failed' else '[x]'
            color = '32' if status == 'complete' else '31' if status == 'failed' else '33'
            self._line(_paint(self.stream, f'  {marker} {safe(status)} · {time.monotonic() - self.started:.2f}s', color))
            if details:
                self._line('      ' + '  |  '.join(f'{DETAILS.get(k, safe(k))}: {safe(v)}' for k, v in details.items()))

    def __exit__(self, exc_type, exc, traceback):
        self._stop_spinner()
        if exc_type is None and self.write_error is not None:
            raise self.write_error


def render_summary(report, elapsed, stream):
    """Print the complete small projection once, including every restored identity."""
    def line(text=''):
        stream.write(text + '\n')

    display = report.display or dict(counts={}, functions=[], files=[], sockets=[])
    counts = display['counts']
    label = {'complete': 'SUCCESS', 'partial': 'PARTIAL', 'failed': 'FAILED'}.get(report.status, 'PARTIAL')
    color = '32' if report.status == 'complete' else '31' if report.status == 'failed' else '33'
    line(RULE)
    line(_paint(stream, f'[{label}] 분석 종료 · {elapsed:.2f}s · {safe(report.go_version)}', color))
    line(_paint(stream, '분석 요약', '36'))
    line(f"  식별 함수: {report.counts.get('identified_functions', 0):,}")
    line(f"  복원된 함수: {counts.get('restored_functions', 0):,} (명령어 1개 이상 복원)")
    line(f"  의사코드 생성: {counts.get('pseudocode_functions', 0):,}")
    line(f"  발견된 파일: {counts.get('files', 0):,} (객체별 관측)")
    line(f"  네트워크 연결 관측: {counts.get('sockets', 0):,} (소켓 객체)")
    line(f"  고루틴: {report.counts.get('goroutines', 0):,}  |  객체: {report.counts.get('objects', 0):,}")
    line()
    line('복원된 함수 목록')
    for row in display['functions']:
        line(f"  {safe(row['entry'])}  {safe(row['name'])}")
        line(f"    {safe(row['id'])}  |  {safe(row['status'])}  |  {safe(row['expression'])}")
    if not display['functions']:
        line('  발견되지 않음')
    line()
    line('발견된 파일 목록')
    for row in display['files']:
        line(f"  FD={safe(row['fd'])}  {safe(row['name'])}")
        line(f"    {safe(row['id'])}  |  {safe(row['status'])}  |  객체={safe(row['source_object'])}")
    if not display['files']:
        line('  발견되지 않음')
    line()
    line('네트워크 연결 관측')
    for row in display['sockets']:
        connected = str(row['connected']).lower() if isinstance(row['connected'], bool) else '미복원'
        line(f"  {safe(row['net'])}  FD={safe(row['fd'])}  {safe(row['local'])} -> {safe(row['remote'])}")
        line(f"    {safe(row['id'])}  |  isConnected={connected}  |  {safe(row['status'])}")
        line(f"    주소 상태: {safe(row['local_status'])} -> {safe(row['remote_status'])}")
        line(f"    객체={safe(row['source_object'])}")
    if not display['sockets']:
        line('  발견되지 않음')
    line('  메모리에서 복원한 관측값이며, 실제 통신 이력을 뜻하지 않습니다.')
    line()
    line('계층별 결과')
    for name, layer in report.layers.items():
        title = STAGES[name][1] if name in STAGES else safe(name)
        line(f"  {title}: {safe(layer['status'])}")
        line(f"    {safe(layer['output'])}")
    if report.counts.get('issues'):
        line(f"  부분 복원·검증 사유 {report.counts['issues']:,}건: 각 JSON의 issues 참조")
    line('  복원 코드는 원본 소스나 실행 이력의 재현을 보장하지 않습니다.')
    stream.flush()
