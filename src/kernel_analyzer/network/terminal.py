"""Readable, bounded terminal presentation for saved network evidence."""

from __future__ import annotations

import json
from pathlib import Path


RULE = '─' * 72
PALETTE = {
    'title': '\x1b[1;36m', 'section': '\x1b[1;34m',
    'good': '\x1b[1;32m', 'warning': '\x1b[1;33m',
    'muted': '\x1b[2m', 'reset': '\x1b[0m',
}


class Lines:
    def __init__(self, color):
        self.color = color
        self.parts = []

    def add(self, value, role=None):
        value = str(value)
        if role and self.color:
            self.parts.append(PALETTE[role] + value + PALETTE['reset'])
        else:
            self.parts.append(value)

    def line(self, value='', role=None):
        self.add(value + '\n', role)

    def field(self, label, value, role=None):
        self.add(f'  {label:<10} ', 'muted')
        self.line(value, role)

    def result(self):
        return ''.join(self.parts)


def _owners(socket, safe_text):
    groups = {}
    for owner in socket.get('owners', []):
        key = (owner.get('pid'), owner.get('fd'), owner.get('comm'))
        groups.setdefault(key, set()).add(owner.get('tid'))
    if not groups:
        return '소유 프로세스 미확정'
    parts = []
    for (pid, fd, comm), tids in list(groups.items())[:4]:
        part = f'{safe_text(comm or "?")}  PID {safe_text(pid)}  FD {safe_text(fd)}'
        if len(tids) > 1:
            part += f'  스레드 {len(tids)}개'
        parts.append(part)
    if len(groups) > 4:
        parts.append(f'그 외 {len(groups) - 4}개 참조')
    return '; '.join(parts)


def _ownership(item):
    sources = item.get('sources', [])
    if any(source.get('unverified_queue_references') and not source.get('references')
           for source in sources):
        return '큐 역방향 연결 불일치, 현재 소켓 소유 미확정', 'warning'
    if any(source.get('kind') == 'physical_carve' for source in sources):
        return '원시 메모리 카빙, 현재 암호문 버퍼 소유 미확정', 'warning'
    if any(source.get('kind') == 'tcp_receive_suffix' for source in sources):
        return '검증된 TCP 수신 큐의 연속 구간', 'good'
    if any(source.get('references') for source in sources):
        return '소켓 큐 참조 확인, 관측 시점의 버퍼', 'good'
    return '현재 소켓 소유 관계 미확정', 'warning'


def _socket_priority(row):
    return (0 if row.get('unique_buffer_bytes', 0) else 1,
            0 if row.get('status') == 'partial' else 1,
            0 if row.get('state_name') == 'ESTABLISHED' else 1,
            0 if row.get('unix_name') else 1,
            row.get('file_address') or '')


def _socket_line(row, safe_text, endpoint):
    owners = row.get('owners') or []
    if owners:
        first = owners[0]
        identity = f'PID {safe_text(first.get("pid"))} FD {safe_text(first.get("fd"))}'
        distinct = {(owner.get('pid'), owner.get('fd')) for owner in owners}
        if len(distinct) > 1:
            identity += f' +{len(distinct) - 1}'
    else:
        identity = '소유 미확정'
    if row.get('protocol_name') == 'UNIX':
        address = safe_text(endpoint(row, 'local'))
        peer = safe_text(endpoint(row, 'remote'))
        flow = f'UNIX  {address} -> {peer}'
    else:
        flow = (f'{safe_text(row.get("protocol_name"))}  '
                f'{safe_text(endpoint(row, "local"))} -> {safe_text(endpoint(row, "remote"))}'
                f'  {safe_text(row.get("state_name") or "-")}')
    return f'{identity}  |  {flow}  |  {safe_text(row.get("status"))}'


def _preview(w, item, args, report_path, read_recovered_text, safe_text):
    payload = read_recovered_text(item, report_path, args.encoding, args.text_max_bytes)
    if payload['status'] not in ('decoded', 'empty'):
        w.field('미리보기', '바이너리 또는 인코딩 미확정. 원본 파일에 바이트 보존', 'warning')
        return
    label = f'검증 완료 / {payload.get("encoding") or "empty"}'
    if payload.get('ambiguous') or len(payload.get('compatible_encodings', [])) > 1:
        label += ' / 원래 인코딩 미확정'
    w.field('미리보기', label, 'good')
    raw = (payload.get('text') or '').replace('\r\n', '\n')
    lines = safe_text(raw, multiline=True).splitlines()
    shown = lines[:args.body_lines] if args.body_lines else lines
    if not shown:
        w.line('    │ (빈 내용)', 'muted')
    for line in shown:
        w.line('    │ ' + line)
    if args.body_lines and len(lines) > len(shown):
        w.line(f'    └ {len(lines) - len(shown)}줄 생략. --body-lines 0 또는 --strings로 확인', 'muted')


def render_report(report, args, report_path, *, color=False):
    from kernel_analyzer.network.output import (LABELS, endpoint, read_recovered_text,
                                                safe_text, select_items, socket_addresses)

    selected = select_items(report, args)
    if args.strings:
        selected = [item for item in selected if item['kind'] in ('plaintext', 'decrypted')]
    visible = selected[:args.limit] if args.limit else selected
    w = Lines(color and not args.strings)
    notes = []
    if args.strings:
        for index, item in enumerate(visible):
            if index:
                w.line()
            if len(visible) > 1:
                w.line('[' + safe_text(item['id']) + ']')
            payload = read_recovered_text(item, report_path, args.encoding, args.text_max_bytes)
            if payload['status'] not in ('decoded', 'empty'):
                notes.append(safe_text(item['id']) + ': 바이너리 또는 인코딩 미확정')
                continue
            text = safe_text((payload.get('text') or '').replace('\r\n', '\n'), multiline=True)
            w.add(text)
            if not text.endswith('\n'):
                w.line()
        if not visible:
            notes.append('조건에 맞는 평문 항목이 없습니다.')
        return w.result(), notes

    summary = report['network_summary']
    tls = report['tls']
    capture = report.get('input', {})
    source = capture.get('source') or {}
    sockets = {row.get('sock_address'): row for row in report['sockets']
               if row.get('protocol_name')}
    counts = {kind: sum(item.get('kind') == kind for item in report['items'])
              for kind in ('plaintext', 'decrypted', 'ciphertext')}

    w.line('KERNELDUMP  /  NETWORK FORENSICS', 'title')
    w.line(RULE, 'muted')
    w.field('수집본', safe_text(report.get('case_name', '?')))
    if source.get('node'):
        w.field('노드', safe_text(source['node']))
    w.field('커널', safe_text(source.get('kernel_release') or '?'))
    if source.get('boot_id'):
        w.field('부팅 ID', safe_text(source['boot_id']))
    dump_hash = capture.get('lime_sha256')
    if dump_hash:
        w.field('덤프 해시', safe_text(dump_hash if args.evidence else dump_hash[:16] + '…'))
    w.field('상태', '수집 ' + safe_text(capture.get('capture_status') or '?')
            + '  /  분석 ' + safe_text(report.get('status') or summary.get('status') or '?'),
            'warning' if report.get('status') == 'partial' else 'good')
    w.line()
    w.line('수집 시점의 연결과 복구 내용', 'section')
    w.field('조사 범위', f'프로세스 {summary.get("processes_examined", 0):,}개'
            f'  /  스레드 FD 표 {summary.get("thread_fd_tables_examined", "?")}개')
    w.field('소켓', f'IP {summary.get("ip_socket_count", 0):,}개'
            f'  /  UNIX {summary.get("unix_socket_count", 0):,}개'
            f'  /  기타 {max(0, summary.get("socket_file_candidates", 0) - summary.get("ip_socket_count", 0) - summary.get("unix_socket_count", 0)):,}개')
    w.field('평문 후보', f'{counts["plaintext"]:,}개'
            f'  /  소켓 소유 미확정 skb {summary.get("unverified_forward_skb_count", 0):,}개')
    w.field('버퍼 바이트', f'{summary.get("unique_skb_payload_bytes", 0):,}바이트 확보'
            '  /  실제 전송량 아님')
    w.field('kTLS 인증', f'{tls.get("authenticated_records", 0):,}레코드'
            f'  /  {tls.get("authenticated_plaintext_bytes", 0):,}바이트')
    w.field('TLS 후보', f'미인증 {tls.get("statistics", {}).get("unverified_candidates", 0):,}개'
            f'  /  표시 대상 {counts["ciphertext"]:,}개')
    w.field('결과 표시', f'{len(visible):,} / {len(selected):,}건')
    if not tls.get('crypto_available', True):
        w.field('제한', '암호 연산 엔진 비활성', 'warning')
    for key in ('scan_byte_limit_reached', 'candidate_limit_reached',
                'authentication_limit_reached', 'record_output_limit_reached'):
        if tls.get('statistics', {}).get(key):
            w.field('제한', key, 'warning')

    socket_limit = getattr(args, 'socket_limit', 6)
    w.line()
    w.line('현재 소켓 일부', 'section')
    for label, rows in (
        ('IP', [row for row in report['sockets'] if row.get('family') in (2, 10)
                and row.get('protocol_name')]),
        ('UNIX', [row for row in report['sockets'] if row.get('protocol_name') == 'UNIX']),
        ('NETLINK', [row for row in report['sockets'] if row.get('family') == 16]),
        ('PACKET', [row for row in report['sockets'] if row.get('family') == 17]),
    ):
        rows.sort(key=_socket_priority)
        shown = rows[:socket_limit] if socket_limit else rows
        w.line(f'  {label}  {len(shown):,} / {len(rows):,}개', 'muted')
        for row in shown:
            w.line('    ' + _socket_line(row, safe_text, endpoint))
    socket_path = Path(report_path).resolve().parent / 'sockets.txt'
    if socket_path.is_file():
        w.line('  전체 소켓 목록  ' + safe_text(socket_path), 'muted')

    for index, item in enumerate(visible, 1):
        kind = item['kind']
        w.line()
        w.line(RULE, 'muted')
        w.line(f'분석 결과 {index:02d}/{len(selected):02d}  {LABELS.get(kind, kind)}'
               f'  |  {safe_text(item.get("id", "?"))}  |  {item.get("bytes", 0):,}바이트',
               'good' if kind == 'decrypted' else 'warning' if kind == 'ciphertext' else 'section')
        ownership, role = _ownership(item)
        w.field('소유 관계', ownership, role)
        address = item.get('socket')
        socket = sockets.get(address) or next(
            (sockets[a] for a in sorted(socket_addresses(item)) if a in sockets), None)
        if socket:
            w.field('키 출처' if kind == 'decrypted' else '소켓 참조', _owners(socket, safe_text))
            w.field('로컬', safe_text(endpoint(socket, 'local')))
            w.field('상대', safe_text(endpoint(socket, 'remote')))
        if kind == 'decrypted':
            w.field('인증', f'AES-GCM 통과  /  TLS 순서 '
                    f'{item.get("sequence_start", "?")} ~ {item.get("sequence_end", "?")}', 'good')
        if any(source.get('payload_scope') == 'contiguous_start_of_skb_only'
               for source in item.get('sources', [])):
            w.field('본문 범위', 'sk_buff의 연속 앞부분만 확보', 'warning')
        for http in item.get('http', [])[:3]:
            w.field('HTTP/1', safe_text(http.get('start_line') or '?'))
            if http.get('expected_body_bytes') is not None:
                w.field('본문 범위', f'{http.get("recovered_body_bytes", 0):,}'
                        f' / {http["expected_body_bytes"]:,}바이트'
                        + ('  선언 길이 충족' if http.get('framing_complete') else '  일부 확보'),
                        'good' if http.get('framing_complete') else 'warning')
        for application in item.get('applications', [])[:4]:
            if application.get('protocol') == 'DNS':
                questions = ', '.join(safe_text(q.get('name')) for q in application.get('questions', []))
                w.field('DNS', safe_text(application.get('kind')) + '  ' + questions)
                for record in application.get('records', [])[:4]:
                    if record.get('value') is not None:
                        w.field('응답', safe_text(record.get('name')) + ' -> '
                                + safe_text(record.get('value')))
                if application.get('status') not in ('record_boundaries_decoded',):
                    w.field('DNS 범위', safe_text(application.get('status')), 'warning')
            elif application.get('protocol') == 'HTTP/2':
                w.field('HTTP/2', f'{len(application.get("frames", []))}개 프레임'
                        f'  /  {safe_text(application.get("status"))}')
                for frame in application.get('frames', [])[:4]:
                    if frame.get('text_preview'):
                        w.field('DATA', f'stream {frame.get("stream_id")}: '
                                + safe_text(frame['text_preview'][:256]))
                for stream in application.get('streams', [])[:4]:
                    grpc = stream.get('grpc', {})
                    if grpc:
                        w.field('gRPC / CRI', safe_text(grpc.get('path') or '응답 메서드 미확정')
                                + f'  /  {len(grpc.get("messages", []))}개 메시지'
                                + '  /  ' + safe_text(grpc.get('status')))
                    for error in stream.get('errors', [])[:2]:
                        w.field('해석 범위', safe_text(error), 'warning')
            elif application.get('protocol') == 'Netlink':
                w.field('Netlink', safe_text(application.get('subsystem')) + '  /  ' + safe_text(application.get('status')))
                for message in application.get('messages', [])[:4]:
                    w.field('메시지', safe_text(message.get('name') or message.get('type'))
                            + f'  seq {message.get("sequence")}, port-id {message.get("header_port_id")}')
            elif application.get('protocol') == 'AF_PACKET':
                w.field('AF_PACKET', safe_text(application.get('source_ip') or application.get('source_mac') or '?')
                        + ' -> ' + safe_text(application.get('destination_ip') or application.get('destination_mac') or '?')
                        + '  /  ' + safe_text(application.get('status')))
        w.field('원본', safe_text(item.get('file') or '?'))
        if args.evidence:
            w.field('SHA256', safe_text(item.get('sha256') or '?'))
            w.line('  출처 상세', 'muted')
            detail = json.dumps(item.get('sources', []), ensure_ascii=False, indent=2)
            for line in detail.splitlines():
                w.line('    │ ' + safe_text(line))
        if kind == 'ciphertext':
            w.field('내용', 'TLS 형식 후보. 인증된 평문 없음', 'warning')
        else:
            _preview(w, item, args, report_path, read_recovered_text, safe_text)

    w.line()
    w.line(RULE, 'muted')
    if not visible:
        w.line('조건에 맞는 결과가 없습니다. 과거 통신의 부재를 뜻하지 않습니다.', 'warning')
    w.line('이 결과는 수집 시점에 보존된 구간입니다. 전체 통신 이력이나 전송량이 아닙니다.', 'muted')
    w.line('상세 JSON  ' + safe_text(report_path), 'muted')
    return w.result(), notes
