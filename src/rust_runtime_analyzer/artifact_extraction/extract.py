"""12. 아티팩트  (was rust_artifacts/__init__.py)

Artifact extraction: processes, sockets, files, URLs, HTTP messages, endpoints, credentials.

Sources, strongest first:
typed     a value inside a recovered std object (String, Vec<u8>, Child)
manifest  capture-time process facts (fd table, sockets, children)
bytes     a pattern in live heap, stack, image or anonymous memory with no recovered type
freed     a pattern in a heap block glibc has already freed (tcache, fastbin, bins):
residue that the program no longer owns but has not overwritten
Each artifact keeps every place it was seen, whether that place is still
reachable from a root (unreachable = leaked or stale memory), and its
ownership context: the shortest chain of blocks from a root (thread stack,
register, static data) down to the block holding the value.
"""
import ipaddress
import re
from dataclasses import dataclass, field
from rust_runtime_analyzer.runtime_state.objects import MAX_REGION_BYTES


URL = re.compile(rb'(?:https?|wss?|ftp|grpc|redis|postgres(?:ql)?|mysql|mongodb|amqp|s3)://'
                 rb'[A-Za-z0-9._~:/?#\[\]@!$&\'()*+,;=%-]{3,2048}')
REQUEST = re.compile(rb'(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE) (\S{1,4096}) HTTP/(1\.[01])\r\n')
RESPONSE = re.compile(rb'HTTP/(1\.[01]|2) (\d{3})( [^\r\n]{0,128})?\r\n')
ENDPOINT = re.compile(rb'(?<![\d.])((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})(?![\d])')
CREDENTIALS = (
    ('bearer_token', re.compile(rb'Bearer [A-Za-z0-9._~+/=-]{8,}')),
    ('aws_access_key', re.compile(rb'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b')),
    ('private_key', re.compile(rb'-----BEGIN [A-Z ]*PRIVATE KEY-----')),
    ('basic_auth_url', re.compile(rb'://[!#-.0-9;=?A-~]{1,64}:[!#-.0-9;=?A-~]{1,128}@[A-Za-z0-9.-]{2,253}')),
)
# One pass decides whether a block can hold any artifact at all.
ANY_ARTIFACT = re.compile(rb'://|HTTP/|(?:\d{1,3}\.){3}\d{1,3}:\d|Bearer |AKIA|ASIA|-----BEGIN ')
SENSITIVE_HEADERS = {'authorization', 'cookie', 'set-cookie', 'proxy-authorization', 'x-api-key'}
TCP_STATES = {'01': 'ESTABLISHED', '02': 'SYN_SENT', '03': 'SYN_RECV', '04': 'FIN_WAIT1', '05': 'FIN_WAIT2',
              '06': 'TIME_WAIT', '07': 'CLOSE', '08': 'CLOSE_WAIT', '09': 'LAST_ACK', '0A': 'LISTEN',
              '0B': 'CLOSING'}


@dataclass
class Artifact:
    kind: str
    value: object
    source: str
    evidence: list = field(default_factory=list)
    sensitive: bool = False
    code: list = field(default_factory=list)

    def key(self):
        return self.kind, repr(self.value)


class _Collector:
    def __init__(self):
        self.items = {}

    def add(self, kind, value, source, evidence=None, sensitive=False):
        artifact = Artifact(kind, value, source, sensitive=sensitive)
        key = artifact.key()
        if key not in self.items:
            self.items[key] = artifact
        current = self.items[key]
        current.sensitive = current.sensitive or sensitive
        if _rank(source) < _rank(current.source):
            current.source = source
        if evidence and evidence not in current.evidence and len(current.evidence) < 32:
            current.evidence.append(evidence)
        return current


def _rank(source):
    return {'manifest': 0, 'typed_candidate': 1, 'bytes': 2, 'freed': 3}.get(source, 4)


def _hex_address(text, v6):
    host, port = text.split(':')
    raw = bytes.fromhex(host)
    if v6:
        raw = b''.join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
        address = ipaddress.IPv6Address(raw)
    else:
        address = ipaddress.IPv4Address(raw[::-1])
    return f'[{address}]:{int(port, 16)}' if v6 else f'{address}:{int(port, 16)}'


def _sockets(descriptors):
    by_inode = {}
    for proto, table in (descriptors.get('sockets') or {}).items():
        header, rows = table.get('header', []), table.get('rows', [])
        for row in rows:
            if proto == 'unix':
                if len(row) >= 7:
                    by_inode[row[6]] = dict(protocol='unix', path=row[7] if len(row) > 7 else None)
            elif len(row) >= 10:
                v6 = proto.endswith('6')
                state = TCP_STATES.get(row[3], row[3]) if proto.startswith('tcp') else row[3]
                by_inode[row[9]] = dict(protocol=proto, local=_hex_address(row[1], v6),
                                        remote=_hex_address(row[2], v6), state=state)
    return by_inode


def _http(data):
    """Requests/responses with their header blocks, from raw bytes."""
    found = []
    for pattern, kind in ((REQUEST, 'http_request'), (RESPONSE, 'http_response')):
        for match in pattern.finditer(data):
            end = data.find(b'\r\n\r\n', match.end() - 2)
            block = data[match.end():end if 0 <= end - match.end() < 16384 else match.end()]
            headers = []
            for line in block.split(b'\r\n'):
                if b':' in line:
                    name, _, value = line.partition(b':')
                    headers.append((name.decode('latin-1').strip(), value.decode('latin-1').strip()))
            if kind == 'http_request':
                value = dict(method=match[1].decode(), target=match[2].decode('latin-1'),
                             version=match[3].decode(), headers=headers)
            else:
                value = dict(status=int(match[2]), version=match[1].decode(),
                             reason=(match[3] or b'').decode('latin-1').strip(), headers=headers)
            host = next((v for n, v in headers if n.lower() == 'host'), None)
            if host and kind == 'http_request':
                value['host'] = host
            sensitive = any(n.lower() in SENSITIVE_HEADERS for n, _ in headers)
            found.append((kind, value, match.start(), sensitive))
    return found


_ENV_AREA = (0, 0)


def _environment(reader, threads):
    """envp strings from the string area at the very top of the main thread's stack.

    The kernel copies argv and envp strings into one contiguous NUL-separated
    block just below the stack end (followed only by the execfn string and 8
    zero bytes). Walking back from the top and stopping at the first byte that
    cannot belong to such a block keeps stack data out of the result.
    """
    leader = next((t for t in threads if t.leader), None)
    if leader is None or not leader.stack:
        return [], []
    start, end, _ = leader.stack
    size = min(1 << 18, end - start)
    tail = reader.bulk(end - size, size)
    if tail is None:
        return [], []
    cursor = len(tail.rstrip(b'\0'))
    while cursor > 0 and (tail[cursor - 1] == 0 or 32 <= tail[cursor - 1] < 127 or tail[cursor - 1] >= 0x80
                          or tail[cursor - 1] in (9, 10)):
        cursor -= 1
    block = tail[cursor:]
    global _ENV_AREA
    _ENV_AREA = (end - size + cursor, end)
    first = block.find(b'\0')            # the first string may be cut where the walk stopped
    strings = [s for s in block[first + 1 if cursor else 0:].split(b'\0') if s]
    env = [s.decode('utf-8', 'replace') for s in strings
           if re.fullmatch(rb'[A-Za-z_][A-Za-z0-9_]*=[^\0]*', s)]
    return env, strings


def extract_artifacts(reader, heap, regions, objects, graph, threads, manifest_details, relatives=(), issues=None):
    global _ENV_AREA
    _ENV_AREA = (0, 0)
    env_area = (0, 0)
    out = _Collector()
    unreachable = set(graph['unreachable'])

    def place(address, holder, object_id=None):
        block = heap.find(address)
        if holder.startswith('freed:'):
            return dict(address=address, holder=holder, object_id=None, block=int(holder.rsplit(':', 1)[1], 16),
                        reachable=False, freed=holder.split(':')[1])
        if env_area[0] <= address < env_area[1]:
            holder = 'environment block (initial stack argv/envp)'

        return dict(address=address, holder=holder, object_id=object_id,
                    block=block.address if block else None,
                    reachable=(None if block is None or (block.address in unreachable and not graph.get('complete', True))
                               else block.address not in unreachable))

    descriptors = manifest_details.get('descriptors') or {}
    sockets = _sockets(descriptors)
    for fd in descriptors.get('fds', []):
        target = fd.get('target', '')
        match = re.fullmatch(r'socket:\[(\d+)\]', target)
        if match:
            info = sockets.get(match[1], dict(protocol='unknown'))
            out.add('socket', dict(fd=fd['fd'], inode=int(match[1]), **info), 'manifest',
                    dict(source='fd table', fd=fd['fd']))
        elif target.startswith('/') and not target.startswith('/dev/'):
            out.add('file', dict(fd=fd['fd'], path=target), 'manifest', dict(source='fd table', fd=fd['fd']))
        elif target.startswith(('pipe:', 'anon_inode:')):
            out.add('descriptor', dict(fd=fd['fd'], target=target), 'manifest', dict(source='fd table'))
    child_objects = {o.fields['pid']: o for o in objects if o.kind == 'child'}
    for child in relatives:
        holder = child_objects.get(child.get('pid'))
        value = dict(pid=child.get('pid'), argv=child.get('argv'), executable=child.get('executable'),
                     relation='child (possible std::process::Child)' if holder else child.get('source'))
        out.add('process', value, 'typed_candidate' if holder else 'manifest',
                dict(source='std::process::Child', address=holder.location, holder=holder.holder,
                     object_id=holder.object_id) if holder else dict(source=child.get('source')))
    env, _ = _environment(reader, threads)
    env_area = _ENV_AREA
    for entry in env:
        name, _, value = entry.partition('=')
        out.add('environment', dict(name=name, value=value), 'bytes', dict(source='initial stack'),
                sensitive=bool(re.search(r'(?i)token|secret|passw|key|cred', name)))

    typed = {}
    for obj in objects:
        if obj.kind == 'string' or (obj.kind == 'vec' and obj.fields.get('element_size') == 1):
            typed.setdefault(obj.target, {})[obj.fields['len']] = obj

    def texts():
        # Use original captured bytes, never the display preview or re-encoded text.
        # Always scan raw regions too: spare capacity and stale tails are evidence.
        for region in regions:
            if region.kind == 'alloc':
                block = int(region.label.split(':', 1)[1], 16)
                for length, obj in typed.get(block, {}).items():
                    low, high = max(region.start, block), min(region.start + len(region.data), block + length)
                    if low < high:
                        yield (memoryview(region.data)[low - region.start:high - region.start], low,
                               obj.holder, obj.object_id, 'typed_candidate')
            yield region.data, region.start, region.label, None, 'bytes'
        remaining = MAX_REGION_BYTES
        for block in heap.free:
            # Skip allocator links but retain the remaining captured residue.
            if block.state == 'top' or block.size <= 16:
                continue
            size = min(block.size - 16, 1 << 20, remaining)
            if size < block.size - 16 and issues is not None:
                issues.append(f'freed block {block.address:#x}: artifact scan truncated')
            if size <= 0:
                break
            remaining -= size
            data = reader.bulk(block.address + 16, size)
            if data is None and issues is not None:
                issues.append(f'freed block {block.address:#x}: payload unavailable')
            if data:
                yield data, block.address + 16, f'freed:{block.state}:{block.address:#x}', None, 'freed'

    for data, base, holder, object_id, source in texts():
        if not ANY_ARTIFACT.search(data):
            continue
        data = bytes(data)
        for match in URL.finditer(data):
            url = match[0].decode('latin-1').rstrip('.,;)"\'')
            out.add('url', url, source, place(base + match.start(), holder, object_id),
                    sensitive=bool(re.search(r'://[^/@]+:[^/@]+@', url)))
            host = re.match(r'[a-z0-9+.-]+://(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#]+)', url, re.I)
            if host:
                out.add('host', host[1].lower(), source, place(base + match.start(), holder, object_id))
        for kind, value, offset, sensitive in _http(data):
            out.add(kind, value, source, place(base + offset, holder, object_id), sensitive=sensitive)
        for match in ENDPOINT.finditer(data):
            try:
                ipaddress.IPv4Address(match[1].decode())
            except ValueError:
                continue
            if int(match[2]) < 65536:
                out.add('endpoint', f'{match[1].decode()}:{int(match[2])}', source,
                        place(base + match.start(), holder, object_id))
        for name, pattern in CREDENTIALS:
            for match in pattern.finditer(data):
                out.add('credential', dict(kind=name, value=match[0].decode('latin-1')), source,
                        place(base + match.start(), holder, object_id), sensitive=True)
    owners = OwnershipIndex(graph, objects, threads)
    for artifact in out.items.values():
        for evidence in artifact.evidence:
            if isinstance(evidence, dict) and 'holder' in evidence:
                evidence['context'] = owners.context(evidence)
    return list(out.items.values())


class OwnershipIndex:
    """Bounded reference paths, never proof of Rust ownership.

    Roots are thread stacks and registers (named by thread), static image data
    and anonymous memory. Each step names what is known about the block: std
    types inferred for it, or the dyn object (vtable, size, method count) whose
    value it may be. A depth limit or incomplete scan is not unreachability.
    """

    MAX_DEPTH = 16

    def __init__(self, graph, objects, threads):
        self.complete = graph.get('complete', True)
        self.parents = {}
        for source, targets in graph['edges'].items():
            for target in targets:
                self.parents.setdefault(target, []).append(source)
        self.roots = graph['roots']
        self.names = {t.tid: t.name for t in threads}
        self._memo = {}
        self.labels = {}
        for obj in objects:
            if obj.target is None:
                continue
            if obj.kind in ('box_dyn', 'arc_dyn'):
                fields = obj.fields
                label = (f"{obj.type_name} vtable={fields['vtable']:#x} {fields['value_size']}B "
                         f"{len(fields.get('methods') or [])} methods")
            else:
                label = obj.type_name
            self.labels.setdefault(obj.target, set()).add(label)

    def _root_label(self, label):
        kind, _, rest = label.partition(':')
        if kind in ('stack', 'register'):
            tid = int(rest.split(':')[0])
            name = self.names.get(tid)
            return f'{label} ({name})' if name else label
        return label

    def _step(self, block):
        return dict(block=f'{block:#x}', types=sorted(self.labels.get(block, ())))

    def context(self, evidence):
        key = (evidence.get('holder', ''), evidence.get('block'))
        if key not in self._memo:
            self._memo[key] = self._context(evidence)
        return self._memo[key]

    def _context(self, evidence):
        holder, block = evidence.get('holder', ''), evidence.get('block')
        if holder.startswith('freed:'):
            return dict(status='freed', allocator_state=holder.split(':')[1])
        if block is None:
            return dict(status='direct', root=self._root_label(holder))
        # Breadth-first search upwards until a block that a root references.
        previous, frontier, found = {block: None}, [block], None
        for _ in range(self.MAX_DEPTH):
            nxt = []
            for current in frontier:
                if current in self.roots:
                    found = current
                    break
                for parent in self.parents.get(current, ()):
                    if parent not in previous:
                        previous[parent] = current
                        nxt.append(parent)
            if found is not None or not nxt:
                break
            frontier = nxt
        if found is None:
            if nxt:
                return dict(status='path_limit', reason='reference path depth limit',
                            chain=[self._step(block)])
            return dict(status='not_observed' if self.complete else 'unknown',
                        reason='no observed root path' if self.complete else 'incomplete graph scan',
                        chain=[self._step(block)])
        chain, current = [], found
        while current is not None:
            chain.append(self._step(current))
            current = previous[current]
        roots = sorted(self.roots[found], key=lambda r: (not r.startswith(('stack', 'register')), r))
        return dict(status='reachable_candidate', semantics='conservative_pointer_scan',
                    root=self._root_label(roots[0]), other_roots=len(roots) - 1, chain=chain)
