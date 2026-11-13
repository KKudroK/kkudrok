"""Bounded, positioned native evidence. Pattern matches are candidates only."""

import ipaddress
import re
from bisect import bisect_right

from go_runtime_analyzer.memory_input.errors import MemoryReadError

from native_runtime_analyzer.runtime_metadata.elf_metadata import file_offset

from .process_strings import startup_strings

ASCII = re.compile(rb'[\x20-\x7e]{4,4096}')
URL = re.compile(r'(?i)\b(?:https?|ftp|sftp)://[^\s\x00<>"\']+')
DOMAIN = re.compile(r'(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$')
API = {
    'command': {'execve', 'execv', 'execl', 'execvp', 'posix_spawn', 'system', 'popen'},
    'network': {'connect', 'send', 'sendto', 'sendmsg', 'recv', 'recvfrom',
                'recvmsg', 'getaddrinfo', 'socket'},
    'file': {'open', 'open64', 'openat', 'fopen', 'fwrite', 'read', 'write',
             'unlink', 'rename'},
    'crypto': {'EVP_DecryptInit_ex', 'EVP_DecryptUpdate', 'AES_decrypt'},
}


def _api_kind(name):
    if not name:
        return None
    base = name.split('@')[0]
    for kind, names in API.items():
        if base in names:
            return kind
    return None


def _classify(text):
    match = URL.search(text)
    if match:
        return 'url_candidate', match.group(0)
    if text.startswith('-----BEGIN ') and 'KEY-----' in text:
        return 'pem_header_candidate', text[:128]
    if DOMAIN.fullmatch(text):
        return 'domain_candidate', text
    try:
        ipaddress.ip_address(text)
        return 'ip_candidate', text
    except ValueError:
        return None, None


class _Store:
    def __init__(self, memory, max_artifacts=3000, max_evidence=10000):
        self.memory = memory
        self.max_artifacts = max_artifacts
        self.max_evidence = max_evidence
        self.artifacts = []
        self.relations = []
        self.evidence = {}
        self.issues = []

    def byte_evidence(self, address, size):
        if len(self.evidence) >= self.max_evidence:
            if 'evidence limit reached' not in self.issues:
                self.issues.append('evidence limit reached')
            return None
        eid = 'ev_' + str(len(self.evidence))
        self.evidence[eid] = dict(kind='core_bytes', va=hex(address),
                                  core_offset=file_offset(self.memory, address),
                                  size=size)
        return eid

    def add(self, kind, value, *, address=None, size=None, status='candidate',
            source_object=None, reason=None, evidence=None, **other):
        if len(self.artifacts) >= self.max_artifacts:
            if 'artifact limit reached' not in self.issues:
                self.issues.append('artifact limit reached')
            return None
        evidence_ids = []
        if address is not None:
            eid = self.byte_evidence(address, size)
            if eid:
                evidence_ids.append(eid)
        elif evidence and len(self.evidence) < self.max_evidence:
            eid = 'ev_' + str(len(self.evidence))
            self.evidence[eid] = evidence
            evidence_ids.append(eid)
        artifact = dict(id='artifact_' + str(len(self.artifacts)), kind=kind,
                        value=value, status=status, source_object=source_object,
                        evidence_ids=evidence_ids, reason=reason,
                        execution_proven=False, **other)
        self.artifacts.append(artifact)
        return artifact

    def link(self, source, target, relation, *, status='candidate', evidence_ids=()):
        self.relations.append(dict(id='relation_' + str(len(self.relations)),
            source=source, target=target, relation=relation, status=status,
            evidence_ids=list(evidence_ids), execution_proven=False))


def _carve(memory, store, max_bytes=64 << 20, chunk_size=1 << 20):
    scanned, seen = 0, set()
    for run in memory.captured_ranges:
        if scanned >= max_bytes or len(store.artifacts) >= store.max_artifacts:
            break
        # Code is scanned by the code layer; strings here are retained data.
        if not (run.flags & 4) or (run.flags & 1):
            continue
        cursor = run.start
        carry = b''
        while cursor < run.end and scanned < max_bytes:
            size = min(chunk_size, run.end - cursor, max_bytes - scanned)
            try:
                raw = memory.read_va(cursor, size)
            except (OSError, ValueError, MemoryReadError):
                store.issues.append('candidate scan encountered unreadable captured range')
                break
            combined = carry + raw
            base = cursor - len(carry)
            for match in ASCII.finditer(combined):
                if match.end() == len(combined) and cursor + size < run.end:
                    continue  # Hold a split string for the next chunk.
                va = base + match.start()
                if va in seen:
                    continue
                text = match.group().decode('ascii')
                kind, value = _classify(text)
                if kind:
                    seen.add(va)
                    evidence_va = va + text.find(value)
                    mapping = memory.find_mapping(evidence_va)
                    store.add(kind, dict(text=value, preview=text[:256]),
                              address=evidence_va, size=len(value),
                              source_mapping=(dict(path=mapping.path,
                                  start=hex(mapping.start), end=hex(mapping.end),
                                  file_backed=mapping.is_file_backed,
                                  shared=mapping.is_shared) if mapping else None),
                              reason='byte pattern; no typed ownership or execution proof')
            carry = combined[-4096:]
            cursor += size
            scanned += size
    if scanned >= max_bytes:
        store.issues.append('data scan byte budget reached')
    return scanned


def recover_artifacts(memory, metadata, state, code):
    store = _Store(memory)
    # Startup environment first: the pattern scan below can fill the artifact limit.
    startup_strings(memory, store)
    for block in state.get('heap_blocks', ()):
        for item in block['text'][:8]:
            # Short or mostly non-alphanumeric runs are usually pointer bytes that happen to be printable.
            if len(item['text']) < 6 or sum(c.isalnum() for c in item['text']) * 10 < len(item['text']) * 6:
                continue
            store.add('heap_text', dict(text=item['text'], block=block['address'], block_size=block['size'],
                                        offset=item['offset']),
                      address=int(block['address'], 16) + item['offset'], size=len(item['text']),
                      status='observed', reason='printable bytes inside a live heap block; meaning not known')
    scanned = _carve(memory, store)
    # Static API references prove that this instruction exists in captured code,
    # not that it ran. Keep app call sites; a libc call inside libc alone does
    # not establish that the target application used that API. Duplicate
    # calls are retained by call-site address.
    main_calls = {item['entry'] for item in code['functions']
                  if item['module'] == metadata['main_image']}
    for call in code['calls']:
        if call['caller'] not in main_calls:
            continue
        category = _api_kind(call['target_name'])
        if category is None:
            continue
        artifact = store.add('api_reference',
            dict(category=category, api=call['target_name']), status='candidate',
            reason='static call capability; execution and outcome unproven',
            evidence=call['evidence'],
            code_reference=dict(function=call['caller'], call_pc=call['pc']))
        if artifact:
            store.link('fn_' + call['caller'][2:], artifact['id'], 'static_call',
                       evidence_ids=artifact['evidence_ids'])
    vptr_artifacts = {}
    for item in state['cpp_vptr_candidates']:
        artifact = store.add('cpp_vptr_candidate',
                  dict(vtable_symbol=item['vtable_symbol'], type_name=item.get('type_name'),
                       vtable_address_point=item['vtable_address_point'],
                       vptr_slot=item['slot_va']), address=int(item['slot_va'], 16), size=8,
                  reason=item['reason'])
        if artifact:
            vptr_artifacts[int(item['slot_va'], 16)] = artifact
    for mapping in memory.mappings:
        if mapping.is_shared:
            store.add('shared_mapping', dict(start=hex(mapping.start),
                end=hex(mapping.end), path=mapping.path, selected=mapping.selected),
                status='candidate', reason='mapping exists; peer and access history unknown')
    # Only a pointer directly landing inside the retained string is linked.
    positioned = []
    for artifact in store.artifacts:
        if artifact['kind'] not in ('url_candidate', 'domain_candidate',
                                    'ip_candidate', 'pem_header_candidate'):
            continue
        first = store.evidence.get(artifact['evidence_ids'][0]) if artifact['evidence_ids'] else None
        if first and first['kind'] == 'core_bytes':
            positioned.append((int(first['va'], 16), first['size'], artifact))
    positioned.sort(key=lambda item: item[0])
    positions = [item[0] for item in positioned]

    def string_at(target):
        index = bisect_right(positions, target) - 1
        if index >= 0:
            start, length, artifact = positioned[index]
            if start <= target < start + length:
                return artifact
        return None

    for root in state['roots']:
        target = int(root['target_va'], 16)
        source = root['kind'] + ':' + root['slot_va']
        target_string = string_at(target)
        target_vptr = vptr_artifacts.get(target)
        if not target_string and not target_vptr:
            continue
        root_evidence = store.byte_evidence(int(root['slot_va'], 16), 8)
        if target_string:
            store.link(source, target_string['id'], 'pointer_into_candidate',
                       status='candidate', evidence_ids=([root_evidence] if root_evidence else [])
                       + target_string['evidence_ids'])
        if target_vptr:
            store.link(source, target_vptr['id'], 'pointer_to_vptr_slot',
                       status='candidate', evidence_ids=([root_evidence] if root_evidence else [])
                       + target_vptr['evidence_ids'])

    # A polymorphic object's first few words may contain pointers into data.
    # Without allocator size or a class layout this is only a proximity hint.
    for slot, vptr_artifact in vptr_artifacts.items():
        for offset in range(8, 64, 8):
            address = slot + offset
            if not memory.is_captured(address, 8):
                break
            try:
                target = int.from_bytes(memory.read_va(address, 8), 'little')
            except (OSError, ValueError, MemoryReadError):
                break
            target_string = string_at(target)
            if target_string is None:
                continue
            field_evidence = store.byte_evidence(address, 8)
            store.link(vptr_artifact['id'], target_string['id'],
                       'near_vptr_pointer_into_candidate', status='candidate',
                       evidence_ids=([field_evidence] if field_evidence else [])
                       + target_string['evidence_ids'])
    return dict(status='partial' if store.issues else 'complete',
                artifacts=store.artifacts, relations=store.relations,
                evidence=store.evidence, scanned_bytes=scanned, issues=store.issues,
                execution_history=False,
                limitations=['Core alone has no authoritative process FD table',
                             'pattern and static call matches do not prove behavior'])
