"""Public JSON construction, lookup and terminal display. No dump reads."""
from __future__ import annotations
import unicodedata
from kernel_analyzer.relations.analysis_contracts import SYSCALLS, IO_REQUESTS


# ---- Result lookup ----
def pointer_part(value):
    return str(value).replace('~', '~0').replace('/', '~1')


def resolve_pointer(data, pointer):
    """Resolve an RFC 6901 JSON Pointer without evaluating expressions."""
    if pointer == '':
        return data
    if not pointer.startswith('/'):
        raise ValueError('JSON Pointer must start with /')
    for part in pointer.split('/')[1:]:
        part = part.replace('~1', '/').replace('~0', '~')
        if isinstance(data, list):
            if not part.isascii() or not part.isdecimal() or (len(part) > 1 and part.startswith('0')):
                raise ValueError('Invalid JSON Pointer array index')
            data = data[int(part)]
        else:
            data = data[part]
    return data


def resolve_file(data, binding, *, pid=None):
    """Read one file and its process-specific observation, expanding FD refs.

    Accept an address or a processes[pid] files/network/ipc entry. A binding's
    fields take precedence when repeated reads disagree. No input is modified.
    Schema 5/6 inline entries are also accepted.
    """
    import copy
    if data.get('schema_version') not in (5, 6, 7):
        raise ValueError('Expected schema_version 5, 6 or 7')
    if isinstance(binding, str):
        record = data['files'][binding]
    elif data.get('schema_version') == 7:
        record = {**data['files'][binding['file_address']], **binding}
    else:
        record = binding
    fields = {'fd_refs': 'descriptors', 'owner_refs': 'owners',
        'same_open_file_owner_refs': 'same_open_file_owners',
        'same_inode_owner_refs': 'same_inode_owners', 'fd_reference_refs': 'fd_references',
        'receiver_owner_refs': 'receiver_owners', 'connected_peer_owner_refs': 'connected_peer_owners'}

    def expand(value):
        if isinstance(value, list):
            return [expand(item) for item in value]
        if isinstance(value, dict):
            return {fields.get(key, key): ([copy.deepcopy(resolve_pointer(data, ref)) for ref in item]
                    if key in fields else expand(item)) for key, item in value.items()}
        return value

    result = expand(record)
    if pid is not None and 'owners' in result and 'same_open_file_owners' not in result:
        result['same_open_file_owners'] = [r for r in result['owners'] if r.get('pid') != int(pid)]
    return result


def _selected_process(data, host_pid):
    if data.get('schema_version') != 7:
        raise ValueError('Expected schema_version 7')
    if isinstance(host_pid, bool) or not isinstance(host_pid, int) or host_pid <= 0:
        raise ValueError('Use a positive integer host PID')
    return data['processes'][str(host_pid)]


def _coverage_refs(data, fields):
    return {key: '/coverage/' + key for key in fields if key in data.get('coverage', {})}


def resolve_fields(data, record_ref, base_ref=None):
    """Return a field->source pointer map, using whole-field observation overrides."""
    record = resolve_pointer(data, record_ref)
    base = resolve_pointer(data, base_ref) if base_ref is not None else {}
    if not isinstance(record, dict) or not isinstance(base, dict):
        raise ValueError('Field lookup requires object records')
    return {key: (record_ref if key in record else base_ref) + '/' + pointer_part(key)
            for key in dict.fromkeys((*base, *record))}


def _resource_observation(data, file_address, use_ref=None):
    """Point to effective fields, preserving even empty per-process overrides."""
    common = data['files'][file_address]
    file_ref = '/files/' + pointer_part(file_address)
    use = resolve_pointer(data, use_ref) if use_ref else {}
    relations = ('owner_refs', 'same_open_file_owner_refs', 'same_inode_owner_refs',
                 'peers', 'peer_candidates', 'bound_endpoint_candidates', 'conntrack',
                 'endpoints', 'subflows', 'data')
    fields = resolve_fields(data, use_ref, file_ref) if use_ref else resolve_fields(data, file_ref)
    result = {'file_ref': file_ref, 'use_ref': use_ref, 'field_refs': fields,
              'relation_refs': {name: fields[name] for name in relations if name in fields}}
    result['error_refs'] = [ref + '/errors' for ref, row in ((file_ref, common), (use_ref, use))
                            if ref and row.get('errors')]
    if 'contents' in data:
        result['contents'] = resolve_contents(data, file_address=file_address)
    return result


def _resource_edges(data):
    """Project only recorded references. Never match network tuples or FD numbers."""
    files = data.get('files', {})
    observations = {}
    for pid, process in data.get('processes', {}).items():
        for group in ('files', 'network', 'ipc'):
            for i, use in enumerate(process.get(group) or []):
                address = use['file_address']
                if address not in files:
                    raise KeyError(address)
                observations.setdefault(address, []).append(
                    '/processes/' + pointer_part(pid) + '/' + group + '/' + str(i))

    # Socket pointers already present in resource observations; no endpoint inference.
    sockets = {}
    for address in files:
        common_ref = '/files/' + pointer_part(address)
        for use_ref in observations.get(address, [None]):
            field_refs = resolve_fields(data, use_ref, common_ref) if use_ref else resolve_fields(data, common_ref)
            if 'sk_address' in field_refs:
                sk = resolve_pointer(data, field_refs['sk_address'])
                if sk:
                    sockets.setdefault(sk, set()).add((address, field_refs['sk_address']))
            if 'subflows' in field_refs:
                for i, flow in enumerate(resolve_pointer(data, field_refs['subflows']) or []):
                    if flow.get('sk_address'):
                        sockets.setdefault(flow['sk_address'], set()).add(
                            (address, field_refs['subflows'] + '/' + str(i) + '/sk_address'))

    edges = {}
    def add(source, target, relation, evidence_ref, address_ref, use_ref=None, via_refs=()):
        if not source or not target or source == '0x0' or target == '0x0':
            return
        key = (source, target, relation, evidence_ref, address_ref, tuple(via_refs))
        if key not in edges:
            edges[key] = {'relation': relation, 'source_file_address': source, 'target_file_address': target,
                'source_file_ref': '/files/' + pointer_part(source) if source in files else None,
                'target_file_ref': '/files/' + pointer_part(target) if target in files else None,
                'source_ref': evidence_ref, 'target_address_ref': address_ref,
                'via_refs': list(via_refs), 'source_observation_refs': []}
        if use_ref and use_ref not in edges[key]['source_observation_refs']:
            edges[key]['source_observation_refs'].append(use_ref)

    def targets(row, ref):
        if row.get('file_address'):
            yield row['file_address'], ref + '/file_address', ()
            return
        owners = row.get('owner_refs') or []
        if owners:
            for owner_ref in owners:
                owner = resolve_pointer(data, owner_ref)
                if owner.get('file_address'):
                    yield owner['file_address'], owner_ref + '/file_address', (owner_ref,)
            return
        sk = row.get('sk_address')
        for address, sk_ref in sorted(sockets.get(sk, ())):
            yield address, sk_ref, (ref + '/sk_address',)

    def network(source, row, ref, use_ref, prefix=''):
        for field in ('peers', 'peer_candidates', 'bound_endpoint_candidates'):
            for i, peer in enumerate(row.get(field) or []):
                peer_ref = ref + '/' + field + '/' + str(i)
                for target, address_ref, via in targets(peer, peer_ref):
                    add(source, target, prefix + field, peer_ref, address_ref, use_ref, via)
        for i, ct in enumerate(row.get('conntrack') or []):
            ct_ref = ref + '/conntrack/' + str(i)
            for j, peer in enumerate(ct.get('peer_candidates') or []):
                peer_ref = ct_ref + '/peer_candidates/' + str(j)
                for target, address_ref, via in targets(peer, peer_ref):
                    add(source, target, prefix + 'conntrack.peer_candidates', peer_ref, address_ref,
                        use_ref, (ct_ref, *via))

    for address, common in files.items():
        common_ref = '/files/' + pointer_part(address)
        for use_ref in observations.get(address, [None]):
            field_refs = resolve_fields(data, use_ref, common_ref) if use_ref else resolve_fields(data, common_ref)
            # Use each effective field independently. A per-process []/null must
            # suppress the common row's relationship for that observation.
            for field in ('peers', 'peer_candidates', 'bound_endpoint_candidates', 'conntrack'):
                if field in field_refs:
                    ref = field_refs[field]
                    network(address, {field: resolve_pointer(data, ref)}, ref.rsplit('/', 1)[0], use_ref)
            if 'data' in field_refs:
                ref = field_refs['data']
                payload = resolve_pointer(data, ref)
                if isinstance(payload, dict):
                    for i, item in enumerate(payload.get('interests') or []):
                        item_ref = ref + '/interests/' + str(i)
                        add(address, item.get('file_address'), 'data.interests', item_ref,
                            item_ref + '/file_address', use_ref)
            if 'subflows' in field_refs:
                ref = field_refs['subflows']
                for i, flow in enumerate(resolve_pointer(data, ref) or []):
                    network(address, flow, ref + '/' + str(i), use_ref, 'subflows.')

    for pid, process in data.get('processes', {}).items():
        base = '/processes/' + pointer_part(pid) + '/pending_resources'
        pending = process.get('pending_resources') or {}
        for i, ring in enumerate(pending.get('registered_files') or []):
            ref = base + '/registered_files/' + str(i)
            for j, slot in enumerate(ring.get('slots') or []):
                slot_ref = ref + '/slots/' + str(j)
                add(ring.get('ring_file_address'), slot.get('file_address'), 'registered_files.slots',
                    slot_ref, slot_ref + '/file_address', ref, (ref + '/ring_file_address',))
        for i, message in enumerate(pending.get('scm_messages') or []):
            ref = base + '/scm_messages/' + str(i)
            receiver = {'sk_address': message.get('receiver_sk_address'),
                        'owner_refs': message.get('receiver_owner_refs')}
            # Resolve recorded receiver holders. Do not claim a sending process.
            receivers = []
            for owner_ref in receiver['owner_refs'] or []:
                owner = resolve_pointer(data, owner_ref)
                if owner.get('file_address'):
                    receivers.append((owner['file_address'], owner_ref + '/file_address'))
            if not receivers:
                receivers = sorted(sockets.get(receiver['sk_address'], ()))
            for source, source_ref in receivers:
                for j, target in enumerate(message.get('file_addresses') or []):
                    add(source, target, 'scm_messages.file_addresses', ref,
                        ref + '/file_addresses/' + str(j), ref, (source_ref,))
    return list(edges.values())


def resolve_resource_links(data, file_address):
    """Return both directions of recorded resource references with the same evidence."""
    if data.get('schema_version') != 7:
        raise ValueError('Expected schema_version 7')
    if not isinstance(file_address, str):
        raise ValueError('Use an observed file address string')
    edges = _resource_edges(data)
    outgoing = [edge for edge in edges if edge['source_file_address'] == file_address]
    incoming = [edge for edge in edges if edge['target_file_address'] == file_address]
    if file_address not in data.get('files', {}) and not outgoing and not incoming:
        raise KeyError(file_address)
    return {'capture_ref': '/capture',
        'file_ref': '/files/' + pointer_part(file_address) if file_address in data.get('files', {}) else None,
        'outgoing': outgoing, 'incoming': incoming,
        'coverage_refs': _coverage_refs(data, ('activity', 'resource_errors', 'fd_owners_complete',
            'fd_owner_errors', 'conntrack', 'pending_resources'))}


def resolve_resource(data, file_address):
    """Follow an observed file address to uses, owners and mappings in this dump."""
    if data.get('schema_version') != 7:
        raise ValueError('Expected schema_version 7')
    result = _resource_observation(data, file_address)
    result['capture_ref'] = '/capture'
    result['source_refs'] = {key: '/' + key for key in ('file_mappings',) if key in data}
    result['uses'] = []
    # Inspect selected process observations directly: indexes are optional and
    # an individual observation can override a field in the common resource row.
    for pid, process in data.get('processes', {}).items():
        for group in ('files', 'network', 'ipc'):
            for i, use in enumerate(process.get(group) or []):
                if use.get('file_address') == file_address:
                    ref = '/processes/' + pointer_part(pid) + '/' + group + '/' + str(i)
                    item = _resource_observation(data, file_address, ref)
                    item['process_ref'] = '/processes/' + pointer_part(pid)
                    item['binding_refs'] = list(use.get('fd_refs', []))
                    result['uses'].append(item)
    inode = data['files'][file_address].get('inode_address')
    result['mapping_refs'] = []
    result['same_inode_mapping_refs'] = []
    for i, mapping in enumerate(data.get('file_mappings', [])):
        address = mapping.get('file_address')
        ref = '/file_mappings/' + str(i)
        if address == file_address:
            result['mapping_refs'].append(ref)
        elif inode and data.get('files', {}).get(address, {}).get('inode_address') == inode:
            result['same_inode_mapping_refs'].append(ref)
    result['coverage_refs'] = _coverage_refs(data, ('fd_owners_complete', 'fd_owner_errors',
        'resource_errors', 'file_mappings', 'pending_resources', 'conntrack'))
    result['links'] = resolve_resource_links(data, file_address)
    return result


def resolve_fd(data, host_pid, fd, host_tid=None):
    """Find observed FD bindings, without requiring or attributing a syscall."""
    process = _selected_process(data, host_pid)
    if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
        raise ValueError('Use a nonnegative integer FD')
    if host_tid is not None and (isinstance(host_tid, bool) or not isinstance(host_tid, int) or host_tid <= 0):
        raise ValueError('Use a positive integer host TID')
    base = '/processes/' + str(host_pid)
    tables = process.get('fd_tables') or []
    tids = {u.get('tid') for table in tables for u in table.get('users', []) if u.get('pid') == host_pid}
    if host_tid is not None and host_tid not in tids:
        raise ValueError('TID is not in the observed process FD tables')
    result = {'capture_ref': '/capture', 'process_ref': base, 'fd': fd, 'matches': [],
        'source_refs': {key: base + '/' + key for key in ('fd_tables', 'files', 'network', 'ipc') if key in process},
        'coverage_refs': _coverage_refs(data, ('fd_owners_complete', 'fd_owner_errors', 'resource_errors')),
        'error_refs': [base + '/errors'] if process.get('errors') else []}
    if host_tid is not None:
        result['host_tid'] = host_tid
    for group in ('files', 'network', 'ipc'):
        for i, use in enumerate(process.get(group) or []):
            for binding_ref in use.get('fd_refs', []):
                binding = resolve_pointer(data, binding_ref)
                if binding.get('pid') != host_pid or fd not in binding.get('fds', []):
                    continue
                if host_tid is not None and host_tid not in binding.get('tids', []):
                    continue
                if binding.get('file_address') != use.get('file_address'):
                    raise ValueError('FD binding and process resource observation disagree')
                match = _resource_observation(data, use['file_address'], base + '/' + group + '/' + str(i))
                match['binding_ref'] = binding_ref
                result['matches'].append(match)
    return result


def resolve_thread(data, host_pid, host_tid):
    """Expose kernel-observed thread fields and address-space links as references."""
    process = _selected_process(data, host_pid)
    if isinstance(host_tid, bool) or not isinstance(host_tid, int) or host_tid <= 0:
        raise ValueError('Use a positive integer host TID')
    matches = [(i, t) for i, t in enumerate(process.get('threads') or []) if t.get('tid') == host_tid]
    if len(matches) != 1:
        raise ValueError('Expected one observed thread in the selected process')
    i, thread = matches[0]
    base = '/processes/' + str(host_pid)
    ref = base + '/threads/' + str(i)
    fields = ('task_address', 'tid', 'namespace_tid', 'pid_namespace_inum', 'start_boottime_ns',
              'state_bits', 'on_cpu', 'mm_address', 'saved_registers', 'saved_syscall_number', 'kernel_frames', 'unwinder')
    return {'capture_ref': '/capture', 'process_ref': base, 'thread_ref': ref,
        'source_refs': {key: base + '/' + key for key in ('threads', 'address_spaces') if key in process},
        'field_refs': {key: ref + '/' + key for key in fields if key in thread},
        'address_space_refs': [base + '/address_spaces/' + str(j)
            for j, space in enumerate(process.get('address_spaces') or [])
            if thread.get('mm_address') and space.get('mm_address') == thread['mm_address']],
        'diagnostic_refs': {key: ref + '/' + key for key in ('context_status', 'syscall_status',
            'unwind_stop', 'errors', 'identity_errors') if key in thread},
        'coverage_refs': _coverage_refs(data, ('activity', 'memory'))}


def build_indexes(data):
    """Store references, not copied evidence; an absent key is not proof of absence."""
    indexes = {name: {} for name in ('threads_by_tid', 'threads_by_current_file',
        'address_spaces_by_mm', 'files_by_sk', 'files_by_inode', 'files_by_mapping',
        'files_by_inode_mapping', 'fd_bindings', 'sockets_by_sk',
        'file_mappings_by_file', 'file_mappings_by_inode', 'file_uses_by_file',
        'threads_by_namespace_tid', 'threads_by_mm')}
    indexes['version'] = 1

    def add(group, key, value):
        if key is None or key == '0x0':
            return
        items = group.setdefault(str(key), [])
        if value not in items:
            items.append(value)

    for address, file in data.get('files', {}).items():
        ref = '/files/' + pointer_part(address)
        for field, name in (('sk_address', 'files_by_sk'), ('inode_address', 'files_by_inode'),
                ('mapping_address', 'files_by_mapping'), ('inode_mapping_address', 'files_by_inode_mapping')):
            add(indexes[name], file.get(field), ref)
        if data.get('schema_version') == 7:
            add(indexes['sockets_by_sk'], file.get('sk_address'), ref)
            for j, flow in enumerate(file.get('subflows') or []):
                add(indexes['sockets_by_sk'], flow.get('sk_address'), ref + '/subflows/' + str(j))
    for pid, process in data.get('processes', {}).items():
        base = '/processes/' + pointer_part(pid)
        for i, thread in enumerate(process.get('threads') or []):
            ref = base + '/threads/' + str(i)
            add(indexes['threads_by_tid'], thread.get('tid'), ref)
            add(indexes['threads_by_current_file'], thread.get('current_fd', {}).get('file_address'), ref)
            for link in thread.get('syscall_details', {}).get('fd_links', []):
                add(indexes['threads_by_current_file'], link.get('file_address'), ref)
            add(indexes['threads_by_mm'], thread.get('mm_address'), ref)
            if thread.get('pid_namespace_inum') is not None and thread.get('namespace_tid') is not None:
                add(indexes['threads_by_namespace_tid'].setdefault(str(thread['pid_namespace_inum']), {}),
                    thread['namespace_tid'], ref)
        for i, space in enumerate(process.get('address_spaces') or []):
            add(indexes['address_spaces_by_mm'], space.get('mm_address'), base + '/address_spaces/' + str(i))
        for section in ('files', 'network', 'ipc'):
            for i, file in enumerate(process.get(section) or []):
                ref = base + '/' + section + '/' + str(i)
                address = file.get('file_address')
                add(indexes['file_uses_by_file'], address, ref)
                if section == 'network':
                    # In schema 7 most socket values live in /files. Preserve
                    # lookup paths for any differing per-process observation.
                    add(indexes['sockets_by_sk'], file.get('sk_address'), ref)
                    for j, flow in enumerate(file.get('subflows') or []):
                        add(indexes['sockets_by_sk'], flow.get('sk_address'), ref + '/subflows/' + str(j))
                if not address or address not in data.get('files', {}):
                    continue
                descriptors = ([resolve_pointer(data, pointer) for pointer in file.get('fd_refs', [])]
                               if data.get('schema_version') == 7 else file.get('descriptors', []))
                for descriptor in descriptors:
                    table = descriptor.get('files_struct')
                    if not table or table == '0x0':
                        continue
                    for fd in descriptor.get('fds', []):
                        add(indexes['fd_bindings'].setdefault(table, {}), fd, '/files/' + pointer_part(address))
    for i, mapping in enumerate(data.get('file_mappings', [])):
        ref = '/file_mappings/' + str(i)
        address = mapping.get('file_address')
        add(indexes['file_mappings_by_file'], address, ref)
        inode = data.get('files', {}).get(address, {}).get('inode_address')
        add(indexes['file_mappings_by_inode'], inode, ref)
    return indexes


def find_memory_regions(data, mm_address, address, length=1):
    """Find overlapping observed VMAs. Return None when that mm is unavailable.

    Matches remain full evidence rows with source pointers. Check each address
    space's errors and global coverage before treating a gap as unmapped.
    """
    if data.get('schema_version') not in (5, 6, 7):
        raise ValueError('Expected schema_version 5, 6 or 7')
    lo = int(address, 16) if isinstance(address, str) else address
    if not isinstance(lo, int) or not isinstance(length, int) or not 0 <= lo < 1 << 64 or not 0 <= length <= (1 << 64) - lo:
        raise ValueError('Invalid address interval')
    mm = hex(int(mm_address, 16)) if isinstance(mm_address, str) else hex(mm_address)
    indexes = data.get('indexes')
    if indexes is None:
        indexes = build_indexes(data)
    if indexes.get('version') != 1:
        raise ValueError('Unsupported indexes version')
    refs = indexes['address_spaces_by_mm'].get(mm)
    if not refs:
        return None
    result = []
    for ref in refs:
        space = resolve_pointer(data, ref)
        for i, vma in enumerate(space.get('mappings') or []):
            if length and int(vma['start'], 16) < lo + length and lo < int(vma['end'], 16):
                result.append({'json_pointer': ref + '/mappings/' + str(i), 'region': vma})
    return result


def io_request(thread):
    """Describe verified syscall ABI roles without following user pointers.

    This is a lazily derived view, not another copy in the persisted graph.
    Legacy JSON without the verification status cannot prove a verified call.
    """
    if thread.get('syscall_status') != 'verified_saved_context':
        return None
    kind = IO_REQUESTS.get(thread.get('syscall'))
    if kind is None:
        return None
    direction, form = kind
    args = thread.get('syscall_arguments') or {}
    request = {'direction': direction, 'buffer_form': form,
               'buffer_role': 'destination' if direction == 'resource_to_user' else 'source',
               'requested_bytes': None, 'result_status': 'not_observed',
               'completed_bytes': None, 'contents_status': 'not_read'}
    if form == 'direct':
        request.update(address=args.get('buffer_address'), requested_bytes=args.get('count'))
    elif form == 'iovec':
        request.update(descriptor_address=args.get('iov_address'), descriptor_count=args.get('iov_count'),
                       descriptor_status='user_memory_not_read')
    else:
        request.update(descriptor_address=args.get('message_header_address'),
                       descriptor_status='user_memory_not_read')
    if 'file_offset' in args:
        request['resource_file_offset'] = args['file_offset']
    return request


def resolve_call(data, host_pid, host_tid):
    """Return an evidence-reference view for one thread in one selected process.

    No Core, symbol-file variables, language assumptions, new dump reads or
    target expansion. FD binding is the observed table entry, not a recovered
    file reference pinned by the blocked syscall. Source errors remain visible.
    """
    if data.get('schema_version') not in (5, 6, 7):
        raise ValueError('Expected schema_version 5, 6 or 7')
    for value in (host_pid, host_tid):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError('Use positive integer host PID and host TID')
    pid = str(host_pid)
    process = data.get('processes', {}).get(pid)
    if process is None:
        raise KeyError('Process is not in the detailed analysis: ' + pid)
    if process.get('threads') is None:
        raise ValueError('Thread analysis is unavailable for process ' + pid)
    matches = [(i, t) for i, t in enumerate(process.get('threads') or []) if t.get('tid') == host_tid]
    if len(matches) != 1:
        raise ValueError(f'Expected one observed thread in process {pid}; found {len(matches)}')
    index, thread = matches[0]
    process_ref = '/processes/' + pointer_part(pid)
    base = process_ref + '/threads/' + str(index)
    verified = thread.get('syscall_status') == 'verified_saved_context'
    result = {'host_pid': host_pid, 'host_tid': host_tid,
        'capture_ref': '/capture', 'process_ref': process_ref, 'thread_ref': base,
        'coverage_ref': '/coverage', 'context_status': thread.get('context_status', 'not_recorded'),
        'syscall_status': thread.get('syscall_status', 'not_recorded'),
        'result_status': 'not_observed', 'request': io_request(thread),
        'links': {}, 'errors': [], 'error_refs': []}
    for location, record, names in ((base, thread, ('errors', 'identity_errors')),
                                     (process_ref, process, ('errors', 'identity_errors'))):
        for name in names:
            if record.get(name):
                result['error_refs'].append(location + '/' + name)
    links = result['links']
    buffer_content = data.get('contents', {}).get('user_buffers', {}).get(pid, {}).get(str(host_tid))
    if buffer_content is not None:
        links['buffer_contents_ref'] = '/contents/user_buffers/' + pid + '/' + str(host_tid)
        if result['request'] is not None:
            result['request']['contents_status'] = ('current_memory_read' if buffer_content.get('buffer_recovered_bytes')
                                                     else 'unavailable_in_collected_memory')
    for key in ('saved_registers', 'kernel_frames', 'saved_syscall_number', 'saved_syscall_name', 'syscall_abi'):
        if key in thread:
            links[key + '_ref'] = base + '/' + key
    mm_field = 'syscall_mm_address' if verified and 'syscall_mm_address' in thread else 'mm_address'
    mm = thread.get(mm_field)
    if mm_field in thread:
        links['mm_ref'] = base + '/' + mm_field
        links['address_space_refs'] = [process_ref + '/address_spaces/' + str(i)
            for i, space in enumerate(process.get('address_spaces') or [])
            if mm is not None and space.get('mm_address') == mm]
    if not verified:
        return result
    if 'syscall_raw_arguments' in thread:
        links['raw_arguments_ref'] = base + '/syscall_raw_arguments'
    if 'syscall_details' in thread:
        links['syscall_details_ref'] = base + '/syscall_details'
        links['argument_resource_refs'] = [base + '/syscall_details/fd_links/' + str(i)
            for i, row in enumerate(thread['syscall_details'].get('fd_links', [])) if row.get('file_address')]
    if thread.get('syscall_arguments') is not None:
        links['arguments_ref'] = base + '/syscall_arguments'
    for key in ('current_directory', 'path_lookup', 'target_processes'):
        if key in thread:
            links[key + '_ref'] = base + '/' + key
    for key in ('current_fd', 'directory_fd'):
        if key not in thread:
            continue
        observed = thread[key]
        entry = {'binding_ref': base + '/' + key, 'status': observed.get('status', 'not_recorded'),
                 'pinned_syscall_file_verified': False, 'file_ref': None, 'use_refs': [], 'relation_refs': {}}
        if observed.get('errors'):
            result['error_refs'].append(base + '/' + key + '/errors')
        address = observed.get('file_address')
        if address in data.get('files', {}):
            entry['file_ref'] = '/files/' + pointer_part(address)
            observations = []
            for group in ('files', 'network', 'ipc'):
                for i, binding in enumerate(process.get(group) or []):
                    if binding.get('file_address') == address:
                        use_ref = process_ref + '/' + group + '/' + str(i)
                        entry['use_refs'].append(use_ref)
                        observations.append((use_ref, binding))
            # Per-process observations override common rows, just as resolve_file
            # does. Keep peer references and tuple candidates in separate fields.
            common = data['files'][address]
            for use_ref, binding in observations or [(entry['file_ref'], common)]:
                for field in ('peers', 'peer_candidates', 'bound_endpoint_candidates', 'conntrack',
                              'endpoints', 'owner_refs', 'same_open_file_owner_refs', 'same_inode_owner_refs',
                              'owners', 'same_open_file_owners', 'same_inode_owners', 'data'):
                    source_ref, source_row = (use_ref, binding) if field in binding else (entry['file_ref'], common)
                    if source_row.get(field):
                        ref = source_ref + '/' + field
                        values = entry['relation_refs'].setdefault(field, [])
                        if ref not in values:
                            values.append(ref)
        elif address:
            result['errors'].append('Referenced file is absent from the resource table: ' + address)
        links[key] = entry
    for key in ('buffer_memory_regions', 'current_memory_regions'):
        if key not in thread:
            continue
        regions = thread[key]
        view = {'status': 'unavailable' if regions is None else 'observed_intersections',
                'regions_ref': base + '/' + key, 'backing_file_refs': [],
                'coverage_ref': '/coverage/memory'}
        for region in regions or []:
            address = region.get('file_address')
            if address in data.get('files', {}):
                ref = '/files/' + pointer_part(address)
                if ref not in view['backing_file_refs']:
                    view['backing_file_refs'].append(ref)
        links[key] = view
    return result


# ---- JSON construction ----
IDENTITY = ('process_name', 'host_pid', 'host_ppid', 'namespace_pid',
    'pid_namespace_inum', 'container_id', 'pod_uid', 'cgroup',
    'start_boottime_ns', 'task_address')
FILE = ('file_address', 'inode_address', 'inode', 'superblock_address',
    'access_mode', 'flags', 'position', 'unlinked', 'link_count', 'path', 'device',
    'filesystem_magic', 'socket_address', 'sk_address', 'pipe_address',
    'mapping_address', 'inode_mapping_address', 'size')
REF = ('pid', 'fds', 'tids', 'files_struct', 'file_address', 'parent_sk_addresses')
VMA = ('start', 'end', 'vma_address', 'file_address', 'file_page_offset', 'flags', 'permissions')


def pick(row, fields):
    return {k: row[k] for k in fields if k in row}


def read_errors(row):
    errors = list(row.get('errors', []))
    for name in ('error', 'path_error', 'subflow_error'):
        if row.get(name):
            errors.append({'field': name, 'error': row[name]})
    return errors


def with_errors(out, row):
    errors = read_errors(row)
    if errors:
        out['errors'] = errors
    return out


def referenced_pids(data):
    """Only host process references in emitted evidence, never namespace arguments.

    Do not traverse coverage/errors or the unfiltered node identity catalogue.
    Internal owner scans remain node-wide to discover relationships to targets.
    """
    result = {int(pid) for pid in data.get('processes', {})}
    result.update(data.get('target_pids', []))
    pending = [data.get(key, {}) for key in ('processes', 'files', 'file_mappings', 'fd_bindings')]
    fields = {'pid', 'host_pid', 'host_ppid', 'tracer_pid', 'tracee_pid'}
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                if key in ('syscall_arguments', 'arguments', 'structures', 'memory_reads'):
                    continue  # User arguments/bytes are not observed host identities.
                if key in fields and isinstance(item, int) and not isinstance(item, bool):
                    result.add(item)
                elif key == 'children' and isinstance(item, list):
                    result.update(pid for pid in item if isinstance(pid, int) and not isinstance(pid, bool))
                elif isinstance(item, (dict, list)):
                    pending.append(item)
        elif isinstance(value, list):
            pending.extend(value)
    return result


def share_resource_records(data):
    """Store each file's common state once; preserve differing observations.

    A process keeps its FD bindings and any fields that differ from the shared
    record. Equal FD-owner rows are referenced, never inferred from an inode.
    """
    groups = {}
    for process in data['processes'].values():
        for section in ('files', 'network', 'ipc'):
            for record in process.get(section) or []:
                groups.setdefault(record['file_address'], []).append(record)
    for address, records in groups.items():
        common = data['files'].setdefault(address, {'file_address': address})
        owners = []
        for record in records:
            for owner in record.get('descriptors', []) + record.get('same_open_file_owners', []):
                if owner not in owners:
                    owners.append(owner)
        common['owners'] = owners
        for record in records:
            binding = {'file_address': address, 'descriptors': record.get('descriptors', [])}
            for key, value in record.items():
                if key in ('file_address', 'descriptors', 'same_open_file_owners'):
                    continue
                if key not in common:
                    common[key] = value
                elif common[key] != value:
                    binding[key] = value
            # Owner indexes normally have one common observation. If a partial
            # or different observation is supplied, do not widen its scope.
            own_pids = {r.get('pid') for r in record.get('descriptors', [])}
            expected = [r for r in owners if r.get('pid') not in own_pids]
            if record.get('same_open_file_owners', []) != expected:
                binding['same_open_file_owners'] = record.get('same_open_file_owners', [])
            record.clear()
            record.update(binding)

    import json
    bindings, seen = [], {}
    fields = {'descriptors': 'fd_refs', 'same_open_file_owners': 'same_open_file_owner_refs',
        'same_inode_owners': 'same_inode_owner_refs', 'fd_references': 'fd_reference_refs',
        'receiver_owners': 'receiver_owner_refs', 'connected_peer_owners': 'connected_peer_owner_refs'}

    def intern(rows):
        refs = []
        for row in rows:
            key = json.dumps(row, sort_keys=True, separators=(',', ':'))
            if key not in seen:
                seen[key] = len(bindings)
                bindings.append(row)
            refs.append('/fd_bindings/' + str(seen[key]))
        return refs

    def visit(value):
        if isinstance(value, list):
            for item in value:
                visit(item)
        elif isinstance(value, dict):
            for key, item in list(value.items()):
                replacement = fields.get(key)
                # VMA/address-space ownership is not an FD binding.
                if key == 'owners' and 'mm_address' not in value:
                    replacement = 'owner_refs'
                if replacement:
                    value.pop(key)
                    value[replacement] = intern(item)
                else:
                    visit(item)

    visit(data['processes'])
    visit(data['files'])
    data['fd_bindings'] = bindings


class KernelData:
    def __init__(self, raw):
        self.raw = raw
        self.catalog = raw.get('process_index', {})

    @staticmethod
    def refs(rows):
        result, seen = [], set()
        for row in rows:
            item = pick(row, REF)
            key = (item.get('pid'), item.get('files_struct'), item.get('file_address'),
                tuple(item.get('fds', [])), tuple(item.get('tids', [])), tuple(item.get('parent_sk_addresses', [])))
            if key not in seen:
                seen.add(key)
                result.append(item)
        return result

    @staticmethod
    def vma(row):
        out = pick(row, VMA)
        if 'permissions' in row:
            out['permissions'] = pick(row['permissions'], ('read', 'write', 'execute'))
        if 'mapping_mode' in row:
            out['shared'] = row['mapping_mode'] == 'shared'
        return with_errors(out, row)

    def kernel_data(self, row):
        if not row:
            return None
        out = pick(row, ('status', 'reason', 'limit', 'limits', 'truncated', 'source', 'kind', 'receive_unread_bytes', 'send_not_sent_bytes', 'send_unacknowledged_bytes',
            'peer_receive_window_bytes', 'queued_bytes', 'consumed_residual_bytes', 'tmp_page', 'head', 'tail', 'counter',
            'buffers', 'sequence', 'sequences', 'ready_list_count', 'overflow_transfer_active',
            'watch_count', 'watches', 'clockid', 'clock_name', 'interval_ns', 'softexpires_ns', 'ticks', 'expired', 'hrtimer_state'))
        if 'interests' in row:
            out['interests'] = [pick(r, ('registered_fd', 'file_address', 'event_mask', 'on_ready_list', 'user_data'))
                for r in row['interests']]
        if 'watches' in row:
            out['watches'] = [pick(w, ('mark_address', 'wd', 'object_type', 'object_address', 'inode', 'event_mask', 'events', 'watched_path', 'path_error'))
                for w in row['watches']]
        if 'buffers' in row:
            out['buffers'] = [pick(b, ('page', 'offset', 'length')) for b in row['buffers']]
        for key in ('sequence', 'sequences'):
            if key in row:
                out[key] = pick(row[key], ('copied_seq', 'rcv_nxt', 'write_seq', 'snd_nxt', 'snd_una', 'snd_wnd', 'packets_out'))
        return with_errors(out, row)

    def file(self, row, bindings=False):
        out = pick(row, FILE)
        if 'mode' in row:
            out['mode'] = int(row['mode'], 8) if isinstance(row['mode'], str) else row['mode']
        if 'filesystem_magic' in row:
            value = row['filesystem_magic']
            out['filesystem_magic'] = int(value, 16) if isinstance(value, str) else value
        if 'device' in row:
            out['device'] = pick(row['device'], ('major', 'minor'))
        if bindings:
            for name in ('descriptors', 'same_open_file_owners', 'same_inode_owners'):
                out[name] = self.refs(row.get(name, []))
        if 'current_fd_references' in row or 'current_fd_owners' in row:
            out['fd_references'] = self.refs(row.get('current_fd_references', row.get('current_fd_owners', [])))
        if 'kernel_data' in row:
            out['data'] = self.kernel_data(row['kernel_data'])
        return with_errors(out, row)

    def peer(self, row):
        return {'sk_address': row.get('sk_address'), 'owners': self.refs(row.get('owners', []))}

    @staticmethod
    def endpoint_tuple(values):
        protocol, source_ip, source_port, destination_ip, destination_port = values
        return {'protocol': {'tcp': 6, 'udp': 17}.get(protocol, protocol),
            'source': {'address': source_ip, 'port': source_port},
            'destination': {'address': destination_ip, 'port': destination_port}}

    def socket(self, row, binding=True):
        out = self.file(row, binding) if binding else pick(row, ('sk_address',))
        out.update(pick(row, ('family', 'socket_type', 'netns_address', 'net_namespace_inum',
            'local', 'remote', 'name_bytes_hex', 'bound_device_index', 'selected_source_address',
            'raw_ipv6_addresses', 'ipv6_only', 'receive_queue_packets', 'write_queue_packets',
            'peer_sk_address', 'peer_pid', 'peer_cred', 'family_name', 'netlink', 'packet')))
        if 'state_number' in row:
            out['state'] = row['state_number']
        if 'socket_protocol_number' in row:
            out['protocol'] = row['socket_protocol_number']
        for key in ('local', 'remote'):
            if key in row:
                out[key] = pick(row[key], ('address', 'port'))
        if 'raw_ipv6_addresses' in row:
            out['raw_ipv6_addresses'] = pick(row['raw_ipv6_addresses'], ('local', 'remote'))
        direct, candidates = [], []
        for peer in row.get('peers', []):
            (direct if peer.get('method') == 'unix_peer_pointer' else candidates).append(self.peer(peer))
        out['peers'], out['peer_candidates'] = direct, candidates
        out['conntrack'] = []
        for ct in row.get('conntrack', []):
            item = pick(ct, ('address', 'netns_address', 'zone', 'status_bits'))
            item.update(original=self.endpoint_tuple(ct['original']), reply=self.endpoint_tuple(ct['reply']),
                peer_candidates=[self.peer(p) for p in ct.get('peer_candidates', [])])
            out['conntrack'].append(item)
        out['bound_endpoint_candidates'] = [
            {**pick(c, ('sk_address', 'local', 'remote', 'destination', 'netns_address', 'net_namespace_inum')),
             'owners': self.refs(c.get('owners', []))} for c in row.get('bound_endpoint_candidates', [])]
        if row.get('socket_protocol_number') == 262:
            out['subflows'] = ([self.socket(p, False) for p in row.get('mptcp_subflows', [])]
                if row.get('subflow_status') in ('read', 'partial') else None)
        if 'kernel_data' in row:
            out['data'] = self.kernel_data(row['kernel_data'])
        return with_errors(out, row)

    def pipe(self, row):
        out = self.file(row, True)
        out['endpoints'] = [{**pick(e, ('file_address', 'read_end', 'write_end')),
            'owners': self.refs(e.get('owners', []))} for e in row.get('endpoints', [])]
        return out

    @staticmethod
    def thread(row):
        out = pick(row, ('tid', 'task_address', 'state_bits', 'on_cpu', 'saved_registers', 'kernel_frames',
            'namespace_tid', 'pid_namespace_inum', 'start_boottime_ns', 'mm_address', 'identity_errors',
            'unwind_stop', 'unwinder', 'saved_syscall_number', 'saved_syscall_name', 'syscall_abi'))
        out['context_status'] = row.get('status', 'not_recorded')
        out['syscall_status'] = row.get('syscall_status', 'not_available')
        if 'saved_registers' in row:
            out['saved_registers'] = pick(row['saved_registers'], ('orig_ax', 'ip', 'sp', 'cs', 'di', 'si', 'dx', 'r10', 'r8', 'r9'))
        if 'kernel_frames' in row:
            out['kernel_frames'] = [pick(f, ('ip', 'sp', 'bp', 'function', 'unwinder')) for f in row['kernel_frames']]
        verified = row.get('syscall_status') == 'verified_saved_context'
        out['syscall'] = row.get('syscall', {}).get('number') if verified else None
        if verified:
            for key in ('syscall_raw_arguments', 'syscall_argument_status', 'syscall_details'):
                if key in row:
                    out[key] = row[key]
            out['syscall_name'] = row.get('syscall', {}).get('name')
        if verified and 'syscall_mm_address' in row:
            out['syscall_mm_address'] = row['syscall_mm_address']
        target = row.get('wait_target', {}) if verified else {}
        if target.get('fd') is not None:
            out['current_fd'] = with_errors(pick(target, ('fd', 'file_address', 'files_struct', 'status')), target)
        if 'user_address' in target and target.get('status'):
            out['wait_status'] = target['status']
        if target.get('owner_status'):
            out['wait_owner_status'] = target['owner_status']
        if 'user_address' in target:
            out['syscall_arguments'] = pick(target, ('user_address', 'operation'))
        if verified and 'syscall_arguments' in row:
            out.setdefault('syscall_arguments', {}).update(row['syscall_arguments'])
            for name in ('syscall_mm_address', 'current_directory'):
                if name in row:
                    out[name] = row[name]
            if 'directory_fd' in row:
                out['directory_fd'] = with_errors(pick(row['directory_fd'], ('fd', 'file_address', 'files_struct', 'status')), row['directory_fd'])
            if 'path_lookup' in row:
                out['path_lookup'] = row['path_lookup']
            if 'target_processes' in row:
                out['target_processes'] = [pick(p, ('pid', 'tid', 'task_address', 'namespace_tid', 'pid_namespace_inum'))
                    for p in row['target_processes']] if row['target_processes'] is not None else None
            if 'current_memory_regions' in row:
                out['current_memory_regions'] = row['current_memory_regions']
            if 'buffer_memory_regions' in row:
                out['buffer_memory_regions'] = ([pick(r, ('mm_address', 'vma_address', 'start', 'end',
                    'buffer_offset', 'flags', 'file_address', 'mapped_file_offset'))
                    for r in row['buffer_memory_regions']] if row['buffer_memory_regions'] is not None else None)
        return with_errors(out, row)

    def spaces(self, process, pid):
        spaces = {}
        for row in process.get('memory', {}).get('address_spaces', []):
            spaces[row['mm_address']] = with_errors({**pick(row, ('mm_address', 'thread_ids', 'pgd_physical', 'owners')),
                'mappings': [self.vma(v) for v in row.get('virtual_regions', [])]}, row)
        for address, row in self.raw.get('file_mapping_index', {}).get('address_spaces', {}).items():
            owner = next((o for o in row['owners'] if o['pid'] == pid), None)
            if owner is not None and address not in spaces:
                spaces[address] = {'mm_address': address, 'thread_ids': owner['thread_ids'],
                    'mappings': [self.vma(v) for v in row.get('virtual_regions', [])]}
        for row in process.get('execution', {}).get('address_spaces', []):
            target = spaces.setdefault(row['mm_address'], {**pick(row, ('mm_address', 'thread_ids')),
                'mappings': [self.vma(v) for v in row.get('mappings', [])]})
            target.update(pick(row, ('executable_file', 'vdso_address')))
            if row.get('errors'):
                target.setdefault('errors', []).extend(row['errors'])
        return list(spaces.values())

    def memory(self, row):
        if row is None or row.get('physical_sharing_enabled') is False:
            return None
        profiles = []
        for p in row.get('permission_profiles', []):
            profile = pick(p, ('local_leaf_page_bytes', 'peer_leaf_page_bytes'))
            for key in ('local_page_permissions', 'peer_page_permissions'):
                if key in p:
                    profile[key] = pick(p[key], ('writable', 'user_accessible', 'executable', 'protection_key'))
            profiles.append(profile)
        out = {'permission_profiles': profiles, 'shared_regions': []}
        for region in row.get('shared_regions', []):
            item = {**self.vma(region), **pick(region, ('mm_address', 'thread_ids')), 'peers': []}
            for peer in region.get('peers', []):
                item['peers'].append({**self.vma(peer), **pick(peer, ('pid', 'mm_address', 'thread_ids')),
                    'ranges': [[r['local_start'], r['peer_start'], r['page_count'],
                        r['permission_profile'], r['physical_runs']] for r in peer.get('ranges', [])]})
            out['shared_regions'].append(item)
        return with_errors(out, row)

    def pending(self, row):
        if row is None:
            return None
        messages = {}
        for m in row.get('queued_transfers', []) + row.get('credential_linked_transfers', []):
            item = pick(m, ('message_address', 'receiver_sk_address', 'credential_uid', 'credential_gid',
                'file_addresses', 'length', 'data_len', 'consumed'))
            item.update(receiver_owners=self.refs(m.get('receiver_owners', [])),
                connected_peer_owners=self.refs(m.get('connected_peer_owners', [])),
                credential=pick(m.get('credential', {}), ('pid_object', 'processes', 'host_tid')))
            if 'processes' in item['credential']:
                item['credential']['processes'] = [pick(p, ('pid', 'tid')) for p in item['credential']['processes']]
            messages[m['message_address']] = item
        rings = [{**pick(r, ('ring_file_address', 'context_address', 'capacity', 'slots')),
            'owners': self.refs(r.get('owners', []))} for r in row.get('registered_rings', [])]
        for ring in rings:
            ring['slots'] = [pick(s, ('slot', 'file_address', 'node_address', 'tag_bits')) for s in ring['slots']]
        return {'scm_messages': list(messages.values()), 'registered_files': rings}

    def process(self, row, pid):
        out = pick(self.catalog.get(str(pid), row), IDENTITY)
        out['host_pid'] = pid
        eligible = row.get('status') not in ('manifest_identity_unverified', 'not_found_in_task_walk')
        scope = self.raw.get('scope', {})
        spaces_enabled = scope.get('memory', {}).get('enabled') or scope.get('execution', {}).get('enabled')
        out.update(fd_tables=[{'files_struct': t['files_struct'], 'users': [pick(u, ('pid', 'tid'))
            for u in t.get('users', [])]} for t in row.get('shared_fd_tables', [])] if eligible else None,
            files=[self.file(f, True) for f in row.get('files', [])] if eligible else None,
            network=[self.socket(s) for s in row.get('network', [])] if eligible else None,
            ipc=[self.pipe(p) for p in row.get('ipc', [])] if eligible else None,
            threads=[self.thread(t) for t in row['activity']['threads']] if row.get('activity') else None,
            address_spaces=self.spaces(row, pid) if eligible and spaces_enabled else None,
            shared_memory=self.memory(row.get('memory')),
            pending_resources=self.pending(row.get('pending_resources')))
        out['ptrace'] = [pick(r, ('tracee_pid', 'tracee_tid', 'tracer_pid', 'tracer_tid',
            'task_address', 'tracer_task_address')) for r in row['execution'].get('ptrace_links', [])] if row.get('execution') else None
        out['children'] = [c['host_pid'] for c in row['family'].get('children', [])] if 'family' in row else None
        if 'accounting' in row:
            out['accounting'] = row['accounting']
        if 'vfs_dcache' in row:
            out['vfs_dcache'] = row['vfs_dcache']
        if 'network_topology' in row:
            out['network_topology'] = row['network_topology']
        if row.get('identity_evidence', {}).get('errors'):
            out['identity_errors'] = row['identity_evidence']['errors']
        return with_errors(out, row)

    def build(self):
        scope, source = self.raw.get('scope', {}), self.raw.get('input', {})
        files = {}
        for process in self.raw.get('processes', {}).values():
            for name in ('files', 'network', 'ipc'):
                for file in process.get(name, []):
                    if file.get('file_address'):
                        files[file['file_address']] = self.file(file)
        for group in (self.raw.get('file_mapping_index', {}).get('files', {}),
                self.raw.get('execution_file_index', {}), self.raw.get('pending_file_index', {}),
                self.raw.get('activity_file_index', {})):
            for address, file in group.items():
                files[address] = {**files.get(address, {}), **self.file(file)}
        mappings = [{**self.vma(v), **pick(v, ('mm_address', 'owners', 'target_file_addresses'))}
            for v in self.raw.get('file_mapping_index', {}).get('mappings', [])]
        for mapping in mappings:
            mapping['owners'] = [pick(o, ('pid', 'thread_ids')) for o in mapping.get('owners', [])]
        coverage = {'fd_owners_complete': scope.get('owner_index_complete'),
            **pick(scope, ('missing_pids', 'identity_rejected_pids', 'expansion_truncated')),
            'fd_owner_errors': self.raw.get('owner_index_errors', {}),
            'identity_errors': self.raw.get('identity_errors', []),
            'resource_errors': [pick(e, ('file_address', 'sk_address', 'errors')) for name in
                ('resource_decode_errors', 'socket_decode_errors') for e in scope.get(name, [])]}
        for name in ('memory', 'activity', 'pending_resources', 'execution', 'file_mappings'):
            section = scope.get(name, {})
            coverage[name] = pick(section, ('enabled', 'incomplete_owner_pids', 'limit_reached', 'errors', 'owner_index_errors'))
            if section.get('pid_target_index_errors'):
                coverage[name]['pid_target_index_errors'] = section['pid_target_index_errors']
            if section.get('status') == 'partial':
                coverage[name]['complete'] = False
        coverage['file_mappings']['node_scope'] = scope.get('file_mappings', {}).get('owner_scope') == 'node_observed_address_spaces'
        ct = scope.get('conntrack', {})
        coverage['conntrack'] = {'enabled': ct.get('status') != 'disabled' if ct else None,
            'complete': ct.get('status') == 'complete_in_hash' if ct else None, 'errors': ct.get('errors', [])}
        coverage['memory']['physical_sharing_enabled'] = scope.get('memory', {}).get('physical_sharing_enabled')
        if 'contents' in scope:
            coverage['contents'] = {k: v for k, v in scope['contents'].items() if k != 'status'}
            coverage['contents']['complete'] = scope['contents']['status'] != 'partial'
        out = {'schema_version': 7, 'page_size': 4096,
            'capture': {**pick(source.get('capture', {}), ('node', 'boot_id', 'sha256', 'sha256_verified', 'start_ns', 'end_ns', 'atomic', 'timebase')),
                'kernel_dump': source.get('kernel', {}).get('path'), 'isf': source.get('isf'),
                **pick(source, ('clock_ticks_per_second',)),
                'poddump_manifests': [pick(m, ('path', 'sha256', 'node', 'boot_id', 'pod_uid', 'begin_ns', 'end_ns', 'version'))
                    for m in source.get('poddump_manifests', [])]},
            'target_pids': scope.get('target_pids', []),
            'processes': {key: self.process(value, int(key)) for key, value in self.raw.get('processes', {}).items()},
            'files': files, 'file_mappings': mappings, 'coverage': coverage,
            'errors': self.raw.get('errors', [])}
        if 'contents' in self.raw:
            out['contents'] = self.raw['contents']
        if 'network_environment' in self.raw:
            out['network_environment'] = self.raw['network_environment']
        if 'printk_summary' in self.raw:
            out['printk_summary'] = self.raw['printk_summary']
        feature = self.raw.get('analysis_feature')
        if feature:
            out['analysis_feature'] = feature
            sections = {
                'identity': {'children', 'accounting'},
                'network': {'fd_tables', 'network', 'network_topology'},
                'files': {'fd_tables', 'files', 'ipc', 'address_spaces', 'vfs_dcache'},
                'memory': {'address_spaces', 'shared_memory'},
                'activity': {'fd_tables', 'files', 'network', 'ipc', 'threads', 'address_spaces', 'accounting'},
                'pending': {'pending_resources'},
                'execution': {'address_spaces', 'ptrace', 'accounting'},
            }
            optional = {'fd_tables', 'files', 'network', 'ipc', 'threads', 'address_spaces',
                        'shared_memory', 'pending_resources', 'ptrace', 'children',
                        'accounting', 'vfs_dcache', 'network_topology'}
            for process in out['processes'].values():
                for name in optional - sections[feature]:
                    process.pop(name, None)
        share_resource_records(out)
        referenced = referenced_pids(out)
        out['process_index'] = {k: pick(v, IDENTITY) for k, v in self.catalog.items() if int(k) in referenced}
        out['related_pids'] = sorted(referenced - set(out['target_pids']))
        out['expanded_pids'] = sorted({int(pid) for pid in out['processes']} - set(out['target_pids']))
        out['coverage']['expansion_depth'] = scope.get('expansion_depth', 0)
        out['indexes'] = build_indexes(out)
        return out


def build_data(raw, evidence_file=None):
    return KernelData(raw).build()


def resolve_contents(data, file_address=None, host_pid=None, host_tid=None, fd=None):
    """Return original content locations without re-reading or mutating a dump.

    File address refers to struct file, not inode/sk. IO buffers keep the saved
    syscall's current FD reference, rather than silently trusting a later table.
    """
    if file_address is None and host_pid is None:
        raise ValueError('Provide file_address or host_pid')
    if fd is not None:
        if host_pid is None:
            raise ValueError('fd requires host_pid')
        if isinstance(fd, bool) or not isinstance(fd, int) or fd < 0:
            raise ValueError('Use a nonnegative integer FD')
    if host_tid is not None and host_pid is None:
        raise ValueError('host_tid requires host_pid')
    if host_tid is not None and (isinstance(host_tid, bool) or not isinstance(host_tid, int) or host_tid <= 0):
        raise ValueError('Use a positive integer host TID')
    content = data.get('contents')
    if content is None:
        return {'enabled': False, 'resource_refs': [], 'buffer_refs': []}
    selected = set()
    if file_address is not None:
        selected.add(hex(int(file_address, 16)) if isinstance(file_address, str) else hex(file_address))
    binding_refs = None
    if host_pid is not None:
        process = _selected_process(data, host_pid)
        if fd is not None:
            bindings = resolve_fd(data, host_pid, fd, host_tid)['matches']
            bound = {resolve_pointer(data, m['field_refs']['file_address']) for m in bindings}
            if file_address is not None and not selected.issubset(bound):
                raise ValueError('File address is not in the selected FD bindings')
            selected = selected or bound
            binding_refs = [m['binding_ref'] for m in bindings]
        else:
            owned = set()
            for group in ('files', 'network', 'ipc'):
                owned.update(f['file_address'] for f in process.get(group) or [])
            for space in process.get('address_spaces') or []:
                owned.update(v['file_address'] for v in space.get('mappings') or [] if v.get('file_address'))
            pending = process.get('pending_resources') or {}
            for message in pending.get('scm_messages') or []:
                owned.update(message.get('file_addresses') or [])
            for ring in pending.get('registered_files') or []:
                owned.update(slot['file_address'] for slot in ring.get('slots') or [] if slot.get('file_address'))
            if file_address is not None and not selected.issubset(owned):
                raise ValueError('File address is not referenced by the selected process')
            selected = selected or owned
    resource_refs = []
    for group in ('file_cache', 'sockets', 'pipes'):
        for address, record in content.get(group, {}).items():
            if selected.intersection(record.get('file_addresses', [])):
                resource_refs.append('/contents/' + group + '/' + pointer_part(address))
    buffers = []
    for pid, records in content.get('user_buffers', {}).items():
        if host_pid is not None and int(pid) != host_pid:
            continue
        for tid, record in records.items():
            if host_tid is not None and int(tid) != host_tid:
                continue
            if fd is not None and record.get('fd') != fd:
                continue
            current_file = (record.get('current_fd') or {}).get('file_address')
            if (file_address is None and fd is None) or current_file in selected or (
                    fd is not None and file_address is None and current_file is None):
                buffers.append('/contents/user_buffers/' + pid + '/' + tid)
    return {'enabled': True, 'resource_refs': resource_refs, 'buffer_refs': buffers,
            **({'binding_refs': binding_refs} if binding_refs is not None else {}),
            'limits_ref': '/contents/limits', 'capture_ref': '/capture'}


def content_spans(record):
    """Decode only adjacent recovered extents; gaps/packets/storage never merge.

    Bytes stay exact (data_hex); UTF-8 text is supplied only when lossless.
    This does not decrypt TLS or infer HTTP requests from arbitrary strings.
    """
    spans = []
    for extent in record.get('extents', []):
        if extent.get('status') != 'recovered':
            continue
        storage = 'socket_payload' if extent.get('packet_address') else extent.get('storage')
        key = (extent.get('packet_address'), extent.get('queue'), storage)
        raw = bytes.fromhex(extent['data_hex'])
        if spans and spans[-1]['_key'] == key and spans[-1]['offset'] + spans[-1]['length'] == extent['offset']:
            spans[-1]['data_hex'] += raw.hex()
            spans[-1]['length'] += len(raw)
        else:
            spans.append({'offset': extent['offset'], 'length': len(raw), 'data_hex': raw.hex(), '_key': key,
                          **pick(extent, ('packet_address', 'queue')),
                          **({'storage': storage} if storage is not None else {})})
    for span in spans:
        span.pop('_key')
        try:
            span['text_utf8'] = bytes.fromhex(span['data_hex']).decode('utf-8')
        except UnicodeDecodeError:
            pass
    return spans


def socket_streams(record):
    """TCP sequence assembly with unknown gaps and conflicting overlap excluded.

    Queue snapshots are not a complete connection history. This projection is
    calculated on request; raw packet/source records remain the saved evidence.
    """
    seq = record.get('sequences')
    if not seq:
        raise ValueError('TCP sequence metadata required')
    result = {}
    for name, base_name, end_name, roles in (
        ('receive', 'copied_seq', 'rcv_nxt', {'receive_unread', 'receive_out_of_order'}),
        ('transmit', 'snd_una', 'write_seq', {'send_queue', 'retransmit_queue'})):
        base = seq[base_name]
        expected = (seq[end_name] - base) & 0xffffffff
        if expected >= 1 << 31:
            raise ValueError('Invalid TCP sequence interval')
        pieces, errors = [], []
        for packet in record.get('packets', []):
            if packet.get('queue') not in roles or 'payload_seq' not in packet:
                continue
            relative = (packet['payload_seq'] - base) & 0xffffffff
            if relative >= 1 << 31:
                relative -= 1 << 32
            # A queued skb can start before copied_seq/snd_una while still
            # containing unread/unacknowledged bytes after that boundary.
            if relative + packet.get('payload_length', 0) <= 0:
                continue
            expected = max(expected, relative + packet.get('payload_length', 0))
            for index in packet.get('extent_indices', []):
                extent = record['extents'][index]
                if extent.get('status') == 'recovered':
                    raw = bytes.fromhex(extent['data_hex'])
                    lo = relative + extent['offset']
                    if lo < 0:
                        raw = raw[-lo:]
                        lo = 0
                    if not raw:
                        continue
                    pieces.append((lo, lo + len(raw), raw, index))
        events = {}
        for i, (lo, hi, raw, source) in enumerate(pieces):
            events.setdefault(lo, [[], []])[0].append(i)
            events.setdefault(hi, [[], []])[1].append(i)
        events.setdefault(0, [[], []])
        events.setdefault(expected, [[], []])
        points, active, spans, gaps, conflicts = sorted(events), set(), [], [], []
        for n, lo in enumerate(points[:-1]):
            starts, ends = events[lo]
            active.difference_update(ends)
            active.update(starts)
            hi = points[n + 1]
            if not active:
                gaps.append({'offset': lo, 'length': hi - lo})
                continue
            candidates = [(pieces[i][2][lo - pieces[i][0]:hi - pieces[i][0]], pieces[i][3]) for i in sorted(active)]
            raw = candidates[0][0]
            if any(other != raw for other, _ in candidates):
                conflicts.append({'offset': lo, 'length': hi - lo, 'extent_indices': [s for _, s in candidates]})
                continue
            if spans and spans[-1]['offset'] + spans[-1]['length'] == lo:
                spans[-1]['length'] += len(raw)
                spans[-1]['data_hex'] += raw.hex()
                spans[-1]['extent_indices'].extend(s for _, s in candidates)
            else:
                spans.append({'offset': lo, 'length': len(raw), 'data_hex': raw.hex(), 'extent_indices': [s for _, s in candidates]})
        for span in spans:
            span['extent_indices'] = sorted(set(span['extent_indices']))
            span['seq'] = (base + span['offset']) & 0xffffffff
            try:
                span['text_utf8'] = bytes.fromhex(span['data_hex']).decode('utf-8')
            except UnicodeDecodeError:
                pass
        result[name] = {'sequence_base': base, 'sequence_interval_length': expected,
                        'spans': spans, 'gaps': gaps, 'conflicts': conflicts, 'errors': errors}
    return result


# ---- Terminal tree ----


def safe(value):
    """Keep evidence strings on one terminal line, including hostile paths."""
    if value is None:
        return 'unknown / not provided'
    text = str(value)
    return ''.join(('\\u%04x' % ord(c)) if unicodedata.category(c) in ('Cc', 'Cf') else c for c in text)


def node(label, children=None):
    return (safe(label), children or [])


def render_tree(data, pids=None):
    """Render selected detailed processes, without new reads or data mutation.

    All resource uses are shown; memory regions are counted rather than dumped.
    File-mapping owners and current call buffer region counts remain visible.
    """
    if data.get('schema_version') not in (5, 6, 7):
        raise ValueError('Tree requires schema_version 5, 6 or 7')
    selected = list(data.get('processes', {})) if pids is None else [str(pid) for pid in pids]
    if any(pid not in data.get('processes', {}) for pid in selected):
        raise ValueError('Tree PID is not a detailed process in this JSON')
    catalog = data.get('process_index', {})

    def person(pid):
        record = catalog.get(str(pid), {})
        return f'PID {safe(pid)} ({safe(record.get("process_name"))})'

    def owners(label, rows):
        labels = list(dict.fromkeys(f'{person(row.get("pid"))} FD={row.get("fds", [])}' for row in rows))
        return node(f'{label}: ' + ('; '.join(labels) if labels else 'owner unknown'))

    def endpoint(value):
        if not isinstance(value, dict):
            return safe(value)
        return f'{safe(value.get("address"))}:{safe(value.get("port"))}'

    def resource(binding, pid, section):
        f = resolve_file(data, binding, pid=int(pid))
        descriptors = f.get('descriptors', [])
        fds = sorted({fd for row in descriptors for fd in row.get('fds', [])})
        address = f.get('file_address')
        children = []
        title = f.get('path') or f'file {address}'
        if len({r.get('files_struct') for r in descriptors}) > 1:
            children.append(node('Descriptor table bindings: ' + '; '.join(
                f'TID={r.get("tids", [])} FD={r.get("fds", [])}' for r in descriptors)))
        if section == 'network':
            family = {1: 'UNIX', 2: 'IPv4', 10: 'IPv6'}.get(f.get('family'), f.get('family'))
            protocol = {6: 'TCP', 17: 'UDP'}.get(f.get('protocol'), '')
            title = f'{family} {protocol}'.strip()
            if f.get('protocol') == 6 and f.get('state') in (1, 10):
                title += ' ' + {1: 'ESTABLISHED', 10: 'LISTEN'}[f['state']]
            if 'local' in f or 'remote' in f:
                children.append(node(f'{endpoint(f.get("local"))} -> {endpoint(f.get("remote"))}'))
            for peer in f.get('peers', []):
                children.append(owners('Peer (observed socket reference)', peer.get('owners', [])))
            def candidates(rows, label):
                if rows:
                    children.append(owners(label, [o for candidate in rows for o in candidate.get('owners', [])]))
            candidates(f.get('peer_candidates', []), 'Peer candidate (address comparison)')
            candidates(f.get('bound_endpoint_candidates', []), 'Bound candidate (peer unconfirmed)')
            for ct in f.get('conntrack', []):
                candidates(ct.get('peer_candidates', []), 'Peer candidate (NAT comparison)')
            if f.get('subflows'):
                children.append(node(f'MPTCP subflows: {len(f["subflows"])} (subflow details in JSON)'))
        elif section == 'ipc':
            title = 'Pipe'
        elif f.get('unlinked') is True:
            title += ' (unlinked)'
        for key, label in (('same_open_file_owners', 'Shared open file'), ('same_inode_owners', 'Same inode / separate open')):
            if f.get(key) and section != 'ipc':
                children.append(owners(label, f[key]))
        for end in f.get('endpoints', []):
            direction = '/'.join(label for key, label in (('read_end', 'Read end'), ('write_end', 'Write end')) if end.get(key))
            children.append(owners(direction or 'Pipe end', end.get('owners', [])))
        state = f.get('data')
        if isinstance(state, dict):
            for interest in state.get('interests', []):
                children.append(node(f'Watches registered FD {interest.get("registered_fd")} '
                                     f'| ready={safe(interest.get("on_ready_list"))}'))
            for key, label in (('receive_unread_bytes', 'Unread received bytes'),
                               ('send_not_sent_bytes', 'Bytes pending transmission'), ('send_unacknowledged_bytes', 'Unacknowledged bytes'),
                               ('queued_bytes', 'Queued bytes'), ('counter', 'eventfd counter')):
                if key in state:
                    children.append(node(f'{label}: {safe(state[key])}'))
        mappings = [m for m in data.get('file_mappings', [])
                    if address in m.get('target_file_addresses', []) or address == m.get('file_address')]
        mapping_groups = {}
        for m in mappings:
            mapping_groups.setdefault(m.get('shared'), set()).update(o['pid'] for o in m.get('owners', []))
        for shared, mapped_pids in mapping_groups.items():
            mode = {True: 'shared', False: 'private'}.get(shared, 'unknown')
            children.append(node(f'Mapped ({mode}): ' + ', '.join(person(p) for p in sorted(mapped_pids))))
        if f.get('errors'):
            children.append(node('Some reads failed; details in JSON'))
        if 'contents' in data and address:
            for ref in resolve_contents(data, file_address=address)['resource_refs']:
                content = resolve_pointer(data, ref)
                if content['recovered_bytes']:
                    label = f'Recovered content: {content["recovered_bytes"]} bytes (JSON contents)'
                elif content.get('not_collected_bytes'):
                    label = f'Content: {content["not_collected_bytes"]} bytes not collected (JSON contents)'
                elif content.get('status') == 'listening_socket_not_data_queue':
                    continue
                elif content.get('status') in ('read_in_queue_scope', 'read_in_pipe_scope'):
                    continue  # Successful empty queues add no content branch.
                else:
                    label = 'Content: original ranges and status in JSON contents'
                children.append(node(label))
        prefix = f'FD {",".join(map(str, fds))}' if fds else 'Mapping'
        return node(f'{prefix} | {safe(title)}', children)

    roots = []
    for pid in selected:
        p = data['processes'][pid]
        identity = [node(f'PID: host={pid}, container={safe(p.get("namespace_pid"))}'),
                    node(f'Pod: {safe(p.get("pod_uid"))}'), node(f'Container: {safe(p.get("container_id"))}')]
        branches = [node('ID', identity)]
        for section, label in (('network', 'Networks'), ('ipc', 'Pipes'), ('files', 'Files')):
            rows = p.get(section)
            branches.append(node(label, [resource(b, pid, section) for b in rows] if rows else
                                 [node('unknown / not provided' if rows is None else '(no observations)')]))
        family = [node(f'Parent: {person(p.get("host_ppid"))}')]
        if p.get('children'):
            family.append(node('Children: ' + ', '.join(person(child) for child in p['children'])))
        if p.get('ptrace'):
            family.append(node('Ptrace', [node(f'{person(r.get("tracer_pid"))} TID={r.get("tracer_tid")} '
                f'→ {person(r.get("tracee_pid"))} TID={r.get("tracee_tid")}') for r in p['ptrace']]))
        branches.append(node('Process relations', family))
        memory = []
        open_addresses = {b['file_address'] for section in ('files', 'network', 'ipc') for b in p.get(section) or []}
        mapped_addresses = set()
        for space in p.get('address_spaces') or []:
            mapped_addresses.update(m['file_address'] for m in space.get('mappings') or [] if m.get('file_address'))
            same_mm = [o for o in space.get('owners', []) if o.get('pid') != int(pid)]
            memory.append(node(f'Address space: TID={space.get("thread_ids", [])}, '
                               f'Observed memory regions: {len(space.get("mappings") or [])}',
                               [node('Same address space: ' + ', '.join(person(o.get('pid')) for o in same_mm))] if same_mm else []))
            if space.get('errors'):
                memory.append(node('Some memory regions could not be read; details in JSON'))
        retained = sorted(mapped_addresses - open_addresses)
        if retained:
            memory.append(node('Mapped files without an observed FD', [
                resource({'file_address': address}, pid, 'mapping') for address in retained]))
        if p.get('address_spaces') is None:
            memory.append(node('Address spaces: unknown / not provided'))
        memory.append(node('Physical sharing: ' + ('not examined / not provided' if p.get('shared_memory') is None else
                                                  'observations available; full ranges in JSON')))
        branches.append(node('Memory', memory))
        threads = []
        for t in p.get('threads') or []:
            number = t.get('syscall')
            saved_number = t.get('saved_syscall_number')
            name = (SYSCALLS.get(number, (str(number),))[0] if number is not None else
                    f'saved orig_ax={saved_number}' if saved_number is not None else
                    f'state={t.get("state_bits")}, on_cpu={t.get("on_cpu")}')
            details = []
            request = io_request(t)
            if request:
                role = 'Receive/read destination' if request['buffer_role'] == 'destination' else 'Send/write source'
                if request['buffer_form'] == 'direct':
                    detail = f'Requested {request["requested_bytes"]} bytes'
                elif request['buffer_form'] == 'iovec':
                    detail = f'{request["descriptor_count"]} buffer descriptors; total bytes not decoded'
                else:
                    detail = 'message descriptor address; nested buffers not decoded'
                details.append(node(f'{role}: {detail}; completed byte count unknown'))
            if t.get('kernel_frames'):
                path = [f.get('function') or f.get('ip') for f in reversed(t['kernel_frames'])
                        if f.get('function') not in ('entry_SYSCALL_64_after_hwframe', 'do_syscall_64')]
                details.append(node('Kernel path: ' + ' → '.join(map(str, path))))
            args = t.get('syscall_arguments') or {}
            if args:
                details.append(node('Args: ' + ', '.join(f'{k}={safe(v)}' for k, v in args.items())))
            if t.get('current_fd'):
                current = t['current_fd']
                file = data.get('files', {}).get(current.get('file_address'), {})
                label = file.get('path') or ('socket' if file.get('sk_address') else 'pipe' if file.get('pipe_address') else current.get('file_address'))
                details.append(node(f'Current FD {current.get("fd")} table binding: {safe(label)}'))
            if 'buffer_memory_regions' in t:
                regions = t['buffer_memory_regions']
                details.append(node('Buffer: ' + ('memory regions unknown' if regions is None else f'overlaps {len(regions)} observed regions')))
            if t.get('target_processes'):
                details.append(node('Target: ' + ', '.join(person(r.get('pid')) for r in t['target_processes'])))
            if t.get('errors') or t.get('identity_errors'):
                details.append(node('Some decoding failed; details in JSON'))
            threads.append(node(f'TID {t.get("tid")}: {name}', details))
        branches.append(node('Kernel calls', threads or [node('unknown / not provided' if p.get('threads') is None else '(no observations)')]))
        # Reuse the resolver to expand pending FD refs, without reinterpreting them.
        pending = p.get('pending_resources')
        if pending is not None:
            def expand(value):
                if isinstance(value, dict):
                    return {k: ([resolve_pointer(data, ref) for ref in v] if k.endswith('_refs') else expand(v))
                            for k, v in value.items()}
                if isinstance(value, list):
                    return [expand(v) for v in value]
                return value
            pending = expand(pending)
        pending_nodes = []
        for message in (pending or {}).get('scm_messages', []):
            retained_files = message.get('file_addresses', [])
            pending_nodes.append(node(f'SCM_RIGHTS: Files pending transfer: {len(retained_files)}', [
                owners('Receiver socket holders', message.get('receiver_owner_refs', message.get('receiver_owners', []))),
                *[node(data.get('files', {}).get(address, {}).get('path') or address) for address in retained_files]]))
        for ring in (pending or {}).get('registered_files', []):
            pending_nodes.append(node('io_uring registered files', [
                owners('Ring holders', ring.get('owner_refs', ring.get('owners', []))),
                *[node(f'Slot {slot.get("slot")} | ' + str(data.get('files', {}).get(slot.get('file_address'), {}).get('path') or slot.get('file_address')))
                  for slot in ring.get('slots', [])]]))
        if pending_nodes:
            branches.append(node('Pending resources', pending_nodes))
        elif data.get('analysis_feature') == 'pending':
            branches.append(node('Pending resources', [node('(no observations)')]))
        feature = data.get('analysis_feature')
        if feature:
            labels = {'ID'}
            for field, label in (('network', 'Networks'), ('ipc', 'Pipes'), ('files', 'Files'),
                    ('address_spaces', 'Memory'), ('threads', 'Kernel calls'),
                    ('pending_resources', 'Pending resources'), ('ptrace', 'Process relations'),
                    ('children', 'Process relations')):
                if field in p:
                    labels.add(label)
            branches = [branch for branch in branches if branch[0] in labels]
        if p.get('errors') or p.get('identity_errors'):
            branches.append(node('Some reads failed; details in JSON'))
        scope = 'target' if int(pid) in data.get('target_pids', []) else 'expanded'
        roots.append(node(f'PID {pid} | {safe(p.get("process_name"))} | {scope}', branches))
    coverage = data.get('coverage') or {}
    notices = []
    if coverage.get('fd_owners_complete') is not True and (
            not data.get('analysis_feature') or coverage.get('fd_owners_complete') is not None):
        notices.append(node('FD owner list: incomplete or completeness unknown'))
    for key in ('memory', 'activity', 'pending_resources', 'execution', 'file_mappings', 'conntrack'):
        section = coverage.get(key) or {}
        if section.get('enabled') is False:
            if not data.get('analysis_feature'):
                notices.append(node(f'{key}: not examined'))
        elif section.get('complete') is False or section.get('errors') or section.get('limit_reached') or section.get('incomplete_owner_pids'):
            notices.append(node(f'{key}: partial omissions / read failures'))
    for key in ('missing_pids', 'identity_rejected_pids'):
        if coverage.get(key):
            notices.append(node(f'{key}: {coverage[key]}'))
    if coverage.get('expansion_truncated'):
        notices.append(node('Process expansion limit reached'))
    if data.get('errors') or coverage.get('identity_errors') or coverage.get('resource_errors'):
        notices.append(node('Additional read errors recorded'))
    if notices:
        roots.append(node('Coverage (error details in JSON; absence of relationships is not established)', notices))
    lines = []
    def emit(item, prefix='', connector=''):
        label, children = item
        lines.append(prefix + connector + '[' + label + ']')
        next_prefix = prefix + ('   ' if connector == '└─ ' else '│  ' if connector else '')
        for i, child in enumerate(children):
            emit(child, next_prefix, '└─ ' if i == len(children)-1 else '├─ ')
    feature = data.get('analysis_feature')
    title = (f'{feature} | {len(selected)} processes' if feature else
             f'Process relations | {len(selected)} processes | current call completion is unknown')
    emit(node(title, roots))
    return '\n'.join(lines) + '\n'
