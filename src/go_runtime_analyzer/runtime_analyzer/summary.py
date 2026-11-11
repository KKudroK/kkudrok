"""Small display rows from retained native results; no analysis or serialization."""
from collections import defaultdict

from go_runtime_analyzer.code_reconstruction.output import function_id


def _value(values, key):
    value = values.get(key)
    return value if isinstance(value, (str, int, bool)) else '미복원'


def _expression(function):
    pseudocode = function.pseudocode
    if (pseudocode is None or not pseudocode.text or function.source_map.get('unprocessed')
            or pseudocode.source_map.get('unprocessed')):
        return 'unavailable'
    return pseudocode.mode if pseudocode.mode in ('go_like', 'machine_fallback') else 'unavailable'


def _function_status(function, expression):
    if function.failures:
        return 'failed'
    complete = (function.structured_complete and function.processing_complete and function.cfg_closed
                and not function.issues and function.ir is not None and function.ir.status.complete
                and function.dataflow is not None and function.dataflow.status.complete
                and function.dataflow.bindings_status.complete and function.expression_status is not None
                and function.expression_status.complete and expression != 'unavailable')
    return 'complete' if complete else 'partial'


def _endpoint(reference, addresses):
    if not isinstance(reference, dict):
        return '미복원', 'unavailable'
    if reference.get('nil') is True:
        return '-', 'nil'
    if reference.get('supported') is False or reference.get('object_id') is None:
        return '미복원', 'unavailable'
    candidates = addresses.get(reference['object_id'], ())
    if not candidates:
        return '미복원', 'unavailable'
    if len(candidates) != 1:
        return f'모호 ({len(candidates)}개 후보)', 'ambiguous'
    candidate = candidates[0]
    value = candidate['value']
    status = candidate['status']
    if candidate['kind'] == 'unix_address':
        return _value(value, 'Name'), status
    ip = value.get('IP')
    host = _value(ip, 'address') if isinstance(ip, dict) else '미복원'
    if ':' in host:
        zone = _value(value, 'Zone')
        if zone:
            host += '%' + str(zone)
    if 'Port' not in value and reference.get('type_name') == 'net.IPAddr':
        return host, status
    if ':' in host:
        host = '[' + host + ']'
    return f'{host}:{_value(value, "Port")}', status


def build_display_summary(code, artifacts):
    """Preserve function/object identities and keep untrusted display text raw.

    Accepted machine instructions count as restored code. Expression-budget
    placeholders do not count as generated pseudocode. Neither proves execution.
    The terminal renderer owns escaping and the final human-facing output.
    """
    functions = []
    for function in code.functions:
        if function.anchor_status != 'accepted' or not function.instructions:
            continue
        expression = _expression(function)
        entry = function.function['entry_pc']
        functions.append(dict(id=function_id(function.key), name=_value(function.function, 'name'),
                              entry=hex(entry) if entry is not None else '미복원',
                              status=_function_status(function, expression), expression=expression))

    addresses = defaultdict(list)
    for artifact in artifacts.artifacts:
        if artifact['kind'] in ('network_address', 'unix_address') and artifact['source_object'] is not None:
            addresses[artifact['source_object']].append(artifact)
    files, sockets = [], []
    for artifact in artifacts.artifacts:
        if artifact['kind'] not in ('file', 'socket'):
            continue
        value = artifact['value']
        row = dict(id=artifact['id'], fd=_value(value, 'fd'), status=artifact['status'],
                   source_object=artifact['source_object'])
        if artifact['kind'] == 'file':
            row['name'] = _value(value, 'name')
            files.append(row)
        else:
            row.update(net=_value(value, 'net'), connected=_value(value, 'isConnected'))
            row['local'], row['local_status'] = _endpoint(value.get('laddr'), addresses)
            row['remote'], row['remote_status'] = _endpoint(value.get('raddr'), addresses)
            sockets.append(row)
    return dict(functions=functions, files=files, sockets=sockets,
                counts=dict(restored_functions=len(functions),
                            pseudocode_functions=sum(row['expression'] != 'unavailable' for row in functions),
                            files=len(files), sockets=len(sockets)))
