"""Bounded reference paths and static API facts, never an event timeline."""
from collections import deque, defaultdict

from go_runtime_analyzer.code_reconstruction.output import function_id

_APIS = {
    'network': {'net.Dial', 'net.DialTimeout', 'net.DialTCP', 'net.DialUDP',
                'net.(*Dialer).Dial', 'net.(*Dialer).DialContext',
                'net/http.(*Client).Do', 'net/http.(*Client).do',
                'net/http.NewRequest', 'net/http.NewRequestWithContext',
                'net/http.Get', 'net/http.Post', 'net/http.PostForm'},
    'file': {'os.Open', 'os.OpenFile', 'os.Create', 'os.ReadFile', 'os.WriteFile',
             'os.Remove', 'os.Rename', 'os.(*File).Read', 'os.(*File).Write',
             'os.(*File).Close'},
    'command': {'os/exec.Command', 'os/exec.CommandContext', 'os/exec.(*Cmd).Start',
                'os/exec.(*Cmd).Run', 'os/exec.(*Cmd).Wait', 'os.StartProcess'},
}


def _root_key(root):
    return (root.get('kind'), root.get('goroutine_address'), root.get('frame_index'),
            root.get('slot_address'), root.get('function'), root.get('raw_pc'))


def _paths(runtime, index, report, artifact, roots, code_roots):
    owner = artifact.get('source_object')
    if owner not in index.views:
        return
    queue = deque([(owner, (), (owner,), artifact['status'] != 'observed')])
    count = 0
    while queue:
        if not report.take():
            return
        current, path, nodes, weak = queue.popleft()
        incoming = index.incoming.get(current, ())
        for edge_index, edge in incoming:
            if not report.take():
                return
            if edge.target != current or edge.target_address != index.views[current].address:
                continue
            new_path = (edge_index,) + path
            hypothesis = weak or edge.status != 'observed'
            if edge.relation == 'root':
                for root in edge.evidence:
                    if not report.take():
                        return
                    if id(root) not in roots or not isinstance(root, dict):
                        continue
                    if root.get('slot_address') != edge.source_address or root.get('value') != edge.target_address:
                        continue
                    if count >= report.limits.max_paths:
                        report.issue('artifact root path limit')
                        return
                    count += 1
                    status = 'candidate' if hypothesis or roots[id(root)] else 'observed'
                    evidence = report.witnesses((root, *(index.edges[n] for n in new_path)))
                    source = 'root:' + hex(root['slot_address'])
                    relation = report.add_relation(source, artifact['id'], 'root_reference',
                        status=status, evidence_ids=evidence, edge_indices=list(new_path),
                        object_path=list(reversed(nodes)), root=report.add_evidence(root))
                    if relation is None:
                        return
                    # Only the fourth layer's validated physical root/frame association
                    # can attach a code location. No function-name/address-only join.
                    for code, observation in code_roots.get(_root_key(root), ()):
                        if not report.take():
                            return
                        report.add_relation(function_id(code.key), artifact['id'], 'frame_reference',
                            status='candidate' if status != 'observed' or observation.get('association') == 'hypothesis' else 'observed',
                            evidence_ids=evidence, root_relation=relation['id'],
                            code_reference=dict(function=function_id(code.key),
                                frame_identity=observation.get('frame_identity'),
                                raw_pc=hex(root['raw_pc']) if type(root.get('raw_pc')) is int else None),
                            roles='unknown')
            elif edge.source in index.views and edge.source not in nodes:
                if not index.authorizes(edge_index):
                    report.issue('unverified reference edge withheld from artifact path')
                    continue
                if len(new_path) > report.limits.max_depth:
                    report.issue('artifact root depth limit')
                    continue
                if not report.take('nodes'):
                    return
                parent = index.views[edge.source]
                selection = index.select(parent)
                queue.append((edge.source, new_path, nodes + (edge.source,),
                              hypothesis or selection.partial or selection.candidate))


def _call_values(code, target, call, report):
    """Retain canonical SSA references, with argument roles only from verified ABI."""
    dataflow = code.dataflow
    if dataflow is None:
        return dict(status='unavailable', reason='dataflow unavailable')
    attempt = next((i for i, item in enumerate(code.dataflow_attempts) if item is dataflow), None)
    if attempt is None or tuple(dataflow.identity) != code.key:
        return dict(status='unavailable', reason='retained dataflow attempt unavailable')
    row = None
    for candidate in dataflow.calls:
        if not report.take():
            break
        if candidate.get('pc') == call.address:
            if row is not None:
                return dict(status='unavailable', reason='ambiguous call state')
            row = candidate
    if row is None:
        return dict(status='unavailable', reason='call state unavailable')
    signature = target.signature if target is not None else None
    layout = signature.layout if signature is not None else None
    proven = (signature is not None and signature.status == 'associated'
              and signature.abi == 'go_internal' and layout is not None and layout.complete)
    components = []
    if proven:
        for arg in layout.arguments:
            if not report.take():
                break
            if arg.get('storage') != 'registers':
                components.append(dict(index=arg['index'], role=arg['role'],
                                       status='unavailable', reason='stack argument values not linked'))
                continue
            for part in arg['components']:
                if not report.take():
                    break
                ident = row.get('incoming_registers', {}).get(part.get('register'))
                value = dataflow.values.get(ident, {})
                components.append(dict(index=arg['index'], role=arg['role'],
                    component=part['component'], register=part['register'],
                    constant=value.get('constant'), value_ref=ident if value else None,
                    status='static_fact' if value.get('constant') is not None else 'unknown'))
    return dict(status='static_fact', function=function_id(code.key), attempt=attempt,
                revision=dataflow.revision, call_pc=hex(call.address),
                roles='verified_abi' if proven else 'unknown', arguments=components,
                semantics='static_possible_call; not snapshot arguments')


def _static_calls(codes, report):
    for code in codes.values():
        if code.anchor_status != 'accepted':
            continue
        for call in code.calls:
            if not report.take():
                return
            callee = call.callee or {}
            name = callee.get('name')
            category = next((kind for kind, names in _APIS.items() if name in names), None)
            if (category is None or call.target_kind != 'entry' or call.status == 'conflict'
                    or call.target is None or callee.get('entry_pc') != call.target):
                continue
            target = codes.get((callee.get('module_address'), callee.get('index')))
            ref = dict(function=function_id(code.key), call_pc=hex(call.address),
                       callee=function_id((callee.get('module_address'), callee.get('index'))),
                       instruction_pc=hex(call.address))
            row = report.add_artifact('api_reference', dict(category=category, api=name),
                status='candidate', code_reference=ref, basis='static_call_reference',
                call_state=_call_values(code, target, call, report),
                issues=['static capability; execution and outcome not established'])
            if row is None:
                return
            report.add_relation(function_id(code.key), row['id'], 'static_call',
                                status='candidate', code_reference=ref)


def link_artifacts(runtime, code_report, report, index):
    roots, code_roots, codes, duplicate = {}, defaultdict(list), {}, set()
    for weak, rows in ((False, runtime.roots.records), (True, runtime.roots.candidates)):
        for root in rows:
            if not report.take('nodes'):
                break
            roots[id(root)] = weak or root.get('status') != 'observed'
    for code in code_report.functions:
        if not report.take('nodes'):
            codes.clear()
            report.issue('code index incomplete; identities withheld')
            break
        if code.key in codes:
            duplicate.add(code.key)
        else:
            codes[code.key] = code
    for key in duplicate:
        codes.pop(key, None)
        report.issue('duplicate code identity withheld')
    observations = code_report.observations
    owned = observations is not None and getattr(observations, '_runtime', None) is runtime
    if owned:
        for code in codes.values():
            for obs in code.runtime_observations:
                if not report.take():
                    break
                if obs.get('kind') == 'root' and not obs.get('reason'):
                    key = obs.get('root_id')
                    if isinstance(key, (list, tuple)) and len(key) == 6:
                        key = list(key)
                        if isinstance(key[4], list):
                            key[4] = tuple(key[4])
                        code_roots[tuple(key)].append((code, obs))
    for artifact in tuple(report.artifacts):
        if not report.take():
            break
        _paths(runtime, index, report, artifact, roots, code_roots)
    _static_calls(codes, report)
