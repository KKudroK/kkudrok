"""Entry-reachable CFG and direct call evidence over canonical decoded records.

Block splitting and interval ownership reuse Go1.26 control_flow/{cfg,calls}.py.
No instruction decoding, memory reading, indirect guesses or name-based effects.
"""
from bisect import bisect_right
from collections import defaultdict, deque

from .decode import _authorize
from .models import Block, CallSite, ControlEdge


class _FunctionIndex:
    """Sweep metadata intervals, preserving overlapping and duplicate ownership."""
    def __init__(self, ctx):
        self.ctx, self.authorized = ctx, {}
        events = defaultdict(list)
        for key, matches in ctx.functions.items():
            for _, function in matches:
                for lo, hi in function.code_ranges:
                    if type(lo) is int and type(hi) is int and 0 <= lo < hi <= 1 << 64:
                        events[lo].append((key, 1))
                        events[hi].append((key, -1))
        self.starts, self.segments = [], []
        active, previous = {}, None
        for address in sorted(events):
            if previous is not None and previous < address and active:
                self.starts.append(previous)
                owner = next(iter(active)) if len(active) == 1 else None
                self.segments.append((address, owner))
            for key, delta in events[address]:
                active[key] = active.get(key, 0) + delta
                if not active[key]:
                    del active[key]
            previous = address

    def lookup(self, target):
        j = bisect_right(self.starts, target)-1
        if j < 0 or target >= self.segments[j][0]:
            return None, 'unknown_function_owner'
        key = self.segments[j][1]
        if key is None or len(self.ctx.functions[key]) != 1:
            return None, 'ambiguous_function_owner'
        module, function = self.ctx.functions[key][0]
        if key not in self.authorized:
            self.authorized[key] = _authorize(self.ctx, module, function)
        if self.authorized[key] is not None:
            return None, 'rejected_function_owner'
        return dict(module_address=key[0], index=key[1], name=function.name,
                    entry_pc=function.entry_address, anchor_basis='validated_metadata'), None


class _InstructionIndex:
    def __init__(self, code):
        self.by_address = {i.address: i for i in code.instructions}
        self.starts = sorted(self.by_address)
        self.conflicts = {p['pc']: p['reason'] for p in code.unexplored_instructions
                          if isinstance(p, dict) and p['reason'] in
                          ('target_inside_instruction', 'overlapping_instruction')}

    def boundary(self, pc):
        if pc in self.by_address:
            return 'verified'
        j = bisect_right(self.starts, pc)-1
        if j >= 0 and pc < self.by_address[self.starts[j]].end:
            return 'inside_instruction'
        return self.conflicts.get(pc, 'not_decoded')


def _index(ctx, code):
    if code.key not in ctx._instruction_indexes:
        ctx._instruction_indexes[code.key] = _InstructionIndex(code)
    return ctx._instruction_indexes[code.key]


def _closed(flow):
    flow.cfg_closed = (flow.processing_complete and bool(flow.blocks)
                       and flow._unresolved_edges == 0)


def _edge_status(flow, edge, status, reason):
    # Update only the changed edge; new callees must not rescan the caller CFG.
    flow._unresolved_edges += (int(status not in ('resolved', 'external_resolved'))
                               - int(edge.status not in ('resolved', 'external_resolved')))
    edge.status, edge.reason = status, reason


def _resolve_boundary(ctx, flow, call, edge):
    """Return False only while canonical target decoding has not run yet."""
    key = call.callee['module_address'], call.callee['index']
    target = ctx.decoded.get(key)
    if target is None:
        return False
    if target.anchor_status != 'accepted':
        call.status, call.reason = 'unresolved', 'target_not_processed'
    else:
        call.boundary_status = _index(ctx, target).boundary(call.target)
        if call.boundary_status == 'verified':
            call.status, call.reason = 'resolved', None
        elif call.boundary_status in ('inside_instruction', 'target_inside_instruction', 'overlapping_instruction'):
            call.status, call.reason = 'conflict', 'target_inside_instruction'
        else:
            call.status, call.reason = 'unresolved', 'target_not_decoded'
    # A missing local boundary or instruction conflict is never repaired by metadata.
    if edge is not None and edge.status not in ('resolved', 'conflict'):
        if call.status == 'resolved':
            _edge_status(flow, edge, 'external_resolved', 'verified_function_target')
        else:
            _edge_status(flow, edge, call.status, call.reason)
    return True


def _reconcile_pending(ctx, keys):
    affected = {}
    for key in keys:
        if key in ctx.decoded:
            for flow, call, edge in ctx._pending_calls.pop(key, ()):
                _resolve_boundary(ctx, flow, call, edge)
                affected[flow.key] = flow
    for flow in affected.values():
        _closed(flow)


def reconcile_calls(ctx):
    """Refresh pending metadata relations before summaries, without decoding targets.

    Call once after decoding the selected functions and before call summaries.
    build_cfg refreshes only relations waiting for its own target key. Building
    all selected functions in either order produces identical boundary statuses;
    undecoded callees stay pending and cannot authorize a call summary.
    """
    _reconcile_pending(ctx, list(ctx._pending_calls))


def _charge(ctx, flow, kind, pc, **details):
    if ctx.budget.consume(kind, 1):
        return True
    reason = f'{kind} budget exhausted'
    if reason not in flow.issues:
        flow.issues.append(reason)
    if not any(e['kind'] == kind for e in flow.budget_events):
        flow.budget_events.append(dict(stage='cfg', kind=kind, reason=reason, pc=pc,
            used=getattr(ctx.budget, kind), limit=getattr(ctx.budget.limits, 'max_'+kind)))
    flow.unexplored_targets.append(dict(pc=pc, reason=reason, **details))
    flow.processing_complete = False
    return False


def build_cfg(ctx, function_code):
    """Add one bounded CFG to the context's canonical FunctionCode, once."""
    flow = function_code
    if ctx.decoded.get(flow.key) is not flow:
        raise ValueError('function code must be canonical in this CodeContext')
    _reconcile_pending(ctx, (flow.key,))
    if flow.key in ctx.cfg:
        return flow
    ctx.cfg[flow.key] = flow
    index = _index(ctx, flow)
    by_address, starts = index.by_address, index.starts
    entry, ranges = flow.function['entry_pc'], flow.function['code_ranges']
    if flow.anchor_status != 'accepted' or entry not in by_address:
        flow.unreachable_instructions = list(starts)
        return flow

    def classify(target):
        if target is None:
            return 'unresolved', 'indirect_target'
        boundary = index.boundary(target)
        if boundary == 'verified':
            return 'resolved', None
        if boundary != 'not_decoded':
            return 'conflict', 'target_inside_instruction'
        if any(a <= target < b for a, b in ranges):
            return 'unresolved', 'target_not_decoded'
        return 'external', 'outside_function'

    def successors(ins):
        if ins.control in ('return', 'trap'):
            return [(ins.control, None, 'resolved', None, None)]
        if ins.control == 'unsupported':
            return [('unsupported', None, 'unsupported', ins.reason, None)]
        pairs = ([('taken', ins.target), ('fallthrough', ins.end)] if ins.control == 'conditional'
                 else [('jump', ins.target)] if ins.control == 'jump'
                 else [('call', ins.target), ('may_return', ins.end)] if ins.control == 'call'
                 else [('fallthrough', ins.end)])
        return [(kind, target, *classify(target), ins.mnemonic if kind == 'taken' else None)
                for kind, target in pairs]

    leaders, visited, queue = set(), set(), deque()

    def lead(address):
        if address not in leaders and _charge(ctx, flow, 'blocks', address, edge_kind='block_entry', target=address):
            leaders.add(address)
            queue.append(address)

    lead(entry)
    while queue:
        address = queue.popleft()
        while address not in visited:
            ins = by_address[address]
            visited.add(address)
            links = successors(ins)
            if ins.control != 'sequential':
                for kind, target, status, _, _ in links:
                    if kind not in ('call', 'return', 'trap') and status == 'resolved':
                        lead(target)
                break
            if links[0][2] != 'resolved':
                break
            address = ins.end

    # Discover leaders first: backward targets split existing runs without
    # duplicating records, even when their instructions were visited earlier.
    owner = {}
    for start in sorted(leaders):
        if start not in visited:
            continue
        ids, address = [], start
        while address in visited:
            ins = by_address[address]
            ids.append(address)
            owner[address] = start
            if ins.control != 'sequential' or ins.end in leaders or ins.end not in visited:
                break
            address = ins.end
        flow.blocks.append(Block(start, ins.end, ids, ins.control))
    block_starts = {b.start for b in flow.blocks}
    call_edges = {}
    for block in flow.blocks:
        ins = by_address[block.instructions[-1]]
        for kind, target, status, reason, condition in successors(ins):
            if not _charge(ctx, flow, 'edges', ins.address, edge_kind=kind, target=target, source_block=block.start):
                continue
            destination = target if status == 'resolved' and kind not in ('call', 'return', 'trap') and target in block_starts else None
            if status == 'resolved' and kind not in ('call', 'return', 'trap') and destination is None:
                status, reason = 'unresolved', 'block_limit'
            # Calls require unique validated ownership and a decoded boundary,
            # even when their immediate happens to be a local instruction PC.
            if kind == 'call' and status == 'resolved':
                status, reason = 'unresolved', 'unverified_function_target'
            edge = ControlEdge(block.start, ins.address, kind, target, destination, status, reason, condition)
            flow.edges.append(edge)
            flow._unresolved_edges += int(status not in ('resolved', 'external_resolved'))
            if kind == 'call' or kind in ('jump', 'taken') and status != 'resolved':
                call_edges[ins.address] = edge

    if ctx._function_index is None:
        ctx._function_index = _FunctionIndex(ctx)
    for ins in flow.instructions:
        if ins.address not in owner or ins.control != 'call' and ins.address not in call_edges:
            continue
        if not _charge(ctx, flow, 'calls', ins.address, target=ins.target):
            continue
        edge = call_edges.get(ins.address)
        kind = ('call' if ins.control == 'call' else 'external_conditional_jump'
                if ins.control == 'conditional' else 'external_jump')
        callee, reason = (ctx._function_index.lookup(ins.target) if ins.target is not None
                          else (None, 'indirect_target'))
        status = 'conflict' if reason in ('rejected_function_owner', 'ambiguous_function_owner') else 'unresolved'
        offset = ins.target-callee['entry_pc'] if callee else None
        target_kind = ('entry' if offset == 0 else 'interior') if callee else None
        if kind == 'external_jump' and target_kind == 'entry':
            kind = 'tail_call_candidate'
        if edge is not None and edge.status == 'conflict':
            status, reason = 'conflict', edge.reason
        boundary = 'inside_instruction' if reason == 'target_inside_instruction' else 'unknown'
        call = CallSite(list(flow.key), ins.address, kind, 'direct' if ins.target is not None else 'indirect',
            ins.target, ins.operands[0] if ins.operands else None, callee, target_kind, offset, boundary,
            ins.end if ins.control == 'call' else None, status, reason or 'target_not_decoded')
        flow.calls.append(call)
        if callee and status != 'conflict':
            if not _resolve_boundary(ctx, flow, call, edge):
                call.boundary_status = 'not_decoded'
                key = callee['module_address'], callee['index']
                ctx._pending_calls.setdefault(key, []).append((flow, call, edge))
        elif edge is not None and status == 'conflict':
            _edge_status(flow, edge, status, reason)
    remaining = [a for a in starts if a not in owner]
    if flow.budget_events:
        flow.unexplored_instructions.extend(dict(pc=a, reason='cfg budget exhausted') for a in remaining)
    else:
        flow.unreachable_instructions = remaining
    _closed(flow)
    return flow
