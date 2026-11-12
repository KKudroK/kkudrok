"""Static Go-like presentation of the same canonical IR and dataflow objects."""
from .analysis import AdvancedLimit
from .ir import _owned
from .go_pseudocode.models import GoFunction
from .go_pseudocode.support import PresentationBudget
from .go_pseudocode.build import build_function
from .go_pseudocode.signatures import bind_roles, display_symbol
from .go_pseudocode.protocol import prove_returns
from .go_pseudocode.rewrite import simplify
from .go_pseudocode.variables import recover_variables
from .go_pseudocode.types import TypeContext, bind_types
from .go_pseudocode.structure import structure
from .go_pseudocode.runtime_folds import fold_runtime
from .go_pseudocode.render.render import render_function as render_go
from .go_pseudocode.evidence import connect
from .machine_pseudocode.render import render_machine


def render_function(ctx,code):
    _owned(ctx,code)
    ir,df,report=code.ir,code.dataflow,code.call_analysis
    if ir is None or df is None:raise ValueError('render requires canonical IR and dataflow')
    if ir.identity!=code.key or df.identity!=code.key or ir.session_token is not ctx._session_token or df.session_token is not ctx._session_token:
        raise ValueError('presentation identity/session mismatch')
    if not any(attempt is df for attempt in code.dataflow_attempts):raise ValueError('render requires canonical dataflow attempt')
    if report is not ctx.call_analysis or report is None or code.key not in report.identities:
        raise ValueError('render requires canonical call analysis')
    if report.signatures.session_token is not ctx._session_token or report.signatures.records.get(code.key) is not code.signature:
        raise ValueError('presentation signature ownership mismatch')
    if code.summary is not None and code.summary.session_token is not ctx._session_token:raise ValueError('presentation summary ownership mismatch')
    if report.summaries.get(code.key) is not code.summary or code.summary is not None and code.summary.revision!=df.revision:
        raise ValueError('presentation summary revision mismatch')
    cache=(ir,df,code.signature,code.summary,report)
    if code.pseudocode is not None and all(a is b for a,b in zip(code._presentation_inputs,cache)):
        if code.pseudocode.revision!=df.revision:raise ValueError('stale presentation revision')
        return code
    budget=PresentationBudget(ctx.budget.for_function(code.key))
    function=GoFunction(code.key,ctx._session_token,df.revision,ir.function['name'],ir.function['entry_pc'])
    try:
        budget.text(function.name or '')
        function=build_function(ir,df,budget=budget)
        # Only canonical exact-entry symbols; no source prototypes or snapshot values.
        function.presentation=dict(basis='canonical_static_evidence',compact_machine_state=False)
        bind_roles(function,df,report.signatures,report.call_context,budget=budget)
        for node in function.nodes:
            budget.take('call_symbol')
            if node.kind!='call':continue
            key=tuple(node.data.get('callee_identity',()))
            callee=ctx.decoded.get(key)
            if callee is not None:
                name=callee.function['name']
                node.data['callee_symbol']=budget.text(name if name is not None else display_symbol(None,callee.key))
                node.data['callee_symbol_generated']=name is None
            for row in node.data.get('results',[]):row['name']=f'result_{node.data["pc"]:x}_{row["index"]}'
        prove_returns(function,budget=budget)
        simplify(function,budget=budget)
        recover_variables(function,df,budget=budget)
        bind_types(function,TypeContext(ctx._session_token,ctx.runtime.types),budget=budget)
        structure(function,budget=budget)
        fold_runtime(function,report,budget=budget)
        if function.mode!='machine_fallback':render_go(function,budget=budget)
        if function.mode=='machine_fallback':render_machine(function,ir,df,report,budget=budget)
        connect(function,ir,df,budget=budget)
    except (AdvancedLimit,RecursionError) as exc:
        function.fallback(str(exc) or 'presentation_depth_limit')
        # No new traversal after exhaustion. Canonical machine facts remain on code.
        function.text='// presentation incomplete; canonical machine facts retained\nmachineFunction('+hex(function.entry_pc)+')'
        function.line_map=[dict(line=1,node=None,origins=[]),dict(line=2,node=None,origins=[])]
        function.source_map=dict(status=dict(complete=False,processing=False,coverage=False,issues=[function.fallback_reason]),
            effects=[],edges=[],relation='static_provenance_not_execution_trace',unprocessed=True)
    function.status.processing &= ir.status.processing and df.status.processing
    function.status.coverage &= ir.status.coverage and df.status.coverage
    function.status.issues=list(dict.fromkeys(function.status.issues+ir.status.issues+df.status.issues))
    code.pseudocode=function;code.source_map=function.source_map;code.expression_status=function.status
    code._presentation_inputs=cache
    return code
