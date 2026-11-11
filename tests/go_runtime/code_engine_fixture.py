from go_runtime_analyzer.code_reconstruction import CodeBudget, CodeLimits

_MAP = dict(ir_ops='ir_nodes', ssa_values='ir_nodes', memory_cells='ir_nodes',
            def_use_edges='ir_nodes', effect_bindings='ir_nodes', worklist_updates='worklist_steps', expression_nodes='ir_nodes')
def AdvancedLimits(**kwargs):
    return CodeLimits(**{'max_'+_MAP.get(k[4:], k[4:]): v for k,v in kwargs.items()})
def AdvancedBudget(limits=None):
    from go_runtime_analyzer.code_reconstruction.analysis import EngineBudget
    return EngineBudget(CodeBudget(limits or CodeLimits()))
