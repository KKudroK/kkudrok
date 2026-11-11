"""Recover metadata in the input layer's selected main image, without rerouting."""
from go_runtime_analyzer.memory_input.models import PreparedInput

from .functions import recover_functions
from .models import (MetadataBudget, MetadataLimits, MetadataReport, ModuleRecord,
                     ModuleResult)
from .moduledata import find_modules
from .pcheader import find_headers
from .profiles import select_profile


def recover_metadata(prepared: PreparedInput, *, limits: MetadataLimits | None = None) -> MetadataReport:
    """Keep positioned observations internally; serialize only the agreed summary.

    InputChangedError propagates with the input layer's unchanged semantics.
    Executable mappings and code capture establish neither execution nor history.
    """
    memory, routing = prepared.memory, prepared.routing
    memory.verify_unchanged()
    profile = select_profile(routing)
    if profile is None:
        status = 'unsupported' if routing.status in ('selected', 'unsupported') else 'not_run'
        issues = (f'metadata {status}: input routing is {routing.status} with no registered profile',
                  *routing.reasons)
        memory.verify_unchanged()
        return MetadataReport(routing.version, status, issues=issues, image_id=routing.image_id)

    budget = MetadataBudget(limits or MetadataLimits())
    headers = find_headers(prepared, profile, budget=budget)
    credible, issues = [], []
    incomplete = False
    for header in headers:
        identity = ('magic', 'pad1', 'pad2', 'minLC', 'ptrSize')
        if header.validation == 'invalid':
            issues.append(f'rejected pcHeader candidate {header.address:#x}: '+ '; '.join(header.issues))
        elif header.nfunc is not None and header.nfunc > 0 and all(
                header.fields[name].value is not None for name in identity):
            credible.append(header)
        else:
            incomplete = True
            issues.append(f'weak pcHeader candidate {header.address:#x}: insufficient identity or count')

    candidates = find_modules(prepared, tuple(credible), profile, budget=budget)
    modules = []
    for header in credible:
        plausible = []
        for module in candidates:
            if module.header.address != header.address:
                continue
            if module.validation == 'invalid' or 'invalid' in module.checks.values():
                issues.append(f'rejected moduledata candidate {module.address:#x}: '+ '; '.join(module.issues))
            elif all(module.checks.get(key) == 'pass' for key in
                     ('pcHeader', 'table:pclntable', 'ftab_link', 'ftab_count')):
                plausible.append(module)
            else:
                incomplete = True
                issues.append(f'weak moduledata candidate {module.address:#x}: insufficient table links')
        if not plausible:
            incomplete = True
            reason = 'no structurally corroborated moduledata found for pcHeader'
            modules.append(ModuleResult(ModuleRecord(None, header, validation='partial',
                                                     issues=(*header.issues, reason))))
        if len(plausible) > 1:
            incomplete = True
            issues.append(f'multiple plausible moduledata candidates for pcHeader {header.address:#x}')
        for module in plausible:
            functions = recover_functions(memory, module, profile, budget=budget)
            modules.append(ModuleResult(module, functions))
            if module.validation != 'valid' or header.validation != 'valid':
                incomplete = True
            if len(functions) != header.nfunc:
                incomplete = True
                issues.append(f'moduledata {module.address:#x}: recovered {len(functions)} of {header.nfunc} functions')
            if any(function.validation != 'valid' for function in functions):
                incomplete = True

    for index, scan in enumerate(budget.scan_results):
        if not scan.complete:
            incomplete = True
            issues.append(f'metadata scan {index+1} incomplete')
        issues.extend(scan.issues)
    issues.extend(budget.issues)
    incomplete |= budget.exhausted
    status = 'partial' if incomplete else 'complete' if modules else 'not_found'
    memory.verify_unchanged()
    return MetadataReport(routing.version, status, tuple(modules), tuple(dict.fromkeys(issues)),
                          image_id=routing.image_id, usage=budget, headers=headers,
                          module_candidates=candidates)
