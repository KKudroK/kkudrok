"""Split the single-file Rust analyzer into packages that mirror go_runtime_analyzer.

Usage: python split_rust.py RUST_ANALYZER_PY KKUDROK_SRC [--write]
Without --write it only prints the dependency report.
"""
import ast
import hashlib
import sys
from collections import defaultdict
from pathlib import Path

source_path, out_root = Path(sys.argv[1]), Path(sys.argv[2])
write = '--write' in sys.argv
text = source_path.read_text(encoding='utf-8')
lines = text.split('\n')

R, N = 'rust_runtime_analyzer', 'native_runtime_analyzer'
PLAN = {
    'Input errors': (R, 'memory_input/errors'),
    'Input records and limits': (R, 'memory_input/models'),
    'ELF core reader': (R, 'memory_input/elf'),
    'PodDump manifest validation': (R, 'memory_input/manifest'),
    'Captured virtual memory': (R, 'memory_input/memory'),
    'Resident ELF images': (R, 'memory_input/images'),
    'Rust release identities': (R, 'memory_input/releases'),
    'Rust toolchain and crate evidence': (R, 'memory_input/toolchain'),
    'Embedded profile selection': (R, 'memory_input/routing'),
    'Input session': (R, 'memory_input/session'),
    '1.': (N, 'runtime_state/reader'),
    '2.': (N, 'runtime_metadata/signatures'),
    '3.': (N, 'runtime_metadata/resident'),
    '4.': (N, 'runtime_metadata/unwind'),
    '5.': (N, 'runtime_metadata/functions'),
    '6.': (N, 'runtime_state/threads'),
    '7.': (N, 'runtime_state/heap_glibc'),
    '8.': (R, 'runtime_state/objects'),
    '9.': (R, 'runtime_state/tasks'),
    '10.': (R, 'runtime_state/state'),
    '11.': (R, 'code_reconstruction/observations'),
    '12.': (R, 'artifact_extraction/extract'),
    '13.': (R, 'runtime_analyzer/session'),
    '14.': (R, 'runtime_analyzer/cli'),
}

# --- locate sections -------------------------------------------------------
banner = [i for i, line in enumerate(lines) if line.startswith('# ====')]
assert len(banner) % 2 == 0, len(banner)
sections = []
for a, b in zip(banner[0::2], banner[1::2]):
    assert b == a + 2, (a, b)
    sections.append([lines[a + 1][2:].strip(), b + 1, None])
for index, item in enumerate(sections):
    item[2] = banner[2 * (index + 1)] if index + 1 < len(sections) else len(lines)
header_end = banner[0]
header = '\n'.join(lines[:header_end])

# The embedded profile block follows the CLI section.
cli = sections[-1]
profile_start = next(i for i in range(cli[1], cli[2]) if lines[i].startswith('_PROFILE_DATA'))
profile_end = next(i for i in range(profile_start, len(lines)) if lines[i].startswith("if __name__"))
sections[-1][2] = profile_start
sections.append(['PROFILE', profile_start, profile_end])
PLAN['PROFILE'] = (R, 'runtime_metadata/profile_data')


def target(title):
    for key, value in PLAN.items():
        if title == key or (key.endswith('.') and title.startswith(key + ' ')):
            return value
    raise KeyError(title)



def free_names(tree):
    """Names read at module scope or free in functions (not bound locally)."""
    result = set()

    def bound_in(node):
        names = set()
        args = node.args
        for a in args.posonlyargs + args.args + args.kwonlyargs:
            names.add(a.arg)
        if args.vararg: names.add(args.vararg.arg)
        if args.kwarg: names.add(args.kwarg.arg)
        globals_ = set()
        stack = list(node.body) if isinstance(node.body, list) else [node.body]
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(n.name)
                continue        # nested scope handled separately
            if isinstance(n, ast.Lambda):
                continue
            if isinstance(n, ast.Global):
                globals_.update(n.names)
            if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                names.add(n.id)
            if isinstance(n, ast.ExceptHandler) and n.name:
                names.add(n.name)
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                for alias in n.names:
                    names.add((alias.asname or alias.name).split('.')[0])
            stack.extend(ast.iter_child_nodes(n))
        return names - globals_

    def visit(node, bound):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for d in getattr(node, 'decorator_list', []):
                visit(d, bound)
            for d in node.args.defaults + [d for d in node.args.kw_defaults if d]:
                visit(d, bound)
            # Annotations are evaluated when the function is defined (before Python 3.14),
            # so the names they use must be importable at module level.
            arguments = node.args
            annotated = arguments.posonlyargs + arguments.args + arguments.kwonlyargs
            annotated += [a for a in (arguments.vararg, arguments.kwarg) if a]
            for argument in annotated:
                if argument.annotation is not None:
                    visit(argument.annotation, bound)
            if getattr(node, 'returns', None) is not None:
                visit(node.returns, bound)
            inner = bound | bound_in(node)
            body = node.body if isinstance(node.body, list) else [node.body]
            for child in body:
                visit(child, inner)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            inner = set(bound)
            for gen in node.generators:
                for n in ast.walk(gen.target):
                    if isinstance(n, ast.Name):
                        inner.add(n.id)
            for child in ast.iter_child_nodes(node):
                visit(child, inner)
            return
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load) and node.id not in bound:
                result.add(node.id)
            return
        for child in ast.iter_child_nodes(node):
            visit(child, bound)

    visit(tree, set())
    return result

# --- names -----------------------------------------------------------------
header_tree = ast.parse(header)
header_imports = {}
for node in header_tree.body:
    if isinstance(node, ast.Import):
        for alias in node.names:
            header_imports[alias.asname or alias.name] = f'import {alias.name}'
    elif isinstance(node, ast.ImportFrom):
        for alias in node.names:
            header_imports[alias.asname or alias.name] = f'from {node.module} import {alias.name}'

modules = []
for title, start, end in sections:
    package, name = target(title)
    body = '\n'.join(lines[start:end]).strip('\n') + '\n'
    tree = ast.parse(body)
    defined = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                for n in ast.walk(t):
                    if isinstance(n, ast.Name):
                        defined.add(n.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            defined.add(node.target.id)
    used = free_names(tree)
    # names needed while the module body itself executes (decorators, bases, defaults, top-level code)
    eager = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            parts = list(node.decorator_list)
            if isinstance(node, ast.ClassDef):
                parts += node.bases
                for sub in node.body:
                    if not isinstance(sub, ast.FunctionDef):
                        parts.append(sub)
                    else:
                        parts += sub.decorator_list + sub.args.defaults + sub.args.kw_defaults
            else:
                parts += node.args.defaults + [d for d in node.args.kw_defaults if d]
            for part in parts:
                if part is not None:
                    eager |= {n.id for n in ast.walk(part) if isinstance(n, ast.Name)}
        else:
            eager |= {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
    modules.append(dict(title=title, package=package, name=name, body=body, defined=defined,
                        used=used, eager=eager))

owner = {}
duplicates = defaultdict(list)
for index, module in enumerate(modules):
    for name in module['defined']:
        duplicates[name].append(index)
        owner[name] = index     # single-file semantics: the last definition wins
dups = {k: v for k, v in duplicates.items() if len(v) > 1}
print('DUPLICATE top-level names (last wins in the single file):')
for name, where in sorted(dups.items()):
    print('  ', name, [modules[i]['name'] for i in where])

edges = defaultdict(set)
eager_edges = defaultdict(set)
for index, module in enumerate(modules):
    for name in module['used']:
        if name in module['defined'] and (name not in dups or dups[name][-1] == index):
            continue
        if name in owner and owner[name] != index:
            if name in module['defined']:
                # a later section redefines a helper this section also defines:
                # in the single file the later one wins for callers; report it.
                print(f'  NOTE {module["name"]} defines {name} but single-file callers use '
                      f'{modules[owner[name]]["name"]}')
                continue
            edges[index].add((owner[name], name))
            if name in module['eager']:
                eager_edges[index].add(owner[name])

print('\nDEPENDENCIES:')
for index, module in enumerate(modules):
    by = defaultdict(list)
    for dep, name in sorted(edges[index]):
        by[dep].append(name)
    print(f'{module["package"]}/{module["name"]}:')
    for dep, names in by.items():
        flag = '' if dep < index else '  <-- FORWARD'
        cross = '' if modules[dep]['package'] == module['package'] else f'  [cross:{modules[dep]["package"]}]'
        print(f'    {modules[dep]["name"]}: {", ".join(names)}{flag}{cross}')

if not write:
    sys.exit(0)

hashes = []
for index, module in enumerate(modules):
    path = out_root / module['package'] / (module['name'] + '.py')
    path.parent.mkdir(parents=True, exist_ok=True)
    std = sorted({header_imports[n] for n in module['used'] if n in header_imports and n not in owner
                  and n not in module['defined']})
    merged = defaultdict(list)
    plain = []
    for statement in std:
        if statement.startswith('from '):
            mod, name = statement[5:].split(' import ')
            merged[mod].append(name)
        else:
            plain.append(statement)
    import_lines = plain + [f'from {mod} import {", ".join(sorted(names))}' for mod, names in sorted(merged.items())]
    by = defaultdict(list)
    lazy = defaultdict(list)
    for dep, name in sorted(edges[index]):
        by[dep].append(name)
    local = []
    for dep, names in sorted(by.items()):
        other = modules[dep]
        origin = f'{other["package"]}.{other["name"].replace("/", ".")}'
        if other['name'] == 'memory_input/errors' and module['package'] != other['package']:
            origin = 'go_runtime_analyzer.memory_input.errors'   # one shared set of input error classes
        local.append(f'from {origin} import ' + ', '.join(sorted(names)))
    body = module['body']
    first = [l for l in body.split('\n')]
    # leading comment block -> docstring
    doc = []
    while first and first[0].startswith('#'):
        doc.append(first.pop(0)[1:].strip())
    while first and not first[0].strip():
        first.pop(0)
    docstring = '"""' + (module['title'] + ('\n\n' + '\n'.join(doc) if doc else '')).replace('"""', "'''") + '\n"""\n'
    lazy_block = ''
    if lazy:
        # Forward references are resolved after every module is loaded.
        parts = []
        for dep, names in sorted(lazy.items()):
            other = modules[dep]
            parts.append((f'{other["package"]}.{other["name"].replace("/", ".")}', sorted(names)))
        lazy_block = '\n\ndef __getattr__(name):\n    # Late binding for names defined in later layers (single-file origin).\n'
        for mod, names in parts:
            lazy_block += f'    if name in {tuple(names)!r}:\n        import importlib\n        return getattr(importlib.import_module({mod!r}), name)\n'
        lazy_block += '    raise AttributeError(name)\n'
        print(f'LAZY in {module["name"]}:', parts)
    if module['name'] == 'memory_input/errors':
        first = ['# The three analyzers share one set of input error classes so that a caller',
                 '# can handle a changed or malformed input the same way for every runtime.',
                 'from go_runtime_analyzer.memory_input.errors import (InputChangedError, InputFormatError,',
                 '                                                      MemoryReadError)',
                 '', "__all__ = ['InputChangedError', 'InputFormatError', 'MemoryReadError']"]
    content = docstring + '\n'.join(import_lines + local) + '\n\n\n' + '\n'.join(first).rstrip('\n') + '\n' + lazy_block
    path.write_text(content, encoding='utf-8', newline='\n')
    hashes.append((f'{module["package"]}/{module["name"]}.py', hashlib.sha256(module['body'].encode()).hexdigest()))
print('\nWROTE', len(modules), 'modules')
print('source sha256', hashlib.sha256(source_path.read_bytes()).hexdigest())
