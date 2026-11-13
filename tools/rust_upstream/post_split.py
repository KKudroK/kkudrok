"""After split_rust.py: share the PodDump input layer with go_runtime_analyzer.

Usage: python post_split.py KKUDROK_SRC
"""
import ast
import re
import sys
from pathlib import Path

src = Path(sys.argv[1])
rust = src / 'rust_runtime_analyzer'
models = rust / 'memory_input/models.py'
go_models = src / 'go_runtime_analyzer/memory_input/models.py'
rs, gs = models.read_text(encoding='utf-8'), go_models.read_text(encoding='utf-8').replace('\r\n', '\n')


def classes(text):
    return {n.name: ast.get_source_segment(text, n) for n in ast.parse(text).body if isinstance(n, ast.ClassDef)}


rc, gc = classes(rs), classes(gs)
same = [k for k in rc if k in gc and rc[k] == gc[k]]
shared = sorted(set(same + ['InputLimits']))
tree, lines, drop = ast.parse(rs), rs.split('\n'), set()
for node in tree.body:
    if isinstance(node, ast.ClassDef) and node.name in shared:
        start = (node.decorator_list[0].lineno if node.decorator_list else node.lineno) - 1
        drop.update(range(start, node.end_lineno))
text = '\n'.join(line for i, line in enumerate(lines) if i not in drop)
note = ('# Core, manifest and image records are the same facts for every runtime, so they\n'
        '# come from the shared PodDump input layer. Only Rust evidence is defined here.\n'
        'from go_runtime_analyzer.memory_input.models import (\n    '
        + ',\n    '.join(', '.join(shared[i:i + 5]) for i in range(0, len(shared), 5)) + ')\n')
text = text.replace('from typing import Mapping\n', 'from typing import Mapping\n' + note, 1)
models.write_text(re.sub(r'\n{4,}', '\n\n\n', text), encoding='utf-8', newline='\n')
print('shared records:', ', '.join(shared))
print('kept in rust :', ', '.join(k for k in rc if k not in shared))

for name in ('elf', 'manifest', 'memory', 'images'):
    (rust / f'memory_input/{name}.py').unlink(missing_ok=True)
for path in list(rust.rglob('*.py')) + list((src / 'native_runtime_analyzer').rglob('*.py')):
    body = path.read_text(encoding='utf-8')
    new = re.sub(r'from rust_runtime_analyzer\.memory_input\.(elf|manifest|memory|images) import',
                 r'from go_runtime_analyzer.memory_input.\1 import', body)
    if new != body:
        path.write_text(new, encoding='utf-8', newline='\n')
        print('shared input import:', path.relative_to(src))

# observations (layer 11) uses the report serializer defined with the session (layer 13),
# and the session imports observations. Bind that one helper at call time.
observations = rust / 'code_reconstruction/observations.py'
body = observations.read_text(encoding='utf-8')
top = 'from rust_runtime_analyzer.runtime_analyzer.session import _plain\n'
if top in body:
    body = body.replace(top, '', 1)
    marker = '\n\n\n'
    head, rest = body.split(marker, 1)
    helper = ('def _plain(value):\n'
              '    # Defined with the report writer; imported here at call time to avoid an import cycle.\n'
              '    from rust_runtime_analyzer.runtime_analyzer.session import _plain as implementation\n'
              '    return implementation(value)\n')
    observations.write_text(head + marker + helper + marker + rest, encoding='utf-8', newline='\n')
    print('late-bound helper: _plain in code_reconstruction/observations.py')
