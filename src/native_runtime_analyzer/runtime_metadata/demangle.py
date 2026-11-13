"""Readable names for common C++ (Itanium ABI) and Rust symbols.

Only nested names are decoded: `_ZN4core3fmt5writeE` becomes `core::fmt::write`.
Templates, argument types and Rust v0 symbols are left as they are, so a name
that cannot be decoded is shown unchanged instead of being guessed.
"""
import re

RUST_HASH = re.compile(r'^h[0-9a-f]{16}$')
RUST_ESCAPES = {'$LT$': '<', '$GT$': '>', '$LP$': '(', '$RP$': ')', '$C$': ',', '$SP$': '@', '$BP$': '*',
                '$RF$': '&', '$u20$': ' ', '$u27$': "'", '$u5b$': '[', '$u5d$': ']', '$u7b$': '{',
                '$u7d$': '}', '$u3b$': ';', '$u2b$': '+', '$u22$': '"', '$u21$': '!', '$u7e$': '~'}
OPERATORS = {'C1': None, 'C2': None, 'C3': None, 'D0': '~', 'D1': '~', 'D2': '~',
             'nw': 'operator new', 'na': 'operator new[]', 'dl': 'operator delete', 'da': 'operator delete[]',
             'eq': 'operator==', 'ne': 'operator!=', 'lt': 'operator<', 'gt': 'operator>', 'cl': 'operator()',
             'ix': 'operator[]', 'aS': 'operator=', 'pl': 'operator+', 'mi': 'operator-', 'ls': 'operator<<',
             'rs': 'operator>>', 'pL': 'operator+=', 'ml': 'operator*', 'dv': 'operator/'}
SUBSTITUTIONS = {'St': 'std', 'Sa': 'std::allocator', 'Ss': 'std::string', 'Sb': 'std::basic_string',
                 'Si': 'std::istream', 'So': 'std::ostream', 'Sd': 'std::iostream'}


def _identifiers(text, position):
    """Read <length><name> items until the list ends. Returns (parts, position) or None."""
    parts = []
    while position < len(text):
        if text[position].isdigit():
            end = position
            while end < len(text) and text[end].isdigit():
                end += 1
            length = int(text[position:end])
            if length == 0 or end + length > len(text):
                return None
            parts.append(text[end:end + length])
            position = end + length
        elif text[position:position + 2] in SUBSTITUTIONS:
            parts.append(SUBSTITUTIONS[text[position:position + 2]])
            position += 2
        elif text[position:position + 2] in OPERATORS and parts:
            operator = OPERATORS[text[position:position + 2]]
            last = parts[-1].split('<')[0]
            parts.append(last if operator is None else ('~' + last if operator == '~' else operator))
            position += 2
        else:
            break
    return parts, position


def _rust_text(part):
    for escape, value in RUST_ESCAPES.items():
        part = part.replace(escape, value)
    return part.replace('..', '::').lstrip('_') if part.startswith('_$') else part.replace('..', '::')


def demangle(name):
    """Return a readable name, or the input when it is not a simple nested name."""
    if not name or not name.startswith('_Z'):
        return name
    suffix = ''
    base = name
    for marker in ('@@', '@'):
        if marker in base:
            base, version = base.split(marker, 1)
            suffix = ''
            del version
            break
    body = base[2:]
    constant = ''
    if body.startswith('N'):
        position = 1
        while position < len(body) and body[position] in 'KVrO':    # cv- and ref-qualifiers
            if body[position] == 'K':
                constant = ' const'
            position += 1
        found = _identifiers(body, position)
        if not found or not found[0]:
            return name
        parts, position = found
        if position >= len(body) or body[position] not in 'EI':
            return name
        if body[position] == 'I':
            parts[-1] += '<...>'
        if len(parts) >= 2 and RUST_HASH.match(parts[-1]):
            return '::'.join(_rust_text(p) for p in parts[:-1])
        return '::'.join(parts) + constant + suffix
    if body[:2] in ('TV', 'TI', 'TS'):
        label = {'TV': 'vtable for ', 'TI': 'typeinfo for ', 'TS': 'typeinfo name for '}[body[:2]]
        inner = demangle('_Z' + body[2:])
        if inner != '_Z' + body[2:]:
            return label + inner
        found = _identifiers(body, 2)
        if found and found[0] and found[1] == len(body):
            return label + '::'.join(found[0])
        return name
    found = _identifiers(body, 0)
    if found and len(found[0]) == 1:
        return found[0][0]
    return name


def demangle_type(mangled):
    """Readable form of an RTTI type name such as `8Endpoint` or `N3app7HandlerE`."""
    if not mangled:
        return mangled
    text = demangle('_Z' + mangled if not mangled.startswith('N') else '_Z' + mangled)
    return mangled if text.startswith('_Z') else text
