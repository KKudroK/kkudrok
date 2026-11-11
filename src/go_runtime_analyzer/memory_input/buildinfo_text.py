"""Go quoted build settings. Keep repeated keys and independently readable lines."""


def quoted(text):
    if not text or text[0] not in ('`', '"'):
        raise ValueError('expected quoted string')
    if text[0] == '`':
        end = text.find('`', 1)
        if end < 0:
            raise ValueError('unterminated raw string')
        return text[1:end].replace('\r', ''), end + 1
    out = bytearray()
    index = 1
    escapes = {'a': 7, 'b': 8, 'f': 12, 'n': 10, 'r': 13, 't': 9, 'v': 11, '\\': 92, '"': 34}
    while index < len(text):
        char = text[index]
        index += 1
        if char == '"':
            return out.decode('utf-8', 'surrogateescape'), index
        if char == '\n':
            raise ValueError('newline in quoted string')
        if char != '\\':
            out.extend(char.encode('utf-8'))
            continue
        if index >= len(text):
            break
        char = text[index]
        index += 1
        if char in escapes:
            out.append(escapes[char])
        elif char in ('x', 'u', 'U'):
            width = {'x': 2, 'u': 4, 'U': 8}[char]
            digits = text[index:index + width]
            if len(digits) != width or any(c not in '0123456789abcdefABCDEF' for c in digits):
                raise ValueError('bad hex escape')
            value = int(digits, 16)
            index += width
            if char == 'x':
                out.append(value)
            else:
                if value > 0x10ffff or 0xd800 <= value <= 0xdfff:
                    raise ValueError('invalid Unicode escape')
                out.extend(chr(value).encode('utf-8'))
        elif char in '01234567':
            digits = char + text[index:index + 2]
            if len(digits) != 3 or any(c not in '01234567' for c in digits) or int(digits, 8) > 255:
                raise ValueError('bad octal escape')
            out.append(int(digits, 8))
            index += 2
        else:
            raise ValueError('unknown escape')
    raise ValueError('unterminated quoted string')


def setting(text):
    if not text:
        raise ValueError('empty build setting')
    if text[0] in ('`', '"'):
        key, index = quoted(text)
        if index >= len(text) or text[index] != '=':
            raise ValueError('missing setting equals')
        raw = text[index + 1:]
    else:
        key, separator, raw = text.partition('=')
        if not separator or not key or any(c in key for c in '= \t\r\n"`'):
            raise ValueError('invalid setting key')
    if raw and raw[0] in ('`', '"'):
        value, length = quoted(raw)
        if length != len(raw):
            raise ValueError('trailing quoted value')
    else:
        if any(c in raw for c in ' \t\r\n"`'):
            raise ValueError('unquoted setting value')
        value = raw
    return key, value


def parse_build_settings(text):
    settings, issues = [], []
    for number, line in enumerate(text.split('\n'), 1):
        if not line.startswith('build\t'):
            continue
        try:
            settings.append(setting(line[6:]))
        except ValueError as exc:
            issues.append(f'setting line {number}: {exc}')
    if text and not text.endswith('\n'):
        issues.append('unterminated module info')
    return settings, issues
