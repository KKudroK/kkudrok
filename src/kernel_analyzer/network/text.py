from __future__ import annotations
import codecs
import unicodedata


ENCODINGS = ('auto', 'ascii', 'utf-8', 'utf-8-sig', 'cp949', 'euc-kr',
             'utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-32-be')


BOMS = ((codecs.BOM_UTF32_LE, 'utf-32-le'), (codecs.BOM_UTF32_BE, 'utf-32-be'),
        (codecs.BOM_UTF8, 'utf-8-sig'), (codecs.BOM_UTF16_LE, 'utf-16-le'),
        (codecs.BOM_UTF16_BE, 'utf-16-be'))


def hangul(char):
    n = ord(char)
    return 0xac00 <= n <= 0xd7a3 or 0x1100 <= n <= 0x11ff or 0x3130 <= n <= 0x318f


def metrics(text):
    count = len(text)
    printable = sum(c.isprintable() or c in '\r\n\t' for c in text)
    return {'printable_fraction': printable / count if count else 0,
            'hangul_characters': sum(map(hangul, text)),
            'hangul_syllables': sum(0xac00 <= ord(c) <= 0xd7a3 for c in text),
            'unusual_fraction': sum(unicodedata.category(c)[0] in ('C', 'M') and c not in '\r\n\t'
                                    for c in text) / count if count else 1}


def decode_text(data, encoding='auto'):
    """Full-buffer strict decoding. Never replace invalid bytes or silently trim."""
    if encoding not in ENCODINGS:
        raise ValueError('Unsupported encoding: ' + encoding)
    result = {'status': 'unknown_or_binary', 'encoding': None, 'confidence': 'unknown',
              'basis': 'No sufficiently plausible supported text encoding',
              'ambiguous': False, 'compatible_encodings': [], 'candidates': [], 'text': None}
    if not data:
        result.update(status='empty', basis='Empty payload')
        return result

    signature = next(((bom, enc) for bom, enc in BOMS if data.startswith(bom)), None)
    if encoding != 'auto' or signature:
        chosen = encoding if encoding != 'auto' else signature[1]
        # Preserve source bytes in .bin; remove only the matching leading signature.
        matching = next((bom for bom, enc in BOMS if enc == chosen and data.startswith(bom)), b'')
        content = data[len(matching):] if matching else data
        codec = 'utf-8' if chosen == 'utf-8-sig' else chosen
        try:
            text = content.decode(codec, errors='strict')
        except UnicodeDecodeError as exc:
            result.update(status='decode_failed', encoding=chosen,
                          basis='Selected encoding or BOM conflicts with the full payload', error=str(exc))
            return result
        stats = metrics(text)
        result.update(status='decoded' if stats['printable_fraction'] >= 0.95 else 'not_text_like',
                      encoding=chosen, confidence='user_selected' if encoding != 'auto' else 'signature',
                      basis='Explicit user choice' if encoding != 'auto' else 'Recognized BOM and strict full-buffer decode',
                      compatible_encodings=[chosen], text=text, **stats)
        return result

    # ASCII alone cannot distinguish the many compatible source encodings.
    if all(byte < 128 for byte in data):
        text = data.decode('ascii')
        stats = metrics(text)
        if stats['printable_fraction'] >= 0.95:
            result.update(status='decoded', encoding='ascii', confidence='ascii_compatible',
                          basis='ASCII bytes; original compatible source encoding is not distinguishable',
                          compatible_encodings=['ascii', 'utf-8', 'cp949', 'euc-kr'], text=text, **stats)
            return result

    candidates = []
    for codec in ('utf-8', 'cp949', 'euc-kr', 'utf-16-le', 'utf-16-be', 'utf-32-le', 'utf-32-be'):
        try:
            text = data.decode(codec, errors='strict')
            if text.encode(codec, errors='strict') != data:
                continue
        except (UnicodeDecodeError, UnicodeEncodeError):
            continue
        stats = metrics(text)
        if not text or stats['printable_fraction'] < 0.95 or stats['unusual_fraction'] > 0.05:
            continue
        korean = stats['hangul_characters']
        fraction = korean / len(text)
        if codec == 'utf-8':
            score, basis = 100, 'Strict UTF-8 decode and byte-for-byte round trip'
        elif codec in ('cp949', 'euc-kr'):
            # Avoid accepting arbitrary binary merely because a legacy codec can decode it.
            if korean < 1:
                continue
            score = 65 + min(15, fraction * 20) + min(10, stats['hangul_syllables'] / len(text) * 10)
            basis = 'Strict Korean legacy decode with Hangul; round trip checked'
        else:
            width = 4 if codec.startswith('utf-32') else 2
            if len(data) % width:
                continue
            lanes = [data[i::width].count(0) / (len(data) // width) for i in range(width)]
            if width == 4:
                zero_lanes = lanes[2:] if codec.endswith('le') else lanes[:2]
                strong = min(zero_lanes) >= 0.8
            else:
                expected = lanes[1] if codec.endswith('le') else lanes[0]
                opposite = lanes[0] if codec.endswith('le') else lanes[1]
                ascii_fraction = sum(32 <= ord(c) <= 126 or c in '\r\n\t' for c in text) / len(text)
                strong = len(text) >= 4 and ascii_fraction >= 0.3 and expected >= 0.3 and expected - opposite >= 0.2
            if not strong and not (width == 2 and korean >= 2 and fraction >= 0.4):
                continue
            score = 90 if strong else 60 + min(15, fraction * 15)
            basis = 'Code-unit byte pattern' if strong else 'BOM-less UTF-16 with Hangul; uncertain byte order'
        candidates.append({'encoding': codec, 'score': round(score, 2), 'basis': basis,
                           'text': text, **stats})
    if not candidates:
        return result
    candidates.sort(key=lambda c: c['score'], reverse=True)
    best = candidates[0]
    compatible = [c['encoding'] for c in candidates if c['text'] == best['text']]
    result.update(status='decoded', encoding=best['encoding'],
                  confidence='heuristic_high' if best['score'] >= 90 and best['encoding'].startswith('utf-') else 'heuristic_low',
                  basis=best['basis'], ambiguous=any(c['text'] != best['text'] for c in candidates),
                  compatible_encodings=compatible, text=best['text'],
                  printable_fraction=best['printable_fraction'], hangul_characters=best['hangul_characters'])
    result['candidates'] = [{k: v for k, v in c.items() if k != 'text'} |
                            {'preview': c['text'][:240], 'preview_truncated': len(c['text']) > 240,
                             'same_text_as_selected': c['text'] == best['text']} for c in candidates]
    return result
