"""Offline native x86-64 syscall catalogue and Linux .tbl import/query tool.

Names and entry symbols come from Linux, not an inferred list of consecutive
numbers. Recognition does not establish kernel configuration, execution,
argument types, or completion. Detailed argument/resource decoders are separate.
"""
from __future__ import annotations

import argparse
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re


CATALOG_PATH = Path(__file__).with_name('syscall_x86_64.json')
ARGUMENT_REGISTERS = ('di', 'si', 'dx', 'r10', 'r8', 'r9')
IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z_0-9]*\Z')


def parse_linux_table(source: bytes, source_ref: str) -> dict:
    """Read arch/x86/entry/syscalls/syscall_64.tbl; never fold x32 into x64."""
    rows = {}
    for line_number, line in enumerate(source.decode('utf-8').splitlines(), 1):
        fields = line.split('#', 1)[0].split()
        if not fields:
            continue
        if len(fields) < 3 or not fields[0].isdigit() or fields[1] not in ('common', '64', 'x32'):
            raise ValueError(f'Invalid syscall table row at line {line_number}')
        if fields[1] == 'x32':
            continue
        number, name = int(fields[0]), fields[2]
        entry = fields[3] if len(fields) > 3 else None
        if number >= 0x40000000 or number in rows or not IDENTIFIER.fullmatch(name):
            raise ValueError(f'Invalid or duplicate syscall at line {line_number}')
        if entry and not IDENTIFIER.fullmatch(entry):
            raise ValueError(f'Invalid entry point at line {line_number}')
        rows[number] = {'number': number, 'name': name, 'entry_point': entry}
    # Reject an empty/truncated/wrong-architecture input before publishing it.
    if any(rows.get(n, {}).get('name') != name for n, name in
           ((0, 'read'), (1, 'write'), (9, 'mmap'), (60, 'exit'), (257, 'openat'))):
        raise ValueError('Expected a complete native x86-64 Linux syscall table')
    return {'schema': 1, 'abi': 'x86_64',
            'source': {'project': 'Linux', 'ref': source_ref,
                       'path': 'arch/x86/entry/syscalls/syscall_64.tbl',
                       'sha256': hashlib.sha256(source).hexdigest(),
                       'license': 'GPL-2.0 WITH Linux-syscall-note'},
            'syscalls': [rows[n] for n in sorted(rows)]}


@lru_cache(maxsize=1)
def catalog() -> dict:
    data = json.loads(CATALOG_PATH.read_text(encoding='utf-8'))
    if data.get('schema') != 1 or data.get('abi') != 'x86_64':
        raise ValueError('Unsupported syscall catalogue schema/ABI')
    return data


@lru_cache(maxsize=1)
def syscall_table() -> dict[int, dict]:
    return {row['number']: row for row in catalog()['syscalls']}


def syscall_wrapper(number: int) -> str | None:
    entry = syscall_table().get(number, {}).get('entry_point')
    # Empty/ni entries have names but no unique native implementation to match.
    if not entry or entry == 'sys_ni_syscall' or not entry.startswith('sys_'):
        return None
    return '__x64_' + entry


def raw_argument_registers(registers: dict) -> list[int]:
    """Six ABI slots, including unused slots; not six typed syscall arguments."""
    return [registers[name] for name in ARGUMENT_REGISTERS]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--number', type=lambda value: int(value, 0), help='Look up one native x86-64 number')
    action.add_argument('--generate-from', type=Path, help='Import a local Linux syscall_64.tbl (offline)')
    parser.add_argument('--source-ref', help='Linux commit/tag for the imported table')
    parser.add_argument('--output', type=Path, help='Generated catalogue JSON path')
    args = parser.parse_args(argv)
    if args.generate_from:
        if not args.source_ref or not args.output:
            parser.error('--generate-from requires --source-ref and --output')
        data = parse_linux_table(args.generate_from.read_bytes(), args.source_ref)
        # Do not silently replace an installed catalogue or source file.
        with args.output.open('x', encoding='utf-8', newline='\n') as target:
            json.dump(data, target, ensure_ascii=False, indent=2)
            target.write('\n')
        print(json.dumps({'output': str(args.output), 'syscalls': len(data['syscalls']),
                          'source': data['source']}))
        return 0
    if args.source_ref or args.output:
        parser.error('--source-ref/--output require --generate-from')
    data = catalog()
    result = {'abi': data['abi'], 'source': data['source']}
    if args.number is None:
        result['syscalls'] = data['syscalls']
    else:
        row = syscall_table().get(args.number)
        result.update(number=args.number, status='known' if row else 'unknown_number', syscall=row)
    if args.number is not None:
        from kernel_analyzer.relations.syscall_arguments import signatures
        result['argument_schema']=signatures().get(args.number)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
