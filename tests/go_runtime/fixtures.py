"""Small, independently constructed ELF/PodDump evidence for boundary tests."""
import json
import struct
from pathlib import Path


def note(kind, data, owner=b'CORE\0'):
    return (struct.pack('<III', len(owner), len(data), kind)
            + owner + bytes(-len(owner) % 4) + data + bytes(-len(data) % 4))


def make_fixture(directory, *, failed=False, auxv=b"", raw_path=b"/app"):
    root = Path(directory)
    core = root / '42_100.core'
    manifest = root / 'manifest.json'
    notes = b''
    for tid in (42, 43):
        prstatus = bytearray(336)
        struct.pack_into('<iiii', prstatus, 32, tid, 1, 42, 42)
        regs = list(range(27))
        regs[16], regs[19], regs[21] = 0x1010 + tid, 0x4800, 0x4100
        struct.pack_into('<27Q', prstatus, 112, *regs)
        notes += note(1, prstatus)
        notes += note(2, bytes([tid]) * 512)
        notes += note(0x202, bytes([tid]) * 576, b'LINUX\0')
    info = bytearray(136)
    struct.pack_into('<i', info, 24, 42)
    info[40:44] = b'app\0'
    notes += note(3, info)
    files = struct.pack('<5Q', 1, 4096, 0x1000, 0x3000, 5) + raw_path + b'\0'
    notes += note(0x46494c45, files)
    if auxv:
        notes += note(6, auxv)
    notes += note(0x777, b'opaque', b'OTHER\0')
    phdrs = [(4, 0, 0x200, 0, 0, len(notes), len(notes), 4),
             (1, 5, 0x2000, 0x1000, 0, 4096, 4096, 4096),
             (1, 5, 0x4000, 0x2000, 0, 4096, 4096, 4096),
             (1, 6, 0x6000, 0x4000, 0, 4096, 4096, 4096)]
    data = bytearray(0x7000)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    data[:64] = struct.pack('<16sHHIQQQIHHHHHH', ident, 4, 62, 1, 0,
                            64, 0, 0, 64, 56, 4, 0, 0, 0)
    for i, phdr in enumerate(phdrs):
        struct.pack_into('<IIQQQQQQ', data, 64 + 56 * i, *phdr)
    data[0x200:0x200 + len(notes)] = notes
    data[0x2000:0x3000] = b'A' * 4096
    data[0x4000:0x5000] = b'B' * 4096
    core.write_bytes(data)
    mappings = [
        dict(start=0x1000, end=0x3000, flags=5, path=raw_path.decode('utf-8', errors='replace'), selected=True,
             is_shared=False, is_file_backed=True, reason='attempt_all_mapped_proc_mem'),
        dict(start=0x3000, end=0x4000, flags=6 if failed else 0, path='', selected=failed,
             is_shared=False, is_file_backed=False,
             reason='attempt_all_mapped_proc_mem' if failed else 'uncommitted_anonymous_prot_none'),
        dict(start=0x4000, end=0x5000, flags=6, path='', selected=True,
             is_shared=False, is_file_backed=False, reason='attempt_all_mapped_proc_mem')]
    runs = [dict(start=0x1000, end=0x2000, file_offset=0x2000, flags=5, mapping_index=0),
            dict(start=0x2000, end=0x3000, file_offset=0x4000, flags=5, mapping_index=0),
            dict(start=0x4000, end=0x5000, file_offset=0x6000, flags=6, mapping_index=2)]
    errors = [dict(start=0x3000, end=0x4000, errno=5, kind='read_error', mapping_index=1)] if failed else []
    coverage = dict(complete=not failed, total_mapped_bytes=16384,
                    requested_bytes=16384 if failed else 12288,
                    excluded_bytes=0 if failed else 4096, captured_bytes=12288,
                    failed_bytes=4096 if failed else 0, unattempted_bytes=0,
                    captured_runs=runs, read_errors=errors)
    obj = dict(schema=2, tool='PodDump', status='partial' if failed else 'complete', processes=[
        dict(file=core.name, identity=dict(pid=42, starttime=100),
             status='partial' if failed else 'complete', details=dict(
                 executable='/app', tids=[42, 43], ranges=mappings, coverage=coverage))])
    manifest.write_text(json.dumps(obj))
    return core, manifest


def edit_manifest(path, edit):
    obj = json.loads(path.read_text())
    edit(obj['processes'][0])
    path.write_text(json.dumps(obj))


def patch(core, offset, fmt, *values):
    with core.open('r+b') as f:
        f.seek(offset)
        f.write(struct.pack(fmt, *values))


def make_capture(directory, mappings, chunks, *, executable='/app', auxv=()):
    """mappings: (start,end,flags,path,original_file_offset); chunks: (va,bytes)."""
    root = Path(directory)
    core, manifest = root/'42_100.core', root/'manifest.json'
    status = bytearray(336)
    struct.pack_into('<i', status, 32, 42)
    info = bytearray(136)
    struct.pack_into('<i', info, 24, 42)
    notes = note(1, status) + note(3, info)
    files = [m for m in mappings if m[3].startswith(b'/')]
    nt = struct.pack('<QQ', len(files), 4096)
    for start, end, _, _, offset in files:
        nt += struct.pack('<QQQ', start, end, offset//4096)
    nt += b''.join(m[3]+b'\0' for m in files)
    notes += note(0x46494c45, nt)
    if auxv:
        notes += note(6, b''.join(struct.pack('<QQ', *p) for p in (*auxv, (0,0))))
    noteoff = ((64 + 56*(len(chunks)+1) + 4095)//4096)*4096
    phdrs = [(4,0,noteoff,0,0,len(notes),len(notes),4)]
    offset = ((noteoff+len(notes)+4095)//4096)*4096
    data = bytearray(offset)
    data[noteoff:noteoff+len(notes)] = notes
    runs = []
    for va, blob in chunks:
        idx = next(i for i,m in enumerate(mappings) if m[0]<=va and va+len(blob)<=m[1])
        flags = mappings[idx][2]
        phdrs.append((1,flags,offset,va,0,len(blob),len(blob),1))
        runs.append(dict(start=va,end=va+len(blob),file_offset=offset,flags=flags,mapping_index=idx))
        data.extend(blob)
        data.extend(bytes(128))
        offset += len(blob)+128
    ident = b'\x7fELF\x02\x01\x01'+bytes(9)
    data[:64] = struct.pack('<16sHHIQQQIHHHHHH',ident,4,62,1,0,64,0,0,64,56,len(phdrs),0,0,0)
    for i,p in enumerate(phdrs): struct.pack_into('<IIQQQQQQ',data,64+56*i,*p)
    core.write_bytes(data)
    total, captured = sum(m[1]-m[0] for m in mappings), sum(len(b) for _,b in chunks)
    complete = total == captured
    ranges = [dict(start=a,end=b,flags=f,path=p.decode('utf-8',errors='replace'),selected=True,
                   is_shared=False,is_file_backed=p.startswith(b'/'),reason='all') for a,b,f,p,_ in mappings]
    coverage = dict(complete=complete,total_mapped_bytes=total,requested_bytes=total,excluded_bytes=0,
                    captured_bytes=captured,failed_bytes=0,unattempted_bytes=total-captured,
                    captured_runs=runs,read_errors=[])
    process = dict(file=core.name,identity=dict(pid=42,starttime=100),status='complete' if complete else 'partial',
                   details=dict(tids=[42],ranges=ranges,coverage=coverage))
    if executable is not None: process['details']['executable']=executable
    manifest.write_text(json.dumps(dict(schema=2,tool='PodDump',status=process['status'],processes=[process])))
    return core, manifest


def resident_image(base=0x400000, *, kind=2, path=b'/app', blob=b'', bss=0):
    """Two ELF loads; RW file data starts at file 0x1000 / VA base+0x2000."""
    vaddr = base if kind==2 else 0
    ident=b'\x7fELF\x02\x01\x01'+bytes(9)
    text=bytearray(4096)
    text[:64]=struct.pack('<16sHHIQQQIHHHHHH',ident,kind,62,1,vaddr+0x200,64,0,0,64,56,2,0,0,0)
    struct.pack_into('<IIQQQQQQ',text,64,1,5,0,vaddr,0,4096,4096,4096)
    struct.pack_into('<IIQQQQQQ',text,120,1,6,0x1000,vaddr+0x2000,0,4096,4096+bss,4096)
    rw=bytearray(4096+bss);rw[:len(blob)]=blob
    mappings=[(base,base+4096,5,path,0),(base+0x2000,base+0x3000+bss,6,path,0x1000)]
    return mappings, [(base,bytes(text)),(base+0x2000,bytes(rw))]


def uvarint(value):
    out=bytearray()
    while value>=128: out.append((value&127)|128);value>>=7
    out.append(value);return bytes(out)


def build_blob(version='go1.27.3', settings=None, *, framed=None):
    header=b'\xff Go buildinf:'+bytes([8,2])+bytes(16)
    if framed is None:
        framed=b'' if settings is None else (bytes.fromhex('3077af0c9274080241e1c107e6d618e6')
                +settings.encode()+bytes.fromhex('f932433186182072008242104116d8f2'))
    v=version.encode(); return header+uvarint(len(v))+v+uvarint(len(framed))+framed
