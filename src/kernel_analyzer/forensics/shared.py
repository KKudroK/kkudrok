"""Bounded, evidence-preserving helpers for the standalone forensic checks."""
from __future__ import annotations
import hashlib
import json
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from pathlib import Path
from kernel_analyzer.common.linux import read_isf

from kernel_analyzer.relations import kernel_io as kio
from kernel_analyzer.relations.kernel_io import AnalysisError, Cache, ContentBudget, Layout, Reader, RelationLayout, SparseLime, bootstrap, file_identity
from kernel_analyzer.relations.process_files import CONTENT_FIELDS, FileContents, cache_page_type

PATH_FIELDS={
    'path':'mnt dentry','dentry':'d_parent d_name.len d_name.name',
    'vfsmount':'mnt_root','mount':'mnt mnt_parent mnt_mountpoint mnt_ns',
    'mnt_namespace':'ns.inum',
}
FD_FIELDS={
    'task_struct':'comm pid tgid mm files tasks start_time signal thread_node',
    'signal_struct':'thread_head',
    'files_struct':'fdt','fdtable':'max_fds fd open_fds',
    'file':'f_path f_inode f_mapping f_mode f_flags',
    'inode':'i_ino i_sb i_size i_nlink','super_block':'s_magic s_dev',
}
SYMBOLS=('init_task','vmemmap_base','_end','_stext','entry_SYSCALL_64_after_hwframe','__switch_to_asm','init_stack','__top_init_kernel_stack','init_top_pgt','init_level4_pgt','swapper_pg_dir','__pgtable_l5_enabled','pgtable_l5_enabled')
def merge_fields(*groups):
    result={}
    for group in groups:
        for typ,names in group.items():result[typ]=' '.join(dict.fromkeys((result.get(typ,'')+' '+names).split()))
    return result
class Issues:
    def __init__(self):self.errors=[];self.error_count=0
    def issue(self,stage,error,**context):
        self.error_count+=1
        if len(self.errors)<128:self.errors.append({'stage':stage,'error':str(error),**context})

def tasks(reader,base_layout,issues):
    head=reader.base.head;offset=base_layout.off('task_struct','tasks')
    seen=set()
    # Match relationship analysis: one broken forward branch must not hide
    # independently validated tasks reachable from the list's other end.
    for direction in (0,8):
        try:
            node=reader.uint(head+direction)
        except AnalysisError as error:
            issues.issue('task_list',error,node=hex(head),direction=direction);continue
        local=set()
        while node!=head:
            if not node or node in local or len(seen)>=1_000_000:
                issues.issue('task_list','Task list cycle, null link, or traversal limit',node=hex(node),direction=direction);break
            local.add(node);task=node-offset
            try:
                nxt,prev=reader.uint(node),reader.uint(node+8)
                if reader.uint(prev)!=node or reader.uint(nxt+8)!=node:raise AnalysisError('Task list backlink mismatch')
                pid=reader.base.i32(task+base_layout.off('task_struct','pid'))
                if not 0<pid<1<<30:raise AnalysisError('Invalid task PID')
                if node not in seen:
                    seen.add(node);yield task,pid
                node=nxt if direction==0 else prev
            except AnalysisError as error:
                issues.issue('task_list',error,node=hex(node),direction=direction);break
        if node==head:return

def find_task(reader,base_layout,pid,issues):
    for address,found in tasks(reader,base_layout,issues):
        if found==pid:return address
    return None

def task_threads(reader,layout,leader,pid,issues,limit=4096):
    """Yield (thread_task_address, tid) for a process leader and its thread group."""
    yield leader,pid
    if not layout.has('task_struct','signal') or not layout.has('task_struct','thread_node') or not layout.has('signal_struct','thread_head'):
        issues.issue('thread_list', 'Thread layout unavailable; only leader observed', task_address=hex(leader))
        return
    try:
        signal=reader.value(leader,'task_struct','signal')
        if not signal:
            issues.issue('thread_list', 'Null signal; thread group unavailable', task_address=hex(leader));return
        head=signal+layout.off('signal_struct','thread_head')
        offset=layout.off('task_struct','thread_node')
        node=reader.uint(head);seen={leader};visited=set()
        while node!=head:
            if not node or node in visited:
                raise AnalysisError('Thread list null link or cycle excluding its head')
            visited.add(node)
            thread=node-offset
            if thread not in seen and len(seen)>=limit:
                issues.issue('thread_list','Thread list traversal limit reached',task_address=hex(leader));return
            nxt,prev=reader.uint(node),reader.uint(node+8)
            if reader.uint(prev)!=node or reader.uint(nxt+8)!=node:
                raise AnalysisError('Thread list backlink mismatch')
            if thread not in seen:
                seen.add(thread)
                tid=reader.value(thread,'task_struct','pid')
                tgid=reader.value(thread,'task_struct','tgid')
                if tgid!=pid or not 0<tid<1<<30:
                    raise AnalysisError('Invalid thread identity in signal.thread_head')
                yield thread,tid
            node=nxt
    except AnalysisError as error:
        issues.issue('thread_list',error,task_address=hex(leader))

def address_space_groups(reader, layout, leader, pid, issues, limit=4096):
    """Group verified threads by their observed mm; never substitute the leader's mm."""
    groups = {}
    for task, tid in task_threads(reader, layout, leader, pid, issues, limit=limit):
        try:
            mm = reader.value(task, 'task_struct', 'mm')
        except AnalysisError as error:
            issues.issue('thread_mm', error, task_address=hex(task), tid=tid)
            continue
        groups.setdefault(mm, []).append((task, tid))
    return groups

def fds(reader,layout,task,issues):
    try:
        files=reader.value(task,'task_struct','files')
        if not files:return []
        fdt=reader.value(files,'files_struct','fdt')
        if not fdt:raise AnalysisError('Null fdtable')
        count=reader.value(fdt,'fdtable','max_fds');array=reader.value(fdt,'fdtable','fd');bitmap=reader.value(fdt,'fdtable','open_fds')
        if not 0<count<=1<<20 or not array or not bitmap:raise AnalysisError('Unsupported or invalid FD table bounds')
        byte_count=((count+63)//64)*8
        bits=b''.join(reader.read(bitmap+offset,min(65536,byte_count-offset)) for offset in range(0,byte_count,65536));result=[]
        for word_offset in range(0,len(bits),8):
            word=int.from_bytes(bits[word_offset:word_offset+8],'little')
            while word:
                bit=(word&-word).bit_length()-1;fd=(word_offset//8)*64+bit;word&=word-1
                if fd>=count:raise AnalysisError('FD bitmap bit outside max_fds')
                if len(result)>=16384:raise AnalysisError('Open FD traversal limit')
                file=reader.uint(array+fd*8)
                if not file:
                    issues.issue('fd_slot','Open FD bit has null file pointer; slot may be reserved or changed during collection',task_address=hex(task),fd=fd)
                    continue
                result.append((fd,file))
        return result
    except AnalysisError as error:
        issues.issue('fd_table',error,task_address=hex(task))
        return result if 'result' in locals() else []

def path_name(reader,layout,path):
    """Resolve a captured path across mount roots, with no guessed offsets."""
    dentry=reader.value(path,'path','dentry');mnt=reader.value(path,'path','mnt')
    parts=[];seen=set()
    for _ in range(128):
        key=(mnt,dentry)
        if not mnt or not dentry or key in seen:raise AnalysisError('Path null pointer or cycle')
        seen.add(key)
        root=reader.value(mnt,'vfsmount','mnt_root')
        if dentry==root:
            mount=mnt-layout.off('mount','mnt');parent=reader.value(mount,'mount','mnt_parent')
            if parent==mount:return '/'+('/'.join(reversed(parts)))
            dentry=reader.value(mount,'mount','mnt_mountpoint');mnt=parent+layout.off('mount','mnt');continue
        parent=reader.value(dentry,'dentry','d_parent')
        length=reader.value(dentry,'dentry','d_name.len');pointer=reader.value(dentry,'dentry','d_name.name')
        if length==0 and parent==dentry:return None
        if not 0<length<=4096:raise AnalysisError('Invalid dentry name length')
        name=reader.read(pointer,length).decode('utf-8','replace').strip('/')
        if name:parts.append(name)
        if parent==dentry:return '/'+('/'.join(reversed(parts)))
        dentry=parent
    raise AnalysisError('Path traversal limit')

def mount_namespace(reader,layout,mnt):
    if not mnt:raise AnalysisError('Null vfsmount')
    mount=mnt-layout.off('mount','mnt');ns=reader.value(mount,'mount','mnt_ns')
    if not ns:return {'mount_address':hex(mount),'namespace_address':None,'inum':None,'status':'detached_mount'}
    if ns>=(1<<64)-4095:return {'mount_address':hex(mount),'namespace_address':hex(ns),'inum':None,'status':'internal_mount'}
    return {'mount_address':hex(mount),'namespace_address':hex(ns),'inum':reader.value(ns,'mnt_namespace','ns.inum'),'status':'namespace_observed'}

def cache_page(reader,layout,mapping,inode,index):
    """Read one captured file page by its real XArray/page-cache reference."""
    if reader.value(mapping,'address_space','host')!=inode:raise AnalysisError('Mapping host differs from file inode')
    source=FileContents(reader,layout,ContentBudget(4096,4096,4096))
    for first,span,page,slot in source.entries(mapping):
        if not first<=index<first+span:continue
        if page is None:raise AnalysisError('File page is a nonresident XArray value')
        page_type=cache_page_type(layout)
        if reader.value(page,page_type,'mapping')!=mapping:raise AnalysisError('File page mapping backlink mismatch')
        base=reader.value(page,page_type,'index');delta=index-base
        nr=1
        if span>1 or base!=first:
            if page_type=='page':raise AnalysisError('Legacy compound page-cache spans are not supported')
            field='_nr_pages' if layout.has('folio','_nr_pages') else '_folio_nr_pages'
            nr=reader.value(page,'folio',field)
        if not 0<=delta<nr or nr>1<<18:raise AnalysisError('File index outside observed folio')
        vmemmap=reader.uint(reader.symbol('vmemmap_base'));size=layout.sizes['page']
        if page<vmemmap or (page-vmemmap)%size:raise AnalysisError('Invalid folio vmemmap address')
        physical=((page-vmemmap)//size+delta)*4096
        raw=reader.memory.read(physical,4096)
        range_start,_,file_offset=reader.memory.locate(physical)
        return raw,{'source':'resident_page_cache','physical_address':hex(physical),
                    ('folio_address' if page_type=='folio' else 'page_address'):hex(page),
                    'mapping_address':hex(mapping),'inode_address':hex(inode),'file_offset':index*4096,
                    'xarray_slot_address':hex(slot),'dump_file_offset':file_offset+physical-range_start,'sha256':hashlib.sha256(raw).hexdigest()}
    raise AnalysisError('No resident file page observed at requested offset')

_preparation = ContextVar('forensic_preparation', default=None)


def preparation_cache():
    """Return active per-worker preparation cache dict, or None outside preparation_scope."""
    return _preparation.get()


class _BorrowedMemory:
    def __init__(self, inner):
        self._inner = inner

    def close(self):
        return None

    def __getattr__(self, name):
        return getattr(self._inner, name)


_FILE_HASH_CACHE: dict[tuple, str] = {}


def _cached_sha256(path: Path) -> str:
    path = Path(path).resolve()
    ident = file_identity(path)
    key = (
        str(path),
        ident.get("size"),
        ident.get("mtime_ns"),
        ident.get("ctime_ns"),
    )
    digest = _FILE_HASH_CACHE.get(key)
    if digest is None:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if len(_FILE_HASH_CACHE) >= 32:
            _FILE_HASH_CACHE.clear()
        _FILE_HASH_CACHE[key] = digest
    return digest


@contextmanager
def preparation_scope():
    """Reuse ISF decoding and bootstrapped capture state within one worker."""
    state = {"captures": {}}
    token = _preparation.set(state)
    try:
        yield
    finally:
        for cap in state.get("captures", {}).values():
            try:
                cap["memory"].close()
            except Exception:  # noqa: BLE001 -- best-effort scope teardown
                pass
        state.clear()
        _preparation.reset(token)


def _capture_layouts(isf_path, fields, symbols):
    symbols = tuple(symbols)
    identity = file_identity(isf_path)
    state = _preparation.get()
    if state is None:
        state = {}
    if state.get('identity') != identity:
        # At most one decoded symbol file per scope; a changed file is reloaded.
        state.clear()
        raw = read_isf(isf_path)
        base = Layout.compile(raw)
        if file_identity(isf_path) != identity:
            raise AnalysisError('ISF changed while preparing forensic layouts')
        state.update(identity=identity, raw=raw, base=deepcopy(base.data), layouts={})
    requested = merge_fields(PATH_FIELDS, FD_FIELDS, CONTENT_FIELDS, fields)
    key = (tuple(requested.items()), tuple(symbols))
    compiled = state['layouts'].get(key)
    if compiled is None:
        layout = RelationLayout.compile(state['raw'], requested, symbols)
        if layout.sizes.get('pt_regs'):
            from kernel_analyzer.relations.process_activity import stack_geometry
            size, offset, basis = stack_geometry(state['raw'], layout)
            layout.data['stack_geometry'] = {'stack_size': size, 'register_offset': offset, 'basis': basis}
        compiled = deepcopy(layout.data)
        # Bound unusual plugin requests without changing their interpretation.
        if len(state['layouts']) >= 16:
            state['layouts'].clear()
        state['layouts'][key] = compiled
    return Layout(deepcopy(state['base'])), RelationLayout(deepcopy(compiled))


def open_capture(dump_path,isf_path,fields,symbols=SYMBOLS):
    dump_path=Path(dump_path);isf_path=Path(isf_path)
    base_layout,layout=_capture_layouts(isf_path, fields, symbols)
    cache=Cache(None)
    state=_preparation.get()
    dump_ident=file_identity(dump_path)
    isf_ident=file_identity(isf_path)
    if state is not None:
        captures = state.setdefault("captures", {})
        cap_key = (
            str(dump_path.resolve()),
            dump_ident.get("size"),
            dump_ident.get("mtime_ns"),
            str(isf_path.resolve()),
            isf_ident.get("size"),
            isf_ident.get("mtime_ns"),
        )
        cap = captures.get(cap_key)
        if cap is None:
            memory = SparseLime(dump_path)
            try:
                kernel, _ = bootstrap(memory, base_layout, cache, {"dump": dump_ident, "isf": isf_ident})
            except BaseException:
                memory.close()
                raise
            cap = {"memory": memory, "kernel": kernel}
            captures[cap_key] = cap
        return _BorrowedMemory(cap["memory"]), base_layout, layout, Reader(cap["kernel"], layout)
    memory=SparseLime(dump_path)
    try:
        kernel,_=bootstrap(memory,base_layout,cache,{'dump':dump_ident,'isf':isf_ident})
        return memory,base_layout,layout,Reader(kernel,layout)
    except BaseException:memory.close();raise

def source_metadata(dump_path,isf_path,reader,script):
    dump_path=Path(dump_path);isf_path=Path(isf_path)
    dep_paths = [
        Path(__file__),
        *[Path(__file__).parent.parent/'relations'/name
          for name in ['kernel_io.py','memory_context.py','process_files.py','process_activity.py']],
    ]
    return {'dump':file_identity(dump_path),'isf':file_identity(isf_path),'analyzer':str(Path(script).resolve()),
            'analyzer_sha256':_cached_sha256(Path(script)),'kernel_slide':hex(reader.base.slide),
            'dependency_sha256':{str(path.relative_to(Path(__file__).parent.parent)):_cached_sha256(path)
                                 for path in dep_paths},
            'scope':'Captured current state; no live reads, external baseline replacement, or attack attribution.'}
