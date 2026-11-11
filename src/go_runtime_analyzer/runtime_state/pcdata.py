"""Lazy runtime PC tables, stack-map/ArgInfo evidence; no argument types/names.

Sources: matched SDK runtime/{symtab,runtime2,stkframe,stack,traceback}.go and
internal/abi/symtab.go. All caches belong to this reader/capture and charge the
same RuntimeBudget. Creating records performs no reads. Evaluated results are
ordinary observations; serialization never triggers reads.
"""
from dataclasses import dataclass
from .models import FieldObservation, PCMetadata
from .modules import contains

PCDATA = {'UnsafePoint':0, 'StackMapIndex':1, 'InlTreeIndex':2, 'ArgLiveIndex':3}
FUNCDATA = {'ArgsPointerMaps':0, 'LocalsPointerMaps':1, 'StackObjects':2,
            'InlTree':3, 'OpenCodedDeferInfo':4, 'ArgInfo':5, 'ArgLiveInfo':6, 'WrapInfo':7}


@dataclass(frozen=True)
class PCInterval:
    start: int
    end: int
    value: int
    data_start: int
    data_end: int


@dataclass(frozen=True)
class PCStream:
    offset: int | None = None
    address: int | None = None
    status: str = 'partial'
    completion: bool = False
    intervals: tuple[PCInterval, ...] = ()
    issues: tuple[str, ...] = ()
    evidence: tuple[object, ...] = ()


class _Failure(ValueError):
    def __init__(self, reason, status='invalid'):
        super().__init__(reason)
        self.status=status


def _require(condition, reason, status='invalid'):
    if not condition: raise _Failure(reason,status)


def decode_pcstream(reader, bounds, offset, *, quantum=1, pc_limit=None):
    """Relative [start,end) rows. Literal first-byte 0 terminates after row 1.

    Both varints are bounded uint32; int32 values wrap as the runtime does.
    Missing tails retain completed rows. Offset 0 is absent without any read.
    Per-stream row count uses the shared session's collection limit.
    """
    if offset==0: return PCStream(0,bounds[0],'absent',True)
    rows=[]; evidence=[]; cursor=None
    try:
        _require(type(offset) is int and type(quantum) is int and 0<quantum<=255,'invalid stream arguments')
        _require(bounds[0] is not None,'pctab unavailable','partial')
        cursor=bounds[0]+offset
        _require(offset>0 and contains(bounds,cursor),'stream offset outside pctab')
        pc,value=0,-1
        def byte():
            nonlocal cursor
            _require(contains(bounds,cursor),'stream tail outside pctab','partial')
            item=reader.field(cursor,1); evidence.append(item); cursor+=1
            _require(item.value is not None,'stream byte unavailable: '+','.join(item.issues),'partial')
            return item.value
        def varint(first):
            n=first&127
            if first<128: return n
            for i in range(1,5):
                b=byte(); _require(i<4 or b<=15,'uint32 varint overflow')
                n |= (b&127)<<(7*i)
                if b<128: return n
            raise _Failure('uint32 varint overflow')
        while True:
            start=cursor; first=byte()
            if first==0 and rows:
                return PCStream(offset,bounds[0]+offset,'valid',True,tuple(rows),evidence=tuple(evidence))
            _require(len(rows)<reader.budget.limits.max_collection_elements,'PC row limit','partial')
            uv=varint(first); delta=-(uv&1) ^ (uv>>1)
            new_value=((value+delta+(1<<31))%(1<<32))-(1<<31)
            advance=varint(byte())*quantum
            _require(advance>0,'PC does not advance')
            _require(pc+advance<1<<64 and (pc_limit is None or pc+advance<=pc_limit),'PC row outside function extent')
            rows.append(PCInterval(pc,pc+advance,new_value,start,cursor)); pc+=advance; value=new_value
    except _Failure as exc:
        return PCStream(offset,bounds[0]+offset if bounds[0] is not None and type(offset) is int else None,
                        exc.status,False,tuple(rows),(str(exc),),tuple(evidence))


def _value(value=None, status='valid', issues=(), evidence=(), **extra):
    return dict(value=value,status=status,issues=tuple(issues),evidence=tuple(evidence),**extra)


class PCFunction:
    """One original FunctionRecord plus lazy requests; no global caching.

    stream('pcsp'|'pcfile'|'pcln'|PCDATA index) returns relative PCStream rows.
    funcdata(i) returns address/status/offset/evidence. Payload methods expose
    evidence only; a pointer bit or spill offset establishes no Go type/name.
    """
    def __init__(self, reader, module, function, profile):
        self.reader,self.module,self.function,self.profile=reader,module,function,profile
        self.id=(module.module_address,function.index)
        self.fields=function.fields
        self.logical_start=self.scalar('ftab.entryOff')
        self.logical_end=self.scalar('ftab.nextEntryOff')
        self.code_ranges=function.code_ranges
        self._streams={}; self._funcdata={}; self._payloads={}; self._files={}

    def scalar(self,key): return self.fields.get(key,FieldObservation()).value

    def logical_pc(self,physical):
        sections=self.module.metadata.text_sections
        matches=[s.vaddr+physical-s.baseaddr for s in sections
                 if s.baseaddr<=physical<s.baseaddr+s.end-s.vaddr]
        if len(matches)!=1 or None in (self.logical_start,self.logical_end): return None
        pc=matches[0]
        return pc if self.logical_start<=pc<self.logical_end else None

    def _association(self):
        """Authorize this ftab/_func association independently of its name."""
        entry=self.scalar('ftab.entryOff'); linked=self.scalar('entryOff')
        offset=self.scalar('ftab.funcoff'); at=self.function.metadata_address
        _require(None not in (entry,linked,offset,at),'function association unavailable','partial')
        _require(entry==linked,'_func entry mismatch with ftab')
        bounds=self.module.ranges.get('pclntable',(None,None))
        _require(bounds[0] is not None,'pclntable unavailable','partial')
        count=self.module.metadata.header.nfunc
        _require(count is not None,'ftab count unavailable','partial')
        _require(offset%4==0 and offset>=count*8+4 and at==bounds[0]+offset
                 and contains(bounds,at,44),'invalid ftab/_func address association')
        following=self.scalar('ftab.nextEntryOff')
        _require(following is None or entry<=following,'invalid ftab entry order')
        sections=self.module.metadata.text_sections
        physical=[section.baseaddr+entry-section.vaddr for section in sections
                  if section.vaddr<=entry<section.end]
        _require(len(physical)==1,'function entry text mapping unavailable','partial')
        _require(self.function.entry_address is None or self.function.entry_address==physical[0],
                 'function entry address disagrees with ftab')

    def _integer(self,address,size,bounds,*,signed=False,evidence):
        _require(contains(bounds,address,size),'payload outside validated bounds')
        obs=self.reader.field(address,size,signed=signed); evidence.append(obs)
        _require(obs.value is not None,'payload bytes unavailable: '+','.join(obs.issues),'partial')
        return obs.value

    def _table(self,index,funcdata,evidence):
        n=self.scalar('npcdata'); m=self.scalar('nfuncdata'); at=self.function.metadata_address
        _require(type(index) is int and index>=0,'negative/invalid table index')
        _require(None not in (n,m,at),'function table counts/address unavailable','partial')
        _require(0<=n<1<<32 and 0<=m<=255,'invalid function table counts')
        _require(index<(m if funcdata else n),'table absent','absent')
        bounds=self.module.ranges.get('pclntable',(None,None))
        _require(contains(bounds,at,44+4*(n+m)),'variable tables outside pclntable')
        return self._integer(at+44+4*(n+index if funcdata else index),4,bounds,evidence=evidence)

    def stream(self,kind):
        if kind in self._streams: return self._streams[kind]
        evidence=[]
        try:
            self._association()
            if type(kind) is int: offset=self._table(kind,False,evidence)
            else:
                _require(kind in ('pcsp','pcfile','pcln'),'unknown stream')
                offset=self.scalar(kind)
                _require(offset is not None,'stream offset unavailable','partial')
                evidence.append(self.fields[kind])
            _require(None not in (self.logical_start,self.logical_end),'logical function bounds unavailable','partial')
            _require(self.logical_start<=self.logical_end,'invalid logical function bounds')
            result=decode_pcstream(self.reader,self.module.ranges.get('pctab',(None,None)),offset,
                                   pc_limit=self.logical_end-self.logical_start)
            result=PCStream(result.offset,result.address,result.status,result.completion,result.intervals,
                            result.issues,tuple(evidence)+result.evidence)
        except _Failure as exc:
            result=PCStream(status=exc.status,completion=exc.status=='absent',issues=(str(exc),),evidence=tuple(evidence))
        self._streams[kind]=result
        return result

    def funcdata(self,index):
        if index in self._funcdata: return self._funcdata[index]
        evidence=[]; offset=None; address=None
        try:
            self._association()
            offset=self._table(index,True,evidence)
            _require(offset!=0xffffffff,'funcdata absent','absent')
            base=self.module.fields.get('gofunc',FieldObservation()).value
            _require(base is not None,'gofunc base unavailable','partial')
            address=base+offset
            _require(contains(self.module.ranges.get('gofunc',(None,None)),address),'funcdata outside selected-image envelope')
            result=_value(address=address,offset=offset,evidence=evidence)
        except _Failure as exc:
            result=_value(status=exc.status,issues=(str(exc),),evidence=evidence,address=None,offset=offset)
        self._funcdata[index]=result
        return result

    def _payload(self,index):
        fd=self.funcdata(index)
        _require(fd['status']=='valid',','.join(fd['issues']),fd['status'])
        return fd['address'],self.module.ranges['gofunc'],list(fd['evidence'])

    def stackmap(self,funcdata_index,bitmap_index):
        """int32 n,nbit followed by n ceil(nbit/8)-byte maps; LSB first."""
        key=('stackmap',funcdata_index,bitmap_index)
        if key in self._payloads: return self._payloads[key]
        result=dict(status='partial',completion=False,n=None,nbit=None,bits=None,pointer_slots=(),issues=(),evidence=())
        evidence=[]
        try:
            _require(funcdata_index in (0,1),'not a pointer-map FUNCDATA index')
            at,bounds,evidence=self._payload(funcdata_index)
            n=self._integer(at,4,bounds,signed=True,evidence=evidence); result['n']=n
            nbit=self._integer(at+4,4,bounds,signed=True,evidence=evidence); result['nbit']=nbit
            _require(0<=n<=self.reader.budget.limits.max_collection_elements and nbit>=0,'invalid stackmap geometry')
            _require(type(bitmap_index) is int and 0<=bitmap_index<n,'stackmap bitmap index outside count')
            stride=(nbit+7)//8
            _require(contains(bounds,at,8+n*stride),'stackmap extent outside gofunc envelope')
            _require(nbit<=self.reader.budget.limits.max_slots,'stackmap bit count limit','partial')
            raw=self.reader.read(at+8+bitmap_index*stride,stride); evidence.append(raw)
            # Keep native byte positions across holes; missing bits are unknown.
            slots=[]
            for fragment in raw.fragments:
                for j,byte in enumerate(fragment.data):
                    first=(fragment.address+j-raw.address)*8
                    slots.extend(first+k for k in range(min(8,nbit-first)) if byte&(1<<k))
            result['pointer_slots']=tuple(slots)
            _require(raw.complete,'stackmap bitmap bytes unavailable','partial')
            data=b''.join(f.data for f in raw.fragments)
            result.update(status='valid',completion=True,bits=data)
        except _Failure as exc: result.update(status=exc.status,issues=(str(exc),))
        result['evidence']=tuple(evidence); self._payloads[key]=result
        return result

    def stack_objects(self, *, max_records=None):
        """Optional caller-admitted row work; truncated views never cache as full.

        Native count and whole-table geometry are retained. Later larger requests
        may decode more rows; an existing full same-session cache needs no reads.
        """
        if max_records is not None and (type(max_records) is not int or not 0<=max_records<1<<64):
            return dict(status='invalid',completion=False,records=(),issues=('invalid stack object record bound',),evidence=())
        limit=self.reader.budget.limits.max_collection_elements
        if max_records is not None: limit=min(limit,max_records)
        full_key=('stack_objects',)
        key=full_key if limit==self.reader.budget.limits.max_collection_elements else ('stack_objects',limit)
        if key in self._payloads: return self._payloads[key]
        full=self._payloads.get(full_key)
        if full is not None:
            result=full
            if len(full['records'])>limit:
                result=dict(full,records=full['records'][:limit],status='partial',completion=False,
                            issues=full['issues']+('stack object record work limit',))
            self._payloads[key]=result
            return result
        entries=[]; evidence=[]; result=dict(status='partial',completion=False,records=entries,issues=())
        try:
            at,bounds,evidence=self._payload(2)
            n=self._integer(at,8,bounds,evidence=evidence); result['count']=n
            _require(n<=self.reader.budget.limits.max_collection_elements,'stack object count limit','partial')
            _require(contains(bounds,at,8+n*16),'stack object extent outside gofunc envelope')
            row_issues=[]; invalid=False
            for i in range(min(n,limit)):
                entry={}
                for name,(off,width) in self.profile.layouts['stackObjectRecord'].items():
                    item=self.reader.field(at+8+i*16+off,width,signed=name!='gcdataoff'); evidence.append(item); entry[name]=item
                entries.append(entry)
                size,ptr=entry['size'].value,entry['ptrBytes'].value
                if None in (size,ptr,entry['off'].value,entry['gcdataoff'].value):
                    row_issues.append('stack object bytes unavailable'); continue
                if not 0<=ptr<=size:
                    row_issues.append('invalid stack object pointer prefix'); invalid=True; continue
                base=self.module.fields.get('rodata',FieldObservation()).value
                gcdata=base+entry['gcdataoff'].value if base is not None else None
                entry['gcdata_address']=gcdata if gcdata is not None and gcdata<1<<64 else None
            if n>limit: row_issues.append('stack object record work limit')
            result.update(status='invalid' if invalid else 'partial' if row_issues else 'valid',
                          completion=not row_issues,issues=tuple(dict.fromkeys(row_issues)))
        except _Failure as exc: result.update(status=exc.status,issues=(str(exc),))
        result['records']=tuple(entries); result['evidence']=tuple(evidence); self._payloads[key]=result
        if result['completion']: self._payloads[full_key]=result
        return result

    def arg_info(self):
        key=('arg_info',)
        if key in self._payloads: return self._payloads[key]
        entries=[]; evidence=[]; result=dict(status='partial',completion=False,entries=(),issues=())
        try:
            at,bounds,evidence=self._payload(5); pos=0; depth=0
            maximum=self.profile.constants['abi']['TraceArgsMaxLen']
            def byte():
                nonlocal pos
                _require(pos<maximum,'ArgInfo byte limit','partial')
                b=self._integer(at+pos,1,bounds,evidence=evidence); pos+=1; return b
            while True:
                b=byte()
                if b==255:
                    _require(depth==0,'unclosed ArgInfo aggregate'); break
                if b==254:
                    depth+=1; _require(depth<=self.reader.budget.limits.max_depth,'ArgInfo depth limit','partial')
                    entries.append({'marker':'start_aggregate'})
                elif b==253:
                    _require(depth>0,'ArgInfo aggregate underflow'); depth-=1; entries.append({'marker':'end_aggregate'})
                elif b in (251,252): entries.append({'marker':'offset_too_large' if b==251 else 'ellipsis'})
                else:
                    _require(b<self.profile.constants['abi']['TraceArgsSpecial'],'reserved ArgInfo opcode')
                    size=byte(); _require(0<=size<=8,'ArgInfo scalar size outside word')
                    entries.append({'offset':b,'size':size})
            result.update(status='valid',completion=True)
        except _Failure as exc: result.update(status=exc.status,issues=(str(exc),))
        result['entries']=tuple(entries); result['evidence']=tuple(evidence); self._payloads[key]=result
        return result

    def arg_live_info(self, live_index, slot_count):
        """Expose start offset and requested spill bitmap; caller applies policy.

        runtime.traceback.printArgs indexes bits at liveInfo+live_index, not at
        one past the start-offset byte. Nonpositive indices carry no bitmap.
        """
        key=('arg_live',live_index,slot_count)
        if key in self._payloads: return self._payloads[key]
        evidence=[]; result=dict(status='partial',completion=False,start_offset=None,bits=None,issues=())
        try:
            _require(type(live_index) is int and type(slot_count) is int and 0<=slot_count<=self.reader.budget.limits.max_collection_elements,'invalid ArgLive request')
            at,bounds,evidence=self._payload(6)
            result['start_offset']=self._integer(at,1,bounds,evidence=evidence)
            if live_index>0:
                size=(slot_count+7)//8
                _require(contains(bounds,at+live_index,size),'ArgLive bitmap outside gofunc envelope')
                raw=self.reader.read(at+live_index,size); evidence.append(raw)
                _require(raw.complete,'ArgLive bitmap unavailable','partial')
                result['bits']=b''.join(f.data for f in raw.fragments)
            result.update(status='valid',completion=True)
        except _Failure as exc: result.update(status=exc.status,issues=(str(exc),))
        result['evidence']=tuple(evidence); self._payloads[key]=result
        return result

    def _source_file(self,index):
        if index in self._files: return self._files[index]
        evidence=[]
        try:
            _require(index>=0,'unknown file index','unavailable')
            cu=self.scalar('cuOffset'); _require(cu not in (None,0xffffffff),'compilation unit unavailable','partial')
            bounds=self.module.ranges.get('cutab',(None,None))
            _require(bounds[0] is not None,'cutab unavailable','partial')
            off=self._integer(bounds[0]+(cu+index)*4,4,bounds,evidence=evidence)
            _require(off!=0xffffffff,'unknown file offset','unavailable')
            bounds=self.module.ranges.get('filetab',(None,None))
            _require(bounds[0] is not None,'filetab unavailable','partial')
            at=bounds[0]+off; raw=bytearray()
            for i in range(self.reader.budget.limits.max_string_preview_bytes):
                byte=self._integer(at+i,1,bounds,evidence=evidence)
                if byte==0: break
                raw.append(byte)
            else: raise _Failure('source path byte limit','partial')
            _require(raw,'empty source file')
            try: path=bytes(raw).decode('utf-8')
            except UnicodeDecodeError: raise _Failure('invalid source file UTF-8')
            result=_value(path,evidence=evidence)
        except _Failure as exc: result=_value(status=exc.status,issues=(str(exc),),evidence=evidence)
        self._files[index]=result
        return result

    def query(self,logical,*,source_logical=...):
        if source_logical is ...: source_logical=logical
        result={}
        for name in ('pcsp','pcfile','pcln'):
            stream=self.stream(name)
            target=logical if name=='pcsp' else source_logical
            relative=target-self.logical_start if target is not None and self.logical_start is not None else None
            row=next((r for r in stream.intervals if relative is not None and r.start<=relative<r.end),None)
            if row is None:
                result[name]=_value(status=stream.status if stream.status in ('partial','invalid') else 'unavailable',issues=stream.issues,evidence=stream.evidence)
            else:
                status=('unavailable' if row.value==-1 or name=='pcln' and row.value==0 else
                        'invalid' if name in ('pcfile','pcln') and row.value<-1 else 'valid')
                result[name]=_value(row.value if status=='valid' else None,status,raw_value=row.value,evidence=(row,))
        file=result['pcfile']
        result['source_file']=self._source_file(file['value']) if file['status']=='valid' else dict(file)
        return result


def recover_pc_metadata(reader, modules, metadata, profile):
    """Index known function identities only. completion refers to index coverage.

    Payload/stream completion belongs to each lazy result, never this flag.
    """
    records={}; issues=[]; by_module={m.module_address:m for m in modules}
    for result in metadata.modules:
        module=by_module.get(result.module.address)
        if module is None: issues.append('metadata module not extended'); continue
        for function in result.functions:
            ident=(module.module_address,function.index)
            if ident in records: issues.append('duplicate function identity'); continue
            records[ident]=PCFunction(reader,module,function,profile)
    complete=bool(records) and not issues and metadata.status=='complete'
    return PCMetadata(records,complete,tuple(issues))


def lookup_pc(report, pc, *, return_pc=False):
    """Select function and pcsp at RAW PC, optionally symbolize at returnPC-1.

    Matched runtime traceback.findfunc/funcspdelta use raw frame.pc. symPC is a
    separate source query: subtract one only for a regular return PC beyond the
    selected function entry. Instruction/trap contexts use return_pc=False.
    Stack maps use a separate continuation PC policy (runtime.stkframe), which
    callers apply explicitly to stream(PCDATA['StackMapIndex']). No common PC
    normalization is applied to all stream types.
    """
    if type(pc) is not int or not 0<=pc<1<<64 or type(return_pc) is not bool:
        raise ValueError('pc must be a uint64 and return_pc a bool')
    # ponytail: linear function lookup, add a report-local interval index if
    # large frame batches make lookup dominate; decoding remains lazy/cached.
    matches=[(fn,fn.logical_pc(pc)) for fn in report.records.values()]
    matches=[(fn,logical) for fn,logical in matches if logical is not None]
    result=dict(raw_pc=pc,lookup_pc=None,sp_lookup_pc=pc,pc_kind='return_pc' if return_pc else 'instruction_pc',
                function=None,logical_pc=None,source_logical_pc=None,status='unavailable',issues=())
    if len(matches)!=1:
        result['status']='ambiguous' if matches else 'unavailable'; return result
    fn,logical=matches[0]
    entry=fn.function.entry_address
    effective=pc-1 if return_pc and entry is not None and pc>entry else pc
    source_logical=fn.logical_pc(effective)
    result.update(function=fn.id,logical_pc=logical,source_logical_pc=source_logical,
                  lookup_pc=effective,status='valid',**fn.query(logical,source_logical=source_logical))
    return result
