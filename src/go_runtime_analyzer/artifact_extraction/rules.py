"""Exact-profile semantic observations from retained native values only."""
import ipaddress
import re
from dataclasses import replace
from .index import ObjectIndex

# Semantic names are SDK-verified. Offsets always come from recovered descriptors.
# Each path includes its declared terminal kind; missing siblings remain explicit.
RULES = {
    'os.file': ('os','file', {'name':'string','pfd.Sysfd':'int'}),
    'os.File': ('os','file', {'file.name':'string','file.pfd.Sysfd':'int'}),
    'os.Process': ('os','process', {'Pid':'int'}),
    'exec.Cmd': ('os/exec','command', {'Path':'string','Args':'strings','Dir':'string','Process.Pid':'int',
                                     'Stdin':'reader','Stdout':'writer','Stderr':'writer'}),
    'net.netFD': ('net','socket', {'pfd.Sysfd':'int','net':'string','family':'int','sotype':'int',
                                 'isConnected':'bool','laddr':'addr','raddr':'addr'}),
    'net.TCPAddr': ('net','network_address', {'IP':'ip','Port':'int','Zone':'string'}),
    'net.UDPAddr': ('net','network_address', {'IP':'ip','Port':'int','Zone':'string'}),
    'net.IPAddr': ('net','network_address', {'IP':'ip','Zone':'string'}),
    'net.UnixAddr': ('net','unix_address', {'Name':'string','Net':'string'}),
    'url.URL': ('net/url','url', {**dict.fromkeys(('Scheme','Opaque','Host','Path','Fragment','RawQuery',
                                              'RawPath','RawFragment'),'string'),
                               'ForceQuery':'bool','OmitHost':'bool','User':'userinfo'}),
    'url.Userinfo': ('net/url','url_userinfo', {'username':'string','password':'string','passwordSet':'bool'}),
    'http.Request': ('net/http','http_request', {**dict.fromkeys(('Method','Host','RequestURI','RemoteAddr','Proto'),'string'),
                  'URL':'url','Header':'headers','Trailer':'headers','Body':'body','ContentLength':'int64'}),
    'http.Response': ('net/http','http_response', {'Status':'string','StatusCode':'int','Header':'headers',
                   'Trailer':'headers','Body':'body','ContentLength':'int64','Request':'request'}),
    'http.persistConn': ('net/http','http_connection', {'cacheKey.addr':'string','br':'buffer_reader','bw':'buffer_writer'}),
    'io.PipeReader': ('io','pipe', {'pipe':'pipe'}),
    'io.PipeWriter': ('io','pipe', {'r.pipe':'pipe'}),
    'io.pipe': ('io','pipe', {'wrCh':'byte_channel','rdCh':'int_channel','done':'done_channel'}),
}

HOPS = {
    'file': ('*os.file','os',22), 'pfd':('poll.FD','internal/poll',25),
    'Process':('*os.Process','os',22), 'cacheKey':('http.connectMethodKey','net/http',25),
    'r':('io.PipeReader','io',25),
}
REFS = {
    'addr': ('net.Addr','net',20), 'reader':('io.Reader','io',20), 'writer':('io.Writer','io',20),
    'body':('io.ReadCloser','io',20), 'url':('*url.URL','net/url',22),
    'request':('*http.Request','net/http',22), 'userinfo':('*url.Userinfo','net/url',22),
    'buffer_reader':('*bufio.Reader','bufio',22), 'buffer_writer':('*bufio.Writer','bufio',22),
    'pipe':('io.pipe','io',25), 'byte_channel':('chan []uint8','',18),
    'int_channel':('chan int','',18), 'done_channel':('chan struct {}','',18),
}
BUFFERS = {'bytes.Buffer':('bytes','buf','off'), 'bytes.Reader':('bytes','s','i'),
           'strings.Reader':('strings','s','i'), 'bufio.Reader':('bufio','buf','r'),
           'bufio.Writer':('bufio','buf','n')}
WRAPPERS = {'io.nopCloser':('io','Reader'), 'io.nopCloserWriterTo':('io','Reader'),
            'http.body':('net/http','src')}
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?\Z')
URL = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://[^\s]+\Z')


def _identity(index, selection, name, package, kind):
    record = index.record(selection)
    if record.name != name or record.kind != kind:
        return False, False
    recovered = record.fields.get('package_path')
    if package and recovered is not None and recovered != package:
        return False, False
    return True, bool(package and recovered != package)


def _path(index, root, path):
    selection = root
    uncertain = False
    components=path.split('.')
    for position,component in enumerate(components):
        selection = index.deref(selection)
        if selection is None:
            return None, uncertain
        selection = index.field(selection,component)
        if selection is None:
            return None, uncertain
        if position<len(components)-1 and component in HOPS:
            ok, candidate = _identity(index,selection,*HOPS[component])
            if not ok:
                return None, uncertain
            uncertain |= candidate
    return selection, uncertain


def _raw_string(index, selection):
    if index.record(selection).kind != 24 or index.record(selection).name != 'string':
        return None, False, ['declared terminal is not string']
    fields = selection.view.fields
    encoded = fields.get('raw_bytes')
    length = fields.get('length')
    if not isinstance(encoded,str) or len(encoded)%2 or type(length) is not int or length<0:
        return None, False, ['string bytes unavailable']
    size = min(len(encoded)//2, index.report.limits.max_value_bytes, index.report.remaining('bytes'))
    try:
        raw = bytes.fromhex(encoded[:size*2])
    except ValueError:
        return None, False, ['invalid decoded string bytes']
    retained = index.report.retain_bytes(raw)
    complete = fields.get('preview_complete') is True and len(retained)==length and len(encoded)//2==length
    if not complete:
        index.report.issue('artifact string preview incomplete')
    return retained,complete,[] if complete else ['string preview incomplete']


def _text(index, selection):
    raw, complete, issues = _raw_string(index,selection)
    if raw is None:
        return None,complete,issues
    try:
        return raw.decode('utf-8'),complete,issues
    except UnicodeDecodeError:
        return {'raw_hex':raw.hex(),'encoding':'invalid_utf8'},False,issues+['invalid UTF-8 string']


def _scalar(index, selection, semantic):
    expected = {'int':('int',2), 'int64':('int64',6), 'bool':('bool',1)}[semantic]
    record, value = index.record(selection), selection.view.fields.get('value')
    if (record.name,record.kind)!=expected or type(value) is not (bool if semantic=='bool' else int):
        return None,False,['declared scalar kind or value unavailable']
    return value,selection.view.status=='observed',[]


def _strings(index, selection, witnessed):
    record=index.record(selection)
    elem=index.types.get(record.references.get('Elem'))
    if record.kind!=23 or record.name!='[]string' or elem is None or (elem.name,elem.kind)!=('string',24):
        return None,False,['declared value is not []string']
    elements,count=index.sequence(selection)
    if count is None:
        return None,False,['string slice unavailable']
    result=[]; complete=count<=index.report.limits.max_elements
    for i in range(min(count,index.report.limits.max_elements)):
        if i not in elements:
            complete=False
            break
        witnessed.append(elements[i])
        text,full,_=_text(index,elements[i])
        if text is None:
            complete=False
            break
        result.append(text)
        complete &= full and not elements[i].candidate
    return result,complete,[] if complete else ['string slice preview incomplete; positioned prefix retained']


def _byte_sequence(index, selection, witnessed):
    record=index.record(selection)
    elem=index.types.get(record.references.get('Elem'))
    if record.kind!=23 or elem is None or (elem.name,elem.kind,elem.size)!=('uint8',8,1):
        return {},None,['declared value is not a uint8 slice']
    elements,count=index.sequence(selection)
    result={}
    for i,child in elements.items():
        witnessed.append(child)
        value=child.view.fields.get('value')
        if type(value) is int and 0<=value<=255:
            result[i]=value
    return result,count,[]


def _headers(index, selection, witnessed):
    record=index.record(selection)
    ok,candidate=_identity(index,selection,'http.Header','net/http',21)
    key=index.types.get(record.references.get('Key')); elem=index.types.get(record.references.get('Elem'))
    if not ok or key is None or (key.name,key.kind)!=('string',24) or elem is None or (elem.name,elem.kind)!=('[]string',23):
        return None,False,['header map descriptor unavailable or mismatched']
    if candidate:
        witnessed.append(replace(selection,candidate=True))
    entries=[]; complete=selection.view.status=='observed' and not candidate
    for k,v in index.map_entries(selection):
        if k is None or v is None:
            complete=False
            continue
        witnessed.extend((k,v))
        text,full,_=_text(index,k); values,vfull,_=_strings(index,v,witnessed)
        if text is not None and values is not None:
            entries.append({'key':text,'values':values})
        else:
            full=False
        complete &= full and vfull and not k.candidate and not v.candidate
    if selection.view.fields.get('nil') is True:
        return {'nil':True,'entries':[]},complete,[]
    if 'entries' not in selection.view.fields:
        return None,False,['header entries unavailable']
    return {'nil':False,'entries':entries},complete,[] if complete else ['header map partial']


def _reference(index, selection, semantic, witnessed):
    expected=REFS[semantic]
    record=index.record(selection)
    # Runtime formats anonymous channel element names as []uint8 or []byte.
    if semantic=='byte_channel' and record.name=='chan []byte':
        expected=('chan []byte','',18)
    if semantic=='done_channel' and record.name=='chan struct{}':
        expected=('chan struct{}','',18)
    ok,candidate=_identity(index,selection,*expected)
    if not ok:
        return None,False,['declared reference type mismatch']
    if candidate:
        witnessed.append(replace(selection,candidate=True))
    if selection.view.fields.get('nil') is True:
        return {'nil':True},not candidate,[]
    target=index.deref(selection)
    if target is None:
        return None,False,['reference target unavailable or unwitnessed']
    if semantic in ('addr','url','request','userinfo','buffer_reader','buffer_writer'):
        permitted={'addr':('net.TCPAddr','net.UDPAddr','net.IPAddr','net.UnixAddr'),
                   'url':('url.URL',),'request':('http.Request',),'userinfo':('url.Userinfo',),
                   'buffer_reader':('bufio.Reader',),'buffer_writer':('bufio.Writer',)}[semantic]
        target_record=index.record(target)
        if target_record.name not in permitted or target_record.kind!=25:
            return {'object_id':target.view.id,'type_name':target_record.name,'supported':False},False,['unsupported dynamic reference target']
    witnessed.append(target)
    evidence=index.report.witnesses(target.witnesses)
    return {'object_id':target.view.id,'type_name':index.record(target).name,'nil':False,
            'evidence_ids':evidence},not(candidate or target.candidate or target.partial) and target.view.status=='observed',[]


def _read(index, selection, semantic, witnessed):
    if semantic=='string':
        return _text(index,selection)
    if semantic in ('int','int64','bool'):
        return _scalar(index,selection,semantic)
    if semantic=='strings':
        return _strings(index,selection,witnessed)
    if semantic=='headers':
        return _headers(index,selection,witnessed)
    if semantic=='ip':
        ok,candidate=_identity(index,selection,'net.IP','net',23)
        if not ok:
            return None,False,['declared value is not net.IP']
        if candidate:
            witnessed.append(replace(selection,candidate=True))
        values,count,issues=_byte_sequence(index,selection,witnessed)
        if count is None:
            return None,False,issues
        if count==0:
            return {'unspecified':True,'raw_hex':''},not candidate,[]
        if count not in (4,16) or any(i not in values for i in range(count)):
            return {'length':count,'unspecified':False},False,['IP bytes incomplete or invalid length']
        raw=index.report.retain_bytes(bytes(values[i] for i in range(count)))
        if len(raw)!=count:
            return {'length':count,'raw_hex':raw.hex()},False,['IP byte budget exhausted']
        return {'address':str(ipaddress.ip_address(raw)),'raw_hex':raw.hex()},not candidate,[]
    return _reference(index,selection,semantic,witnessed)


def _emit(index, root, kind, value, field_evidence, issues, package_candidate=False):
    if index.record(root).status!='valid':
        issues=list(issues)+['partial runtime type descriptor']
    partial=bool(issues) or root.partial or root.view.status!='observed' or any(
        f['status']!='observed' for f in field_evidence.values())
    candidate=root.candidate or package_candidate or any(f['status']=='candidate' for f in field_evidence.values())
    artifact = index.report.add_artifact(kind,value,source_object=root.view.id,
        status='candidate' if candidate else 'partial' if partial else 'observed',
        evidence_ids=index.report.witnesses(root.witnesses),field_evidence=field_evidence,
        issues=issues,allocation_status=root.view.allocation_status)
    if artifact is not None:
        index.semantic_records[(kind,root.view.id)] = artifact
    return artifact


def _rule(index, root, kind, fields, package_candidate):
    existing=index.semantic_records.get((kind,root.view.id))
    if existing is not None:
        return existing
    value,states,issues={},{},[]
    if package_candidate:
        issues.append('standard-library package identity unavailable; semantic match remains candidate')
    for path, semantic in fields.items():
        if not index.report.take():
            issues.append('semantic work budget exhausted')
            break
        selection,uncertain=_path(index,root,path)
        key='fd' if path.endswith('pfd.Sysfd') else 'name' if path=='file.name' else path
        if selection is None:
            states[key]={'status':'unavailable','evidence_ids':[],'issues':['descriptor-authorized field or witnessed edge unavailable']}
            continue
        witnessed=[selection]
        data,complete,reasons=_read(index,selection,semantic,witnessed)
        if any(item.partial for item in witnessed):
            complete=False
            reasons.append('partial upstream association, value or descriptor')
        if path=='Port' and data is not None and not 0<=data<=65535:
            reasons.append('port outside 0..65535'); complete=False
        evidence=index.report.witnesses(w for item in witnessed for w in item.witnesses)
        states[key]={'status':'candidate' if uncertain or any(item.candidate for item in witnessed) else
                     'observed' if complete else 'partial' if data is not None else 'unavailable',
                     'evidence_ids':evidence,'issues':reasons}
        if data is not None:
            value[key]=data
    return _emit(index,root,kind,value,states,issues,package_candidate)


def _buffer(index,root,package_candidate):
    name=index.record(root).name
    _,data_field,index_field=BUFFERS[name]
    data,_=_path(index,root,data_field); position,_=_path(index,root,index_field)
    issues=[]; fields={}; raw=None; complete=False; witnessed=[s for s in (data,position) if s]
    if data is None or position is None:
        issues.append('buffer storage or index unavailable')
    else:
        expected='int64' if index_field=='i' else 'int'
        start,_,why=_scalar(index,position,expected)
        if name=='strings.Reader':
            captured,full,why_data=_raw_string(index,data)
            values={i:b for i,b in enumerate(captured or b'')}; count=data.view.fields.get('length')
        else:
            values,count,why_data=_byte_sequence(index,data,witnessed)
            full=count is not None and len(values)==count
        end=count
        if name=='bufio.Reader':
            w,_=_path(index,root,'w')
            end,_,why_w=_scalar(index,w,'int') if w else (None,False,['buffer w unavailable'])
            if w is not None:
                witnessed.append(w)
            issues.extend(why_w)
        if name=='bufio.Writer':
            end,start=start,0
        if name in ('bytes.Reader','strings.Reader') and type(start) is int and type(count) is int:
            if start>=0:
                start=min(start,count)
        valid=type(start) is int and type(end) is int and type(count) is int and 0<=start<=end<=count
        if valid:
            prefix=bytearray()
            for i in range(start,min(end,start+index.report.limits.max_value_bytes)):
                if not index.report.take() or i not in values:
                    break
                prefix.append(values[i])
            # String source retention was already charged; charge the separate retained window too.
            raw=index.report.retain_bytes(bytes(prefix))
            complete=len(raw)==end-start
            fields.update(start=start,end=end,length=count,raw_hex=raw.hex(),complete=complete)
            if not complete:
                issues.append('buffer window incomplete; positioned prefix retained')
        else:
            issues.append('invalid or unavailable buffer range')
        issues.extend(why+why_data)
    if any(item.partial for item in witnessed):
        complete=False
        if 'complete' in fields:
            fields['complete']=False
        issues.append('partial upstream association, value or descriptor')
    fields['transmission_proven']=False
    witnesses=tuple(x for s in witnessed for x in s.witnesses)
    state={'window':dict(status='candidate' if any(s.candidate for s in witnessed) else 'observed' if complete else 'unavailable' if raw is None else 'partial',
                         evidence_ids=index.report.witnesses(witnesses),issues=list(issues))}
    if package_candidate:
        issues.append('standard-library package identity unavailable; semantic match remains candidate')
    return _emit(index,root,'buffer',fields,state,issues,package_candidate)


def _candidate(index,root):
    # Candidate detection never changes association strength and never joins equal text.
    encoded=root.view.fields.get('raw_bytes')
    if not isinstance(encoded,str) or len(encoded)%2:
        return
    # Inspect a bounded decoded prefix first; unrelated strings are not retained artifacts.
    try:
        preview=bytes.fromhex(encoded[:index.report.limits.max_value_bytes*2])
        text=preview.decode('utf-8')
    except (UnicodeDecodeError,ValueError):
        return
    kind=None
    if URL.fullmatch(text):
        kind='url_candidate'
    else:
        try:
            ipaddress.ip_address(text); kind='ip_candidate'
        except ValueError:
            if DOMAIN.fullmatch(text):
                kind='domain_candidate'
    if kind:
        raw,complete,issues=_raw_string(index,root)
        if raw is None:
            return
        try:
            text=raw.decode('utf-8')
        except UnicodeDecodeError:
            return
        index.report.add_artifact(kind,{'text':text,'raw_hex':raw.hex(),'complete':complete},
            source_object=root.view.id,status='candidate',evidence_ids=index.report.witnesses(root.witnesses),
            field_evidence={'text':{'status':'observed' if complete else 'partial',
                                   'evidence_ids':index.report.witnesses(root.witnesses),'issues':issues}},
            issues=issues,allocation_status=root.view.allocation_status)


def _file_wrapper(index,root,package_candidate):
    pointer=index.field(root,'file')
    if pointer is None:
        return False
    ok,uncertain=_identity(index,pointer,'*os.file','os',22)
    target=index.deref(pointer) if ok else None
    if target is None:
        return False
    ok,target_candidate=_identity(index,target,'os.file','os',25)
    if not ok:
        return False
    canonical=index.select(target.view)
    artifact=_rule(index,canonical,'file',RULES['os.file'][2],target_candidate)
    witnesses=index.report.witnesses(target.witnesses)
    if artifact is not None:
        artifact['evidence_ids']=list(dict.fromkeys(artifact['evidence_ids']+witnesses))
    index.report.add_relation(root.view.id,target.view.id,'file_wrapper',
        status='candidate' if root.candidate or target.candidate or package_candidate or uncertain else
               'partial' if root.partial or target.partial else 'observed',
        evidence_ids=witnesses)
    return True


def extract_objects(runtime, report):
    index=ObjectIndex(runtime,report)
    for view in index.views.values():
        if report.remaining('records')<=0:
            report.issue('records budget exhausted')
            break
        if not report.take():
            break
        root=index.select(view); record=index.record(root)
        if record.kind==24 and record.name=='string':
            _candidate(index,root)
            continue
        if record.kind!=25 or 'struct_fields' not in record.fields:
            continue
        rule=RULES.get(record.name)
        if rule:
            package,kind,fields=rule
            ok,candidate=_identity(index,root,record.name,package,25)
            if ok:
                if record.name=='os.File' and _file_wrapper(index,root,candidate):
                    continue
                _rule(index,root,kind,fields,candidate)
        elif record.name in BUFFERS:
            package=BUFFERS[record.name][0]
            ok,candidate=_identity(index,root,record.name,package,25)
            if ok:
                _buffer(index,root,candidate)
        elif record.name in WRAPPERS:
            package,path=WRAPPERS[record.name]
            ok,candidate=_identity(index,root,record.name,package,25)
            if ok:
                _rule(index,root,'reader_wrapper',{path:'reader'},candidate)
    return index
