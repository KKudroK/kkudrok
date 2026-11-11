"""Read-only Linux TTY/PTy/VT recovery. ISF-derived layout; raw bytes retain provenance."""
import argparse, base64, hashlib, json, re, struct, time
from pathlib import Path

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(8*1024*1024),b''): h.update(b)
    return h.hexdigest()

def main(argv=None):
    ap=argparse.ArgumentParser()
    ap.add_argument('-f','--dump',required=True,type=Path)
    ap.add_argument('-s','--isf',required=True,type=Path)
    ap.add_argument('--output',required=True,type=Path)
    ap.add_argument('--carve',action='store_true')
    ap.add_argument('--pid',type=int,nargs='+')
    ap.add_argument('--max-evidence-bytes',type=int,default=32*1024*1024)
    ap.add_argument('--max-carve-bytes',type=int,default=256*1024*1024)
    args=ap.parse_args(argv)
    if (args.pid and any(pid<=0 for pid in args.pid)) or min(args.max_evidence_bytes,args.max_carve_bytes)<=0:ap.error('PID and limits must be positive')
    if args.carve and args.pid:ap.error('Global carving is unavailable in selected-process scope')
    out=args.output.resolve()
    if out.exists():ap.error('Output directory already exists')
    if out==args.dump.resolve().parent or out.is_relative_to(args.dump.resolve().parent):ap.error('Output must be outside evidence directory')
    out.mkdir(parents=True)
    from kernel_analyzer.relations import kernel_io as k
    from kernel_analyzer.forensics.shared import tasks, fds, path_name, Issues
    from .support import open_capture, ring_window, recover_pipes, flip_capacity, flip_has_status_flags, tty_driver_constants
    start=time.monotonic(); issues=Issues()
    requested={
      'task_struct':'signal mm comm pid tgid files start_time cred',
      'cred':'uid.val euid.val gid.val egid.val user_ns',
      'user_namespace':'ns.inum',
      'signal_struct':'tty tty_audit_buf',
      'tty_audit_buf':'dev icanon valid data',
      'file':'private_data f_op',
      'tty_file_private':'tty file list',
      'tty_struct':'name index driver port ops ldisc link disc_data driver_data write_buf write_cnt winsize.ws_row winsize.ws_col termios.c_lflag termios.c_iflag termios.c_oflag ctrl.pgrp ctrl.session tty_files',
      'tty_driver':'name driver_name type subtype num ttys ports ops',
      'tty_ldisc':'ops tty','tty_ldisc_ops':'num name',
      'n_tty_data':'read_head read_tail commit_head canon_head echo_head echo_tail echo_commit echo_mark read_buf echo_buf column canon_column',
      'tty_port':'buf tty itty xmit_buf',
      'tty_bufhead':'head tail free.first sentinel',
      'tty_buffer':'next used size commit lookahead read flags data free.next',
      'vc':'d',
      'vc_data':'vc_num vc_cols vc_rows vc_size_row vc_origin vc_visible_origin vc_screenbuf vc_screenbuf_size vc_hi_font_mask state.x state.y vc_uni_lines vc_mode vc_palette vc_font.width vc_font.height vc_font.charcount vc_font.data vc_deccm vc_saved_screen vc_saved_rows vc_saved_cols',
    }
    mem,base,layout,r,raw=open_capture(args.dump,args.isf,requested)
    try:
        driver_constants=tty_driver_constants(raw)
        type_values=driver_constants['type'];subtype_values=driver_constants['subtype']
        pty_type=type_values['TTY_DRIVER_TYPE_PTY'];console_type=type_values['TTY_DRIVER_TYPE_CONSOLE']
        master_type=subtype_values['PTY_TYPE_MASTER'];slave_type=subtype_values['PTY_TYPE_SLAVE']
        for n in ['vc_cons','fg_console','tty_fops','console_fops','ptmx_fops','hung_up_tty_fops','linux_banner','n_tty_ops','pty_unix98_ops','ptm_unix98_ops']:
            if n in raw['symbols']: layout.symbols[n]=raw['symbols'][n]['address']
        src={'dump':str(args.dump.resolve()),'isf':str(args.isf.resolve()),
             'dump_size':args.dump.stat().st_size,'dump_sha256_before':sha(args.dump),
             'isf_sha256':sha(args.isf),'analyzer_sha256':sha(__file__),
             'library_sha256':__import__('kernel_analyzer.common.provenance',fromlist=['source_hashes']).source_hashes(),
             'kernel_slide':hex(r.base.slide),'direct_base':hex(r.base.direct_base),
             'scope':'Kernel dump only; no Core, disk history, live host, or new acquisition.'}
        try:src['linux_banner']=r.cstring(r.symbol('linux_banner'),1024).decode('utf8','replace')
        except k.AnalysisError as e:src['linux_banner_error']=str(e)
        result={'schema_version':1,'source':src,'driver_constants':driver_constants,'scope':{'requested_pids':args.pid,'process_selection':'explicit_node_pid' if args.pid else 'reachable_processes'},'processes':[],'terminals':[],'consoles':[],'issues':[]}
        budget={'used':0,'limit':args.max_evidence_bytes,'excluded':0}
        def v(a,t,f):return r.value(a,t,f)
        def bs(a,t,f):return r.bytes_field(a,t,f)
        def text(b):return b.decode('utf8','replace')
        def safe(a,t,f):
            try:return v(a,t,f)
            except k.AnalysisError as e:issues.issue('field',e,address=hex(a),field=t+'.'+f);return None
        def evidence(address,length,label):
            row={'kernel_address':hex(address),'length':length,'label':label,'extents':[]}
            collected=bytearray()
            done=0
            while done<length:
                take=min(length-done,4096-((address+done)&4095),65536)
                item={'offset':done,'length':take}
                try:
                    if budget['used']+take>budget['limit']:
                        budget['excluded']+=take
                        raise k.AnalysisError('Evidence read budget exhausted')
                    pa=r.physical(address+done); s,e,fo=mem.locate(pa);take=min(take,e-pa);item['length']=take
                    b=mem.read(pa,take);collected.extend(b);budget['used']+=take
                    item.update(status='read',physical_address=hex(pa),dump_file_offset=fo+pa-s,
                                sha256=hashlib.sha256(b).hexdigest(),base64=base64.b64encode(b).decode())
                except k.AnalysisError as e:
                    item.update(status='budget_excluded' if 'budget exhausted' in str(e) else 'not_collected_or_unreadable',error=str(e))
                    issues.issue('evidence_read',e,address=hex(address+done),length=take,label=label)
                row['extents'].append(item);done+=take
            row['collected_bytes']=len(collected)
            row['complete']=all(e['status']=='read' for e in row['extents'])
            if row['complete']:
                row['sha256']=hashlib.sha256(collected).hexdigest()
                row['text_utf8_lossy']=text(collected)
            return row,bytes(collected) if row['complete'] else None
        terminals={}
        def add_tty(a,why,owner=None):
            if not a:return
            if a not in terminals:terminals[a]={'address':hex(a),'references':[]}
            ref={'basis':why}
            if owner:ref.update(owner)
            if ref not in terminals[a]['references']:terminals[a]['references'].append(ref)
        tty_fops={r.symbol(n) for n in ['tty_fops','console_fops','ptmx_fops','hung_up_tty_fops'] if n in layout.symbols}
        selected_tasks=[]
        for task,pid in tasks(r,base,issues):
            if args.pid and pid not in args.pid:continue
            selected_tasks.append((task,pid))
            proc={'pid':pid,'task_address':hex(task),'name':text(bs(task,'task_struct','comm').split(b'\0')[0])}
            proc['start_time']=safe(task,'task_struct','start_time')
            # Numeric kernel credentials identify the current process, not the
            # person who originally authenticated or a historical writer.
            if layout.has('task_struct','cred'):
                cred=safe(task,'task_struct','cred')
                if cred:
                    credentials={'address':hex(cred),'id_space':'kernel_kuid_kgid',
                                 'attribution':'current_process_only'}
                    for label,field in [('uid','uid.val'),('effective_uid','euid.val'),
                                        ('gid','gid.val'),('effective_gid','egid.val')]:
                        if layout.has('cred',field):credentials[label]=safe(cred,'cred',field)
                    if layout.has('cred','user_ns'):
                        user_ns=safe(cred,'cred','user_ns')
                        credentials['user_namespace_address']=hex(user_ns) if user_ns else None
                        if user_ns and layout.has('user_namespace','ns.inum'):
                            credentials['user_namespace_id']=safe(user_ns,'user_namespace','ns.inum')
                    proc['credentials']=credentials
            sig=safe(task,'task_struct','signal')
            if sig:
                tty=safe(sig,'signal_struct','tty')
                if tty:add_tty(tty,'signal_struct.tty',{'pid':pid,'process':proc['name']})
            for fd,file in fds(r,layout,task,issues):
                try:
                    fop=v(file,'file','f_op')
                    if fop not in tty_fops:continue
                    try:path=path_name(r,layout,file+layout.off('file','f_path'))
                    except k.AnalysisError as e:
                        issues.issue('tty_path',e,pid=pid,fd=fd);path=None
                    private=v(file,'file','private_data')
                    owner={'pid':pid,'process':proc['name'],'fd':fd,'file_address':hex(file),'path':path}
                    if not private:issues.issue('tty_private','null',**owner);continue
                    if v(private,'tty_file_private','file')!=file:issues.issue('tty_file_backlink','mismatch',**owner);continue
                    tty=v(private,'tty_file_private','tty');add_tty(tty,'FD private_data with file backlink',owner)
                except k.AnalysisError as e:issues.issue('tty_fd',e,pid=pid,fd=fd,file_address=hex(file))
            if sig and layout.has('signal_struct','tty_audit_buf'):
                audit=safe(sig,'signal_struct','tty_audit_buf')
                if audit:
                    try:
                        valid=v(audit,'tty_audit_buf','valid');data=v(audit,'tty_audit_buf','data')
                        proc['tty_audit']={'address':hex(audit),'valid':valid,'device':v(audit,'tty_audit_buf','dev')}
                        if data and 0<valid<=65536:proc['tty_audit']['evidence'],_=evidence(data,valid,'tty_audit_buffer')
                    except k.AnalysisError as e:issues.issue('tty_audit',e,pid=pid)
            result['processes'].append(proc)
        missing=sorted(set(args.pid or [])-{pid for _,pid in selected_tasks})
        result['scope']['missing_pids']=missing
        for pid in missing:issues.issue('target_missing','Requested PID was not reachable',pid=pid)
        for a,row in terminals.items():row['reachability']='process_or_fd_referenced'
        # Optional full-byte name carving: validated driver->ops and reciprocal PTY link.
        if args.carve:
            pattern=re.compile(rb'(?:pts/?[0-9]{1,6}|ptm[a-zA-Z0-9/]{1,8}|ttyS[0-9]{1,3}|tty[0-9]{1,3})\x00')
            hits=0;accepted=0
            if args.pid:raise k.AnalysisError('Global carving is unavailable in selected-process scope')
            for match in pattern.finditer(mem.mem,0,min(len(mem.mem),args.max_carve_bytes)):
                hits+=1
                try:
                    pa=mem.file_to_physical(match.start());a=pa+r.base.direct_base-layout.off('tty_struct','name')
                    name=bs(a,'tty_struct','name').split(b'\0')[0]
                    if name!=match.group()[:-1]:continue
                    driver=v(a,'tty_struct','driver');ops=v(a,'tty_struct','ops')
                    if not driver or not ops or v(driver,'tty_driver','type') not in type_values.values():continue
                    # tty_driver.ops is used only if supplied by the actual ISF.
                    extra=k.RelationLayout.compile(raw,{'tty_driver':'ops'},())
                    dr_ops=r.uint(driver+extra.off('tty_driver','ops'))
                    if dr_ops!=ops:continue
                    link=v(a,'tty_struct','link')
                    if link and v(link,'tty_struct','link')!=a:continue
                    if a not in terminals:accepted+=1
                    add_tty(a,'byte carving with driver ops and reciprocal-link validation')
                except k.AnalysisError:continue
            result['carving']={'name_candidates':hits,'new_validated_terminals':accepted,'bytes_scanned':min(len(mem.mem),args.max_carve_bytes),'limit_reached':len(mem.mem)>args.max_carve_bytes}
        # Follow both ends, including master that has no controlling-terminal reference.
        pending=list(terminals);decoded=set()
        while pending:
            a=pending.pop(0)
            if a in decoded:continue
            decoded.add(a);row=terminals[a]
            try:
                row['name']=text(bs(a,'tty_struct','name').split(b'\0')[0])
                driver=v(a,'tty_struct','driver');sub=v(driver,'tty_driver','subtype');typ=v(driver,'tty_driver','type')
                if layout.has('tty_driver','ops') and v(driver,'tty_driver','ops')!=v(a,'tty_struct','ops'):
                    raise k.AnalysisError('TTY driver operations backlink mismatch')
                if typ==pty_type and sub not in (master_type,slave_type):raise k.AnalysisError('Unsupported PTY driver subtype')
                row.update(driver_type=typ,driver_subtype=sub,index=v(a,'tty_struct','index'),
                           rows=v(a,'tty_struct','winsize.ws_row'),columns=v(a,'tty_struct','winsize.ws_col'))
                row['driver_kind']='pty' if typ==pty_type else 'console' if typ==console_type else 'other'
                row['direction']='output_to_client' if typ==pty_type and sub==master_type else 'input_to_program' if typ==pty_type and sub==slave_type else 'local_terminal_input'
                dn=v(driver,'tty_driver','driver_name') or v(driver,'tty_driver','name')
                row['driver_name']=text(r.cstring(dn)) if dn else None
                row['c_lflag']=v(a,'tty_struct','termios.c_lflag')
                link=v(a,'tty_struct','link');row['link_address']=hex(link) if link else None
                if link:
                    row['reciprocal_link_valid']=v(link,'tty_struct','link')==a
                    if typ==pty_type and row['reciprocal_link_valid']:
                        peer_driver=v(link,'tty_struct','driver')
                        row['reciprocal_link_valid']=(v(peer_driver,'tty_driver','type')==pty_type and
                            v(peer_driver,'tty_driver','subtype')==(slave_type if sub==master_type else master_type) and
                            v(link,'tty_struct','index')==row['index'])
                    if not row['reciprocal_link_valid']:
                        issues.issue('tty_peer','PTY peer backlink or identity mismatch',tty=hex(a),peer=hex(link))
                    if row['reciprocal_link_valid']:
                        add_tty(link,'reciprocal tty_struct.link',{'peer_address':hex(a)})
                        if link not in decoded:pending.append(link)
                ld=v(a,'tty_struct','ldisc');data=v(a,'tty_struct','disc_data')
                if ld:
                    ops=v(ld,'tty_ldisc','ops');num=v(ops,'tty_ldisc_ops','num')
                    row['line_discipline']=num;row['line_discipline_backlink_valid']=v(ld,'tty_ldisc','tty')==a
                else:num=None
                if num==0 and data and row.get('line_discipline_backlink_valid'):
                    n={'address':hex(data),'counters':{}}
                    for field in ['read_head','read_tail','commit_head','canon_head','echo_head','echo_tail','echo_commit','echo_mark','column','canon_column']:
                        n['counters'][field]=v(data,'n_tty_data',field)
                    for field,prefix in [('read_buf','read'),('echo_buf','echo')]:
                        capacity=layout.field('n_tty_data',field)['size'];buf=data+layout.off('n_tty_data',field)
                        ev,b=evidence(buf,capacity,field+'_allocation');n[field]=ev
                        head=n['counters'][prefix+'_head'];tail=n['counters'][prefix+'_tail']
                        ev['capacity']=capacity;ev['head']=head;ev['tail']=tail
                        ev.update(ring_window(ev,head,tail,capacity,prefix))
                        if not ev['counter_range_valid']:issues.issue('ring_counters',ev['ordering_error'],address=hex(data),field=field)
                        if b is not None and ev['counter_range_valid'] and not ev['counter_wrap_observed']:
                            retained=min(head,capacity);first=head-retained
                            ordered=bytes(b[(first+i)%capacity] for i in range(retained))
                            ev['retained_counter_window_base64']=base64.b64encode(ordered).decode()
                            ev['retained_counter_window_text']=text(ordered)
                            ev['retained_counter_window_start']=first
                            ev['retained_counter_window_note']='Counter window in current ring allocation; consumed/edited/reset bytes are not proof of historical delivery.'
                            if ev['counter_range_valid']:
                                queued=bytes(b[(tail+i)%capacity] for i in range(head-tail))
                                ev['pending_base64']=base64.b64encode(queued).decode()
                                ev['pending_text']=text(queued)
                            if prefix=='read' and ordered:
                                (out/(f'tty_{a:x}_read_window.bin')).write_bytes(ordered)
                                (out/(f'tty_{a:x}_read_window.txt')).write_text(text(ordered),encoding='utf8')
                    row['n_tty']=n
                wc=v(a,'tty_struct','write_cnt');wb=v(a,'tty_struct','write_buf')
                row['write_scratch_capacity']=wc
                if wb and 0<wc<=1024*1024:
                    row['write_scratch'],_=evidence(wb,wc,'write_scratch_capacity_not_valid_output_length')
                port=v(a,'tty_struct','port')
                row['port_address']=hex(port) if port else None
                row['console_address']=hex(safe(a,'tty_struct','driver_data') or 0) if typ==console_type else None
                row['flip_buffers']=[]
                if port:
                    bh=port+layout.off('tty_port','buf');q=v(bh,'tty_bufhead','head');free=v(bh,'tty_bufhead','free.first')
                    for mode,ptr in [('active',q),('free_residual',free)]:
                        seen=set()
                        while ptr:
                            if ptr in seen or len(seen)>=4096:issues.issue('flip_chain','cycle/limit',tty=hex(a),mode=mode);break
                            seen.add(ptr)
                            try:
                                bfr={'address':hex(ptr),'chain':mode}
                                for f in ['size','used','commit','read','flags']:bfr[f]=v(ptr,'tty_buffer',f)
                                size,used,commit,rd=[bfr[f] for f in ['size','used','commit','read']]
                                flags_size=layout.field('tty_buffer','flags')['size']
                                capacity=flip_capacity(size,bfr['flags'],flags_size);bfr['character_capacity']=capacity
                                has_flags=flip_has_status_flags(bfr['flags'],flags_size)
                                bfr['flags_interpretation']='bool_status_array_present' if flags_size==1 else 'legacy_int_ttyb_normal'
                                if not 0<=rd<=commit<=used<=capacity:raise k.AnalysisError('Invalid flip buffer counters')
                                ev,b=evidence(ptr+layout.off('tty_buffer','data'),capacity,'flip_'+mode+'_character_allocation')
                                bfr['contents']=ev
                                if has_flags and size:
                                    bfr['character_flags'],_=evidence(ptr+layout.off('tty_buffer','data')+size,size,'flip_character_status_flags')
                                if b is not None:
                                    bfr['used_text']=text(b[:used]);bfr['committed_pending_text']=text(b[rd:commit])
                                    bfr['used_base64']=base64.b64encode(b[:used]).decode()
                                row['flip_buffers'].append(bfr)
                                ptr=v(ptr,'tty_buffer','next') if mode=='active' else v(ptr,'tty_buffer','free.next')
                            except k.AnalysisError as e:issues.issue('flip_buffer',e,tty=hex(a),buffer=hex(ptr),mode=mode,counters=bfr);break
            except k.AnalysisError as e:
                row['error']=str(e);issues.issue('tty_decode',e,tty=hex(a))
        for row in terminals.values():
            row.setdefault('reachability','carved_candidate_liveness_unconfirmed')
        result['terminals']=list(terminals.values())
        # Linux virtual-console character cells, not a PTY screenshot.
        if 'vc_cons' in layout.symbols:
            vcbase=r.symbol('vc_cons');vsize=layout.sizes['vc']
            for i in range(63):
                try:
                    vc=v(vcbase+i*vsize,'vc','d')
                    if not vc:continue
                    if args.pid and hex(vc) not in {t.get('console_address') for t in terminals.values()}:continue
                    item={'index':i,'address':hex(vc),'sources':[]}
                    for f in ['vc_num','vc_rows','vc_cols','vc_size_row','vc_screenbuf_size','vc_origin','vc_visible_origin','vc_screenbuf','vc_hi_font_mask','state.x','state.y','vc_uni_lines','vc_mode']:
                        item[f]=v(vc,'vc_data',f)
                    rows,cols,stride=item['vc_rows'],item['vc_cols'],item['vc_size_row']
                    if not 1<=rows<=1000 or not 1<=cols<=1000 or stride!=cols*2:raise k.AnalysisError('Invalid VC dimensions/stride')
                    for f in ['vc_origin','vc_visible_origin','vc_screenbuf']:
                        pointer=item[f]
                        if not pointer:continue
                        ev,b=evidence(pointer,rows*stride,f);item['sources'].append(ev)
                        if b is not None:
                            # Character codes may be font-specific. Raw cells remain authoritative.
                            cells=struct.unpack('<'+'H'*(rows*cols),b)
                            lines=[''.join(chr(c&255) if 32<=(c&255)<127 else ' ' if (c&255)==0 else bytes([c&255]).decode('cp437') for c in cells[y*cols:(y+1)*cols]) for y in range(rows)]
                            ev['character_mapping']='ASCII exact; extended bytes displayed as CP437 approximation; raw cells retained.'
                            ev['lines']=lines
                            (out/f'console_{i}_{f}.txt').write_text('\n'.join(lines),encoding='utf8')
                    try:
                        item['palette_evidence'],palette=evidence(vc+layout.off('vc_data','vc_palette'),layout.field('vc_data','vc_palette')['size'],'console_palette')
                        item['palette_rgb']=[list(palette[j:j+3]) for j in range(0,len(palette),3)] if palette else None
                        item['cursor_enabled']=v(vc,'vc_data','vc_deccm')
                        font={f:v(vc,'vc_data','vc_font.'+f) for f in ['width','height','charcount','data']}
                        item['font']=font
                        w,h,n=font['width'],font['height'],font['charcount']
                        if font['data'] and 1<=w<=64 and 1<=h<=64 and 1<=n<=512:
                            font['evidence'],_=evidence(font['data'],((w+7)//8)*h*n,'console_font_bitmap')
                        if item['vc_uni_lines']:
                            item['unicode_rows']=[]
                            for y in range(rows):
                                ptr=r.uint(item['vc_uni_lines']+y*8)
                                ue,ub=evidence(ptr,cols*4,'unicode_screen_row')
                                if ub:
                                    values=struct.unpack('<'+'I'*cols,ub)
                                    ue['text']=''.join(chr(c) if c<=0x10ffff and not 0xd800<=c<=0xdfff else '\ufffd' for c in values)
                                item['unicode_rows'].append(ue)
                        if layout.has('vc_data','vc_saved_screen'):
                            saved=v(vc,'vc_data','vc_saved_screen');item['saved_screen_address']=hex(saved) if saved else None
                            if saved:
                                sr=v(vc,'vc_data','vc_saved_rows');sc=v(vc,'vc_data','vc_saved_cols')
                                if 1<=sr<=1000 and 1<=sc<=1000:
                                    item['saved_screen'],_=evidence(saved,sr*sc*2,'saved_screen_not_current')
                                    item['saved_screen'].update(rows=sr,columns=sc)
                    except k.AnalysisError as e:
                        item['extended_error']=str(e);issues.issue('virtual_console_extended',e,index=i)
                    result['consoles'].append(item)
                except k.AnalysisError as e:issues.issue('virtual_console',e,index=i)
        if 'fg_console' in layout.symbols:
            try:result['foreground_console_index']=r.uint(r.symbol('fg_console'),4)
            except k.AnalysisError as e:issues.issue('foreground_console',e)
        result['pipes']=recover_pipes(mem,layout,r,selected_tasks,evidence,issues)
        result['read_budget']=budget
        src['dump_sha256_after']=sha(args.dump)
        src['isf_sha256_after']=sha(args.isf)
        src['input_unchanged']=src['dump_sha256_before']==src['dump_sha256_after'] and src['isf_sha256']==src['isf_sha256_after']
        if not src['input_unchanged']:issues.issue('input_integrity','Input changed during recovery')
        result['issues']=issues.errors;result['issue_count']=issues.error_count
        result['status']='failed' if not src['input_unchanged'] else 'partial' if issues.error_count or budget['excluded'] else 'complete_within_scope'
        result['limitations']=['Captured state is not an atomic snapshot.','Ring residues may include consumed or edited bytes; counters may reset.','Only surviving ordered output can be replayed; missing or overwritten bytes are not inferred.','Input, echo operations, scratch and pipe residues are separate evidence, not one combined screen.','Client font, theme, resize history and network delivery are not proven by kernel bytes.']
        result['elapsed_seconds']=time.monotonic()-start
        result['summary']={'processes':len(result['processes']),'terminals':len(terminals),
          'pty_endpoints':sum(t.get('driver_kind')=='pty' for t in terminals.values()),
          'console_objects':len(result['consoles']),
          'console_grids_read':sum(e['complete'] for c in result['consoles'] for e in c['sources']),
          'n_tty_allocations_read':sum(t.get('n_tty',{}).get('read_buf',{}).get('complete',False) for t in terminals.values()),
          'issues':issues.error_count}
        (out/'analysis.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
        print(json.dumps({'output':str(out),'summary':result['summary'],'kernel':src.get('linux_banner'),'terminals':[{k:t.get(k) for k in ['name','direction','rows','columns','error']} for t in terminals.values()]},ensure_ascii=False),flush=True)
    finally:
        mem.close()
    return 1 if result['status']=='failed' else 2 if result['status']=='partial' else 0
if __name__=='__main__':raise SystemExit(main())

