"""Same-dump Generic Netlink identity from ISF-described IDR trees or nlctrl.

Supports both XArray-based IDR and legacy radix-tree IDR by observed fields.
No numeric family-ID/name table and no release-number offset guesses.
"""
import struct


def inspect_generic_registry(probe, maximum=4096):
    report={'status':'partial','families':{},'errors':[],'source':'genl_fam_idr'}
    try:
        b=probe.b
        root=b.kernel.get_symbol('genl_fam_idr').address+b.kernel.offset
        try:
            head=probe.field('idr',root,'idr_rt.xa_head')
            tree='xa_node';tags=(2,)
        except (KeyError,ValueError):
            head=probe.field('idr',root,'idr_rt.rnode')
            # Old radix implementations used indirect tag 1; later ones
            # use internal-node tag 2. Accept neither without validating
            # the node layout, parent, fanout, shift and final family ID.
            tree='radix_tree_node';tags=(1,2)
        array=probe.address('idr',root,'idr_rt')[0]
        base=probe.field('idr',root,'idr_base')
        report.update(layout=tree,root_address=hex(root),idr_base=base)
        todo=[(head,0,None,0)];seen=set();count=0
        while todo:
            entry,index,previous_shift,parent=todo.pop()
            if not entry:continue
            count+=1
            if count>maximum:raise ValueError('Generic family IDR traversal limit')
            try:
                if entry&3 in tags:
                    node=entry&~3
                    if node<4096 or node in seen:raise ValueError('Generic IDR cycle/internal marker')
                    seen.add(node)
                    shift=probe.field(tree,node,'shift')
                    if shift>60 or shift%6 or (previous_shift is not None and shift>=previous_shift):
                        raise ValueError('Generic IDR invalid shift')
                    slots,spec=probe.address(tree,node,'slots')
                    if spec.get('kind')!='array' or spec.get('count')!=64:raise ValueError('Unsupported IDR fanout')
                    if probe.field(tree,node,'parent')!=parent:raise ValueError('IDR parent backlink mismatch')
                    if tree=='xa_node' and probe.field(tree,node,'array')!=array:raise ValueError('IDR array backlink mismatch')
                    values=struct.unpack('<64Q',b.layer.read(slots,512,pad=False))
                    todo.extend((v,index+(i<<shift),shift,node) for i,v in reversed(list(enumerate(values))) if v)
                    continue
                if entry&3:raise ValueError('Tagged IDR family pointer')
                identifier=probe.field('genl_family',entry,'id')
                if identifier!=index+base or not 16<=identifier<=65535:raise ValueError('Family ID/IDR index mismatch')
                at=probe.address('genl_family',entry,'name')[0]
                raw=b.layer.read(at,16,pad=False)
                if b'\0' not in raw:raise ValueError('Unterminated Generic family name')
                name=raw.split(b'\0',1)[0].decode('ascii')
                if not name or any(ord(c)<33 or ord(c)>126 for c in name):raise ValueError('Invalid Generic family name')
                size=probe.field('genl_family',entry,'hdrsize')
                version=probe.field('genl_family',entry,'version')
                if size>4096:raise ValueError('Generic user-header limit')
                family={'status':'verified','name':name,'header_size':size,'version':version,
                    'address':hex(entry),'evidence':{'name':b.evidence_at(at,16),
                    'id':probe.evidence('genl_family',entry,'id'),'header_size':probe.evidence('genl_family',entry,'hdrsize')}}
                family['policy'],family['policy_status']=family_policy(probe,entry)
                report['families'][identifier]=family
            except Exception as exc:report['errors'].append(str(exc))
        report['status']='partial' if report['errors'] else 'read'
    except Exception as exc:report['errors'].append(str(exc))
    return report


def family_policy(probe,address):
    try:
        pointer=probe.field('genl_family',address,'policy')
        maximum=probe.field('genl_family',address,'maxattr')
        if not pointer:return {},'no_family_policy'
        if maximum>4096:raise ValueError('family policy attribute limit')
        stride=probe.types['nla_policy']['size']
        if not 4<=stride<=256:raise ValueError('invalid nla_policy size')
        names={value:name for enum in getattr(probe,'enums',{}).values()
               for name,value in enum.get('constants',{}).items() if name.startswith('NLA_')}
        kinds={'NLA_U8':'u8','NLA_U16':'u16','NLA_U32':'u32','NLA_U64':'u64','NLA_S8':'s8',
               'NLA_S16':'s16','NLA_S32':'s32','NLA_S64':'s64','NLA_FLAG':'flag','NLA_NUL_STRING':'string',
               'NLA_BE16':'u16','NLA_BE32':'u32','NLA_BINARY':'binary','NLA_BITFIELD32':'bitfield32'}
        result={}
        for index in range(1,maximum+1):
            typ=probe.field('nla_policy',pointer+index*stride,'type');name=names.get(typ)
            if name in kinds:
                result[str(index)]={'type':kinds[name],'policy_type':name,
                    'byte-order':'big-endian' if name in ('NLA_BE16','NLA_BE32') else 'little-endian'}
        return result,'observed_family_policy; operation-specific policies may override; semantic names unavailable'
    except Exception as exc:return {},'unavailable: '+str(exc)


def add_control_observations(registry,items):
    """Require kernel skb sender port 0; do not trust nlmsg_pid in user bytes."""
    for item in items:
        for app in item.get('applications',[]):
            if app.get('netlink_protocol')!=16 or app.get('sender',{}).get('netlink_sender_port_id')!=0:continue
            for message in app.get('messages',[]):
                generic=message.get('generic',{})
                if generic.get('family_id')!=16 or generic.get('command') not in (1,2):continue
                attrs={a.get('name'):a.get('value') for a in generic.get('attributes',[]) if a.get('status')=='decoded'}
                identifier,name,size=attrs.get('family_id'),attrs.get('family_name'),attrs.get('header_size')
                if not isinstance(identifier,int) or not isinstance(name,str):continue
                existing=registry.get(identifier)
                if generic['command']==2:
                    if existing:existing['status']='conflicting_lifecycle_observation'
                    continue
                if not isinstance(size,int) or not 0<=size<=4096:continue
                candidate={'status':'verified','name':name,'header_size':size,'version':attrs.get('version'),
                    'evidence':{'kind':'kernel_nlctrl_message','item_id':item['id'],'message_offset':message['offset']}}
                if existing and (existing['name']!=name or existing['header_size']!=size):
                    existing['status']='conflicting_family_observations'
                elif existing is None:registry[identifier]=candidate


def multipart_groups(items):
    groups={}
    for item in items:
        if len(item.get('sources',[]))!=1:continue
        source=item['sources'][0]
        if source.get('kind')!='queue_payload_range' or source.get('payload_offset')!=0:continue
        for app in item.get('applications',[]):
            if app.get('protocol')!='Netlink':continue
            sender=app.get('sender',{}).get('netlink_sender_port_id')
            if sender is None:continue
            for message in app.get('messages',[]):
                if not message.get('multipart_flag') and message.get('type') not in (2,3,4):continue
                key=(item.get('socket'),source.get('queue'),app['netlink_protocol'],sender,
                     app.get('sender',{}).get('netlink_destination_group'),message['sequence'])
                row=groups.setdefault(key,{'socket':key[0],'queue':key[1],'protocol':key[2],
                    'sender_port_id':sender,'destination_group':key[4],'sequence':key[5],
                    'messages':[],'terminators':0,'errors':[]})
                row['messages'].append({'item_id':item['id'],'offset':message['offset'],'type':message['type']})
                if message['type']==3:row['terminators']+=1
                if message.get('dump_interrupted'):row['errors'].append('dump_interrupted')
                if message.get('error_code',0):row['errors'].append('kernel_error:'+str(message['error_code']))
                if message['type']==4:row['errors'].append('overrun')
                if app.get('status')=='partial' or source.get('window_status')!='complete':row['errors'].append('partial_source')
    for row in groups.values():
        row['status']=('partial' if row['errors'] else 'ambiguous_sequence_reuse' if row['terminators']>1 or row['sequence']==0 else
                       'terminator_observed' if row['terminators']==1 else 'terminator_missing')
        row['history_complete_proven']=False
        row['interpretation']='Same socket/queue/sender/sequence only. DONE does not prove that earlier messages survived capture.'
    return list(groups.values())
