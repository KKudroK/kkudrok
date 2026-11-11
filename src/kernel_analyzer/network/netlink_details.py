"""Offline Netlink schema decoding. Numeric IDs never identify a dynamic family."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import struct

TABLE = json.loads(Path(__file__).with_name('netlink_schema.json').read_text(encoding='utf-8'))
SEMANTICS = json.loads(Path(__file__).with_name('netlink_semantics.json').read_text(encoding='utf-8'))
SCALARS = {f'{s}{n}':n//8 for s in ('u','s') for n in (8,16,32,64)}


def definition(family, name):
    return next((d for d in (family or {}).get('definitions',[]) if d['name']==name),{})


def struct_value(data, spec, family):
    values,at={},0
    for member in spec.get('members',[]):
        kind=member['type']
        size=SCALARS.get(kind,member.get('len'))
        if not isinstance(size,int) or size < 0 or at+size>len(data):
            raise ValueError('schema structure size unavailable/truncated')
        values[member['name']]=scalar(data[at:at+size],member,family)
        at+=size
    return values,at


def uapi_struct(raw, name, family):
    """Wire ABI corrections to incomplete YNL 6.8 structure descriptions.

    See include/uapi/linux/{if_link,rtnetlink,pkt_sched}.h and
    net/ipv6/addrconf.c snmp6_fill_stats/ipv6_store_devconf.
    Keep unobserved fields and unfamiliar suffixes explicit, never zero-fill.
    """
    members=definition(family,name).get('members',[])
    if name in ('rtnl-link-stats','rtnl-link-stats64','ipv4-devconf','ipv6-devconf',
                'ifla-inet6-stats','ifla-icmp6-stats'):
        width=8 if name in ('rtnl-link-stats64','ifla-inet6-stats','ifla-icmp6-stats') else 4
        if not raw or len(raw)%width or len(raw)//width>4096:raise ValueError('invalid indexed UAPI structure length')
        words=[int.from_bytes(raw[i:i+width],'little',signed=name in ('ipv4-devconf','ipv6-devconf'))
               for i in range(0,len(raw),width)]
        count=None
        if name.startswith('ifla-'):
            count=words[0]
            if not 1<=count<=len(words):raise ValueError('invalid IPv6 statistics element count')
            padding=raw[count*width:]
            words=words[1:count]
        values={member['name']:word for member,word in zip(members,words)}
        values['_layout']={'observed_elements':len(words),'element_bytes':width,
            'unobserved_fields':[m['name'] for m in members[len(words):]],
            'unknown_suffix_values':words[len(members):]}
        if count is not None:values['_layout'].update(declared_elements_including_count=count,padding_hex=padding.hex())
        return values
    if name=='rta-cacheinfo':
        if len(raw)!=32:raise ValueError('invalid rta_cacheinfo length')
        values=struct.unpack('<IIiIIIII',raw)
        return dict(zip(('rta-clntref','rta-lastuse','rta-expires','rta-error','rta-used','rta-id','rta-ts','rta-tsage'),values))
    value,size=struct_value(raw,definition(family,name),family)
    padded={'rtnl-link-ifmap':32,'tc-stats':40}.get(name)
    if padded is not None and len(raw)==padded and size<=padded:
        value['_alignment_padding_hex']=raw[size:].hex()
    elif size!=len(raw):raise ValueError('structure attribute trailing bytes')
    return value


def scalar(raw,spec,family=None):
    kind=spec.get('type','binary')
    order='big' if spec.get('byte-order')=='big-endian' else 'little'
    if kind in SCALARS or kind in ('uint','sint'):
        size=SCALARS.get(kind)
        if (size is not None and len(raw)!=size) or (size is None and len(raw) not in (4,8)):
            raise ValueError('attribute scalar length mismatch')
        value=int.from_bytes(raw,order,signed=kind.startswith('s'))
    elif kind=='string':
        if not raw or raw[-1]!=0 or b'\0' in raw[:-1]:
            raise ValueError('string attribute missing terminator or contains embedded NUL')
        value=raw[:-1].decode('utf-8','backslashreplace')
    elif kind=='flag':
        if raw:raise ValueError('flag attribute has data')
        value=True
    elif kind=='bitfield32':
        if len(raw)!=8:raise ValueError('bitfield32 length mismatch')
        value,selector=struct.unpack('<II',raw)
        return {'value':value,'selector':selector}
    elif spec.get('struct'):
        return uapi_struct(raw,spec['struct'],family)
    elif kind == 'binary' and spec.get('sub-type') in SCALARS:
        sub = spec['sub-type']; width = SCALARS[sub]
        if len(raw) % width or len(raw)//width > 4096: raise ValueError('invalid scalar array length/limit')
        return [scalar(raw[i:i+width], {'type':sub, 'byte-order':spec.get('byte-order')}, family)
                for i in range(0,len(raw),width)]
    else:
        value={'hex':raw[:4096].hex(),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
    hint=spec.get('display-hint')
    if hint in ('ipv4','ipv6'):
        if len(raw)!=(4 if hint=='ipv4' else 16):raise ValueError('IP attribute length mismatch')
        value=str(ipaddress.ip_address(raw))
    elif hint=='mac':value=raw.hex(':')
    return value


def decode_attributes(data, offset=0, *, specs=None, family=None, base=0, depth=0, budget=None, maximum=128, recurse=True):
    if depth>12:raise ValueError('Netlink attribute nesting limit')
    budget=[4096] if budget is None else budget
    rows=[]
    while offset<len(data):
        if len(rows)>=maximum or offset+4>len(data):raise ValueError('Netlink attribute count/truncation')
        budget[0]-=1
        if budget[0]<0:raise ValueError('Netlink total attribute limit')
        length,kind=struct.unpack_from('<HH',data,offset)
        if length<4 or offset+length>len(data):raise ValueError('invalid Netlink attribute length')
        raw=data[offset+4:offset+length]
        spec=(specs or {}).get(str(kind&0x3fff),{})
        row={'offset':base+offset,'bytes':length,'type':kind&0x3fff,'nested':bool(kind&0x8000),
             'network_byte_order':bool(kind&0x4000),'value_hex':raw[:4096].hex(),
             'value_bytes':len(raw),'value_sha256':hashlib.sha256(raw).hexdigest(),
             'name':spec.get('name'),'status':'decoded' if spec else 'untyped'}
        rows.append(row)
        row['_raw']=raw
        row['_spec']=spec
        offset=(offset+length+3)&~3 if offset+length!=len(data) else len(data)
        if offset>len(data):raise ValueError('truncated Netlink attribute padding')
    # Resolve sibling selectors before nested sub-messages (e.g. link kind).
    selectors={}
    for row in rows:
        spec,raw=row['_spec'],row['_raw']
        if spec.get('type') not in ('nest','array-nest','sub-message') and spec:
            try:
                row['value']=scalar(raw,spec,family)
                selectors[spec.get('name')]=row['value']
            except ValueError as exc:row.update(status='partial',error=str(exc))
    for row in rows:
        spec,raw=row.pop('_spec'),row.pop('_raw')
        kind=spec.get('type')
        if not recurse:continue
        try:
            child_set=spec.get('nested-attributes')
            fixed=None
            if kind=='sub-message':
                choices=next((s['formats'] for s in (family or {}).get('sub-messages',[]) if s['name']==spec.get('sub-message')),[])
                choice=next((c for c in choices if c['value']==selectors.get(spec.get('selector'))),None)
                if choice:
                    child_set,fixed=choice.get('attribute-set'),choice.get('fixed-header')
                else:
                    row.update(status='unknown_submessage_selector',selector=selectors.get(spec.get('selector')))
                    continue
            child_specs=(family or {}).get('attribute-sets',{}).get(child_set,{})
            if kind=='array-nest':
                row['children']=decode_attributes(raw,family=family,base=row['offset']+4,depth=depth+1,budget=budget,recurse=False)
                for child in row['children']:
                    start=child['offset']-(row['offset']+4)+4
                    child_raw=raw[start:start+child['value_bytes']]
                    child['children']=decode_attributes(child_raw,specs=child_specs,family=family,
                        base=child['offset']+4,depth=depth+2,budget=budget)
            elif kind in ('nest','sub-message') or row['nested']:
                start=0
                if fixed:row['fixed_header'],start=struct_value(raw,definition(family,fixed),family)
                row['children']=decode_attributes(raw,start,specs=child_specs,family=family,
                    base=row['offset']+4,depth=depth+1,budget=budget)
            if spec.get('enum') and isinstance(row.get('value'),int):
                enum=definition(family,spec['enum']);index=enum.get('value-start',0);labels=[]
                for entry in enum.get('entries',[]):
                    entry={'name':entry} if isinstance(entry,str) else entry
                    index=entry.get('value',index)
                    flags = enum.get('type')=='flags' or spec.get('enum-as-flags',False)
                    if (flags and row['value']&(1<<index)) or (not flags and row['value']==index):labels.append(entry['name'])
                    index+=1
                row['value_names']=labels
            if any(c.get('status')=='partial' for c in row.get('children',[])):row['status']='partial'
        except (ValueError,struct.error) as exc:row.update(status='partial',error=str(exc))
    return rows


CTRL_SPECS={str(n):{'name':name,'type':kind} for n,name,kind in (
    (1,'family_id','u16'),(2,'family_name','string'),(3,'version','u32'),(4,'header_size','u32'),
    (5,'max_attribute','u32'),(6,'operations','nest'),(7,'multicast_groups','nest'),
    (8,'policy','nest'),(9,'operation_policy','nest'),(10,'operation','u32'))}
ACK_SPECS={str(n):{'name':name,'type':kind} for n,name,kind in (
    (1,'message','string'),(2,'invalid_attribute_offset','u32'),(3,'cookie','binary'),
    (4,'policy','nest'),(5,'missing_attribute_type','u32'),(6,'missing_nest_offset','u32'))}


def extended_ack(payload, kind, flags):
    row={}
    if kind==2:
        if len(payload)<20:raise ValueError('truncated nlmsgerr')
        error,original_length,typ,oldflags,seq,port=struct.unpack_from('<iIHHII',payload)
        if original_length<16:raise ValueError('invalid embedded request length')
        row.update(error_code=error,acknowledgement=error==0,
            original_header={'length':original_length,'type':typ,'flags':oldflags,'sequence':seq,'port_id':port},
            capped=bool(flags&0x100))
        at=20 if flags&0x100 or error==0 else 4+((original_length+3)&~3)
        if at>len(payload):raise ValueError('truncated copied request in nlmsgerr')
        if at>20:
            row['original_request_body_hex']=payload[20:4+original_length][:4096].hex()
    else:
        if not payload:return {'dump_interrupted':bool(flags&16)}
        if len(payload)<4:raise ValueError('truncated NLMSG_DONE error')
        error=struct.unpack_from('<i',payload)[0];at=4
        row.update(error_code=error,dump_interrupted=bool(flags&16))
    if not -4095<=error<=0:raise ValueError('invalid Netlink errno')
    if flags&0x200:row['extended_ack']=decode_attributes(payload,at,specs=ACK_SPECS)
    elif at<len(payload):row['uninterpreted_tail_hex']=payload[at:at+4096].hex()
    return row


def schema_message(family, command, payload, request, *, family_header_size=None):
    operations=family['operations']['request' if request else 'reply']
    op=operations.get(str(command))
    if not op:return {'status':'unknown_schema_command','command':command,'body_hex':payload[:4096].hex()}
    row={'status':'decoded','command_name':op['name'],'schema_family':family['name'],'schema_version':TABLE['version']}
    at=0
    if op.get('fixed-header'):
        row['fixed_header'],at=struct_value(payload,definition(family,op['fixed-header']),family)
    if family_header_size is not None and family_header_size!=at:
        raise ValueError('observed Generic family hdrsize disagrees with schema')
    specs=family['attribute-sets'].get(op.get('attribute-set'),{})
    if family.get('name') in ('rt-addr','rt-route'):
        header=row.get('fixed_header',{})
        address_family=next((v for k,v in header.items() if k.endswith('-family') or k=='family'),None)
        if address_family==10:
            specs={k:dict(v,**{'display-hint':'ipv6'}) if v.get('display-hint')=='ipv4' else v for k,v in specs.items()}
    row['attributes']=decode_attributes(payload,at,specs=specs,family=family)
    if any(a.get('status')=='partial' for a in row['attributes']):row['status']='partial'
    return row


def generic_message(kind,payload,flags,registry=None):
    if len(payload)<4:raise ValueError('truncated Generic Netlink header')
    row={'family_id':kind,'command':payload[0],'version':payload[1],'family_name':None}
    if kind==16:
        row.update(family_name='nlctrl',command_name={1:'new_family',2:'delete_family',3:'get_family',
            4:'new_operations',5:'delete_operations',6:'get_operations',7:'new_multicast_group',
            8:'delete_multicast_group',9:'get_multicast_group',10:'get_policy'}.get(payload[0]),
            attributes=decode_attributes(payload,4,specs=CTRL_SPECS),status='decoded')
        for attr in row['attributes']:
            if attr['type'] in (6,7):
                specs=({'1':{'name':'id','type':'u32'},'2':{'name':'flags','type':'u32'}} if attr['type']==6 else
                       {'1':{'name':'name','type':'string'},'2':{'name':'id','type':'u32'}})
                for child in attr.get('children',[]):
                    start=child['offset']+4
                    child['children']=decode_attributes(payload[start:start+child['value_bytes']],specs=specs,base=start)
        return row
    entry=(registry or {}).get(kind)
    if not entry or entry.get('status')!='verified':
        return dict(row,status='family_identity_unavailable',body_hex=payload[4:4100].hex(),
                    reason='No same-dump family registry or verified nlctrl observation')
    row.update(family_name=entry['name'],family_evidence=entry.get('evidence'),header_size=entry['header_size'])
    family=TABLE['families'].get(entry['name'])
    if entry['name']=='wireguard':
        if entry['header_size']!=0:raise ValueError('WireGuard family header size mismatch')
        row.update(command_name={0:'get_device',1:'set_device'}.get(payload[0]),
            status='decoded' if payload[0] in (0,1) else 'unknown_schema_command',
            attributes=wireguard_attributes(payload[4:],'wgdevice_attribute'))
    elif family:
        row.update(schema_message(family,payload[0],payload[4:],bool(flags&1),family_header_size=entry['header_size']))
    else:
        start=4+entry['header_size']
        if not 4<=start<=len(payload):raise ValueError('Generic family header truncation')
        # Input validation policies are not reply schemas and operations may
        # override the family policy. Preserve that evidence without guessing.
        row.update(status='family_schema_unavailable',policy_candidate=entry.get('policy'),
            policy_status=entry.get('policy_status'),family_header_hex=payload[4:start].hex(),
            attributes=decode_attributes(payload,start))
    return row


def wireguard_attributes(payload,enum,depth=0,budget=None):
    budget=[4096] if budget is None else budget
    specs={k:{'name':v['name'],'type':'binary'} for k,v in TABLE['enums'][enum].items()}
    rows=decode_attributes(payload,specs=specs,depth=depth,budget=budget,recurse=False)
    integers={'WGDEVICE_A_IFINDEX':4,'WGDEVICE_A_FLAGS':4,'WGDEVICE_A_LISTEN_PORT':2,'WGDEVICE_A_FWMARK':4,
        'WGPEER_A_FLAGS':4,'WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL':2,'WGPEER_A_RX_BYTES':8,
        'WGPEER_A_TX_BYTES':8,'WGPEER_A_PROTOCOL_VERSION':4,'WGALLOWEDIP_A_FAMILY':2,'WGALLOWEDIP_A_CIDR_MASK':1}
    for row in rows:
        raw=payload[row['offset']+4:row['offset']+row['bytes']];name=row['name']
        try:
            if name in integers:
                if len(raw)!=integers[name]:raise ValueError('WireGuard scalar length mismatch')
                row['value']=int.from_bytes(raw,'little')
            elif name=='WGDEVICE_A_IFNAME':row['value']=scalar(raw,{'type':'string'})
            elif name and name.endswith('_KEY'):
                if len(raw)!=32:raise ValueError('WireGuard key length mismatch')
            elif name=='WGPEER_A_ENDPOINT':
                family=int.from_bytes(raw[:2],'little')
                if family==2 and len(raw)==16:row['value']={'family':family,'address':str(ipaddress.ip_address(raw[4:8])),'port':int.from_bytes(raw[2:4],'big')}
                elif family==10 and len(raw)==28:row['value']={'family':family,'address':str(ipaddress.ip_address(raw[8:24])),
                    'port':int.from_bytes(raw[2:4],'big'),'flowinfo':int.from_bytes(raw[4:8],'big'),'scope_id':int.from_bytes(raw[24:28],'little')}
                else:raise ValueError('WireGuard sockaddr length/family mismatch')
            elif name=='WGPEER_A_LAST_HANDSHAKE_TIME':
                if len(raw)!=16:raise ValueError('WireGuard timespec length mismatch')
                row['value']=dict(zip(('seconds','nanoseconds'),struct.unpack('<qq',raw)))
            elif name=='WGALLOWEDIP_A_IPADDR':row['value']=str(ipaddress.ip_address(raw))
            elif name in ('WGDEVICE_A_PEERS','WGPEER_A_ALLOWEDIPS'):
                target='wgpeer_attribute' if name=='WGDEVICE_A_PEERS' else 'wgallowedip_attribute'
                row['children']=decode_attributes(raw,depth=depth+1,budget=budget,recurse=False)
                for child in row['children']:
                    start=child['offset']+4
                    child['children']=wireguard_attributes(raw[start:start+child['value_bytes']],target,depth+2,budget)
                row.pop('value',None)
        except ValueError as exc:row.update(status='partial',error=str(exc))
    return rows


def audit_message(kind,payload):
    names=[name for name,value in TABLE['constants'].items() if name.startswith('AUDIT_') and value==kind]
    row={'message_names':names,'status':'decoded'}
    if kind in (1000,1001):
        fields=('mask','enabled','failure','auditd_pid','rate_limit','backlog_limit','lost','backlog',
                'feature_bitmap','backlog_wait_time','backlog_wait_time_actual')
        if not payload and kind==1000:return dict(row,query=True)
        if len(payload)%4 or not 32<=len(payload)<=44:raise ValueError('invalid audit_status size')
        row['audit_status']=dict(zip(fields,struct.unpack('<'+'I'*(len(payload)//4),payload)))
    elif kind in (1018,1019,1016,1017):
        if not payload and kind in (1019,1016):return dict(row,query=True)
        fields=('version','mask','features','lock') if kind in (1018,1019) else ('enabled','log_password')
        if len(payload)!=4*len(fields):raise ValueError('invalid audit settings structure')
        row['settings']=dict(zip(fields,struct.unpack('<'+'I'*len(fields),payload)))
    elif kind in (1011,1012,1013):
        if not payload and kind==1013:return dict(row,query=True)
        if len(payload)<1040:raise ValueError('truncated audit_rule_data')
        words=struct.unpack_from('<260I',payload)
        flags,action,count=words[:3];size=words[259]
        if count>64 or size!=len(payload)-1040:raise ValueError('invalid audit rule field/string bounds')
        row.update(flags=flags,action=action,syscall_mask=list(words[3:67]),fields=[],string_buffer_hex=payload[1040:].hex())
        for i in range(count):
            row['fields'].append({'field':words[67+i],'value':words[131+i],'operator':words[195+i]})
    elif kind==1010:
        if len(payload)<8:raise ValueError('truncated audit signal info')
        row.update(uid=struct.unpack_from('<I',payload)[0],pid=struct.unpack_from('<I',payload,4)[0],
                   security_context=payload[8:].rstrip(b'\0').decode('utf-8','backslashreplace'))
    else:
        # Keep exact bytes; text KV records can include repeated keys.
        text=payload.rstrip(b'\0').decode('utf-8','backslashreplace')
        row['text']=text
        row['fields']=[{'name':m[1],'value':m[2]} for m in re.finditer(r'(\w+)=("[^"\n]*"|\S+)',text)]
        match=re.search(r'audit\((\d+(?:\.\d+)?):(\d+)\)',text)
        if match:row['event']={'timestamp_text':match[1],'serial':int(match[2])}
    return row


NF_NESTS = {
    'CTA_TUPLE_ORIG':'ctattr_tuple','CTA_TUPLE_REPLY':'ctattr_tuple','CTA_TUPLE_MASTER':'ctattr_tuple',
    'CTA_TUPLE_IP':'ctattr_ip','CTA_TUPLE_PROTO':'ctattr_l4proto','CTA_PROTOINFO':'ctattr_protoinfo',
    'CTA_PROTOINFO_TCP':'ctattr_protoinfo_tcp','CTA_PROTOINFO_DCCP':'ctattr_protoinfo_dccp','CTA_PROTOINFO_SCTP':'ctattr_protoinfo_sctp',
    'CTA_COUNTERS_ORIG':'ctattr_counters','CTA_COUNTERS_REPLY':'ctattr_counters','CTA_TIMESTAMP':'ctattr_tstamp',
    'CTA_NAT_SRC':'ctattr_nat','CTA_NAT_DST':'ctattr_nat','CTA_NAT_PROTO':'ctattr_protonat',
    'CTA_SEQ_ADJ_ORIG':'ctattr_seqadj','CTA_SEQ_ADJ_REPLY':'ctattr_seqadj','CTA_HELP':'ctattr_help',
    'CTA_SECCTX':'ctattr_secctx','CTA_SYNPROXY':'ctattr_synproxy','CTA_FILTER':'ctattr_filter',
    'CTA_EXPECT_MASTER':'ctattr_tuple','CTA_EXPECT_TUPLE':'ctattr_tuple','CTA_EXPECT_MASK':'ctattr_tuple',
    'CTA_EXPECT_NAT':'ctattr_expect_nat','CTA_EXPECT_NAT_TUPLE':'ctattr_tuple',
    'NFTA_CHAIN_HOOK':'nft_hook_attributes','NFTA_CHAIN_COUNTERS':'nft_counter_attributes',
    'NFTA_RULE_COMPAT':'nft_rule_compat_attributes','NFTA_SET_DESC':'nft_set_desc_attributes',
    'NFTA_SET_ELEM_KEY':'nft_data_attributes','NFTA_SET_ELEM_KEY_END':'nft_data_attributes',
    'NFTA_SET_ELEM_DATA':'nft_data_attributes','NFTA_DATA_VERDICT':'nft_verdict_attributes',
    'NFTA_IMMEDIATE_DATA':'nft_data_attributes','NFTA_CMP_DATA':'nft_data_attributes',
    'NFTA_BITWISE_MASK':'nft_data_attributes','NFTA_BITWISE_XOR':'nft_data_attributes',
    'NFTA_FLOWTABLE_HOOK':'nft_flowtable_hook_attributes',
    'NFQA_CT':'ctattr_type','NFULA_CT':'ctattr_type','NFQA_VLAN':'nfqnl_vlan_attr','NFULA_VLAN':'nfulnl_vlan_attr',
    'NFCTH_TUPLE':'nfnl_cthelper_tuple_type','NFCTH_POLICY':'nfnl_cthelper_policy_type',
    'NFACCT_FILTER':'nfnl_attr_filter_type','NFTA_HOOK_DEVS':'nft_devices_attributes',
    'IPSET_ATTR_DATA':'IPSET_ATTR_IP_FROM','IPSET_ATTR_IP_FROM':'IPSET_ATTR_IPADDR_IPV4',
    'IPSET_ATTR_IP_TO':'IPSET_ATTR_IPADDR_IPV4',
}
NF_LISTS={'NFTA_RULE_EXPRESSIONS':'nft_expr_attributes','NFTA_SET_ELEM_LIST_ELEMENTS':'nft_set_elem_attributes',
          'NFTA_SET_EXPRESSIONS':'nft_expr_attributes','NFTA_SET_ELEM_EXPRESSIONS':'nft_expr_attributes'}
NF_NESTS.update({
    'NFTA_SET_ELEM_EXPR':'nft_expr_attributes','NFTA_DYNSET_EXPR':'nft_expr_attributes',
    'NFTA_SET_EXPR':'nft_expr_attributes',
    'NFTA_BITWISE_DATA':'nft_data_attributes',
    'NFTA_RANGE_FROM_DATA':'nft_data_attributes',
    'NFTA_RANGE_TO_DATA':'nft_data_attributes',
    'NFTA_TRACE_VERDICT':'nft_verdict_attributes',
    'NFTA_FLOWTABLE_HOOK_DEVS':'nft_devices_attributes',
    'NFNLA_HOOK_CHAIN_INFO':'nfnl_hook_chain_info_attributes',
    'NFTA_TUNNEL_KEY_IP':'nft_tunnel_key_ip_attributes',
    'NFTA_TUNNEL_KEY_IP6':'nft_tunnel_ip6_attributes',
    'NFTA_TUNNEL_KEY_OPTS':'nft_tunnel_opts_attributes',
    'NFTA_TUNNEL_KEY_OPTS_VXLAN':'nft_tunnel_opts_vxlan_attributes',
    'NFTA_TUNNEL_KEY_OPTS_ERSPAN':'nft_tunnel_opts_erspan_attributes',
    'NFTA_TUNNEL_KEY_OPTS_GENEVE':'nft_tunnel_opts_geneve_attributes',
    'NFCTH_POLICY_SET':'nfnl_cthelper_pol_type',
    'NFCTH_POLICY_SET1':'nfnl_cthelper_pol_type',
    'NFCTH_POLICY_SET2':'nfnl_cthelper_pol_type',
    'NFCTH_POLICY_SET3':'nfnl_cthelper_pol_type',
    'NFCTH_POLICY_SET4':'nfnl_cthelper_pol_type',
})
NF_LISTS['NFTA_DYNSET_EXPRESSIONS']='nft_expr_attributes'
NF_LISTS['NFTA_SET_DESC_CONCAT']='nft_set_field_attributes'
NF_LISTS['IPSET_ATTR_ADT']='IPSET_ATTR_IP_FROM'
NF_OBJECTS={1:'nft_counter_attributes',2:'nft_quota_attributes',3:'nft_ct_helper_attributes',
    4:'nft_limit_attributes',5:'nft_connlimit_attributes',6:'nft_tunnel_key_attributes',
    7:'nft_ct_timeout_timeout_attributes',8:'nft_secmark_attributes',9:'nft_ct_expectation_attributes',
    10:'nft_synproxy_attributes'}
NF_TYPES={
    'CTA_IP_V4_SRC':('binary','ipv4'),'CTA_IP_V4_DST':('binary','ipv4'),
    'CTA_IP_V6_SRC':('binary','ipv6'),'CTA_IP_V6_DST':('binary','ipv6'),
    'CTA_PROTO_NUM':('u8',None),'CTA_PROTO_SRC_PORT':('u16',None),'CTA_PROTO_DST_PORT':('u16',None),
    'CTA_PROTO_ICMP_ID':('u16',None),'CTA_PROTO_ICMP_TYPE':('u8',None),'CTA_PROTO_ICMP_CODE':('u8',None),
    'CTA_PROTO_ICMPV6_ID':('u16',None),'CTA_PROTO_ICMPV6_TYPE':('u8',None),'CTA_PROTO_ICMPV6_CODE':('u8',None),
    'CTA_STATUS':('u32',None),'CTA_TIMEOUT':('u32',None),'CTA_MARK':('u32',None),
    'CTA_ID':('u32',None),'CTA_ZONE':('u16',None),'CTA_TUPLE_ZONE':('u16',None),
    'CTA_COUNTERS_PACKETS':('u64',None),'CTA_COUNTERS_BYTES':('u64',None),
    'CTA_TIMESTAMP_START':('u64',None),'CTA_TIMESTAMP_STOP':('u64',None),
    'CTA_PROTOINFO_TCP_STATE':('u8',None),'CTA_PROTOINFO_TCP_WSCALE_ORIGINAL':('u8',None),
    'CTA_PROTOINFO_TCP_WSCALE_REPLY':('u8',None),'CTA_HELP_NAME':('string',None),
    'CTA_SECCTX_NAME':('string',None),'CTA_EXPECT_HELP_NAME':('string',None),
    'CTA_EXPECT_TIMEOUT':('u32',None),'CTA_EXPECT_ID':('u32',None),'CTA_EXPECT_FLAGS':('u32',None),
    'CTA_EXPECT_ZONE':('u16',None),'CTA_NAT_V4_MINIP':('binary','ipv4'),'CTA_NAT_V4_MAXIP':('binary','ipv4'),
    'CTA_NAT_V6_MINIP':('binary','ipv6'),'CTA_NAT_V6_MAXIP':('binary','ipv6'),
    'CTA_PROTONAT_PORT_MIN':('u16',None),'CTA_PROTONAT_PORT_MAX':('u16',None),
    'NFQA_MARK':('u32',None),'NFQA_IFINDEX_INDEV':('u32',None),'NFQA_IFINDEX_OUTDEV':('u32',None),
    'NFQA_IFINDEX_PHYSINDEV':('u32',None),'NFQA_IFINDEX_PHYSOUTDEV':('u32',None),
    'NFQA_UID':('u32',None),'NFQA_GID':('u32',None),'NFQA_CAP_LEN':('u32',None),
    'NFQA_CT_INFO':('u32',None),'NFQA_SKB_INFO':('u32',None),
    'NFQA_CFG_QUEUE_MAXLEN':('u32',None),'NFQA_CFG_MASK':('u32',None),'NFQA_CFG_FLAGS':('u32',None),
    'NFULA_MARK':('u32',None),'NFULA_IFINDEX_INDEV':('u32',None),'NFULA_IFINDEX_OUTDEV':('u32',None),
    'NFULA_UID':('u32',None),'NFULA_GID':('u32',None),'NFULA_PREFIX':('string',None),
    'NFULA_SEQ':('u32',None),'NFULA_SEQ_GLOBAL':('u32',None),
    'NFACCT_NAME':('string',None),'NFACCT_PKTS':('u64',None),'NFACCT_BYTES':('u64',None),
    'NFACCT_FLAGS':('u32',None),'NFACCT_QUOTA':('u64',None),
    'NFCTH_NAME':('string',None),'CTA_TIMEOUT_NAME':('string',None),'CTA_TIMEOUT_L3PROTO':('u16',None),
    'CTA_TIMEOUT_L4PROTO':('u8',None),'IPSET_ATTR_SETNAME':('string',None),
    'IPSET_ATTR_SETNAME2':('string',None),'IPSET_ATTR_PROTOCOL':('u8',None),
    'IPSET_ATTR_REVISION':('u8',None),'IPSET_ATTR_FAMILY':('u8',None),
    'IPSET_ATTR_IPADDR_IPV4':('binary','ipv4'),'IPSET_ATTR_IPADDR_IPV6':('binary','ipv6'),
    'IPSET_ATTR_PORT_FROM':('u16',None),'IPSET_ATTR_PORT_TO':('u16',None),
    'IPSET_ATTR_CIDR':('u8',None),'IPSET_ATTR_PROTO':('u8',None),'IPSET_ATTR_TIMEOUT':('u32',None),
}


def enum_schema(name):
    result={}
    for key,item in TABLE['enums'].get(name,{}).items():
        label,doc=item['name'],item.get('description','')
        match=re.search(r'NLA_(U8|U16|U32|U64|S32|S64|STRING|NUL_STRING|FLAG|NESTED|BINARY)',doc)
        kind=match[1].lower().replace('nul_string','string').replace('nested','nest') if match else 'binary'
        hint=None
        if label in NF_TYPES:kind,hint=NF_TYPES[label]
        spec={'name':label,'type':kind,'byte-order':'big-endian'}
        explicit=SEMANTICS['attributes'].get(label)
        if explicit:
            spec.update({k:explicit[k] for k in ('type','byte-order')})
            spec['semantic_basis']='linux_6.8_explicit_scalar_accessor'
        if hint:spec['display-hint']=hint
        result[key]=spec
    return result


def nf_attributes(payload,offset,enum,depth=0,budget=None,base=0):
    budget=[4096] if budget is None else budget
    # Decode nesting here once, after selecting each exact sub-schema.
    specs=enum_schema(enum)
    flat_specs={k:{**v,'type':'binary'} for k,v in specs.items()}
    rows=decode_attributes(payload,offset,specs=flat_specs,base=base,depth=depth,budget=budget,recurse=False)
    selected={}
    for row in rows:
        spec=specs.get(str(row['type']),{})
        if spec.get('type') in SCALARS or spec.get('type')=='string':
            start=row['offset']-base+4
            try:selected[row['name']]=scalar(payload[start:start+row['value_bytes']],spec)
            except ValueError:pass
    for row in rows:
        name=row.get('name');spec=specs.get(str(row['type']),{})
        start=row['offset']-base+4;raw=payload[start:start+row['value_bytes']]
        try:
            nested=NF_NESTS.get(name)
            if name=='NFTA_OBJ_DATA':
                nested=NF_OBJECTS.get(selected.get('NFTA_OBJ_TYPE'))
                if nested is None: row['schema_status']='object_type_unavailable_or_unknown'
            if name=='NFNLA_HOOK_INFO_DESC':
                nested={1:'nfnl_hook_chain_desc_attributes',2:'nfnl_hook_bpf_attributes'}.get(selected.get('NFNLA_HOOK_INFO_TYPE'))
                if nested is None:row['schema_status']='hook_chain_type_unavailable_or_unknown'
            if name=='CTA_TIMEOUT_DATA':
                protocol=selected.get('CTA_TIMEOUT_L4PROTO')
                suffix={1:'icmp',6:'tcp',17:'udp',33:'dccp',47:'gre',58:'icmpv6',132:'sctp',136:'udplite',255:'generic'}.get(protocol)
                if suffix:nested='ctattr_timeout_'+suffix
                else:row['schema_status']='timeout_protocol_unavailable'
            if name=='NFTA_CT_TIMEOUT_DATA':
                protocol=selected.get('NFTA_CT_TIMEOUT_L4PROTO')
                suffix={1:'icmp',6:'tcp',17:'udp',33:'dccp',47:'gre',58:'icmpv6',132:'sctp',136:'udplite',255:'generic'}.get(protocol)
                if suffix:nested='ctattr_timeout_'+suffix
                else:row['schema_status']='timeout_protocol_unavailable'
            if name=='NFTA_EXPR_DATA':
                expression=selected.get('NFTA_EXPR_NAME','')
                alias={'ct':'ct','notrack':'notrack','objref':'objref','exthdr':'exthdr',
                       'rt':'rt','byteorder':'byteorder','numgen':'ng','hash':'hash',
                       'synproxy':'synproxy','connlimit':'connlimit'}
                candidate='nft_'+alias.get(expression,expression.replace('-','_'))+'_attributes'
                if candidate in TABLE['enums']:nested=candidate
                else:row['schema_status']='expression_schema_unavailable'
            if nested:
                row['children']=nf_attributes(raw,0,nested,depth+1,budget,row['offset']+4)
                row.pop('value',None)
            elif name in NF_LISTS:
                elements=decode_attributes(raw,base=row['offset']+4,depth=depth+1,budget=budget,recurse=False)
                for element in elements:
                    pos=element['offset']-(row['offset']+4)+4
                    element['children']=nf_attributes(raw[pos:pos+element['value_bytes']],0,NF_LISTS[name],depth+2,budget,element['offset']+4)
                row['children']=elements;row.pop('value',None)
            elif name=='NFQA_PACKET_HDR':
                if len(raw)!=7:raise ValueError('nfqnl packet header size')
                row['value']={'packet_id':int.from_bytes(raw[:4],'big'),'hardware_protocol':int.from_bytes(raw[4:6],'big'),'hook':raw[6]}
            elif name=='NFQA_VERDICT_HDR':
                if len(raw)!=8:raise ValueError('nfqnl verdict size')
                row['value']=dict(zip(('verdict','packet_id'),struct.unpack('>II',raw)))
            elif name in ('NFQA_TIMESTAMP','NFULA_TIMESTAMP'):
                if len(raw)!=16:raise ValueError('nfnetlink timestamp size')
                row['value']=dict(zip(('seconds','microseconds'),struct.unpack('>QQ',raw)))
            elif name=='NFQA_CFG_PARAMS':
                if len(raw)!=5:raise ValueError('nfqnl config params size')
                row['value']={'copy_range':int.from_bytes(raw[:4],'big'),'copy_mode':raw[4]}
            elif name=='NFQA_CFG_CMD':
                if len(raw)!=4:raise ValueError('nfqnl config command size')
                row['value']={'command':raw[0],'protocol_family':int.from_bytes(raw[2:4],'big')}
            elif name=='NFULA_PACKET_HDR':
                if len(raw)!=4: raise ValueError('nfulnl packet header size')
                row['value']={'hardware_protocol':int.from_bytes(raw[:2],'big'),'hook':raw[2],'padding_hex':raw[3:].hex()}
            elif name in ('NFQA_HWADDR','NFULA_HWADDR'):
                if len(raw)!=12: raise ValueError('nfnetlink hardware address size')
                length=int.from_bytes(raw[:2],'big')
                if length>8: raise ValueError('nfnetlink hardware address length')
                row['value']={'address':raw[4:4+length].hex(':'),'length':length,'padding_hex':raw[2:4].hex()}
            elif name=='NFULA_CFG_CMD':
                if len(raw)!=1: raise ValueError('nfulnl config command size')
                row['value']={'command':raw[0]}
            elif name=='NFULA_CFG_MODE':
                if len(raw)!=6: raise ValueError('nfulnl config mode size')
                row['value']={'copy_range':int.from_bytes(raw[:4],'big'),'copy_mode':raw[4],'padding_hex':raw[5:].hex()}
            elif name in ('CTA_PROTOINFO_TCP_FLAGS_ORIGINAL','CTA_PROTOINFO_TCP_FLAGS_REPLY'):
                if len(raw)!=2: raise ValueError('conntrack TCP flags size')
                row['value']={'flags':raw[0],'mask':raw[1]}
            elif name=='OSF_ATTR_FINGER':
                # Native little-endian UAPI structure, 40 fixed option slots.
                if len(raw)!=592:raise ValueError('nf_osf_user_finger size')
                wc,val,ttl,df,ss,mss,count=struct.unpack_from('<IIBBHHH',raw)
                if count>40:raise ValueError('OSF option count exceeds structure')
                row['value']={'window':{'wildcard':wc,'value':val},'ttl':ttl,'df':df,
                    'segment_size':ss,'mss':mss,'option_count':count,
                    'options':[dict(zip(('kind','length','wildcard','value'),struct.unpack_from('<HHII',raw,112+i*12))) for i in range(count)]}
                for index,key in enumerate(('genre','version','subtype')):
                    value=raw[16+index*32:48+index*32]
                    row['value'][key]=value.split(b'\0',1)[0].decode('utf-8','backslashreplace')
            elif enum and enum.startswith('ctattr_timeout_'):
                row['value']=scalar(raw,{'type':'u32','byte-order':'big-endian'})
            elif spec.get('type') not in ('nest',None):row['value']=scalar(raw,spec)
            if spec.get('semantic_basis'):row['semantic_basis']=spec['semantic_basis']
            if isinstance(row.get('value'),int):
                description=TABLE['enums'].get(enum,{}).get(str(row['type']),{}).get('description','')
                refs=[word for word in re.findall(r'\b(?:nft|nf|ipset|ct)_\w+\b',description) if word in TABLE['enums']]
                if len(refs)==1:
                    names=TABLE['enums'][refs[0]]
                    row['value_enum']=refs[0]
                    if refs[0].endswith('_flags'):
                        row['value_names']=[v['name'] for k,v in names.items() if int(k)>0 and row['value']&int(k)==int(k) and not v['name'].startswith('__')]
                    elif str(row['value']) in names:row['value_names']=[names[str(row['value'])]['name']]
            if spec.get('type')=='nest' and not nested and name not in NF_LISTS:
                row.setdefault('schema_status','nested_schema_unavailable')
            if any(c.get('status')=='partial' for c in row.get('children',[])):row['status']='partial'
        except (ValueError,struct.error) as exc:row.update(status='partial',error=str(exc))
    return rows


def netfilter_message(kind,payload):
    if len(payload)<4:raise ValueError('truncated nfgenmsg')
    subsystem,operation=kind>>8,kind&255
    row={'family':payload[0],'version':payload[1],'resource_id':int.from_bytes(payload[2:4],'big'),
         'subsystem_id':subsystem,'operation':operation,'status':'decoded'}
    row['subsystem_name']=next((k for k,v in TABLE['constants'].items() if k.startswith('NFNL_SUBSYS_') and v==subsystem),None)
    enum=None;command_enum=None
    if kind in (16,17):enum='nfnl_batch_attributes';row['command_name']='batch_begin' if kind==16 else 'batch_end'
    elif subsystem==1:
        command_enum=next((k for k,v in TABLE['enums'].items() if any(e['name']=='IPCTNL_MSG_CT_NEW' for e in v.values())),None)
        enum='ctattr_stats_cpu' if operation==4 else 'ctattr_stats_global' if operation==5 else 'ctattr_type'
    elif subsystem==2:command_enum='ctnl_exp_msg_types';enum='ctattr_expect_stats' if operation==3 else 'ctattr_expect'
    elif subsystem==3:command_enum='nfqnl_msg_types';enum='nfqnl_attr_config' if operation==2 else 'nfqnl_attr_type'
    elif subsystem==4:command_enum='nfulnl_msg_types';enum='nfulnl_attr_config' if operation==1 else 'nfulnl_attr_type'
    elif subsystem==5:command_enum='nf_osf_msg_types';enum='nf_osf_attr_type'
    elif subsystem==6:command_enum='ipset_cmd';enum='IPSET_ATTR_UNSPEC'
    elif subsystem==7:command_enum='nfnl_acct_msg_types';enum='nfnl_acct_type'
    elif subsystem==8:command_enum='ctnl_timeout_msg_types';enum='ctattr_timeout'
    elif subsystem==9:command_enum='nfnl_cthelper_msg_types';enum='nfnl_cthelper_type'
    elif subsystem==10:
        command_enum='nf_tables_msg_types'
        command=TABLE['enums'][command_enum].get(str(operation),{}).get('name','')
        for token,target in (('FLOWTABLE','flowtable'),('SETELEM','set_elem_list'),('TABLE','table'),
                             ('CHAIN','chain'),('RULE','rule'),('SET','set'),('GEN','gen'),('TRACE','trace'),('OBJ','object')):
            if token in command:enum='nft_'+target+'_attributes';break
    elif subsystem==11:enum='NFTA_COMPAT_UNSPEC'
    elif subsystem==12:command_enum='nfnl_hook_msg_types';enum='nfnl_hook_attributes'
    if command_enum:row['command_name']=TABLE['enums'].get(command_enum,{}).get(str(operation),{}).get('name')
    row['attributes']=nf_attributes(payload,4,enum)
    row['attribute_schema']=enum
    if enum is None:row['status']='subsystem_schema_unavailable'
    if any(a.get('status')=='partial' for a in row['attributes']):row['status']='partial'
    return row
