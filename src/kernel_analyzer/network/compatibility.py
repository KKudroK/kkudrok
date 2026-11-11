"""ISF capability report, not a claim of successful dump/runtime validation."""
import argparse
import base64
import json
from pathlib import Path
from kernel_analyzer.common.linux import ISFTypes, read_isf

TARGET_BUILDS = [
    ('Rocky Linux 8','4.18.0-553.184.1.el8_10'),
    ('Rocky Linux 9','5.14.0-687.65.1.el9_8'),
    ('Rocky Linux 10','6.12.0-211.73.1.el10_2'),
    ('AlmaLinux 9','5.14.0-687.66.1.el9_8'),
    ('AlmaLinux 10','6.12.0-211.74.1.el10_2'),
    ('Amazon Linux 2023','6.1.189-236.400.amzn2023'),
    ('Amazon Linux 2023','6.12.113-138.209.amzn2023'),
    ('Amazon Linux 2023','6.18.56-125.164.amzn2023'),
    ('Ubuntu AWS','6.8.0-1067-aws'),
]


def fragment_fields(has):
    for fields in (('netmem','offset','len'),('bv_page','bv_offset','bv_len'),
                   ('page.p','page_offset','size'),('page','page_offset','size')):
        if all(has(field) for field in fields):return fields
    raise ValueError('Unrecognized skb fragment fields in ISF')


def inspect_layout(isf):
    types=ISFTypes(isf)
    def has(kind,field):
        try:types.field(kind,field);return True
        except (KeyError,ValueError):return False
    features={}
    def check(name,fields):
        missing=[kind+'.'+field for kind,field in fields if not has(kind,field)]
        features[name]={'status':'fields_present' if not missing else 'missing_layout','missing_fields':missing}
    check('socket_identity',[('file','private_data'),('socket','sk'),('sock','__sk_common'),('sock','sk_protocol'),('sock','sk_type'),('sock_common','skc_family')])
    check('skb_queues',[('sock','sk_receive_queue'),('sk_buff','len'),('sk_buff','data_len'),('sk_buff','head'),('sk_buff','data'),('sk_buff','end')])
    check('tcp_sequence',[('tcp_sock','copied_seq'),('tcp_sock','snd_una'),('tcp_skb_cb','seq'),('tcp_skb_cb','end_seq')])
    check('unix_unread_window',[('unix_skb_parms','consumed')])
    check('netlink',[('netlink_sock','portid'),('netlink_sock','dst_portid'),('netlink_sock','groups')])
    check('packet_rings',[('packet_sock','rx_ring.pg_vec'),('packet_sock','tx_ring.pg_vec'),('packet_sock','tp_version'),('packet_sock','tp_hdrlen'),('pgv','buffer')])
    check('ktls_context',[('inet_connection_sock','icsk_ulp_ops'),('inet_connection_sock','icsk_ulp_data'),('tls_context','sk'),('tls_context','tx_conf'),('tls_context','crypto_send')])
    features['udp_reader_queue']={'status':'fields_present' if has('udp_sock','reader_queue') else
        'not_in_observed_structure' if 'udp_sock' in isf['user_types'] else 'missing_layout'}
    features['tcp_retransmit']={'status':'fields_present' if has('sock','tcp_rtx_queue') else 'write_queue_only_layout'}
    try:
        _,array=types.field('skb_shared_info','frags');kind=array['subtype']['name']
        fields=fragment_fields(lambda field:has(kind,field))
        features['skb_fragments']={'status':'fields_present','type':kind,'fields':fields}
    except (KeyError,ValueError) as exc:features['skb_fragments']={'status':'missing_layout','error':str(exc)}
    flags=(isf.get('enums',{}).get('packet_sock_flags',{}).get('constants',{}))
    features['packet_tx_offset']={'status':'fields_present' if has('packet_sock','tp_tx_has_off') or
        (has('packet_sock','flags') and 'PACKET_SOCK_TX_HAS_OFF' in flags) else 'missing_layout'}
    features['packet_vnet']={'status':'fields_present' if has('packet_sock','vnet_hdr_sz') or has('packet_sock','has_vnet_hdr') or
        (has('packet_sock','flags') and 'PACKET_SOCK_HAS_VNET_HDR' in flags) else 'missing_layout'}
    features['generic_registry']={'status':'fields_present' if 'genl_fam_idr' in isf['symbols'] and
        (has('idr','idr_rt.xa_head') or has('idr','idr_rt.rnode')) and has('genl_family','name') else 'missing_layout'}
    encoded=isf['symbols'].get('linux_banner',{}).get('constant_data')
    banner=base64.b64decode(encoded).rstrip(b'\0').decode('utf-8','replace') if encoded else None
    return {'status':'layout_inspected','kernel_banner':banner,'features':features,
        'runtime_verified':False,'limits':['Requires matching Linux x86-64 ISF and captured pages.',
            'Translation currently supports 4-level page tables and 4 KiB base pages.',
            'Fields present is not proof of runtime behavior, queue contents, or complete recovery.']}


def main():
    parser=argparse.ArgumentParser(description='Inspect network layout capabilities without claiming runtime support')
    parser.add_argument('--symbols',type=Path,nargs='+',required=True)
    args=parser.parse_args()
    rows=[]
    for path in args.symbols:
        try:rows.append({'symbols':str(path),**inspect_layout(read_isf(path))})
        except Exception as exc:rows.append({'symbols':str(path),'status':'failed','error':str(exc)})
    print(json.dumps(rows,ensure_ascii=True,indent=2))
    return int(any(row['status']=='failed' for row in rows))


if __name__=='__main__':raise SystemExit(main())
