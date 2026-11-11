"""Typed native syscall arguments and bounded links to observed resources.

Input/output addresses describe requests. Current FD/VMA observations are not
proof of the file pinned by an in-flight call, successful changes or completed IO.
"""
from __future__ import annotations
import copy
from functools import lru_cache
import json
from pathlib import Path
import re
import struct
from kernel_analyzer.relations.syscall_schema import SCHEMA_PATH
from kernel_analyzer.relations.syscall_catalog import syscall_table, catalog
from kernel_analyzer.relations.kernel_io import AnalysisError, ContentBudget, ContentCapture, FieldAccess, user_physical


@lru_cache(maxsize=1)
def signatures():
    data = json.loads(SCHEMA_PATH.read_text(encoding='utf-8'))
    if data['schema'] != 1 or data['abi'] != 'x86_64':
        raise ValueError('Unsupported syscall argument schema')
    rows={row['number']: row for row in data['syscalls']}
    table=syscall_table()
    if data['linux_ref']!=catalog()['source']['ref'] or rows.keys()!=table.keys() or any(
            rows[n]['name']!=table[n]['name'] or rows[n]['entry_point']!=table[n]['entry_point'] for n in table):
        raise ValueError('Syscall catalogue and argument schema must come from the same Linux source')
    return rows


def compile_user_layouts(raw):
    """Keep supplied-ISF field locations, including anonymous UAPI members."""
    names = {'open_how','clone_args','bpf_attr','io_uring_files_update','io_uring_rsrc_register',
             'io_uring_rsrc_update','io_uring_rsrc_update2','io_uring_getevents_arg',
             'landlock_path_beneath_attr','landlock_net_port_attr','f_owner_ex','flock',
             'shmid64_ds','msqid64_ds','semid64_ds','shminfo64','shm_info','seminfo','msginfo'}
    for row in signatures().values():
        for arg in row['arguments']:
            match=re.search(r'\b(?:struct|union)\s+(\w+)',arg['c_type'])
            if match and arg['c_type'].count('*') == 1:names.add(match[1])
    types=raw.get('user_types',{})
    def leaves(desc,offset,path,depth=0):
        if depth>6:return []
        kind=desc.get('kind')
        if kind=='base':
            base=raw['base_types'].get(desc['name'],{})
            size=base.get('size',0)
            return [{'name':path,'offset':offset,'size':size,'signed':base.get('signed',False),'kind':'integer'}] if size in (1,2,4,8) else []
        if kind=='enum':
            enum=raw.get('enums',{}).get(desc['name'],{})
            return [{'name':path,'offset':offset,'size':enum.get('size',4),'signed':False,'kind':'enum',
                     'constants':enum.get('constants',{})}]
        if kind=='pointer':return [{'name':path,'offset':offset,'size':8,'signed':False,'kind':'pointer'}]
        if kind=='array':
            subtype=desc['subtype']
            if subtype.get('kind')=='base':
                base=raw['base_types'][subtype['name']]
                size=base['size']*desc['count']
                if 0<size<=4096:return [{'name':path,'offset':offset,'size':size,'kind':'array'}]
            return []
        if kind in ('struct','union') and desc.get('name') in types:
            result=[]
            for name,field in types[desc['name']].get('fields',{}).items():
                child=path if name.startswith('unnamed_field_') else (path+'.' if path else '')+name
                children=leaves(field['type'],offset+field['offset'],child,depth+1)
                if kind=='union':
                    for row in children:row['requires_union_selector']=True
                result.extend(children)
            return result
        return []
    result={}
    for name in names:
        if name not in types:continue
        source=types[name]
        fields=leaves({'kind':source['kind'],'name':name},0,'')
        valid=[f for f in fields if f['size']>0 and 0<=f['offset']<=source['size']-f['size']]
        result[name]={'size':source['size'],'kind':source['kind'],'fields':valid,'source':'input_isf'}
    return result


def integer(arg):
    value = arg['value']
    return int(value, 16) if isinstance(value, str) else value


def reinterpret(arg, role, bits=None, signed=None, **extra):
    arg.update(role=role, **extra)
    if bits is not None:
        arg['bits'] = bits
    if signed is not None:
        arg['signed'] = signed
    value = arg['raw_value'] & ((1 << arg['bits']) - 1)
    if arg['signed'] and value & (1 << (arg['bits'] - 1)):
        value -= 1 << arg['bits']
    pointer = arg['kind'] == 'pointer' or role in (
        'pathname', 'string', 'buffer', 'structure', 'memory_range', 'requested_address', 'remote_address', 'iovec', 'fd_array')
    arg['value'] = hex(value & ((1 << 64) - 1)) if pointer else value
    if pointer:
        arg['kind'] = 'pointer'


def decode(number, registers):
    spec = signatures()[number]
    out = {'name': spec['name'], 'schema_status': spec['status'], 'arguments': [],
           'fd_links': [], 'process_links': [], 'memory_links': [], 'object_links': [], 'structures': [], 'errors': []}
    for field in spec['arguments']:
        row = copy.deepcopy(field)
        row['raw_value'] = registers[row['register']]
        reinterpret(row, row['role'])
        out['arguments'].append(row)
    apply_selectors(out)
    return out


def apply_selectors(out):
    name = out['name']
    args = {a['name']: a for a in out['arguments']}
    val = lambda field: integer(args[field])
    def setarg(field, role, **kw):
        reinterpret(args[field], role, **kw)
    def unused(*fields):
        for field in fields:
            args[field]['ignored'] = True
    def selector(value, label=None, status='decoded'):
        out['selector'] = {'value': value, 'name': label, 'status': status}
    if name == 'mmap' and val('flags') & 0x20:
        unused('fd', 'off')
    if name == 'mremap' and not val('flags') & 2:
        unused('new_addr')
    if name in ('open', 'openat') and not (val('flags') & 0x40 or val('flags') & 0x410000 == 0x410000):
        unused('mode')
    if name == 'clone':
        for field, flag in (('parent_tid', 0x00100000 | 0x1000), ('child_tid', 0x01200000), ('tls', 0x80000)):
            if not val('flags') & flag:
                unused(field)
        if val('flags') & 0x1000:
            setarg('parent_tid','fd_output_array',fixed_length=4,direction='out')
    if name in ('signalfd','signalfd4') and val('ufd') == -1:
        unused('ufd')
    if name == 'perf_event_open' and val('group_fd') == -1:
        unused('group_fd')
    if name == 'kexec_file_load' and val('flags') & 4:
        unused('initrd_fd')
    if name == 'waitid':
        selector(val('which'), {0:'P_ALL', 1:'P_PID', 2:'P_PGID', 3:'P_PIDFD'}.get(val('which')))
        setarg('pid', {0:'unused',1:'pid',2:'process_group',3:'fd'}.get(val('which'), 'id_selector'))
        if val('which') == 0:
            unused('pid')
    if name in ('getpriority','setpriority','ioprio_get','ioprio_set'):
        which = val('which')
        process_which = 0 if 'priority' in name else 1
        setarg('who', 'pid' if which == process_which else 'id_selector')
        selector(which)
    if name in ('preadv','pwritev','preadv2','pwritev2'):
        # Native unsigned long is 64 bits: the second word contributes no bits.
        value = val('pos_l')
        out['file_offset'] = value - (1 << 64) if value & (1 << 63) else value
        unused('pos_h')
    if name == 'fcntl':
        command = val('cmd')
        rules = {0:('F_DUPFD','minimum_fd'),1:('F_GETFD','unused'),2:('F_SETFD','flags'),
            3:('F_GETFL','unused'),4:('F_SETFL','flags'),5:('F_GETLK','structure'),
            6:('F_SETLK','structure'),7:('F_SETLKW','structure'),8:('F_SETOWN','pid_or_process_group'),
            9:('F_GETOWN','unused'),10:('F_SETSIG','signal'),11:('F_GETSIG','unused'),
            15:('F_SETOWN_EX','structure'),16:('F_GETOWN_EX','structure'),17:('F_GETOWNER_UIDS','structure'),
            36:('F_OFD_GETLK','structure'),37:('F_OFD_SETLK','structure'),38:('F_OFD_SETLKW','structure'),
            1024:('F_SETLEASE','value'),1025:('F_GETLEASE','unused'),1026:('F_NOTIFY','flags'),
            1027:('F_DUPFD_QUERY','fd'),1028:('F_CREATED_QUERY','unused'),
            1030:('F_DUPFD_CLOEXEC','minimum_fd'),1031:('F_SETPIPE_SZ','length'),
            1032:('F_GETPIPE_SZ','unused'),1033:('F_ADD_SEALS','flags'),1034:('F_GET_SEALS','unused'),
            1035:('F_GET_RW_HINT','structure'),1036:('F_SET_RW_HINT','structure'),
            1037:('F_GET_FILE_RW_HINT','structure'),1038:('F_SET_FILE_RW_HINT','structure')}
        rules.update({1039:('F_GETDELEG','structure'),1040:('F_SETDELEG','structure')})
        rule = rules.get(command)
        selector(command, rule[0] if rule else None, 'decoded' if rule else 'command_definition_required')
        if rule:
            setarg('arg', rule[1], bits=64 if rule[1]=='structure' else 32, signed=rule[1]!='structure')
            if rule[1] == 'unused': unused('arg')
            if rule[1] == 'structure':
                args['arg']['structure_kind'] = 'flock' if command in (5,6,7,36,37,38) else 'fcntl_value'
                if command in (15,16):args['arg']['structure_kind']='f_owner_ex'
                args['arg']['direction'] = 'inout' if command in (5,36) else 'out' if command in (16,17,1035,1037,1039) else 'in'
                args['arg']['fixed_length'] = 32 if command in (5,6,7,36,37,38) else 8
    elif name == 'ioctl':
        command = val('cmd')
        rules = {0x541b:('FIONREAD','structure','out',4),0x5411:('TIOCOUTQ','structure','out',4),
            0x5421:('FIONBIO','structure','in',4),0x5452:('FIOASYNC','structure','in',4),
            0x5451:('FIOCLEX','unused','none',0),0x5450:('FIONCLEX','unused','none',0),
            0x5413:('TIOCGWINSZ','structure','out',8),0x5414:('TIOCSWINSZ','structure','in',8),
            0x5401:('TCGETS','structure','out',36),0x5402:('TCSETS','structure','in',36),
            0x5403:('TCSETSW','structure','in',36),0x5404:('TCSETSF','structure','in',36),
            0x40049409:('FICLONE','fd','in',0),0x4020940d:('FICLONERANGE','structure','in',32)}
        rule = rules.get(command)
        selector(command, rule[0] if rule else None, 'decoded' if rule else 'driver_command_definition_required')
        out['selector']['encoded_size_hint'] = (command >> 16) & 0x3fff
        out['selector']['encoded_direction_hint'] = command >> 30
        if rule:
            setarg('arg', rule[1], fixed_length=rule[3], direction=rule[2])
            if rule[1]=='fd':setarg('arg','fd',bits=32,signed=True)
            if rule[1] == 'unused': unused('arg')
    elif name == 'arch_prctl':
        cmd = val('option')
        rule = {0x1001:('ARCH_SET_GS','requested_address'),0x1002:('ARCH_SET_FS','requested_address'),
                0x1003:('ARCH_GET_FS','structure'),0x1004:('ARCH_GET_GS','structure'),
                0x1011:('ARCH_GET_CPUID','unused'),0x1012:('ARCH_SET_CPUID','value'),
                0x1021:('ARCH_GET_XCOMP_SUPP','structure'),0x1022:('ARCH_GET_XCOMP_PERM','structure'),
                0x1023:('ARCH_REQ_XCOMP_PERM','value'),0x5001:('ARCH_SHSTK_ENABLE','flags'),
                0x5002:('ARCH_SHSTK_DISABLE','flags'),0x5003:('ARCH_SHSTK_LOCK','flags'),
                0x5004:('ARCH_SHSTK_UNLOCK','flags'),0x5005:('ARCH_SHSTK_STATUS','structure')}.get(cmd)
        selector(cmd, rule[0] if rule else None, 'decoded' if rule else 'command_definition_required')
        if rule:
            setarg('arg2', rule[1], fixed_length=8, direction='out')
            if rule[1]=='unused': unused('arg2')
    elif name == 'prctl':
        cmd = val('option')
        # Common fixed prctl operations. Unlisted/vendor additions remain explicit.
        zero = {3:'PR_GET_DUMPABLE',7:'PR_GET_KEEPCAPS',21:'PR_GET_SECCOMP',27:'PR_GET_SECUREBITS',
                39:'PR_GET_NO_NEW_PRIVS',42:'PR_GET_THP_DISABLE',51:'PR_GET_FP_MODE',53:'PR_GET_SVE_VL',
                57:'PR_PAC_RESET_KEYS'}
        scalar = {1:'PR_SET_PDEATHSIG',4:'PR_SET_DUMPABLE',8:'PR_SET_KEEPCAPS',14:'PR_SET_TIMING',
                  23:'PR_CAPBSET_READ',24:'PR_CAPBSET_DROP',28:'PR_SET_SECUREBITS',
                  36:'PR_SET_CHILD_SUBREAPER',38:'PR_SET_NO_NEW_PRIVS',41:'PR_SET_THP_DISABLE',
                  52:'PR_SVE_SET_VL',57:'PR_PAC_RESET_KEYS'}
        if cmd in scalar:
            selector(cmd, scalar[cmd]); setarg('arg2','value'); unused('arg3','arg4','arg5')
        elif cmd in zero:
            selector(cmd, zero[cmd]); unused('arg2','arg3','arg4','arg5')
        elif cmd in (2,37):
            selector(cmd, {2:'PR_GET_PDEATHSIG',37:'PR_GET_CHILD_SUBREAPER'}[cmd])
            setarg('arg2','structure',direction='out',fixed_length=4); unused('arg3','arg4','arg5')
        elif cmd in (15,16):
            selector(cmd, 'PR_SET_NAME' if cmd==15 else 'PR_GET_NAME')
            setarg('arg2','buffer',fixed_length=16,direction='in' if cmd==15 else 'out'); unused('arg3','arg4','arg5')
        elif cmd == 22:
            selector(cmd,'PR_SET_SECCOMP'); setarg('arg2','value')
            setarg('arg3','structure',direction='in',fixed_length=16,structure_kind='sock_fprog')
            unused('arg4','arg5')
            if val('arg2') != 2: unused('arg3')
        elif cmd == 35:
            selector(cmd,'PR_SET_MM', 'partial_command_fields')
            setarg('arg2','value')
            if val('arg2') == 13: setarg('arg3','fd',bits=32,signed=True)
            elif 1 <= val('arg2') <= 11: setarg('arg3','requested_address')
        elif cmd == 0x53564d41:
            selector(cmd,'PR_SET_VMA'); setarg('arg2','value'); setarg('arg3','memory_range',length_argument='arg4')
            setarg('arg4','length'); setarg('arg5','string',direction='in')
        else:
            selector(cmd,status='command_definition_required')
    elif name == 'bpf':
        cmd = val('cmd')
        selector(cmd & ~0x10000, status='selected_structure_fields')
        if not cmd & 0x10000:
            unused('attr_common','size_common')
        setarg('attr','structure',length_argument='size',direction='inout',structure_kind='bpf_attr')
    elif name == 'futex':
        cmd = val('op') & 0x7f
        selector(cmd, {0:'FUTEX_WAIT',1:'FUTEX_WAKE',3:'FUTEX_REQUEUE',4:'FUTEX_CMP_REQUEUE',
            5:'FUTEX_WAKE_OP',6:'FUTEX_LOCK_PI',7:'FUTEX_UNLOCK_PI',8:'FUTEX_TRYLOCK_PI',
            9:'FUTEX_WAIT_BITSET',10:'FUTEX_WAKE_BITSET',11:'FUTEX_WAIT_REQUEUE_PI',12:'FUTEX_CMP_REQUEUE_PI',13:'FUTEX_LOCK_PI2'}.get(cmd),
            'decoded' if cmd in (0,1,3,4,5,6,7,8,9,10,11,12,13) else 'command_definition_required')
        if cmd in (3,4,5,12):
            args['utime']['kind']='integer'; setarg('utime','count',bits=32,signed=False)
        elif cmd not in (0,6,9,11,13): unused('utime')
        if cmd not in (3,4,5,11,12): unused('uaddr2')
        if cmd not in (4,5,9,10,12): unused('val3')
    elif name == 'fsconfig':
        cmd = val('cmd')
        selector(cmd, {0:'FSCONFIG_SET_FLAG',1:'FSCONFIG_SET_STRING',2:'FSCONFIG_SET_BINARY',3:'FSCONFIG_SET_PATH',
            4:'FSCONFIG_SET_PATH_EMPTY',5:'FSCONFIG_SET_FD',6:'FSCONFIG_CMD_CREATE',7:'FSCONFIG_CMD_RECONFIGURE',8:'FSCONFIG_CMD_CREATE_EXCL'}.get(cmd),
            'decoded' if 0<=cmd<=8 else 'command_definition_required')
        if cmd == 5: setarg('aux','fd'); unused('value')
        elif cmd in (3,4): setarg('aux','dirfd',path_argument='value'); setarg('value','pathname',direction='in')
        elif cmd == 2: setarg('aux','length'); setarg('value','buffer',length_argument='aux',direction='in')
        elif cmd == 1: setarg('value','string',direction='in'); unused('aux')
        elif cmd == 0: unused('value','aux')
        elif cmd in (6,7,8): unused('key','value','aux')
    elif name == 'io_uring_enter':
        if val('flags') & (1 << 4):
            setarg('fd','registered_ring_index')
        if val('flags') & (1 << 6):
            args['argp']['kind']='integer'
            setarg('argp','registered_argument_offset')
        else:
            setarg('argp','structure',length_argument='argsz',direction='in')
            if val('flags') & 8:args['argp']['structure_kind']='io_uring_getevents_arg'
        selector(val('flags'),status='selected_structure_fields')
    elif name == 'io_uring_register':
        cmd = val('op')
        if cmd & 0x80000000: setarg('fd','registered_ring_index')
        cmd &= 0x7fffffff
        selector(cmd,status='selected_structure_fields')
        if cmd == 2: setarg('arg','fd_array',count_argument='nr_args',direction='in')
        if cmd == 0: setarg('arg','iovec',count_argument='nr_args',direction='inout')
    elif name == 'ptrace':
        cmd = val('request')
        selector(cmd,status='selected_structure_fields')
        if cmd == 0: unused('pid','addr','data')
        elif cmd in (1,2,4,5):
            setarg('addr','remote_address',address_space='remote',fixed_length=8)
            setarg('data','structure' if cmd in (1,2) else 'value',direction='out',fixed_length=8)
        elif cmd in (7,9,17,24): setarg('data','signal')
        elif cmd in (0x4204,0x4205): setarg('data','iovec',fixed_count=1,direction='out' if cmd==0x4204 else 'in')
    elif name == 'keyctl':
        cmd=val('cmd')
        # command -> semantic roles of arg2..arg5, per Linux keyctl UAPI.
        recipes={0:'key_id value',1:'string',2:'key_id buffer length',3:'key_id',4:'key_id uid gid',
            5:'key_id permission',6:'key_id buffer length',7:'key_id',8:'key_id key_id',9:'key_id key_id',
            10:'key_id string string key_id',11:'key_id buffer length',12:'key_id buffer length key_id',
            13:'key_id timeout key_id',14:'value',15:'key_id timeout',16:'key_id',17:'key_id buffer length',
            18:'',19:'key_id timeout error key_id',20:'key_id iovec count key_id',21:'key_id',
            22:'uid key_id',23:'structure buffer length structure',24:'key_id value string structure',
            25:'structure string buffer buffer',26:'structure string buffer buffer',27:'structure string buffer buffer',
            28:'structure string buffer buffer',29:'key_id string string',30:'key_id key_id key_id flags',
            31:'buffer length',32:'key_id fd value'}
        recipe=recipes.get(cmd)
        selector(cmd,status='decoded' if recipe is not None else 'command_definition_required')
        if recipe is not None:
            roles=recipe.split()
            for i in range(4):
                field='arg'+str(i+2)
                if i>=len(roles):unused(field);continue
                role=roles[i]
                setarg(field,role,bits=32 if role in ('key_id','fd','uid','gid') else 64,signed=role in ('key_id','fd'))
                if role in ('string','buffer','structure','iovec'):
                    args[field]['direction']='out' if cmd in (6,11,17,23,24,31) else 'in'
                if role=='buffer' and i+1<len(roles) and roles[i+1]=='length':
                    args[field]['length_argument']='arg'+str(i+3)
                if role=='iovec':args[field]['count_argument']='arg4'
    elif name == 'semctl':
        cmd=val('cmd')&~0x100
        selector(cmd,status='decoded' if cmd in (0,1,2,3,11,12,13,14,15,16,17,18,19,20) else 'command_definition_required')
        if cmd in (0,11,12,14,15):unused('arg')
        elif cmd==16:setarg('arg','value',bits=32,signed=True)
        else:setarg('arg','structure',direction='in' if cmd in (1,17) else 'out')
    elif name == 'sysfs':
        cmd=val('option');selector(cmd,status='decoded' if cmd in (1,2,3) else 'command_definition_required')
        if cmd==1:setarg('arg1','string',direction='in');unused('arg2')
        elif cmd==2:setarg('arg1','value');setarg('arg2','buffer',direction='out')
        elif cmd==3:unused('arg1','arg2')
    elif name == 'syslog':
        cmd=val('type');selector(cmd,status='decoded' if 0<=cmd<=10 else 'command_definition_required')
        if cmd in (2,3,4):setarg('buf','buffer',direction='out',length_argument='len')
        else:unused('buf')
    elif name == 'seccomp':
        cmd=val('op');selector(cmd,{0:'SECCOMP_SET_MODE_STRICT',1:'SECCOMP_SET_MODE_FILTER',2:'SECCOMP_GET_ACTION_AVAIL',3:'SECCOMP_GET_NOTIF_SIZES'}.get(cmd),
                                 'decoded' if cmd in (0,1,2,3) else 'command_definition_required')
        if cmd==0:unused('uargs')
        else:setarg('uargs','structure',direction='in' if cmd==1 else 'inout' if cmd==2 else 'out',
                    fixed_length={1:16,2:4,3:6}.get(cmd,0))
    elif name == 'kcmp':
        cmd=val('type');selector(cmd,{0:'KCMP_FILE',1:'KCMP_VM',2:'KCMP_FILES',3:'KCMP_FS',4:'KCMP_SIGHAND',5:'KCMP_IO',6:'KCMP_SYSVSEM',7:'KCMP_EPOLL_TFD'}.get(cmd),
                               'decoded' if 0<=cmd<=7 else 'command_definition_required')
        if cmd==0:
            setarg('idx1','remote_fd',bits=32,signed=False);setarg('idx2','remote_fd',bits=32,signed=False)
        elif cmd==7:
            setarg('idx1','remote_fd',bits=32,signed=False)
            setarg('idx2','structure',fixed_length=12,direction='in')
        elif 1<=cmd<=6:unused('idx1','idx2')
    elif name == 'reboot':
        cmd=val('cmd');selector(cmd,status='decoded')
        if cmd==0xa1b2c3d4:setarg('arg','string',direction='in')
        else:unused('arg')
    elif name == 'landlock_add_rule':
        cmd=val('rule_type');selector(cmd,{1:'LANDLOCK_RULE_PATH_BENEATH',2:'LANDLOCK_RULE_NET_PORT'}.get(cmd),
                                       'decoded' if cmd in (1,2) else 'command_definition_required')
    elif name in ('quotactl','quotactl_fd'):
        out['selector'] = {'status':'command_definition_required'}
    if name=='epoll_ctl' and val('op')==2:unused('event')
    if name=='mq_open' and not val('oflag')&0x40:unused('mode','attr')
    if name=='modify_ldt':args['ptr']['direction']='out' if val('func') in (0,2) else 'in'
    if name in ('utimes','futimesat','utimensat'):
        args['utimes']['element_count']=2
    if name in ('msgsnd','msgrcv'):
        setarg('msgp','buffer',fixed_length=val('msgsz')+8,direction='in' if name=='msgsnd' else 'out')
    if name=='mincore':setarg('vec','buffer',fixed_length=(val('len')+4095)//4096,direction='out')
    if name=='get_mempolicy' and val('flags')&2:setarg('addr','requested_address')
    if name=='get_mempolicy' and not val('flags')&2:unused('addr')
    if name in ('semctl','shmctl','msgctl'):
        field={'semctl':'semid','shmctl':'shmid','msgctl':'msqid'}[name]
        command=val('cmd')&~0x100
        if command in {'semctl':(3,19),'shmctl':(3,14),'msgctl':(3,12)}[name]:unused(field)
        if command in {'semctl':(18,20),'shmctl':(13,15),'msgctl':(11,13)}[name]:
            args[field]['id_is_index']=True
        pointer='arg' if name=='semctl' else 'buf'
        layouts={'semctl':{1:'semid64_ds',2:'semid64_ds',18:'semid64_ds',20:'semid64_ds',3:'seminfo',19:'seminfo'},
                 'shmctl':{1:'shmid64_ds',2:'shmid64_ds',13:'shmid64_ds',15:'shmid64_ds',3:'shminfo64',14:'shm_info'},
                 'msgctl':{1:'msqid64_ds',2:'msqid64_ds',11:'msqid64_ds',13:'msqid64_ds',3:'msginfo',12:'msginfo'}}
        kind=layouts[name].get(command)
        if kind:setarg(pointer,'structure',structure_kind=kind,direction='in' if command==1 else 'out')
        elif name!='semctl' and command in (0,11,12):unused(pointer)


class ArgumentLinks:
    def __init__(self, activity, task, tid, details):
        self.a, self.task, self.tid, self.out = activity, task, tid, details
        self.args = {a['name']:a for a in details['arguments']}
        self.mm = activity.val(task, 'task_struct', 'mm')
        self.capture = None
        if getattr(activity, 'read_user_arguments', False):
            budget = activity.argument_budget
            self.capture = ContentCapture(activity.r, budget)
            self.access = FieldAccess(activity.r, activity.l)
        self.limit = min(getattr(activity, 'max_nodes', 1024), 1024)

    def value(self, name):
        return integer(self.args[name])

    def read(self, address, length, label):
        if self.capture is None:
            raise AnalysisError('User argument memory reading disabled')
        if length < 0 or length > 65536 or address == 0:
            raise AnalysisError('Invalid/bounded user argument range')
        start = len(self.capture.extents)
        self.capture.read(address, length, translate=lambda at:user_physical(self.a.r,self.access,self.mm,at),
                          storage='syscall_argument', argument=label)
        extents = self.capture.extents[start:]
        if sum(e['length'] for e in extents if e['status']=='recovered') != length:
            raise AnalysisError('Argument bytes unavailable or read budget exhausted: ' + label)
        return b''.join(bytes.fromhex(e['data_hex']) for e in extents)

    def fd(self, label, fd, role='fd', task=None):
        row = {'argument':label, 'role':role, 'fd':fd}
        if role == 'dirfd' and fd == -100:
            fs = self.a.val(self.task,'task_struct','fs')
            row.update(status='current_working_directory', **self.a.path_reference(fs+self.a.l.off('fs_struct','pwd')))
        elif fd < 0:
            row['status']='negative_fd_not_bound'
        else:
            row.update(self.a.fd_target(task or self.task,fd))
            file = getattr(self.a,'inputs',None)
            source = getattr(file,'files',{}).get(int(row.get('file_address','0'),16))
            decoder=getattr(file,'decode_file',None)
            if source is None and decoder and row.get('file_address'):
                source=decoder(int(row['file_address'],16))
            if source is not None:
                row['resource'] = {k:source[k] for k in ('inode_address','sk_address','socket_address','pipe_address','mapping_address') if k in source}
                if hasattr(self.a, 'referenced_files'):
                    self.a.referenced_files[row['file_address']] = source
        self.out['fd_links'].append(row)
        return row

    def process(self, label, pid):
        row={'argument':label,'requested_id':pid}
        if pid > 0:
            try: row.update(status='namespace_id_resolved', targets=self.a.process_targets(self.task,self.tid,pid))
            except AnalysisError as exc: row.update(status='unresolved',error=str(exc))
        elif pid == 0 and self.out['name'] in ('sched_setparam','sched_getparam','sched_setscheduler','sched_getscheduler',
                'sched_rr_get_interval','sched_setaffinity','sched_getaffinity','sched_setattr','sched_getattr',
                'getpgid','getsid','setpgid','get_robust_list','prlimit64','getpriority','setpriority','ioprio_get','ioprio_set',
                'move_pages','migrate_pages','perf_event_open'):
            row.update(status='calling_task',targets=[{'tid':self.tid,'task_address':hex(self.task)}])
        else:
            row['status']='process_set_selector'
        self.out['process_links'].append(row)
        return row

    def pidfd_task(self, fd_label):
        binding=next((r for r in self.out['fd_links'] if r['argument']==fd_label and r.get('file_address')),None)
        if not binding:raise AnalysisError('PID FD binding unavailable')
        file=int(binding['file_address'],16)
        ops=self.a.val(file,'file','f_op')
        symbols=getattr(self.a.l,'symbols',{})
        if 'pidfs_file_operations' in symbols and ops==self.a.symbol('pidfs_file_operations'):
            inode=self.a.val(file,'file','f_inode')
            pid=self.a.val(inode,'inode','i_private')
        elif 'pidfd_fops' in symbols and ops==self.a.symbol('pidfd_fops'):
            pid=self.a.val(file,'file','private_data')
        else:raise AnalysisError('FD does not have verified pidfd file operations')
        matches=[]
        host=self.a.val(pid+self.a.l.off('pid','numbers'),'upid','nr')
        direct=self.a.inputs.tasks.get(host)
        candidates={host:direct} if direct else self.a.inputs.tasks
        walked=0
        for host_pid,leader in candidates.items():
            for task,tid in self.a.inputs.threads(host_pid,leader):
                walked+=1
                if walked>self.a.max_nodes:raise AnalysisError('PID FD task lookup limit')
                if self.a.val(task,'task_struct','thread_pid')==pid:
                    matches.append({'pid':host_pid,'tid':tid,'task_address':hex(task)})
        if len(matches)!=1:raise AnalysisError('PID FD has no unique observed task')
        self.out['process_links'].append({'argument':fd_label,'pid_address':hex(pid),'status':'pidfd_task_reference','targets':matches})
        return int(matches[0]['task_address'],16)

    def ipc(self,label,identifier,role):
        family,perm,index={'sysv_sem_id':('sem_array','sem_perm',0),
                           'sysv_msg_id':('msg_queue','q_perm',1),
                           'sysv_shm_id':('shmid_kernel','shm_perm',2)}[role]
        row={'argument':label,'requested_id':identifier,'type':family,'status':'unresolved'}
        self.out['object_links'].append(row)
        nsproxy=self.a.val(self.task,'task_struct','nsproxy')
        namespace=self.a.val(nsproxy,'nsproxy','ipc_ns')
        row['ipc_namespace_address']=hex(namespace)
        if identifier<0:row['status']='invalid_id';return
        ids=namespace+self.a.l.off('ipc_namespace','ids')+index*self.a.l.sizes['ipc_ids']
        idr=ids+self.a.l.off('ipc_ids','ipcs_idr')
        head=self.a.val(idr,'idr','idr_rt.xa_head')
        stack=[(head,0)];seen=set();visited=0
        while stack:
            value,slot_index=stack.pop()
            if not value:continue
            visited+=1
            if visited>self.a.max_nodes:raise AnalysisError('IPC IDR traversal limit')
            if value&3==2:
                node=value&~3
                if node<4096 or node in seen:raise AnalysisError('Invalid/cyclic IPC IDR node')
                seen.add(node)
                slots=self.a.l.field('xa_node','slots')
                if slots['size']!=512:raise AnalysisError('Unsupported IPC IDR fanout')
                shift=self.a.val(node,'xa_node','shift')
                if shift>63:raise AnalysisError('Invalid IPC IDR shift')
                stack.extend((self.a.r.uint(node+slots['offset']+i*8),slot_index+(i<<shift)) for i in range(64))
            elif value&3:
                raise AnalysisError('Unexpected tagged IPC IDR leaf')
            elif (slot_index if self.args[label].get('id_is_index') else self.a.val(value,'kern_ipc_perm','id'))==identifier:
                address=value-self.a.l.off(family,perm)
                row.update(status='current_ipc_id_match',object_address=hex(address),permission_address=hex(value),
                           deleted=bool(self.a.val(value,'kern_ipc_perm','deleted')),
                           observed_id=self.a.val(value,'kern_ipc_perm','id'),lookup_by='index' if self.args[label].get('id_is_index') else 'id')
                if family=='shmid_kernel':
                    file=self.a.val(address,family,'shm_file')
                    row.update(file_address=hex(file) if file else None,size=self.a.val(address,family,'shm_segsz'))
                    source=self.a.inputs.files.get(file)
                    decoder=getattr(self.a.inputs,'decode_file',None)
                    if source is None and decoder and file:source=decoder(file)
                    if source is not None:self.a.referenced_files[hex(file)]=source
                elif family=='msg_queue':
                    row.update(queued_bytes=self.a.val(address,family,'q_cbytes'),queued_messages=self.a.val(address,family,'q_qnum'))
                else:row['semaphore_count']=self.a.val(address,family,'sem_nsems')
                return
        row['status']='not_in_observed_ipc_idr'

    def key(self,label,identifier):
        row={'argument':label,'requested_id':identifier,'type':'key','status':'unresolved'}
        self.out['object_links'].append(row)
        address=0
        if identifier<0:
            field={-1:'thread_keyring',-2:'process_keyring',-3:'session_keyring',-7:'request_key_auth'}.get(identifier)
            if field is None:row['status']='special_keyring_resolution_required';return
            cred=self.a.val(self.task,'task_struct','cred')
            address=self.a.val(cred,'cred',field)
            row.update(cred_address=hex(cred),credential_field=field)
        elif identifier>0:
            node=self.a.val(self.a.symbol('key_serial_tree'),'rb_root','rb_node')
            seen=set()
            while node:
                if node in seen or len(seen)>=self.a.max_nodes:raise AnalysisError('Key tree cycle/limit')
                seen.add(node)
                current=node-self.a.l.off('key','serial_node')
                serial=self.a.val(current,'key','serial')
                if serial==identifier:address=current;break
                node=self.a.val(node,'rb_node','rb_left' if identifier<serial else 'rb_right')
        if not address:row['status']='key_not_observed';return
        row.update(key_address=hex(address),serial=self.a.val(address,'key','serial'),
                   flags=self.a.val(address,'key','flags'),status='current_key_reference')
        if self.a.l.has('key','usage.refs.counter'):
            row['references']=self.a.val(address,'key','usage.refs.counter')

    def memory(self,label,address,length=None,direction=None,space='caller',role='buffer'):
        row={'argument':label,'address':hex(address),'length':length,'direction':direction,
             'address_space':space,'mm_address':hex(self.mm) if self.mm and space=='caller' else None,'role':role}
        if length is not None and (length < 0 or address < 0 or address+length > 1<<64):
            row['status']='invalid_range'
        elif address == 0:
            row['status']='null_address'
        else:
            row['status']='requested_range' if length is not None else 'address_only_size_unknown'
        self.out['memory_links'].append(row)
        return row

    def count(self,value):
        if not 0 <= value <= self.limit:
            raise AnalysisError('Argument element count exceeds bounded decoder')
        return value

    def iov(self,label,address,count,direction,space='caller'):
        count=self.count(count)
        raw=self.read(address,count*16,label) if count else b''
        vectors=[]
        for i in range(count):
            base,size=struct.unpack_from('<QQ',raw,i*16)
            vectors.append(len(self.out['memory_links']))
            self.memory(f'{label}[{i}]',base,size,direction,space)
        self.out['structures'].append({'argument':label,'type':'iovec','address':hex(address),'count':count,'memory_link_indices':vectors})

    def message(self,label,address,direction):
        raw=self.read(address,56,label)
        name,namelen,iov,count,control,controllen,flags=struct.unpack('<QI4xQQQQI4x',raw)
        self.iov(label+'.msg_iov',iov,count,direction)
        self.memory(label+'.msg_name',name,namelen,direction,role='sockaddr')
        self.memory(label+'.msg_control',control,controllen,direction,role='control_messages')
        # Received ancillary data can be stale until completion. Only sending
        # SCM_RIGHTS describes input FDs that can be linked to the current table.
        if direction=='in' and control and controllen:
            data=self.read(control,controllen,label+'.msg_control')
            off=0
            while off+16 <= len(data):
                length,level,kind=struct.unpack_from('<Qii',data,off)
                if length < 16 or off+length > len(data): raise AnalysisError('Invalid cmsghdr extent')
                if level==1 and kind==1:
                    for i in range((length-16)//4):
                        self.fd(f'{label}.SCM_RIGHTS[{i}]',struct.unpack_from('<i',data,off+16+4*i)[0])
                off += (length+7)&~7
        self.out['structures'].append({'argument':label,'type':'msghdr','address':hex(address),
                                      'iov_count':count,'control_length':controllen,'flags_current':flags})

    def nested(self, arg):
        name, role, address=arg['name'],arg['role'],integer(arg)
        direction=arg.get('direction')
        if role in ('iocb','iocb_array'):
            count=self.count(self.value(arg['count_argument'])) if role=='iocb_array' else 1
            addresses=struct.unpack('<'+'Q'*count,self.read(address,count*8,name)) if role=='iocb_array' and count else (address,) if role=='iocb' else ()
            for i,at in enumerate(addresses):
                data=self.read(at,64,f'{name}[{i}]')
                opcode=struct.unpack_from('<H',data,16)[0]
                fd=struct.unpack_from('<I',data,20)[0]
                buf,length=struct.unpack_from('<QQ',data,24)
                flags,resfd=struct.unpack_from('<II',data,56)
                self.fd(f'{name}[{i}].aio_fildes',fd)
                if flags&1:self.fd(f'{name}[{i}].aio_resfd',resfd)
                if opcode in (0,1):self.memory(f'{name}[{i}].aio_buf',buf,length,'out' if opcode==0 else 'in')
                if opcode in (7,8):self.iov(f'{name}[{i}].aio_buf',buf,length,'out' if opcode==7 else 'in')
        elif role=='address_array':
            count=self.count(self.value(arg['count_argument']))
            data=self.read(address,count*8,name) if count else b''
            for i in range(count):self.memory(f'{name}[{i}]',struct.unpack_from('<Q',data,8*i)[0],None,space=arg.get('address_space','caller'))
        elif role=='futex_array':
            count=self.count(arg.get('fixed_count',self.value(arg['count_argument']) if 'count_argument' in arg else 0))
            data=self.read(address,count*24,name)
            for i in range(count):
                expected,at,flags,reserved=struct.unpack_from('<QQII',data,i*24)
                self.memory(f'{name}[{i}].uaddr',at,4 if flags&3==2 else None,'inout',role='futex_word')
        elif role=='kexec_segments':
            count=self.count(self.value(arg['count_argument']))
            data=self.read(address,count*32,name)
            for i in range(count):
                at,length,dest,destlen=struct.unpack_from('<QQQQ',data,i*32)
                self.memory(f'{name}[{i}].buf',at,length,'in')
                self.out['structures'].append({'argument':f'{name}[{i}]','type':'kexec_segment',
                    'requested_physical_destination':hex(dest),'requested_destination_length':destlen})
        elif role=='string_array':
            for i in range(min(self.limit,256)):
                at=int.from_bytes(self.read(address+i*8,8,f'{name}[{i}]'),'little')
                if not at:break
                self.nested({'name':f'{name}[{i}]','role':'string','value':hex(at),'direction':'in'})
            else:raise AnalysisError('String array element limit')
        elif role=='iovec':
            self.iov(name,address,arg.get('fixed_count',self.value(arg['count_argument']) if 'count_argument' in arg else 0),direction,arg.get('address_space','caller'))
        elif role in ('msghdr','mmsghdr'):
            count=self.count(self.value(arg['count_argument'])) if role=='mmsghdr' else 1
            for i in range(count): self.message(f'{name}[{i}]' if role=='mmsghdr' else name,address+i*64,direction)
        elif role in ('pollfd_array','fd_array'):
            count=self.count(self.value(arg['count_argument']))
            width=8 if role=='pollfd_array' else 4
            raw=self.read(address,count*width,name) if count else b''
            for i in range(count):
                fd=struct.unpack_from('<i',raw,i*width)[0]
                if fd>=0: self.fd(f'{name}[{i}].fd',fd)
        elif role=='fd_set':
            count=self.value(arg['count_argument'])
            if not 0<=count<=65536: raise AnalysisError('FD set exceeds bounded decoder')
            raw=self.read(address,((count+63)//64)*8,name)
            found=[fd for fd in range(count) if raw[fd//8]&(1<<(fd%8))]
            if len(found)>self.limit: raise AnalysisError('FD set member limit')
            for fd in found: self.fd(name,fd)
        elif role in ('pathname','string'):
            parts=[];i=0
            while i<4096:
                size=min(64,4096-i,4096-((address+i)&4095))
                chunk=self.read(address+i,size,name)
                end=chunk.find(b'\0')
                if end>=0:
                    parts.append(chunk[:end]);break
                parts.append(chunk);i+=size
            else: raise AnalysisError('String has no terminator within PATH_MAX')
            data=b''.join(parts)
            self.out['structures'].append({'argument':name,'type':role,'address':hex(address),
                'bytes_hex':data.hex(),'text':data.decode('utf-8',errors='replace'),'status':'current_user_memory'})
        elif role=='sockaddr' and direction=='in':
            length=self.value(arg['length_argument'])
            data=self.read(address,min(length,128),name)
            if len(data)<2: raise AnalysisError('Short sockaddr')
            family=int.from_bytes(data[:2],'little')
            row={'argument':name,'type':'sockaddr','family':family,'bytes_hex':data.hex()}
            if family==2 and len(data)>=8:
                row.update(port=int.from_bytes(data[2:4],'big'),address='.'.join(str(b) for b in data[4:8]))
            self.out['structures'].append(row)

    def structure(self, label, address, kind, supplied_size=None, selected=None):
        layout=getattr(self.a.l,'data',{}).get('syscall_user_layouts',{}).get(kind)
        if layout is None:
            self.out['structures'].append({'argument':label,'type':kind,'status':'layout_not_in_isf'})
            return {}
        if layout['kind']=='union' and selected is None:
            self.out['structures'].append({'argument':label,'type':kind,'status':'union_selector_required'})
            return {}
        size=layout['size'] if supplied_size is None else min(supplied_size,layout['size'])
        if size<0:raise AnalysisError('Negative user structure size')
        raw=self.read(address,size,label)
        fields={}
        unselected=[]
        for field in layout['fields']:
            name=field['name']
            if selected is not None and name not in selected:continue
            if selected is None and field.get('requires_union_selector'):
                unselected.append(name);continue
            begin,end=field['offset'],field['offset']+field['size']
            if end>len(raw):continue
            block=raw[begin:end]
            value=block.hex() if field['kind']=='array' else int.from_bytes(block,'little',signed=field.get('signed',False))
            if field['kind']=='pointer':value=hex(value)
            if name in fields:raise AnalysisError('Ambiguous union field in ISF: '+name)
            fields[name]={'value':value,'offset':begin,'size':field['size'],'kind':field['kind']}
        self.out['structures'].append({'argument':label,'type':kind,'address':hex(address),'size':size,
            'layout_source':'input_isf','status':'current_user_memory','fields':fields,
            'unselected_union_fields':unselected})
        return fields

    def special_structures(self):
        name=self.out['name']
        def values(fields):return {k:(int(v['value'],16) if v['kind']=='pointer' else v['value']) for k,v in fields.items()}
        if name=='openat2':
            self.structure('how',self.value('how'),'open_how',self.value('size'))
        elif name=='clone3':
            fields=values(self.structure('uargs',self.value('uargs'),'clone_args',self.value('size')))
            flags=fields.get('flags',0)
            if flags & (1<<33) and 'cgroup' in fields:self.fd('uargs.cgroup',fields['cgroup'])
            if 'stack' in fields and 'stack_size' in fields:self.memory('uargs.stack',fields['stack'],fields['stack_size'],'inout')
            for field,flag in (('pidfd',0x1000),('parent_tid',0x100000),('child_tid',0x1200000)):
                if flags & flag and field in fields:self.memory('uargs.'+field,fields[field],4,'out')
        elif name=='fcntl' and self.value('cmd')==15:
            fields=values(self.structure('arg',self.value('arg'),'f_owner_ex'))
            if fields.get('type') in (0,1) and 'pid' in fields:self.process('arg.pid',fields['pid'])
        elif name=='ioctl' and self.value('cmd')==0x4020940d:
            data=self.read(self.value('arg'),32,'arg')
            fd,off,size,dest=struct.unpack('<qQQQ',data)
            self.fd('arg.src_fd',fd)
            self.out['structures'].append({'argument':'arg','type':'file_clone_range','src_offset':off,'src_length':size,'dest_offset':dest})
        elif name=='landlock_add_rule' and self.value('rule_type')==1:
            fields=values(self.structure('rule_attr',self.value('rule_attr'),'landlock_path_beneath_attr'))
            if 'parent_fd' in fields:self.fd('rule_attr.parent_fd',fields['parent_fd'])
        elif name=='landlock_add_rule' and self.value('rule_type')==2:
            self.structure('rule_attr',self.value('rule_attr'),'landlock_net_port_attr')
        elif name=='io_uring_enter' and self.value('flags')&8 and not self.value('flags')&64:
            fields=values(self.structure('argp',self.value('argp'),'io_uring_getevents_arg',self.value('argsz')))
            if 'sigmask' in fields:self.memory('argp.sigmask',fields['sigmask'],fields.get('sigmask_sz'),'in')
            if 'ts' in fields:self.memory('argp.ts',fields['ts'],16,'in',role='timespec')
        elif name=='io_uring_register' and self.value('op')&0x7fffffff in (6,13,14):
            command=self.value('op')&0x7fffffff
            kind={6:'io_uring_files_update',13:'io_uring_rsrc_register',14:'io_uring_rsrc_update2'}[command]
            fields=values(self.structure('arg',self.value('arg'),kind))
            count=self.value('nr_args') if command==6 else fields.get('nr',0)
            data_address=fields.get('fds',fields.get('data'))
            if data_address and not (command==13 and fields.get('flags',0)&1):
                count=self.count(count);raw=self.read(data_address,count*4,'arg.files')
                for i in range(count):
                    fd=struct.unpack_from('<i',raw,4*i)[0]
                    if fd>=0:self.fd(f'arg.files[{i}]',fd)
        elif name=='bpf':
            command=self.out['selector']['value']
            rules={0:('map_type key_size value_size max_entries map_flags inner_map_fd btf_fd','inner_map_fd btf_fd'),
                1:('map_fd key value flags','map_fd'),2:('map_fd key value flags','map_fd'),3:('map_fd key flags','map_fd'),
                4:('map_fd key next_key','map_fd'),5:('prog_type insn_cnt insns license log_level log_size log_buf prog_btf_fd','prog_btf_fd'),
                6:('pathname bpf_fd file_flags','bpf_fd'),7:('pathname file_flags',''),
                8:('target_fd attach_bpf_fd attach_type attach_flags replace_bpf_fd','target_fd attach_bpf_fd replace_bpf_fd'),
                9:('target_fd attach_bpf_fd attach_type','target_fd attach_bpf_fd'),
                10:('test.prog_fd test.data_size_in test.data_size_out test.data_in test.data_out','test.prog_fd'),
                15:('info.bpf_fd info.info_len info.info','info.bpf_fd'),
                16:('query.target_fd query.attach_type query.query_flags query.prog_ids query.prog_cnt','query.target_fd'),
                17:('raw_tracepoint.name raw_tracepoint.prog_fd','raw_tracepoint.prog_fd'),
                20:('task_fd_query.pid task_fd_query.fd task_fd_query.buf_len task_fd_query.buf',''),
                21:('map_fd key value flags','map_fd'),22:('map_fd','map_fd'),
                24:('batch.map_fd batch.in_batch batch.out_batch batch.keys batch.values batch.count','batch.map_fd'),
                25:('batch.map_fd batch.in_batch batch.out_batch batch.keys batch.values batch.count','batch.map_fd'),
                26:('batch.map_fd batch.keys batch.values batch.count','batch.map_fd'),27:('batch.map_fd batch.keys batch.count','batch.map_fd'),
                28:('link_create.prog_fd link_create.target_fd link_create.target_ifindex link_create.attach_type link_create.flags','link_create.prog_fd'),
                29:('link_update.link_fd link_update.new_prog_fd link_update.flags link_update.old_prog_fd','link_update.link_fd link_update.new_prog_fd link_update.old_prog_fd'),
                33:('iter_create.link_fd iter_create.flags','iter_create.link_fd'),
                34:('link_detach.link_fd','link_detach.link_fd'),
                35:('prog_bind_map.prog_fd prog_bind_map.map_fd prog_bind_map.flags','prog_bind_map.prog_fd prog_bind_map.map_fd'),
                36:('token_create.flags token_create.bpffs_fd','token_create.bpffs_fd'),
                37:('prog_stream_read.prog_fd prog_stream_read.stream_buf prog_stream_read.stream_buf_len','prog_stream_read.prog_fd'),
                38:('prog_assoc_struct_ops.prog_fd prog_assoc_struct_ops.map_fd','prog_assoc_struct_ops.prog_fd prog_assoc_struct_ops.map_fd'),
                39:('prog_stream_open.prog_fd prog_stream_open.stream_id','prog_stream_open.prog_fd')}
            for op in (11,12,23,31):rules[op]=('start_id next_id open_flags','')
            for op,field in ((13,'prog_id'),(14,'map_id'),(19,'btf_id'),(30,'link_id')):rules[op]=(field+' open_flags','')
            rules[18]=('btf btf_size btf_log_buf btf_log_size btf_log_level','')
            rules[32]=('enable_stats.type','')
            rule=rules.get(command)
            if rule:
                fields=values(self.structure('attr',self.value('attr'),'bpf_attr',self.value('size'),set(rule[0].split())))
                for field in rule[1].split():
                    if field not in fields:continue
                    if field in ('btf_fd','prog_btf_fd','replace_bpf_fd','link_update.old_prog_fd') and fields[field]==0:continue
                    if field=='replace_bpf_fd' and not fields.get('attach_flags',0)&4:continue
                    if field=='link_update.old_prog_fd' and not fields.get('link_update.flags',0)&4:continue
                    if field=='inner_map_fd' and fields.get('map_type') not in (12,13):continue
                    self.fd('attr.'+field,fields[field])
                if command in (1,2,3,4,21,24,25,26,27):self.bpf_map_buffers(command,fields)
                if 'test.data_in' in fields:self.memory('attr.test.data_in',fields['test.data_in'],fields.get('test.data_size_in'),'in')
                if 'test.data_out' in fields:self.memory('attr.test.data_out',fields['test.data_out'],fields.get('test.data_size_out'),'out')
                if command==5:
                    if 'insns' in fields:self.memory('attr.insns',fields['insns'],fields.get('insn_cnt',0)*8,'in')
                    if fields.get('log_level') and 'log_buf' in fields:self.memory('attr.log_buf',fields['log_buf'],fields.get('log_size'),'out')
                if command==20 and 'task_fd_query.pid' in fields and 'task_fd_query.fd' in fields:
                    targets=self.process('attr.task_fd_query.pid',fields['task_fd_query.pid']).get('targets',[])
                    if len(targets)==1:self.fd('attr.task_fd_query.fd',fields['task_fd_query.fd'],'remote_fd',int(targets[0]['task_address'],16))
            else:
                self.out['selector']['status']='command_structure_definition_required'
        # Ordinary UAPI structures use the supplied kernel's field locations.
        handled={'openat2','clone3','bpf'}
        for arg in self.out['arguments']:
            if name in handled or arg.get('ignored') or arg['role']!='structure' or integer(arg)==0:continue
            match=re.search(r'\bstruct\s+(\w+)',arg['c_type'])
            kind=arg.get('structure_kind') or (match[1] if match and arg['c_type'].count('*')==1 else None)
            if kind and not any(r.get('argument')==arg['name'] and r.get('type')==kind for r in self.out['structures']):
                self.structure(arg['name'],integer(arg),kind,self.value(arg['length_argument']) if 'length_argument' in arg else arg.get('fixed_length'))

    def bpf_map_buffers(self,command,fields):
        field='batch.map_fd' if command in (24,25,26,27) else 'map_fd'
        binding=next((r for r in self.out['fd_links'] if r['argument']=='attr.'+field and r.get('file_address')),None)
        if binding is None:return
        file=int(binding['file_address'],16)
        if self.a.val(file,'file','f_op')!=self.a.symbol('bpf_map_fops'):
            raise AnalysisError('BPF map FD has no verified map file operations')
        at=self.a.val(file,'file','private_data')
        kind,keysize,valuesize=(self.a.val(at,'bpf_map',f) for f in ('map_type','key_size','value_size'))
        self.out['object_links'].append({'argument':'attr.'+field,'type':'bpf_map','object_address':hex(at),
            'map_type':kind,'key_size':keysize,'value_size':valuesize,'status':'current_file_private_data'})
        # Per-CPU values contain one aligned element per possible CPU. A single
        # value_size is not the syscall's buffer length for these map types.
        if kind in (5,6,10,21):valuesize=None
        count=fields.get('batch.count',1)
        if command in (24,25,26,27):
            if 'batch.keys' in fields:self.memory('attr.batch.keys',fields['batch.keys'],keysize*count,'in' if command in (26,27) else 'out')
            if 'batch.values' in fields:self.memory('attr.batch.values',fields['batch.values'],valuesize*count if valuesize is not None else None,'in' if command==26 else 'out')
        else:
            if 'key' in fields:self.memory('attr.key',fields['key'],keysize,'in')
            if 'next_key' in fields:self.memory('attr.next_key',fields['next_key'],keysize,'out')
            if 'value' in fields:self.memory('attr.value',fields['value'],valuesize,'in' if command==2 else 'out')

    def directory_paths(self):
        strings={r['argument']:r.get('text') for r in self.out['structures'] if r['type']=='pathname'}
        for arg in self.out['arguments']:
            path=strings.get(arg.get('path_argument'))
            if not path or not path.startswith('/'):continue
            # RESOLVE_IN_ROOT makes even absolute openat2 paths relative to dfd.
            if self.out['name']=='openat2':
                how=next((r.get('fields',{}) for r in self.out['structures'] if r['type']=='open_how'),{})
                if 'resolve' not in how or how['resolve']['value']&0x10:continue
            arg.update(ignored=True,ignored_reason='absolute_path_in_observed_user_memory')
            self.out['fd_links']=[r for r in self.out['fd_links'] if r['argument']!=arg['name']]

    def compare_resources(self):
        if self.out['name']!='kcmp':return
        cmd=self.value('type')
        self.out['fd_links']=[r for r in self.out['fd_links'] if r.get('role')!='remote_fd']
        for label,pidlabel in (('idx1','pid1'),('idx2','pid2')):
            targets=next((r.get('targets',[]) for r in self.out['process_links'] if r['argument']==pidlabel),[])
            if len(targets)!=1:continue
            task=int(targets[0]['task_address'],16)
            if cmd==0 or cmd==7 and label=='idx1':self.fd(label,self.value(label),'remote_fd',task)
            elif 1<=cmd<=6:
                field={1:'mm',2:'files',3:'fs',4:'sighand',5:'io_context',6:'sysvsem.undo_list'}[cmd]
                address=self.a.val(task,'task_struct',field)
                self.out['object_links'].append({'argument':pidlabel,'field':field,'object_address':hex(address),
                    'task_address':hex(task),'status':'current_task_reference'})

    def run(self):
        for arg in self.out['arguments']:
            if arg.get('ignored'): continue
            name,role,value=arg['name'],arg['role'],integer(arg)
            try:
                if role in ('fd','dirfd','fd_destination'):
                    self.fd(name,value,role)
                elif arg['c_type']=='clockid_t' and value<0 and value&7==3:
                    self.fd(name+'.clock_fd',~(value>>3))
                elif arg['c_type']=='clockid_t' and value<0 and value&7!=7:
                    self.process(name+'.cpu_clock_task',~(value>>3))
                elif role=='pid': self.process(name,value)
                elif role.startswith('sysv_'):self.ipc(name,value,role)
                elif role=='key_id':self.key(name,value)
                elif role=='remote_fd':
                    self.out['fd_links'].append({'argument':name,'fd':value,'role':role,'status':'remote_fd_requires_resolved_task'})
                elif role=='fd_range':
                    # The actual range is handled once, not as two ordinary FDs.
                    if name=='fd':
                        table=self.a.r.value(self.task,'task_struct','files')
                        entries=self.a.inputs.tables.get(table,{}).get('entries',[])
                        selected=[n for n,_ in entries if value<=n<=self.value('max_fd')]
                        self.count(len(selected))
                        for fd in selected:self.fd('fd..max_fd',fd,'fd_range_member')
                elif arg['kind']=='pointer' or role in ('memory_range','requested_address'):
                    length=arg.get('fixed_length')
                    if 'length_argument' in arg: length=self.value(arg['length_argument'])
                    if 'length_pointer' in arg and self.capture and self.value(arg['length_pointer']):
                        length=int.from_bytes(self.read(self.value(arg['length_pointer']),4,arg['length_pointer']),'little')
                    if role=='structure_array': length=self.value(arg['count_argument'])*arg['element_size']
                    if length is None:
                        match=re.search(r'\bstruct\s+(\w+)',arg['c_type'])
                        kind=arg.get('structure_kind') or (match[1] if match and arg['c_type'].count('*')==1 else None)
                        layout=getattr(self.a.l,'data',{}).get('syscall_user_layouts',{}).get(kind)
                        if layout:length=layout['size']*arg.get('element_count',1)
                    self.memory(name,value,length,arg.get('direction'),arg.get('address_space','caller'),role=role)
                if value and self.capture and (role in ('iocb','iocb_array','address_array','futex_array','kexec_segments','string_array',
                        'iovec','msghdr','mmsghdr','pollfd_array','fd_array','fd_set','pathname','string','sockaddr')):
                    self.nested(arg)
            except AnalysisError as exc:
                self.out['errors'].append({'argument':name,'error':str(exc)})
        if self.capture:
            try:
                self.special_structures()
                self.directory_paths()
            except AnalysisError as exc:self.out['errors'].append({'argument':'nested_structure','error':str(exc)})
            self.out['memory_reads']=self.capture.result()
        try:
            self.compare_resources()
            if self.out['name'] in ('pidfd_getfd','process_madvise','pidfd_send_signal','process_mrelease'):
                target=self.pidfd_task('pidfd')
                if self.out['name']=='pidfd_getfd':
                    self.out['fd_links']=[r for r in self.out['fd_links'] if r.get('role')!='remote_fd']
                    self.fd('fd',self.value('fd'),'remote_fd',target)
                if self.out['name']=='process_madvise':
                    mm=self.a.val(target,'task_struct','mm')
                    for row in self.out['memory_links']:
                        if row.get('address_space')=='remote':row['mm_address']=hex(mm) if mm else None
            if self.out['name'] in ('process_vm_readv','process_vm_writev','move_pages','ptrace'):
                targets=[t for p in self.out['process_links'] for t in p.get('targets',[])]
                if len(targets)==1:
                    mm=self.a.val(int(targets[0]['task_address'],16),'task_struct','mm')
                    for row in self.out['memory_links']:
                        if row.get('address_space')=='remote':row['mm_address']=hex(mm) if mm else None
        except AnalysisError as exc:self.out['errors'].append({'argument':'target_process','error':str(exc)})
        self.out['resource_status']='partial' if self.out['errors'] else 'observed_links'
        self.out['structure_status']='partial' if any(r.get('unselected_union_fields') or r.get('status') in ('layout_not_in_isf','union_selector_required')
            for r in self.out['structures']) else 'read_in_selected_scope'
        if self.capture is None:self.out['structure_status']='user_memory_reading_disabled'
        self.out['scope']={'fixed_arguments':'typed_native_x86_64',
                           'resource_links':'observed_current_references',
                           'nested_arguments':'selected_definitions_and_available_isf',
                           'completion_result':'not_inferred'}
        return self.out


def link_arguments(activity, task, tid, details):
    return ArgumentLinks(activity,task,tid,details).run()


def attach_regions(details, mappings):
    for link in details.get('memory_links',[]):
        mm=link.get('mm_address')
        if not mm or link.get('status') in ('invalid_range','null_address'): continue
        meta=mappings.mms.get(int(mm,16))
        link['regions']=None
        if meta is None: continue
        start=int(link['address'],16)
        size=link.get('length')
        # Address-only associations do not invent a buffer size.
        stop=start+1 if size is None else start+size
        link['regions']=[]
        for vma in meta['vmas']:
            lo,hi=max(start,vma['start']),min(stop,vma['end'])
            if lo>=hi:continue
            row={'vma_address':hex(vma['address']),'start':hex(lo),'end':hex(hi),'flags':vma['flags'],
                 'file_address':hex(vma['file']) if vma['file'] else None}
            if vma['file']:row['mapped_file_offset']=vma['file_page_offset']*4096+lo-vma['start']
            link['regions'].append(row)
        link['vma_status']=meta.get('vma_status')
