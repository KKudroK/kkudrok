"""Reproducible native x86-64 argument schema from Linux declarations.

Run with --linux-source DIR --output NEW_JSON. DIR contains the Linux source
tree, or downloaded files with '/' replaced by '__'. The reviewed ABI roles
below supplement declarations; no resource role is guessed at analysis time.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
from kernel_analyzer.relations.syscall_catalog import catalog, ARGUMENT_REGISTERS

SCHEMA_PATH = Path(__file__).with_name('syscall_arguments_x86_64.json')

# Names omitted in include/linux/syscalls.h and architecture-only declarations.
NAMES = {
    'rt_sigaction': 'sig act oact sigsetsize', 'socket': 'family type protocol',
    'connect': 'fd address addrlen', 'accept': 'fd address addrlen',
    'sendto': 'fd buf len flags address addrlen', 'recvfrom': 'fd buf len flags address addrlen',
    'shutdown': 'fd how', 'bind': 'fd address addrlen', 'listen': 'fd backlog',
    'getsockname': 'fd address addrlen', 'getpeername': 'fd address addrlen',
    'socketpair': 'family type protocol fds',
    'clone': 'flags stack parent_tid child_tid tls', 'io_submit': 'ctx nr iocbpp',
    'pselect6': 'nfds readfds writefds exceptfds timeout sigmask',
    'ppoll': 'fds nfds timeout sigmask sigsetsize', 'accept4': 'fd address addrlen flags',
}
ARCH = {
    'mmap': 'unsigned long addr, unsigned long len, unsigned long prot, unsigned long flags, unsigned long fd, unsigned long off',
    'rt_sigreturn': 'void', 'modify_ldt': 'int func, void *ptr, unsigned long bytecount',
    'arch_prctl': 'int option, unsigned long arg2', 'iopl': 'unsigned int level',
    # Native x86-64 order, independent of CONFIG_CLONE_BACKWARDS declarations.
    'clone': 'unsigned long flags, unsigned long stack, int *parent_tid, int *child_tid, unsigned long tls',
}


def abi_type(ctype):
    clean = re.sub(r'\b(const|__user|__force|volatile)\b', '', ctype)
    clean = ' '.join(clean.split())
    if '*' in clean or clean in ('cap_user_header_t', 'cap_user_data_t'):
        return 'pointer', 64, False
    types = {
        'int': (32, True), 'unsigned': (32, False), 'unsigned int': (32, False),
        'long': (64, True), 'long int': (64, True), 'unsigned long': (64, False),
        'size_t': (64, False), 'ssize_t': (64, True), 'off_t': (64, True), 'loff_t': (64, True),
        'pid_t': (32, True), 'clockid_t': (32, True), 'timer_t': (32, True),
        'key_t': (32, True), 'key_serial_t': (32, True), 'mqd_t': (32, True),
        'uid_t': (32, False), 'gid_t': (32, False), 'qid_t': (32, False),
        'umode_t': (16, False), 'aio_context_t': (64, False), 'rwf_t': (32, True),
        '__kernel_old_time_t': (64, True), 'uint32_t': (32, False),
        'u32': (32, False), '__u32': (32, False), '__s32': (32, True),
        'u64': (64, False), '__u64': (64, False), 'int32_t': (32, True),
    }
    if clean.startswith('enum '):
        return 'integer', 32, False
    if clean not in types:
        raise ValueError('Unreviewed native ABI type: ' + ctype)
    bits, signed = types[clean]
    return 'integer', bits, signed


def build(source_dir):
    sources = {}
    def read(name):
        path = source_dir / name
        if not path.exists():
            path = source_dir / name.replace('/', '__')
        raw = path.read_bytes()
        sources[name] = hashlib.sha256(raw).hexdigest()
        return re.sub(r'/\*.*?\*/', '', raw.decode(), flags=re.S)
    header = read('include/linux/syscalls.h')
    # Keep provenance for architecture overrides, including their raw definitions.
    for name in ('arch/x86/kernel/sys_x86_64.c', 'arch/x86/kernel/ldt.c',
                 'arch/x86/kernel/ioport.c', 'arch/x86/kernel/signal_64.c', 'arch/x86/kernel/process.c',
                 'include/uapi/linux/bpf.h', 'include/uapi/linux/fcntl.h', 'include/uapi/asm-generic/fcntl.h',
                 'include/uapi/linux/keyctl.h', 'include/uapi/linux/prctl.h', 'include/uapi/linux/io_uring.h'):
        read(name)
    prototypes = {m[1]: ' '.join(m[2].split()) for m in re.finditer(
        r'asmlinkage\s+long\s+(sys_\w+)\s*\((.*?)\)\s*;', header, re.S)}
    result = {}
    for row in catalog()['syscalls']:
        name, entry = row['name'], row['entry_point']
        item = {**row, 'arguments': []}
        result[name] = item
        if not entry or entry == 'sys_ni_syscall':
            item['status'] = 'not_implemented_in_reference'
            continue
        declaration = ARCH.get(name, prototypes.get(entry))
        if declaration is None:
            raise ValueError('Missing declaration: ' + name)
        args = [] if declaration == 'void' else declaration.split(',')
        for index, argument in enumerate(args):
            argument = argument.strip()
            if name in NAMES and name not in ARCH:
                argname = NAMES[name].split()[index]
                # Some declarations in these groups already contain names.
                argument = re.sub(r'\b' + re.escape(argname) + r'\s*$', '', argument).strip()
                ctype = argument
            else:
                match = re.fullmatch(r'(.*?)([A-Za-z_]\w*)', argument)
                if not match:
                    raise ValueError('Unnamed argument: ' + name + ': ' + argument)
                ctype, argname = match[1].strip(), match[2]
            kind, bits, signed = abi_type(ctype)
            role = 'structure' if kind == 'pointer' else 'value'
            if argname in ('flags', 'flag', 'mask', 'prot', 'ms_flags', 'at_flags', 'unshare_flags'):
                role = 'flags'
            if argname in ('size', 'len', 'count', 'length', 'nbytes', 'usize', 'bufsize', 'bytecount') and kind != 'pointer':
                role = 'length'
            if argname in ('nr', 'vlen', 'nfds', 'nr_args', 'nr_segs', 'liovcnt', 'riovcnt', 'nsops'):
                role = 'count'
            if ctype in ('pid_t',):
                role = 'pid'
            if ctype == 'mqd_t':
                role = 'fd'
            if ctype == 'key_serial_t':
                role = 'key_id'
            item['arguments'].append(dict(name=argname, c_type=ctype, kind=kind, bits=bits,
                signed=signed, register=ARGUMENT_REGISTERS[index], role=role))
        item['status'] = 'typed'

    def role(calls, fields, value, **extra):
        for call in calls.split():
            for field in fields.split():
                found = [a for a in result[call]['arguments'] if a['name'] == field]
                if len(found) != 1:
                    raise ValueError(f'Role refers to missing field: {call}.{field}')
                found[0].update(role=value, **extra)

    # Review every FD-looking parameter and explicitly exclude ranges, output
    # slots, ignored arguments and descriptors in another task's table.
    fd_names = {'fd', 'epfd', 'fildes', 'oldfd', 'in_fd', 'out_fd', 'fd_in', 'fd_out',
                'fdin', 'fdout', 'ufd', 'group_fd', 'fanotify_fd', 'mountdirfd', 'kernel_fd',
                'initrd_fd', 'pidfd', 'fs_fd', 'ruleset_fd'}
    dirfd_names = {'dfd', 'olddfd', 'newdfd', 'from_dfd', 'to_dfd'}
    for item in result.values():
        for arg in item['arguments']:
            if arg['kind'] == 'integer' and arg['name'] in fd_names:
                arg['role'] = 'fd'
            if arg['name'] in dirfd_names:
                arg['role'] = 'dirfd'
    role('dup2 dup3', 'newfd', 'fd_destination')
    role('close_range', 'fd max_fd', 'fd_range')
    role('pidfd_getfd', 'fd', 'remote_fd')
    role('fanotify_mark', 'fd', 'dirfd')
    role('pipe pipe2', 'fildes', 'fd_output_array', direction='out', fixed_length=8)
    role('socketpair', 'fds', 'fd_output_array', direction='out', fixed_length=8)
    role('setpgid', 'pgid', 'process_group')
    role('waitid', 'pid', 'id_selector')
    role('ptrace', 'pid', 'pid')
    role('get_robust_list', 'pid', 'pid')
    role('getpriority setpriority ioprio_get ioprio_set', 'who', 'id_selector')

    path_fields = {
        'filename': 'open stat lstat access chdir chmod chown lchown utime mknod chroot utimes openat mknodat fchownat futimesat newfstatat fchmodat faccessat utimensat openat2 faccessat2 fchmodat2 file_getattr file_setattr execve execveat',
        'pathname': 'mkdir rmdir creat unlink mkdirat unlinkat fanotify_mark',
        'path': 'truncate readlink statfs setxattr lsetxattr getxattr lgetxattr listxattr llistxattr removexattr lremovexattr inotify_add_watch readlinkat statx open_tree fspick mount_setattr setxattrat getxattrat listxattrat removexattrat open_tree_attr',
        'oldname newname': 'rename link renameat renameat2 linkat',
        'new_root put_old': 'pivot_root', 'specialfile': 'swapon swapoff',
        'name': 'acct umount2 name_to_handle_at', 'new': 'symlink', 'newname': 'symlinkat',
        'from_path to_path': 'move_mount', 'dir_name': 'mount',
    }
    for fields, calls in path_fields.items():
        role(calls, fields, 'pathname', direction='in')
    role('symlink', 'old', 'string', direction='in')
    role('symlinkat', 'oldname', 'string', direction='in')
    for item in result.values():
        for arg in item['arguments']:
            if arg['kind'] == 'pointer' and arg['role'] == 'structure' and 'const char' in arg['c_type']:
                arg.update(role='string', direction='in')
    role('execve execveat', 'argv', 'string_array', direction='in')
    role('execve execveat', 'envp', 'environment_array', direction='in')

    # Record the path paired with each directory FD. Absolute paths normally
    # ignore it; openat2 RESOLVE_IN_ROOT is checked after reading open_how.
    for item in result.values():
        paths=[a['name'] for a in item['arguments'] if a['role']=='pathname']
        for arg in item['arguments']:
            if arg['role']!='dirfd':continue
            paired={'olddfd':'oldname','newdfd':'newname','from_dfd':'from_path','to_dfd':'to_path'}.get(arg['name'])
            if paired in paths:arg['path_argument']=paired
            elif len(paths)==1:arg['path_argument']=paths[0]

    buffers = [
        ('read pread64', 'buf', 'count', 'out'), ('write pwrite64', 'buf', 'count', 'in'),
        ('sendto', 'buf', 'len', 'in'), ('recvfrom', 'buf', 'len', 'out'),
        ('getrandom', 'buf', 'count', 'out'), ('getcwd', 'buf', 'size', 'out'),
        ('readlink readlinkat', 'buf', 'bufsiz', 'out'),
        ('getdents getdents64', 'dirent', 'count', 'out'),
        ('setxattr lsetxattr fsetxattr', 'value', 'size', 'in'),
        ('getxattr lgetxattr fgetxattr', 'value', 'size', 'out'),
        ('listxattr llistxattr flistxattr listxattrat', 'list', 'size', 'out'),
        ('mq_timedsend', 'msg_ptr', 'msg_len', 'in'), ('mq_timedreceive', 'msg_ptr', 'msg_len', 'out'),
        ('sethostname setdomainname', 'name', 'len', 'in'), ('init_module', 'umod', 'len', 'in'),
        ('add_key', '_payload', 'plen', 'in'), ('kexec_file_load', 'cmdline_ptr', 'cmdline_len', 'in'),
        ('setsockopt', 'optval', 'optlen', 'in'), ('modify_ldt', 'ptr', 'bytecount', 'command'),
    ]
    for calls, field, length, direction in buffers:
        role(calls, field, 'buffer', length_argument=length, direction=direction)
    role('mount', 'dev_name type', 'string', direction='in')
    role('futex', 'uaddr uaddr2', 'structure', fixed_length=4, direction='inout')
    role('sched_setaffinity', 'user_mask_ptr', 'buffer', length_argument='len', direction='in')
    role('sched_getaffinity', 'user_mask_ptr', 'buffer', length_argument='len', direction='out')
    for calls,fields,direction in [
        ('rt_sigprocmask','set','in'),('rt_sigprocmask','oset','out'),
        ('rt_sigpending','set','out'),('rt_sigtimedwait','uthese','in'),
        ('rt_sigsuspend','unewset','in'),('ppoll epoll_pwait epoll_pwait2','sigmask','in')]:
        role(calls,fields,'buffer',length_argument='sigsetsize',direction=direction)
    role('signalfd signalfd4','user_mask','buffer',length_argument='sizemask',direction='in')
    # Primitive pointers still have a useful size without DWARF UAPI structs.
    for item in result.values():
        for arg in item['arguments']:
            if arg['role']=='structure' and arg['c_type'].count('*')==1:
                base=arg['c_type'].replace('*','').replace('__user','').strip()
                try: kind,bits,signed=abi_type(base)
                except ValueError:continue
                if kind=='integer':arg.setdefault('fixed_length',bits//8)
    for call,field,size in [('openat2','how','size'),('clone3','uargs','size'),
            ('sched_getattr','attr','size'),('set_robust_list','head','len'),('rseq','rseq','rseq_len'),
            ('mount_setattr','uattr','usize'),('open_tree_attr','uattr','usize'),
            ('landlock_create_ruleset','attr','size'),('file_getattr','attr','usize'),('file_setattr','attr','usize'),
            ('setxattrat','args','size'),('getxattrat','args','size')]:
        role(call,field,'structure',length_argument=size)
    for call,fields,count,width,direction in [
            ('epoll_wait epoll_pwait epoll_pwait2','events','maxevents',12,'out'),
            ('io_getevents io_pgetevents','events','nr',32,'out'),
            ('move_pages','nodes','nr_pages',4,'in'),('move_pages','status','nr_pages',4,'out'),
            ('listmount','mnt_ids','nr_mnt_ids',8,'out'),('listns','ns_ids','nr_ns_ids',8,'out')]:
        role(call,fields,'structure_array',count_argument=count,element_size=width,direction=direction)
    # Direction is explicit where the user-memory bytes have a fixed meaning.
    directions={
        'in':{'rt_sigaction':'act','nanosleep':'rqtp','clock_nanosleep':'rqtp','setitimer':'value',
              'utime':'times','utimes':'utimes','futimesat':'utimes','utimensat':'utimes',
              'settimeofday':'tv tz','setrlimit':'rlim','sched_setparam':'param','sched_setscheduler':'param',
              'timer_settime':'new_setting','timerfd_settime':'utmr','rt_sigqueueinfo':'uinfo','rt_tgsigqueueinfo':'uinfo',
              'mq_timedsend':'abs_timeout','mq_notify':'notification','mq_getsetattr':'mqstat',
              'prlimit64':'new_rlim','sigaltstack':'uss','capset':'header data'},
        'out':{'stat':'statbuf','fstat':'statbuf','lstat':'statbuf','newfstatat':'statbuf','statx':'buffer',
               'nanosleep':'rmtp','clock_nanosleep':'rmtp','getitimer':'value','setitimer':'ovalue',
               'gettimeofday':'tv tz','getrlimit':'rlim','getrusage':'ru','sysinfo':'info','times':'tbuf',
               'uname':'name','getresuid':'ruid euid suid','getresgid':'rgid egid sgid','rt_sigaction':'oact',
               'rt_sigtimedwait':'uinfo','statfs':'buf','fstatfs':'buf','ustat':'ubuf','sched_getparam':'param',
               'sched_rr_get_interval':'interval','time':'tloc','timer_create':'created_timer_id',
               'timer_settime':'old_setting','timer_gettime':'setting','clock_gettime':'tp','clock_getres':'tp',
               'wait4':'stat_addr ru','waitid':'infop ru','mq_timedreceive':'msg_prio','mq_getsetattr':'omqstat',
               'timerfd_settime':'otmr','timerfd_gettime':'otmr','getcpu':'cpu node','prlimit64':'old_rlim',
               'sigaltstack':'uoss','get_robust_list':'head_ptr len_ptr','io_cancel':'result'}}
    for direction,calls in directions.items():
        for call,fields in calls.items():
            for arg in result[call]['arguments']:
                if arg['name'] in fields.split():arg['direction']=direction
    for calls, field, count, direction in [
        ('readv preadv preadv2', 'vec', 'vlen', 'out'), ('writev pwritev pwritev2', 'vec', 'vlen', 'in'),
        ('vmsplice', 'iov', 'nr_segs', 'in'), ('process_vm_readv', 'lvec', 'liovcnt', 'out'),
        ('process_vm_writev', 'lvec', 'liovcnt', 'in'), ('process_vm_readv', 'rvec', 'riovcnt', 'in'),
        ('process_vm_writev', 'rvec', 'riovcnt', 'out'), ('process_madvise', 'vec', 'vlen', 'memory_operation')]:
        role(calls, field, 'iovec', count_argument=count, direction=direction,
             address_space='remote' if field == 'rvec' or calls == 'process_madvise' else 'caller')
    role('sendmsg', 'msg', 'msghdr', direction='in')
    role('recvmsg', 'msg', 'msghdr', direction='out')
    role('sendmmsg', 'msg', 'mmsghdr', direction='in', count_argument='vlen')
    role('recvmmsg', 'msg', 'mmsghdr', direction='out', count_argument='vlen')
    role('poll', 'ufds', 'pollfd_array', count_argument='nfds')
    role('ppoll', 'fds', 'pollfd_array', count_argument='nfds')
    role('select', 'inp outp exp', 'fd_set', count_argument='n')
    role('pselect6', 'readfds writefds exceptfds', 'fd_set', count_argument='nfds')
    role('connect bind sendto', 'address', 'sockaddr', length_argument='addrlen', direction='in')
    role('accept accept4 recvfrom getsockname getpeername', 'address', 'sockaddr', length_pointer='addrlen', direction='out')
    role('getsockopt', 'optval', 'buffer', length_pointer='optlen', direction='out')
    role('mprotect msync mincore madvise mlock munlock mlock2 pkey_mprotect mbind set_mempolicy_home_node mseal',
         'start', 'memory_range', length_argument='len')
    role('munmap mmap', 'addr', 'memory_range', length_argument='len')
    role('mremap', 'addr', 'memory_range', length_argument='old_len')
    role('mremap', 'new_addr', 'memory_range', length_argument='new_len')
    role('remap_file_pages', 'start', 'memory_range', length_argument='size')
    role('map_shadow_stack', 'addr', 'memory_range', length_argument='size')
    role('brk', 'brk', 'requested_address')
    role('shmat shmdt', 'shmaddr', 'requested_address')
    role('clone', 'stack tls', 'requested_address')
    role('clone', 'parent_tid child_tid', 'structure', direction='out', fixed_length=4)
    for call, field in [('semop','sops'), ('semtimedop','sops')]:
        role(call, field, 'structure_array', count_argument='nsops', element_size=6, direction='in')
    role('getgroups setgroups', 'grouplist', 'structure_array', count_argument='gidsetsize', element_size=4)
    role('io_submit', 'iocbpp', 'iocb_array', count_argument='nr', direction='in')
    role('io_cancel', 'iocb', 'iocb', direction='in')
    role('move_pages', 'pages', 'address_array', count_argument='nr_pages', address_space='remote')
    role('futex_waitv', 'waiters', 'futex_array', count_argument='nr_futexes', direction='in')
    role('futex_requeue', 'waiters', 'futex_array', fixed_count=2, direction='in')
    role('kexec_load', 'segments', 'kexec_segments', count_argument='nr_segments', direction='in')
    for call in ('shmat','shmctl'):
        role(call, 'shmid', 'sysv_shm_id')
    for call in ('semop','semtimedop','semctl'):
        role(call, 'semid', 'sysv_sem_id')
    for call in ('msgsnd','msgrcv','msgctl'):
        role(call, 'msqid', 'sysv_msg_id')
    # These words carry selector-dependent types, not unconditional pointers.
    for call, fields in [('ioctl','arg'), ('fcntl','arg'), ('prctl','arg2 arg3 arg4 arg5'),
                         ('arch_prctl','arg2'), ('keyctl','arg2 arg3 arg4 arg5'),
                         ('ptrace','addr data'), ('semctl','arg'), ('sysfs','arg1 arg2')]:
        role(call, fields, 'command_argument')
    for call in ('ioctl','fcntl','prctl','arch_prctl','keyctl','ptrace','semctl','sysfs',
                 'bpf','io_uring_register','io_uring_enter','fsconfig','futex','landlock_add_rule',
                 'seccomp','reboot','quotactl','quotactl_fd','syslog','kcmp'):
        result[call]['selector_dependent'] = True
    # Every record has an explicit ABI schema, including reserved/ni entries.
    return {'schema': 1, 'abi': 'x86_64', 'linux_ref': catalog()['source']['ref'],
            'sources_sha256': sources, 'syscalls': sorted(result.values(), key=lambda r:r['number'])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--linux-source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    data = build(args.linux_source)
    with args.output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print(json.dumps({'syscalls': len(data['syscalls']), 'typed': sum(r['status']=='typed' for r in data['syscalls'])}))


if __name__ == '__main__':
    main()
