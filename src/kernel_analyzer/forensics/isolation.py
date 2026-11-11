"""Compare process namespaces, mount references, credentials, and seccomp state against host PID 1."""
from __future__ import annotations
from kernel_analyzer.common.provenance import resolve_case_paths
from kernel_analyzer.common.output import write_text_new
import argparse
import json
import sys
from pathlib import Path

from kernel_analyzer.forensics.shared import (
    FD_FIELDS, Issues, PATH_FIELDS, SYMBOLS, fds, find_task,
    merge_fields, mount_namespace, open_capture, path_name, source_metadata, task_threads,
)
from kernel_analyzer.relations.kernel_io import AnalysisError

REQUIRED_FIELDS = merge_fields(PATH_FIELDS, FD_FIELDS, {
    'task_struct': 'fs nsproxy cred real_cred thread_pid seccomp.mode seccomp.filter seccomp.filter_count.counter ptrace',
    'fs_struct': 'root pwd',
    'nsproxy': 'mnt_ns pid_ns_for_children net_ns uts_ns ipc_ns cgroup_ns',
    'pid_namespace': 'ns.inum level',
    'user_namespace': 'ns.inum',
    'net': 'ns.inum',
    'uts_namespace': 'ns.inum',
    'ipc_namespace': 'ns.inum',
    'cgroup_namespace': 'ns.inum',
    'cred': 'uid.val euid.val suid.val fsuid.val gid.val egid.val fsgid.val user_ns cap_effective.val cap_permitted.val cap_bset.val securebits',
})

NOTABLE_CAPABILITIES = (
    (1, 'CAP_DAC_OVERRIDE'),
    (2, 'CAP_DAC_READ_SEARCH'),
    (6, 'CAP_SETGID'),
    (7, 'CAP_SETUID'),
    (12, 'CAP_NET_ADMIN'),
    (13, 'CAP_NET_RAW'),
    (16, 'CAP_SYS_MODULE'),
    (17, 'CAP_SYS_RAWIO'),
    (18, 'CAP_SYS_CHROOT'),
    (19, 'CAP_SYS_PTRACE'),
    (21, 'CAP_SYS_ADMIN'),
    (27, 'CAP_MKNOD'),
    (31, 'CAP_SETFCAP'),
    (34, 'CAP_SYSLOG'),
    (38, 'CAP_PERFMON'),
    (39, 'CAP_BPF'),
)


def decode_notable_caps(mask: int | None) -> list[str]:
    if mask is None:
        return []
    return [name for bit, name in NOTABLE_CAPABILITIES if mask & (1 << bit)]


class ContainerEscapeVerifier:
    def __init__(self, reader, base_layout, rel_layout):
        self.r = reader
        self.base = base_layout
        self.rel = rel_layout
        self.issues = Issues()
        self.host_pid1 = find_task(self.r, self.base, 1, self.issues)
        self.host_ns = self._read_task_namespaces(self.host_pid1, 'host_pid1') if self.host_pid1 else {}
        if not self.host_pid1:
            self.issues.issue('host_reference', 'Host PID 1 was not observed; namespace comparisons are unknown')

    def _task_pid_ns_inum(self, task_addr):
        pid_ptr = self.r.value(task_addr, 'task_struct', 'thread_pid')
        if not pid_ptr:
            raise AnalysisError('Null task_struct.thread_pid')
        level = self.r.base.u32(pid_ptr + self.base.off('pid', 'level'))
        if level > 32:
            raise AnalysisError(f'Invalid pid level {level}')
        upid = pid_ptr + self.base.off('pid', 'numbers') + level * self.base.data['sizes']['upid']
        ns = self.r.uint(upid + self.base.off('upid', 'ns'))
        if not ns:
            raise AnalysisError('Null upid.ns')
        return self.r.value(ns, 'pid_namespace', 'ns.inum')

    def _read_ns_inum(self, nsproxy, field_name, struct_name, label, task_addr):
        if not self.rel.has('nsproxy', field_name) or not self.rel.has(struct_name, 'ns.inum'):
            return None
        try:
            ptr = self.r.value(nsproxy, 'nsproxy', field_name)
            return self.r.value(ptr, struct_name, 'ns.inum') if ptr else None
        except AnalysisError as error:
            self.issues.issue(f'{label}_{field_name}', error, task_address=hex(task_addr))
            return None

    def _read_task_namespaces(self, task_addr, label):
        out = {
            'task_address': hex(task_addr),
            'mnt_ns_inum': None,
            'pid_ns_inum': None,
            'pid_ns_for_children_inum': None,
            'net_ns_inum': None,
            'uts_ns_inum': None,
            'ipc_ns_inum': None,
            'cgroup_ns_inum': None,
            'user_ns_inum': None,
        }
        try:
            nsproxy = self.r.value(task_addr, 'task_struct', 'nsproxy')
            if nsproxy:
                mnt_ns = self.r.value(nsproxy, 'nsproxy', 'mnt_ns')
                if mnt_ns:
                    out['mnt_ns_inum'] = self.r.value(mnt_ns, 'mnt_namespace', 'ns.inum')
                pid_children = self.r.value(nsproxy, 'nsproxy', 'pid_ns_for_children')
                if pid_children:
                    out['pid_ns_for_children_inum'] = self.r.value(pid_children, 'pid_namespace', 'ns.inum')
                out['net_ns_inum'] = self._read_ns_inum(nsproxy, 'net_ns', 'net', label, task_addr)
                out['uts_ns_inum'] = self._read_ns_inum(nsproxy, 'uts_ns', 'uts_namespace', label, task_addr)
                out['ipc_ns_inum'] = self._read_ns_inum(nsproxy, 'ipc_ns', 'ipc_namespace', label, task_addr)
                out['cgroup_ns_inum'] = self._read_ns_inum(nsproxy, 'cgroup_ns', 'cgroup_namespace', label, task_addr)
        except AnalysisError as error:
            self.issues.issue(f'{label}_nsproxy', error, task_address=hex(task_addr))

        try:
            out['pid_ns_inum'] = self._task_pid_ns_inum(task_addr)
        except AnalysisError as error:
            self.issues.issue(f'{label}_pid_ns', error, task_address=hex(task_addr))

        try:
            cred = self.r.value(task_addr, 'task_struct', 'cred')
            if cred:
                user_ns = self.r.value(cred, 'cred', 'user_ns')
                if user_ns:
                    out['user_ns_inum'] = self.r.value(user_ns, 'user_namespace', 'ns.inum')
        except AnalysisError as error:
            self.issues.issue(f'{label}_user_ns', error, task_address=hex(task_addr))
        return out

    @staticmethod
    def _same_known(left, right):
        if left is None or right is None:
            return None
        return left == right

    def _inspect_path_ref(self, path_struct_addr, target_mnt_ns_inum, host_mnt_ns_inum, label):
        try:
            mnt = self.r.value(path_struct_addr, 'path', 'mnt')
            dentry = self.r.value(path_struct_addr, 'path', 'dentry')
            if not mnt or not dentry:
                return {'status': 'null_path'}
            resolved_path = path_name(self.r, self.rel, path_struct_addr) or '<unknown>'
            mnt_ns = mount_namespace(self.r, self.rel, mnt)
            inum = mnt_ns.get('inum')
            same_as_process = self._same_known(inum, target_mnt_ns_inum)
            same_as_host = self._same_known(inum, host_mnt_ns_inum)
            return {
                'status': 'ok',
                'path': resolved_path,
                'vfsmount_address': hex(mnt),
                'dentry_address': hex(dentry),
                'mount_namespace': mnt_ns,
                'Mount_NS_Inum': inum,
                'same_as_process_mount_ns': same_as_process,
                'same_as_target_mount_namespace': same_as_process,
                'same_as_host_pid1_mount_ns': same_as_host,
                'same_as_host_mount_namespace': same_as_host,
                'Is_Cross_Namespace_Mount': (same_as_process is False),
            }
        except AnalysisError as error:
            self.issues.issue(label, error, path_address=hex(path_struct_addr))
            return {'status': 'error', 'error': str(error)}

    def _read_credentials_and_seccomp(self, task_addr, target_ns):
        credentials = {
            'uid': None, 'euid': None, 'suid': None, 'fsuid': None,
            'gid': None, 'egid': None, 'fsgid': None,
            'cred_address': None, 'real_cred_address': None, 'cred_pointer_mismatch': None,
            'user_namespace_inum': target_ns['user_ns_inum'],
            'host_pid1_user_namespace_inum': self.host_ns.get('user_ns_inum'),
            'matches_host_user_namespace': self._same_known(target_ns['user_ns_inum'], self.host_ns.get('user_ns_inum')),
            'cap_effective_hex': None, 'cap_permitted_hex': None, 'cap_bset_hex': None,
            'notable_effective_capabilities': [],
            'seccomp': {'mode': None, 'mode_name': 'unknown', 'filter_count': None, 'filter_address': None},
        }
        try:
            cred = self.r.value(task_addr, 'task_struct', 'cred')
            real_cred = self.r.value(task_addr, 'task_struct', 'real_cred') if self.rel.has('task_struct', 'real_cred') else cred
            if cred:
                credentials['cred_address'] = hex(cred)
                credentials['real_cred_address'] = hex(real_cred) if real_cred else None
                if real_cred:
                    credentials['cred_pointer_mismatch'] = (cred != real_cred)
                for field in ('uid', 'euid', 'suid', 'fsuid', 'gid', 'egid', 'fsgid'):
                    if self.rel.has('cred', f'{field}.val'):
                        credentials[field] = self.r.value(cred, 'cred', f'{field}.val')
                for cap_field, out_key in (
                    ('cap_effective.val', 'cap_effective_hex'),
                    ('cap_permitted.val', 'cap_permitted_hex'),
                    ('cap_bset.val', 'cap_bset_hex'),
                ):
                    if self.rel.has('cred', cap_field):
                        val = self.r.value(cred, 'cred', cap_field)
                        credentials[out_key] = f'0x{val:016x}'
                        if cap_field == 'cap_effective.val':
                            credentials['notable_effective_capabilities'] = decode_notable_caps(val)
        except AnalysisError as error:
            self.issues.issue('credentials', error, task_address=hex(task_addr))

        try:
            if self.rel.has('task_struct', 'seccomp.mode'):
                mode = self.r.value(task_addr, 'task_struct', 'seccomp.mode')
                f_ptr = self.r.value(task_addr, 'task_struct', 'seccomp.filter') if self.rel.has('task_struct', 'seccomp.filter') else None
                f_cnt = self.r.value(task_addr, 'task_struct', 'seccomp.filter_count.counter') if self.rel.has('task_struct', 'seccomp.filter_count.counter') else None
                credentials['seccomp'] = {
                    'mode': mode,
                    'mode_name': {0: 'disabled', 1: 'strict', 2: 'filter'}.get(mode, f'mode_{mode}'),
                    'filter_count': f_cnt,
                    'filter_address': hex(f_ptr) if f_ptr else None,
                }
        except AnalysisError as error:
            self.issues.issue('seccomp', error, task_address=hex(task_addr))
        return credentials

    def verify_process(self, task_addr, pid):
        comm = self.r.base.comm(task_addr)
        target_ns = self._read_task_namespaces(task_addr, 'target')
        host_mnt_inum = self.host_ns.get('mnt_ns_inum')
        host_pid_inum = self.host_ns.get('pid_ns_inum')

        namespace_comparisons = {
            'mnt_namespace': {
                'target_inum': target_ns['mnt_ns_inum'],
                'host_pid1_inum': host_mnt_inum,
                'matches_host': self._same_known(target_ns['mnt_ns_inum'], host_mnt_inum),
            },
            'pid_namespace': {
                'target_inum': target_ns['pid_ns_inum'],
                'host_pid1_inum': host_pid_inum,
                'matches_host': self._same_known(target_ns['pid_ns_inum'], host_pid_inum),
            },
            'pid_namespace_for_children': {
                'target_inum': target_ns['pid_ns_for_children_inum'],
                'host_pid1_inum': self.host_ns.get('pid_ns_for_children_inum'),
                'matches_host': self._same_known(target_ns['pid_ns_for_children_inum'], self.host_ns.get('pid_ns_for_children_inum')),
            },
            'net_namespace': {
                'target_inum': target_ns['net_ns_inum'],
                'host_pid1_inum': self.host_ns.get('net_ns_inum'),
                'matches_host': self._same_known(target_ns['net_ns_inum'], self.host_ns.get('net_ns_inum')),
            },
            'uts_namespace': {
                'target_inum': target_ns['uts_ns_inum'],
                'host_pid1_inum': self.host_ns.get('uts_ns_inum'),
                'matches_host': self._same_known(target_ns['uts_ns_inum'], self.host_ns.get('uts_ns_inum')),
            },
            'ipc_namespace': {
                'target_inum': target_ns['ipc_ns_inum'],
                'host_pid1_inum': self.host_ns.get('ipc_ns_inum'),
                'matches_host': self._same_known(target_ns['ipc_ns_inum'], self.host_ns.get('ipc_ns_inum')),
            },
            'cgroup_namespace': {
                'target_inum': target_ns['cgroup_ns_inum'],
                'host_pid1_inum': self.host_ns.get('cgroup_ns_inum'),
                'matches_host': self._same_known(target_ns['cgroup_ns_inum'], self.host_ns.get('cgroup_ns_inum')),
            },
        }

        credentials = self._read_credentials_and_seccomp(task_addr, target_ns)

        fs_info = {}
        try:
            fs_ptr = self.r.value(task_addr, 'task_struct', 'fs')
            if fs_ptr:
                fs_info['root'] = self._inspect_path_ref(
                    fs_ptr + self.rel.off('fs_struct', 'root'), target_ns['mnt_ns_inum'], host_mnt_inum, 'fs_root')
                fs_info['pwd'] = self._inspect_path_ref(
                    fs_ptr + self.rel.off('fs_struct', 'pwd'), target_ns['mnt_ns_inum'], host_mnt_inum, 'fs_pwd')
        except AnalysisError as error:
            self.issues.issue('fs_struct', error, task_address=hex(task_addr))

        cross_ns_fds = []
        thread_contexts = []
        seen_files_structs = set()
        for thread_addr, tid in task_threads(self.r, self.rel, task_addr, pid, self.issues):
            thread_ns = target_ns if thread_addr == task_addr else self._read_task_namespaces(thread_addr, f'thread_{tid}')
            thread_mnt = thread_ns.get('mnt_ns_inum')
            context = {'tid': tid, 'task_address': hex(thread_addr), 'namespaces': thread_ns,
                'credentials': credentials if thread_addr == task_addr else self._read_credentials_and_seccomp(thread_addr, thread_ns),
                'filesystem_boundaries': {}}
            try:
                thread_fs = self.r.value(thread_addr, 'task_struct', 'fs')
                if thread_fs:
                    for name in ('root', 'pwd'):
                        context['filesystem_boundaries'][name] = self._inspect_path_ref(
                            thread_fs + self.rel.off('fs_struct', name), thread_mnt, host_mnt_inum, f'thread_{tid}_{name}')
            except AnalysisError as error:
                self.issues.issue('thread_fs', error, tid=tid)
            thread_contexts.append(context)
            try:
                files_ptr = self.r.value(thread_addr, 'task_struct', 'files')
            except AnalysisError as error:
                self.issues.issue('thread_files', error, task_address=hex(thread_addr), tid=tid)
                continue
            if not files_ptr or (files_ptr, thread_mnt) in seen_files_structs:
                continue
            seen_files_structs.add((files_ptr, thread_mnt))
            for fd, file_ptr in fds(self.r, self.rel, thread_addr, self.issues):
                f_path_addr = file_ptr + self.rel.off('file', 'f_path')
                ref = self._inspect_path_ref(f_path_addr, thread_mnt, host_mnt_inum, 'fd_path')
                if ref.get('Is_Cross_Namespace_Mount') or (
                        self._same_known(thread_mnt, host_mnt_inum) is False and ref.get('same_as_host_pid1_mount_ns') is True):
                    cross_ns_fds.append({
                        'fd': fd,
                        'tid': tid,
                        'file_address': hex(file_ptr),
                        'path': ref.get('path'),
                        'mount_namespace': ref.get('mount_namespace'),
                        'Mount_NS_Inum': ref.get('Mount_NS_Inum'),
                        'same_as_process_mount_ns': ref.get('same_as_process_mount_ns'),
                        'same_as_target_mount_namespace': ref.get('same_as_process_mount_ns'),
                        'same_as_host_pid1_mount_ns': ref.get('same_as_host_pid1_mount_ns'),
                        'same_as_host_mount_namespace': ref.get('same_as_host_pid1_mount_ns'),
                        'observation': 'FD_MOUNT_DIFFERS_FROM_PROCESS_MOUNT_NS',
                    })

        observations = []
        if namespace_comparisons['mnt_namespace']['matches_host'] is True:
            observations.append('PROCESS_MNT_NS_MATCHES_HOST_PID1')
        if namespace_comparisons['pid_namespace']['matches_host'] is True:
            observations.append('PROCESS_PID_NS_MATCHES_HOST_PID1')
        if namespace_comparisons['net_namespace']['matches_host'] is True:
            observations.append('PROCESS_NET_NS_MATCHES_HOST_PID1')
        for name in ('root', 'pwd'):
            ref = fs_info.get(name, {})
            if ref.get('Is_Cross_Namespace_Mount'):
                observations.append(f'FS_{name.upper()}_MOUNT_DIFFERS_FROM_PROCESS_MNT_NS')
        if cross_ns_fds:
            observations.append('OPEN_FD_MOUNT_DIFFERS_FROM_PROCESS_MNT_NS')

        cross_mount_observed = any(fs_info.get(k, {}).get('Is_Cross_Namespace_Mount') for k in ('root', 'pwd')) or bool(cross_ns_fds)
        host_ns_match = any(namespace_comparisons[k]['matches_host'] is True for k in ('mnt_namespace', 'pid_namespace'))
        missing_comparisons = [name for name, row in namespace_comparisons.items() if row['matches_host'] is None]
        comparison_complete = not missing_comparisons and self.issues.error_count == 0
        status = 'CROSS_NAMESPACE_REFERENCE_OBSERVED' if cross_mount_observed else (
            'SHARES_HOST_PID1_NAMESPACE' if host_ns_match else (
            'INCOMPLETE_COMPARISON' if not comparison_complete else 'ISOLATED_FROM_HOST_PID1_IN_CHECKED_NAMESPACES'))
        mnt_match = namespace_comparisons['mnt_namespace']['matches_host']
        return {
            'pid': pid,
            'comm': comm,
            'task_address': hex(task_addr),
            'host_pid1_task_address': hex(self.host_pid1) if self.host_pid1 else None,
            'status': status,
            'analysis_complete': comparison_complete,
            'missing_namespace_comparisons': missing_comparisons,
            'mount_namespace_differs_from_host': None if mnt_match is None else (not mnt_match),
            'observations': observations,
            'namespace_comparisons': namespace_comparisons,
            'credentials': credentials,
            'thread_contexts': thread_contexts,
            'summary_scope': 'leader namespace comparison; per-thread contexts reported separately',
            'filesystem_boundaries': fs_info,
            'filesystem_roots': fs_info,
            'host_file_descriptors': cross_ns_fds,
            'cross_namespace_fds': cross_ns_fds,
            'error_count': self.issues.error_count,
            'errors': self.issues.errors,
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description='Compare container process namespaces and mount references with host PID 1')
    parser.add_argument('--case', type=Path, help='KernelDump directory')
    parser.add_argument('-s', '--symbols', type=Path, help='ISF file or directory')
    parser.add_argument('-f', '--dump', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--isf', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('-p', '--pid', required=True, type=int, help='Target Host PID')
    parser.add_argument('--core-dir', '--poddump', dest='core_dir', type=Path, action='append',
                        help='Optional PodDump directory, manifest.json, or .core file')
    parser.add_argument('--json', action='store_true', help='Output JSON to stdout')
    parser.add_argument('--output', type=Path, help='Output JSON path')
    args = parser.parse_args(argv)
    case = resolve_case_paths(case=args.case, symbols=args.symbols, dump=args.dump, isf=args.isf)

    lime, base_layout, rel_layout, reader = open_capture(case['dump'], case['isf'], REQUIRED_FIELDS)
    try:
        verifier = ContainerEscapeVerifier(reader, base_layout, rel_layout)
        task_addr = find_task(reader, base_layout, args.pid, verifier.issues)
        if not task_addr:
            print(f'Error: PID {args.pid} not found.', file=sys.stderr)
            return 1
        result = verifier.verify_process(task_addr, args.pid)
        result['source'] = source_metadata(case['dump'], case['isf'], reader, __file__)
        out = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            write_text_new(args.output, out + '\n')
        else:
            print(out)
        return 0 if result['analysis_complete'] else 2
    finally:
        lime.close()


if __name__ == '__main__':
    raise SystemExit(main())
