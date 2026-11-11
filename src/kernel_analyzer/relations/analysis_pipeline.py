"""Target relationship assembly and analysis execution; owns dump lifetime."""
from __future__ import annotations
import time
from kernel_analyzer.relations import process_identity as identity
from collections import deque
from pathlib import Path
from types import MappingProxyType
from kernel_analyzer.relations.process_identity import AnalysisError, load_manifests, match_manifest, acquisition_metadata, TaskCatalog
from kernel_analyzer.relations.kernel_io import RelationLayout, Reader
from kernel_analyzer.relations.process_files import FileResources, FdOwnership, FileContents
from kernel_analyzer.relations.process_network import ConntrackIndex, SocketRelations, SocketContents
from kernel_analyzer.relations.process_activity import link_call_memory, IOContents
from kernel_analyzer.relations.kernel_io import ContentBudget
from kernel_analyzer.relations.analysis_contracts import (
    ActivityInputs,
    MemoryInputs,
    FileInputs,
    ExecutionInputs,
    PendingInputs,
    MappingSnapshot,
    apply_stage,
    IO_REQUESTS,
)


# ---- Target relationship assembly ----
class RelationAssembly:
    def __init__(self, catalog, resources, fd_owners, network):
        self.catalog, self.resources, self.fd, self.network = catalog, resources, fd_owners, network

    def process(self, pid, paths=True, groups=('files', 'network', 'ipc'), file_addresses=None):
        process = {**self.catalog.identities[pid], 'identity_evidence': self.catalog.evidence[pid],
                   'files': [], 'network': [], 'ipc': [], 'errors': list(self.fd.process_errors[pid])}
        selected = sorted({file for table in self.fd.process_tables[pid]
                           for _, file in self.fd.tables[table]['entries']})
        for file in selected:
            value = self.resources.files[file]
            if file_addresses is not None and value['file_address'] not in file_addresses:
                continue
            group = 'network' if value.get('kind') == 'socket' else 'ipc' if value.get('kind') == 'pipe' else 'files'
            if group not in groups:
                continue
            owners = self.fd.owners([file], pid)
            mine = [owner for owner in owners if owner['pid'] == pid]
            same_inode = self.resources.inode_files.get(value.get('inode_address'), set())
            if value.get('inode_relation_semantics') == 'shared_anonymous_metadata_not_same_resource':
                same_inode = {file}
            item = {**value, 'descriptors': mine,
                    'same_open_file_owners': [o for o in owners if o['pid'] != pid],
                    'same_inode_owners': self.fd.owners(same_inode - {file}, pid),
                    'owner_search_status': 'complete_in_task_fd_scope' if self.fd.owner_index_complete else 'partial'}
            if paths and value.get('kind') not in ('socket', 'pipe'):
                item.update(self.resources.path(file))
            if value.get('kind') == 'socket' and value.get('sk_address'):
                sk = int(value['sk_address'], 16)
                sock = self.network.sockets.get(sk, {'errors': ['null/unindexed sk']})
                network = {**item, **sock, **self.network.network_relations(sk, pid)} if sk in self.network.sockets else {**item, **sock}
                network['mptcp_subflows'] = [
                    {**self.network.sockets[int(flow, 16)], **self.network.network_relations(int(flow, 16), pid)}
                    for flow in sock.get('subflow_sk_addresses', [])]
                process['network'].append(network)
            elif value.get('kind') == 'pipe':
                item['relation'] = 'same_pipe_inode'
                item['endpoints'] = []
                for other in same_inode:
                    mode = self.resources.files[other].get('access_mode', 0)
                    item['endpoints'].append({'file_address': hex(other),
                                              'read_end': bool(mode & 1), 'write_end': bool(mode & 2),
                                              'owners': self.fd.owners([other], pid)})
                process['ipc'].append(item)
            else:
                process['files'].append(item)
        process['family'] = {'parent': self.catalog.identities.get(process['host_ppid']),
                             'children': [p for p in self.catalog.identities.values() if p['host_ppid'] == pid]}
        process['shared_fd_tables'] = [
            {'files_struct': hex(table), 'users': [{'pid': p, 'tid': t} for p, t in self.fd.table_users[table]]}
            for table in sorted(self.fd.process_tables[pid])]
        process['status'] = 'partial' if process['errors'] or any(
            x.get('errors') or x.get('path_status') == 'read_error'
            for group in ('files', 'network', 'ipc') for x in process[group]) else 'analyzed'
        return process


# ---- Analysis execution ----


def recover_contents(reader, isf, cache, processes, extra_files, per_resource, total_bytes, max_nodes,
                     groups=('file_cache', 'sockets', 'pipes', 'user_buffers')):
    """Selected-resource recovery; no node-wide carving or independent PID expansion."""
    budget = ContentBudget(per_resource, total_bytes, max_nodes)
    files = {}
    sockets = {}
    for process in processes.values():
        for group in ('files', 'network', 'ipc'):
            for file in process.get(group, []):
                files[file['file_address']] = file
                if group == 'network':
                    for socket in [file] + file.get('mptcp_subflows', []):
                        if socket.get('sk_address'):
                            sockets.setdefault(socket['sk_address'], []).append(socket)
    for index in extra_files:
        for address, file in index.items():
            files[address] = {**files.get(address, {}), **file}
    output = {'file_cache': {}, 'sockets': {}, 'pipes': {}, 'user_buffers': {}}
    io = IOContents(reader, IOContents.layout(isf, cache), budget) if {'pipes', 'user_buffers'} & set(groups) else None
    # Preserve immediate communication and current call evidence before large images.
    for pid, process in processes.items():
        for thread in process.get('activity', {}).get('threads', []) if 'user_buffers' in groups else []:
            if (thread.get('syscall_status') == 'verified_saved_context' and
                    thread.get('syscall', {}).get('number') in IO_REQUESTS and thread.get('syscall_arguments')):
                output['user_buffers'].setdefault(pid, {})[str(thread['tid'])] = io.recover(thread)
    net = SocketContents(reader, SocketContents.layout(isf, cache), budget) if 'sockets' in groups else None
    for sk, uses in sorted(sockets.items()) if 'sockets' in groups else []:
        output['sockets'][sk] = net.recover(int(sk, 16), uses[0], {u['file_address'] for u in uses if u.get('file_address')})
    pipes = {}
    mappings = {}
    for address, file in files.items():
        if file.get('kind') == 'pipe' and file.get('pipe_address'):
            pipes.setdefault(file['pipe_address'], set()).add(address)
        if file.get('kind') == 'regular' and file.get('mapping_address'):
            mappings.setdefault(file['mapping_address'], []).append(file)
    for pipe, addresses in sorted(pipes.items()) if 'pipes' in groups else []:
        output['pipes'][pipe] = io.pipe(int(pipe, 16), addresses)
    file_reader = FileContents(reader, FileContents.layout(isf, cache), budget) if 'file_cache' in groups else None
    for mapping, uses in (sorted(mappings.items(), key=lambda pair: (pair[1][0].get('size') or 0, pair[0]))
                          if 'file_cache' in groups else []):
        file = uses[0]
        output['file_cache'][mapping] = file_reader.recover(int(mapping, 16), int(file['inode_address'], 16),
            file.get('size'), {u['file_address'] for u in uses})
    output['limits'] = {'per_resource_bytes': per_resource, 'total_bytes': total_bytes, 'nodes_per_walk': max_nodes,
                        'attempted_bytes': budget.attempted, 'recovered_bytes': budget.recovered,
                        'not_collected_bytes': budget.not_collected}
    return {key: value for key, value in output.items() if key == 'limits' or key in groups}


def analyze_dump(dump_path, symbols, manifests=None, pids=None, cache_dir=None,
                 clock_ticks=100, depth=0, max_processes=10000, paths=True,
                 max_fds=1_048_576, conntrack=True, activity=True,
                 payload_bytes=0, max_activity_nodes=4096, memory_context=True,
                 max_memory_pages=4_000_000, max_shared_ranges=20000,
                 pending_resources=True, max_pending_nodes=4096, execution=True,
                 physical_sharing=False, contents=True, max_content_bytes=1024 * 1024,
                 max_total_content_bytes=32 * 1024 * 1024, max_content_nodes=4096, feature='all'):
    started = time.perf_counter()
    if feature not in ('all', 'identity', 'network', 'files', 'memory', 'activity', 'pending', 'execution'):
        raise AnalysisError('Unknown analysis feature: ' + str(feature))
    if feature != 'all':
        activity = activity and feature == 'activity'
        memory_context = memory_context and feature in ('files', 'memory', 'activity')
        pending_resources = pending_resources and feature == 'pending'
        execution = execution and feature == 'execution'
        conntrack = conntrack and feature == 'network'
        contents = contents and feature not in ('identity', 'memory')
    need_fd = feature not in ('identity', 'memory')
    need_network = feature in ('all', 'network', 'activity', 'pending')
    resource_groups = (('network',) if feature == 'network' else ('files', 'ipc') if feature == 'files' else
                       () if feature in ('identity', 'memory', 'activity', 'pending', 'execution') else ('files', 'network', 'ipc'))
    content_groups = (('sockets',) if feature == 'network' else ('file_cache', 'pipes') if feature == 'files' else
                      ('user_buffers',) if feature == 'activity' else
                      ('file_cache', 'pipes') if feature in ('pending', 'execution') else
                      ('file_cache', 'sockets', 'pipes', 'user_buffers'))
    if not manifests and not pids:
        raise AnalysisError('Provide PodDump manifests or explicit host PIDs; whole-node analysis is not a default')
    if physical_sharing and not memory_context:
        raise AnalysisError('Physical sharing requires memory relationship analysis')
    if not 0 <= depth <= 16 or min(max_processes, max_fds, clock_ticks) <= 0:
        raise AnalysisError('Invalid positive limit or depth')
    if not 0 <= payload_bytes <= 65536 or not 1 <= max_activity_nodes <= 1000000:
        raise AnalysisError('Invalid activity payload/node limit')
    if min(max_memory_pages, max_shared_ranges) <= 0:
        raise AnalysisError('Memory page/range limits must be positive')
    if not 1 <= max_pending_nodes <= 1_000_000:
        raise AnalysisError('Invalid pending resource limit')
    if min(max_content_bytes, max_total_content_bytes, max_content_nodes) <= 0 or max_content_nodes > 1_000_000:
        raise AnalysisError('Invalid content byte/node limit')
    if pids is not None and any(not isinstance(p, int) or isinstance(p, bool) or p <= 0 for p in pids):
        raise AnalysisError('Host PIDs must be positive integers')
    dump = Path(dump_path).resolve()
    before = identity.file_identity(dump)
    cache = identity.Cache(Path(cache_dir) if cache_dir else None)
    metadata, adjacent, payload_verified = acquisition_metadata(dump, cache)
    if metadata.get('artifact', dump.name) != dump.name or metadata.get('file_bytes', before['size']) != before['size']:
        raise AnalysisError('Adjacent KernelDump manifest disagrees with input')
    sources, targets = load_manifests(manifests) if manifests else ([], {})
    if pids is not None:
        selected = set(pids)
        if manifests and selected - targets.keys():
            raise AnalysisError(f'PID filter not present in supplied PodDump manifests: {sorted(selected - targets.keys())}')
        targets = {pid: value for pid, value in targets.items() if pid in selected}
    isf = identity.choose_isf(Path(symbols).resolve(), metadata)
    base_layout, base_cached = identity.Layout.load(isf, cache)
    layout, cached = RelationLayout.load(isf, cache) if feature != 'identity' else (base_layout, base_cached)
    activity_layout, activity_cached = None, None
    if activity:
        from kernel_analyzer.relations.process_activity import ActivityLayout; from kernel_analyzer.relations.process_activity import Activity
        activity_layout, activity_cached = ActivityLayout.load(isf, cache, RelationLayout)
    memory_layout, memory_cached = None, None
    if memory_context or execution:
        from kernel_analyzer.relations.memory_context import MemoryLayout; from kernel_analyzer.relations.memory_context import MemoryContext
        memory_layout, memory_cached = MemoryLayout.load(isf, cache, RelationLayout)
    execution_layout, execution_cached = None, None
    if execution:
        from kernel_analyzer.relations.process_execution import ExecutionLayout; from kernel_analyzer.relations.process_execution import Execution
        execution_layout, execution_cached = ExecutionLayout.load(isf, cache, RelationLayout)
    pending_layout, pending_cached = None, None
    if pending_resources:
        from kernel_analyzer.relations.process_pending import PendingLayout; from kernel_analyzer.relations.process_pending import PendingResources
        pending_layout, pending_cached = PendingLayout.load(isf, cache, RelationLayout)
    run_accounting = feature in ('all', 'identity', 'activity', 'execution')
    accounting_layout, accounting_cached = None, None
    if run_accounting:
        from kernel_analyzer.relations.process_accounting import AccountingLayout, ProcessAccounting
        accounting_layout, accounting_cached = AccountingLayout.load(isf, cache, RelationLayout)
    run_vfs_dcache = paths and feature in ('all', 'files')
    vfs_dcache_layout, vfs_dcache_cached = None, None
    if run_vfs_dcache:
        from kernel_analyzer.relations.vfs_dcache import VfsDcacheLayout, VfsDcacheAnalyzer
        vfs_dcache_layout, vfs_dcache_cached = VfsDcacheLayout.load(isf, cache, RelationLayout)
    run_net_topology = feature in ('all', 'network')
    net_topology_layout, net_topology_cached = None, None
    if run_net_topology:
        from kernel_analyzer.relations.network_topology import NetworkTopologyLayout, NetworkTopologyAnalyzer
        net_topology_layout, net_topology_cached = NetworkTopologyLayout.load(isf, cache, RelationLayout)
    run_printk = feature == 'all'
    printk_layout, printk_cached = None, None
    if run_printk:
        from kernel_analyzer.system.printk import PrintkLayout, PrintkAnalyzer
        printk_layout, printk_cached = PrintkLayout.load(isf, cache, RelationLayout)
    memory = identity.SparseLime(dump)
    try:
        kernel, bootstrap_cached = identity.bootstrap(memory, base_layout, cache,
            {'dump': before, 'isf': identity.file_identity(isf)})
        source = metadata.get('source', {})
        if source.get('kernel_banner') and source['kernel_banner'].strip() != base_layout.banner.rstrip(b'\0').decode().strip():
            raise AnalysisError('KernelDump manifest banner disagrees with acquired kernel')
        if source.get('page_offset_base', kernel.direct_base) != kernel.direct_base:
            raise AnalysisError('KernelDump manifest direct map disagrees with acquired kernel')
        process_result = identity.ProcessAnalyzer(kernel, 1_000_000).analyze()
        identity_done = time.perf_counter()
        reader = Reader(kernel, layout)
        catalog = TaskCatalog(reader, process_result)
        resources = FileResources(reader)
        fd_owners = FdOwnership(reader, catalog, resources, max_fds)
        if not need_fd:
            fd_owners.owner_index_complete = None
        connections = ConntrackIndex(reader)
        network = SocketRelations(reader, resources.files, fd_owners.owners, connections.ct_index)
        assembly = RelationAssembly(catalog, resources, fd_owners, network)
        activity_inputs = ActivityInputs(reader, MappingProxyType(catalog.tasks), catalog.threads,
                                        MappingProxyType(fd_owners.tables), MappingProxyType(resources.files), resources.decode_file)
        activity_analyzer = Activity(activity_inputs, activity_layout, max_activity_nodes, payload_bytes,
                                     read_user_arguments=contents) if activity else None
        if need_fd:
            fd_owners.index_owners()
        if need_network:
            network.index_sockets()
        memory_inputs = MemoryInputs(reader, MappingProxyType(catalog.tasks), catalog.threads, resources.path)
        file_inputs = FileInputs(reader, MappingProxyType(resources.files), MappingProxyType(resources.inode_files),
                                resources.decode_file, resources.path, fd_owners.owners, fd_owners.owner_index_complete)
        execution_inputs = ExecutionInputs(**vars(file_inputs), tasks=MappingProxyType(catalog.tasks), threads=catalog.threads)
        pending_inputs = PendingInputs(reader, MappingProxyType(catalog.tasks), catalog.threads,
                                       MappingProxyType(resources.files), MappingProxyType(network.sockets),
                                       resources.decode_file, resources.path, fd_owners.owners,
                                       network.socket_owners, fd_owners.owner_index_complete)
        indexed = time.perf_counter()
        if conntrack:
            connections.index_conntrack()
        elif feature != 'all':
            connections.conntrack['status'] = 'disabled'
        conntrack_done = time.perf_counter()
        requested = sorted(targets if manifests else pids)
        matches = {}
        queue = deque((pid, 0, True) for pid in requested)
        processes, missing, rejected = {}, [], []
        for pid in requested:
            if pid not in catalog.identities:
                missing.append(pid)
                continue
            if manifests:
                matches[pid] = match_manifest(catalog.identities[pid], catalog.evidence[pid],
                                              targets[pid], source, clock_ticks)
                if not any(m['match_status'] == 'matched' for m in matches[pid]):
                    rejected.append(pid)
        truncated = False
        while queue:
            pid, distance, seed = queue.popleft()
            if str(pid) in processes or pid not in catalog.identities:
                continue
            if len(processes) >= max_processes:
                truncated = True
                break
            if seed and pid in rejected:
                processes[str(pid)] = {**catalog.identities[pid], 'status': 'manifest_identity_unverified',
                                       'manifest_matches': matches[pid], 'files': [], 'network': [], 'ipc': []}
                continue
            value = assembly.process(pid, paths, resource_groups)
            if activity_analyzer:
                value.update(activity_analyzer.run(pid, value))
            if feature == 'activity':
                # Only resources named by the current calls belong in this result.
                current_files = {target['file_address']
                    for thread in value.get('activity', {}).get('threads', [])
                    for target in (thread.get('wait_target') or {}, thread.get('directory_fd') or {})
                    if target.get('file_address')}
                current_files.update(target['file_address']
                    for thread in value.get('activity', {}).get('threads', [])
                    for target in thread.get('syscall_details', {}).get('fd_links', []) if target.get('file_address'))
                current = assembly.process(pid, paths, file_addresses=current_files)
                activity_analyzer.populate_resources(current)
                for group in ('files', 'network', 'ipc'):
                    value[group] = current[group]
                value['errors'] = value.get('errors', []) + current['errors']
                value['status'] = 'partial' if value['errors'] or value.get('status') == 'partial' else current['status']
            value['target'] = seed
            value['distance_from_target'] = distance
            value['manifest_matches'] = matches.get(pid, [])
            value['related_pids'] = []
            neighbors, expansion_neighbors = set(), set()
            for group in ('files', 'network', 'ipc'):
                for item in value[group]:
                    owners = item.get('same_open_file_owners', []) + item.get('same_inode_owners', [])
                    for peer in item.get('peers', []):
                        owners += peer['owners']
                    for ct in item.get('conntrack', []):
                        for peer in ct['peer_candidates']:
                            owners += peer['owners']
                    for flow in item.get('mptcp_subflows', []):
                        owners += flow['remote_processes']
                    # Endpoint-only candidates do not drive automatic expansion.
                    found = {o['pid'] for o in owners if o['pid'] != pid}
                    neighbors.update(found)
                    # Device nodes/directories can be shared by almost every
                    # process. Show their owners without expanding the whole node.
                    if group != 'files' or item.get('kind') == 'regular':
                        expansion_neighbors.update(found)
            for thread in value.get('activity', {}).get('threads', []):
                call_targets = list(thread.get('target_processes') or [])
                call_targets.extend(target for link in thread.get('syscall_details', {}).get('process_links', [])
                                    for target in link.get('targets', []) if target.get('pid') is not None)
                for target in call_targets:
                    other = target['pid']
                    if other != pid:
                        neighbors.add(other)
                        expansion_neighbors.add(other)
            value['related_pids'] = sorted(neighbors)
            processes[str(pid)] = value
            if distance < depth:
                queue.extend((other, distance + 1, False) for other in sorted(expansion_neighbors))
        relations_done = time.perf_counter()
        pending_analyzer, pending_scope = None, {'enabled': False}
        pending_files, execution_files = {}, {}
        if pending_resources:
            pending_analyzer = PendingResources(pending_inputs, pending_layout, max_pending_nodes, payload_bytes, paths)
            pending_result = pending_analyzer.run(processes)
            apply_stage(processes, pending_result)
            pending_scope, pending_files = pending_result['scope'], pending_result['files']
        pending_done = time.perf_counter()
        memory_analyzer, memory_scope = None, {'enabled': False}
        if memory_context:
            memory_analyzer = MemoryContext(memory_inputs, memory_layout, max_memory_pages, max_shared_ranges, paths=paths)
            memory_result = memory_analyzer.run(processes, physical=physical_sharing)
            apply_stage(processes, memory_result)
            memory_scope = memory_result['scope']
        memory_done = time.perf_counter()
        execution_analyzer, execution_scope = None, {'enabled': False}
        if execution:
            mappings = memory_analyzer or MemoryContext(memory_inputs, memory_layout, paths=paths)
            execution_analyzer = Execution(execution_inputs, execution_layout, mappings.get_mapping, paths)
            execution_result = execution_analyzer.run(processes)
            apply_stage(processes, execution_result)
            execution_scope, execution_files = execution_result['scope'], execution_result['files']
        execution_done = time.perf_counter()
        from kernel_analyzer.relations.process_files import build_file_mappings
        mapping_reader = (memory_analyzer.snapshot() if memory_analyzer else mappings.snapshot() if execution else
            MappingSnapshot({}, {}, paths, ()))
        file_mappings, file_mapping_scope = (build_file_mappings(file_inputs, mapping_reader, processes,
            [pending_files, execution_files], node_scope=bool(memory_context))
            if feature not in ('identity', 'network', 'pending') else ({}, {'enabled': False}))
        if activity_analyzer:
            apply_stage(processes, link_call_memory(processes, mapping_reader))
        file_mapping_scope['enabled'] = bool(memory_context or execution)
        mappings_done = time.perf_counter()
        accounting_scope = {'enabled': False}
        if run_accounting:
            accounting_analyzer = ProcessAccounting(reader, accounting_layout, catalog.tasks, fd_owners.tables,
                                                    fd_owners.process_tables, resources.files, resources.path)
            accounting_result = accounting_analyzer.run(processes)
            apply_stage(processes, accounting_result)
            accounting_scope = accounting_result['scope']
        vfs_dcache_scope = {'enabled': False}
        if run_vfs_dcache:
            vfs_dcache_analyzer = VfsDcacheAnalyzer(reader, vfs_dcache_layout, isf_path=isf, cache=cache,
                                                    recover_closed_contents=contents)
            vfs_dcache_result = vfs_dcache_analyzer.run(processes, catalog.tasks)
            apply_stage(processes, vfs_dcache_result)
            vfs_dcache_scope = vfs_dcache_result['scope']
        net_topology_scope = {'enabled': False}
        net_environment = None
        if run_net_topology:
            net_topo_analyzer = NetworkTopologyAnalyzer(reader, net_topology_layout)
            net_topo_stage, net_environment = net_topo_analyzer.run(processes, catalog.tasks, network.socket_owners)
            apply_stage(processes, net_topo_stage)
            net_topology_scope = net_topo_stage['scope']
        printk_summary = None
        if run_printk:
            printk_res = PrintkAnalyzer(reader, printk_layout).run()
            printk_summary = {
                'status': printk_res.get('status'),
                'format': printk_res.get('format'),
                'recovered_records_count': printk_res.get('recovered_records_count', 0),
                'forensic_alerts_count': printk_res.get('forensic_alerts_count', 0),
                'forensic_alerts': printk_res.get('forensic_alerts', []),
                'recent_records': printk_res.get('records', [])[-50:],
            }
        content_result = recover_contents(reader, isf, cache, processes,
            [file_mappings.get('files', {}), pending_files, execution_files], max_content_bytes,
            max_total_content_bytes, max_content_nodes, content_groups) if contents else None
        content_scope = None
        if contents:
            records = [record for group in ('file_cache', 'sockets', 'pipes') for record in content_result.get(group, {}).values()]
            records += [record for group in content_result.get('user_buffers', {}).values() for record in group.values()]
            incomplete = sum(bool(record.get('errors') or record.get('byte_limit_reached') or
                record.get('complete_file_bytes') is False or record.get('status') == 'partial') for record in records)
            content_scope = {'enabled': True, **content_result['limits'], 'records': len(records),
                             'incomplete_records': incomplete, 'status': 'partial' if incomplete else 'read_in_source_scope'}
        finished = time.perf_counter()
        if identity.file_identity(dump) != before:
            raise AnalysisError('Input dump changed during analysis')
        for pid in missing:
            processes[str(pid)] = {'host_pid': pid, 'target': True, 'status': 'not_found_in_task_walk',
                                   'manifest_inputs': targets.get(pid, [])}
        errors = fd_owners.errors
        partial = bool(missing or rejected or truncated or errors or (need_fd and not fd_owners.owner_index_complete) or
                       (content_scope and content_scope['status'] == 'partial') or
                       process_result['status'] != 'complete' or any(p['status'] == 'partial' for p in processes.values()) or
                       any(p.get('activity', {}).get('status') == 'partial' for p in processes.values()) or
                       memory_scope.get('status') == 'partial' or
                       pending_scope.get('status') == 'partial' or
                       execution_scope.get('status') == 'partial' or
                       file_mapping_scope.get('status') == 'partial' or
                       any(v['errors'] for v in resources.files.values()) or
                       any(v['errors'] for v in network.sockets.values()) or
                       (conntrack and connections.conntrack['status'] != 'complete_in_hash'))
        return {'schema_version': 1, 'status': 'partial' if partial else 'analyzed_in_supported_scope',
                'activity_file_index': activity_analyzer.referenced_files if activity_analyzer else {},
                **({'analysis_feature': feature} if feature != 'all' else {}),
                **({'contents': content_result} if contents else {}),
                **({'network_environment': net_environment} if net_environment is not None else {}),
                **({'printk_summary': printk_summary} if printk_summary is not None else {}),
                'processes': dict(sorted(processes.items(), key=lambda x: int(x[0]))),
                'pending_file_index': pending_files,
                'execution_file_index': execution_files,
                'file_mapping_index': file_mappings,
                'process_index': {str(pid): {**value, 'start_boottime_ns': catalog.evidence[pid].get('start_boottime_ns'),
                                              'task_address': catalog.evidence[pid]['task_address']}
                                  for pid, value in catalog.identities.items()},
                'input': {'kernel': before, 'kernel_manifest': str(adjacent) if adjacent and adjacent.name == 'manifest.json' else None,
                          'collection_record': str(adjacent) if adjacent and adjacent.name == 'collection.json' else None,
                          'poddump_manifests': sources, 'isf': str(isf), 'clock_ticks_per_second': clock_ticks,
                          'clock_ticks_source': 'argument',
                          'kernel_sha256_verified': payload_verified,
                          'capture': {'node': source.get('node'), 'boot_id': source.get('boot_id'),
                                      'sha256': metadata.get('lime_sha256'),
                                      'sha256_verified': payload_verified,
                                      'atomic': metadata.get('atomic', False),
                                      'start_ns': metadata.get('start_ns'), 'end_ns': metadata.get('end_ns'),
                                      'timebase': metadata.get('timebase'),
                                      'metadata_origin': metadata.get('metadata_origin', 'kernel_manifest')}},
                'scope': {'target_pids': requested, 'missing_pids': missing, 'identity_rejected_pids': rejected,
                          'owner_index_complete': fd_owners.owner_index_complete,
                          'tasks': len(catalog.identities), 'threads': fd_owners.thread_count if need_fd else None,
                          'unique_fd_tables': len(fd_owners.tables) if need_fd else None,
                          'unique_files': len(resources.files) if need_fd or memory_context else None,
                          'unique_sockets': len(network.sockets) if need_network else None, 'expansion_depth': depth,
                          'max_processes': max_processes, 'expansion_truncated': truncated,
                          'conntrack': connections.conntrack,
                          'memory': memory_scope,
                          'pending_resources': pending_scope,
                          'execution': execution_scope,
                          'file_mappings': file_mapping_scope,
                          'accounting': accounting_scope,
                          'vfs_dcache': vfs_dcache_scope,
                          'network_topology': net_topology_scope,
                          **({'contents': content_scope} if contents else {}),
                          'activity': {'enabled': activity, 'payload_prefix_limit': payload_bytes,
                                       'max_nodes_per_resource': max_activity_nodes,
                                       'pid_target_index_errors': activity_analyzer.pid_target_errors if activity_analyzer else [],
                                       'stats': activity_analyzer.stats if activity_analyzer else {}},
                          'resource_decode_errors': [v for v in resources.files.values() if v['errors']],
                          'socket_decode_errors': [v for v in network.sockets.values() if v['errors']]},

                'errors': errors, 'owner_index_errors': {str(k): v for k, v in fd_owners.process_errors.items() if v},
                'identity_errors': process_result['errors'], 'warnings': cache.warnings,
                'stats': {'isf_cache_hit': base_cached and cached, 'bootstrap_cache_hit': bootstrap_cached,
                          'activity_isf_cache_hit': activity_cached,
                          'memory_isf_cache_hit': memory_cached,
                          'pending_isf_cache_hit': pending_cached,
                          'execution_isf_cache_hit': execution_cached,
                          'accounting_isf_cache_hit': accounting_cached,
                          'vfs_dcache_isf_cache_hit': vfs_dcache_cached,
                          'net_topology_isf_cache_hit': net_topology_cached,
                          'printk_isf_cache_hit': printk_cached,
                          'page_table_walks': reader.pt_walks, **memory.stats,
                          'seconds': {'setup_identity': identity_done - started,
                                      'owner_index': indexed - identity_done,
                                      'conntrack': conntrack_done - indexed,
                                      'relations': relations_done - conntrack_done,
                                      'pending_resources': pending_done - relations_done,
                                      'memory_context': memory_done - pending_done,
                                      'execution': execution_done - memory_done,
                                      'file_mappings': mappings_done - execution_done,
                                      **({'contents': finished - mappings_done} if contents else {}),
                                      'activity_in_relations': activity_analyzer.seconds if activity_analyzer else 0,
                                      'total': finished - started}}}
    finally:
        memory.close()
