"""CLI argument handling only; analysis and queries call the public SDK."""

import argparse
import shutil
import sqlite3
import sys
from pathlib import Path

from . import __version__, sdk
from .presentation.renderers import render, render_json
from .presentation.terminal import ProgressDisplay, error_message, paint, supports_color
from .sdk.contracts import AnalysisRequest, QueryFilter, ReadRequest
from .sdk.util import SDKError


def number(value):
    try:
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Enter an integer or a hexadecimal address starting with 0x.") from exc


def parser():
    def display_options(command):
        command.add_argument(
            "--color",
            choices=("auto", "always", "never"),
            default=argparse.SUPPRESS,
            help="Terminal colors (default: auto; also respects NO_COLOR)",
        )

    p = argparse.ArgumentParser(
        prog="kkudrok",
        description="Offline Kubernetes memory forensics. Analyze captures and query saved evidence.",
        formatter_class=lambda prog: argparse.HelpFormatter(
            prog, max_help_position=28, width=min(shutil.get_terminal_size().columns, 100)
        ),
        epilog="Start with: kkudrok analyze --help | Explore results: kkudrok show --help",
    )
    p.set_defaults(color="auto")
    display_options(p)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("analyze", help="Validate captures, run analyzers and save a new result bundle")
    display_options(a)
    a.add_argument(
        "--kernel-dump",
        type=Path,
        action="append",
        required=True,
        help="Path to KernelDump directory (repeat for multi-node cluster analysis)",
    )
    a.add_argument(
        "--isf",
        type=Path,
        action="append",
        default=[],
        help="ISF JSON file or symbols directory (shared or one per --kernel-dump)",
    )
    a.add_argument(
        "--pod-manifest",
        type=Path,
        action="append",
        default=[],
        help="Optional PodDump manifest.json path(s); omit for kernel-only mode",
    )
    a.add_argument("--pod-core-dir", type=Path, action="append", default=[])
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--timeout", type=float, help="Per-analyzer worker timeout in seconds")
    a.add_argument("--verify-hashes", action="store_true", help="Verify full SHA-256 hashes of inputs (slower)")
    a.add_argument("--json", action="store_true")
    a.add_argument("--quiet", action="store_true", help="Suppress progress output")
    s = sub.add_parser("show", help="Explore saved evidence; explicitly save file contents with --save-to")
    s.add_argument("--out", dest="parent_out", type=Path, help=argparse.SUPPRESS)
    s.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    s.set_defaults(category="overview")
    display_options(s)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--out", type=Path, default=None, help="Path to saved analysis output directory")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Output results in JSON format")
    display_options(common)

    pagination = argparse.ArgumentParser(add_help=False, parents=[common])
    pagination.add_argument("--limit", type=int, default=100, help="Maximum number of records to return (default: 100)")
    pagination.add_argument("--offset", type=int, default=0, help="Offset to begin listing records (default: 0)")

    show_sub = s.add_subparsers(dest="category", metavar="<view>")

    hidden_views = {"resource", "capabilities"}
    for view, help_text in (
        ("process", "Inspect a process and its resources"),
        ("resource", None),
        ("code", "Browse saved code forms and their origins"),
        ("objects", "Browse runtime objects when connected"),
        ("find", "Find names and paths in saved evidence"),
        ("capabilities", None),
    ):
        parser_kwargs = {"parents": [pagination]}
        if view not in hidden_views and help_text is not None:
            parser_kwargs["help"] = help_text
        command = show_sub.add_parser(view, **parser_kwargs)
        command.add_argument(
            "--engine", choices=("kernel", "runtime", "core"), help="Filter observations by source (default: all)"
        )
        if view == "find":
            command.add_argument("search_text")
        elif view != "capabilities":
            command.add_argument(
                "selector",
                nargs=None if view == "process" else "?",
                help="ID from a list; process also accepts a host PID",
            )
        if view in ("code", "objects", "process"):
            command.add_argument(
                "--all",
                dest="show_all",
                action="store_true",
                help="Include runtime stdlib/boilerplate entries",
            )
        if view == "process":
            command.add_argument(
                "section",
                nargs="?",
                choices=(
                    "fd",
                    "fds",
                    "threads",
                    "sockets",
                    "memory",
                    "calls",
                    "ipc",
                    "network",
                    "identity",
                    "execution",
                    "isolation",
                    "memfd",
                    "terminal",
                    "code",
                    "objects",
                    "goroutines",
                    "frames",
                    "types",
                    "tasks",
                ),
            )
            command.add_argument("selected_fd", nargs="?", type=str, metavar="FD", help="FD number for the fd section")
        if view == "code":
            command.add_argument(
                "section", nargs="?", choices=("asm", "pseudo", "source", "bytes", "bytecode", "evidence", "control_flow")
            )

    show_sub.add_parser(
        "summary", parents=[common], help="Show overall run status, engine results, and resource statistics"
    )

    p_pods = show_sub.add_parser(
        "pods", parents=[pagination], help="List all active/target/dead Pods across kernels or inspect one via --uid"
    )
    p_pods.add_argument("--uid", "--pod-uid", dest="pod_uid", help="Inspect detailed vertical/horizontal evidence for Pod UID")
    p_pods.add_argument("--state", choices=("active", "target", "dead"), help="Filter Pods by lifecycle/capture state")
    p_pods.add_argument("--node", "--node-name", dest="node_name", help="Filter Pods by capture node name")
    p_pods.add_argument("--detail", action="store_true", help="Include raw argv/environ and detailed file/FD listings")

    p_pod = show_sub.add_parser(
        "pod", parents=[pagination], help="Inspect vertical, horizontal, SLAB, and memory-only evidence for one Pod (or 'cri')"
    )
    p_pod.add_argument("selector", nargs="?", metavar="UID_OR_NS/NAME", help="Pod UID, prefix, or namespace/name")
    p_pod.add_argument("section", nargs="?", choices=("cri",), help="Optional legacy 'cri' section")
    p_pod.add_argument("--uid", "--pod-uid", dest="pod_uid", help="Select by exact Pod UID")
    p_pod.add_argument("--detail", action="store_true", help="Include unmasked environ and full open file list")

    show_sub.add_parser("nodes", parents=[common], help="List analyzed capture nodes, kernels, policies, and Pod counts")

    p_between = show_sub.add_parser(
        "between", parents=[common], help="Show observed network, NAT, sequence, and kernel-object relations between two Pods"
    )
    p_between.add_argument("pod_a", help="First Pod UID or namespace/name")
    p_between.add_argument("pod_b", help="Second Pod UID or namespace/name")

    p_net = show_sub.add_parser(
        "net", parents=[pagination], help="Show Kubernetes sockets, conntrack NAT, TIME_WAIT, and unread/unsent buffers"
    )
    p_net.add_argument("--uid", "--pod-uid", dest="pod_uid", help="Filter by Pod UID")
    p_net.add_argument("--unconsumed-only", action="store_true", help="Show only sockets with unread/unsent buffers or payload")

    p_tl = show_sub.add_parser(
        "timeline", parents=[pagination], help="Show multi-clock timeline (per-node KERN_BOOT_NS separated from CAPTURE_UTC)"
    )
    p_tl.add_argument("--uid", "--pod-uid", dest="pod_uid", help="Filter SLAB task events by Pod UID")
    p_tl.add_argument("--node", "--node-name", dest="node_name", help="Filter by node name")
    p_tl.add_argument(
        "--all",
        dest="show_all",
        action="store_true",
        help="Include all host and boot timeline events without burst collapsing",
    )

    p_proc = show_sub.add_parser(
        "processes", parents=[pagination], help="Query process tree and inspect task descriptors"
    )
    p_proc.add_argument("--pid", type=int, help="Filter by host PID")
    p_proc.add_argument("--target-id", help="Filter by target identifier (e.g. pid:run_id)")
    p_proc.add_argument("--pod-uid", help="Filter by Kubernetes Pod UID")
    p_proc.add_argument("--container-id", help="Filter by container ID")
    p_proc.add_argument("--tree", action="store_true", help="Render as hierarchical process tree")
    p_proc.add_argument("--detail", action="store_true", help="Include raw process descriptors")

    p_fds = show_sub.add_parser("fds", parents=[pagination], help="Query open file descriptors")
    p_fds.add_argument("--pid", type=int, help="Filter by host PID")
    p_fds.add_argument("--fd", type=int, help="Filter by file descriptor number")
    p_fds.add_argument("--target-id", help="Filter by target identifier")
    p_fds.add_argument("--pod-uid", help="Filter by Pod UID")
    p_fds.add_argument("--container-id", help="Filter by container ID")
    p_fds.add_argument("--detail", action="store_true")
    p_fds.add_argument("--contents", action="store_true")

    p_sock = show_sub.add_parser(
        "sockets", parents=[pagination], help="Query network sockets, endpoints, and queue states"
    )
    p_sock.add_argument("--pid", type=int, help="Filter by host PID")
    p_sock.add_argument("--protocol", help="Filter by protocol (e.g. tcp, udp, unix, netlink)")
    p_sock.add_argument("--ip", help="Filter by local or remote IP address")
    p_sock.add_argument("--port", type=int, help="Filter by port number")
    p_sock.add_argument("--detail", action="store_true")
    p_sock.add_argument("--contents", action="store_true", help="Preview saved queue payload bytes")

    p_files = show_sub.add_parser("files", parents=[pagination], help="Query recovered and page-cache cached files")
    p_files.add_argument("selector", nargs="?", metavar="ID", help="File ID from the saved list")
    p_files.add_argument("--save-to", type=Path, help="Save this file's captured bytes to a new directory")
    p_files.add_argument("--kernel-dump", type=Path, help="Original KernelDump location if moved; used with --save-to")
    p_files.add_argument("--path-contains", help="Filter paths containing substring")
    p_files.add_argument("--inode", help="Filter by inode address in hex")
    p_files.add_argument("--uid", "--pod-uid", dest="pod_uid", help="Filter Kubernetes files/residuals by Pod UID")
    p_files.add_argument("--unlinked-only", action="store_true", help="Show only unlinked/deleted (nlink=0) open or cached files")
    p_files.add_argument("--memfd-only", action="store_true", help="Show only memfd anonymous memory files")
    p_files.add_argument("--detail", action="store_true", help="Include page-cache extent details")
    p_files.add_argument("--contents", action="store_true", help="Include file extent contents if recovered")

    p_threads = show_sub.add_parser("threads", parents=[pagination], help="Query kernel threads and task IDs")
    p_threads.add_argument("--pid", type=int, help="Filter by host PID")
    p_threads.add_argument("--tid", type=int, help="Filter by thread ID (TID)")
    p_threads.add_argument("--target-id", help="Filter by target identifier")
    p_threads.add_argument("--pod-uid", help="Filter by Pod UID")
    p_threads.add_argument("--container-id", help="Filter by container ID")
    p_threads.add_argument("--detail", action="store_true")

    show_sub.add_parser("printk", parents=[pagination], help="Query kernel log ring buffer (dmesg)")

    p_go = show_sub.add_parser("goroutines", parents=[pagination], help="Query runtime goroutines and stack frames")
    p_go.add_argument("--status", help="Filter by goroutine state")
    p_go.add_argument("--goid", type=int, help="Filter by goroutine ID")
    p_go.add_argument("--pid", type=int, help="Filter by host PID")
    p_go.add_argument("--target-id", help="Filter by target identifier")

    p_addr = show_sub.add_parser(
        "address", parents=[common], help="Translate or query memory at a specific virtual address"
    )
    p_addr.add_argument("--va", type=number, required=True, help="Virtual address to inspect")
    p_addr.add_argument("--size", type=number, default=64, help="Number of bytes to inspect (default: 64)")
    p_addr.add_argument(
        "--space",
        choices=("process_virtual", "physical", "kernel_virtual", "user_virtual_via_kernel"),
        help="Address space",
    )
    p_addr.add_argument("--pgd", type=number, help="Physical root of the user page table")
    p_addr.add_argument("--input-id", help="Input ID of the memory dump")
    p_addr.add_argument("--pid", type=int, help="Host PID associated with the virtual address")
    p_addr.add_argument("--target-id", help="Target ID associated with the virtual address")

    p_ptr = show_sub.add_parser("raw_pointer", parents=[common])
    p_ptr.add_argument("--pointer", required=True, help="JSON Pointer RFC 6901")
    p_ptr.add_argument("--detail-file", required=True, help="Relative path to registered artifact file")

    show_sub.add_parser("diagnostics", parents=[pagination])
    show_sub.add_parser("artifacts", parents=[pagination])

    p_reads = show_sub.add_parser("memory_reads", parents=[pagination])
    p_reads.add_argument("--input-id", help="Filter by memory input ID")

    p_clust = show_sub.add_parser(
        "cluster", parents=[common], help="Correlate multiple node analysis results across the Kubernetes cluster"
    )
    p_clust.add_argument("nodes", nargs="*", type=Path, help="Paths to individual node analysis directories")
    p_clust.add_argument("--nodes", dest="named_nodes", nargs="+", type=Path, help="Paths to individual node analysis directories")
    i = sub.add_parser(
        "inspect", help="Identify the runtime of each PodDump Core (Go, Rust or native C/C++) without analyzing"
    )
    display_options(i)
    i.add_argument("--pod-manifest", type=Path, action="append", required=True)
    i.add_argument("--pod-core-dir", type=Path, action="append", default=[])
    i.add_argument("--json", action="store_true")
    r = sub.add_parser("read-memory", help="Read original memory and save bytes, provenance and missing ranges")
    display_options(r)
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--input-id", required=True)
    r.add_argument(
        "--space", choices=("process_virtual", "physical", "kernel_virtual", "user_virtual_via_kernel"), required=True
    )
    r.add_argument("--address", type=number, required=True)
    r.add_argument("--size", type=number, default=64)
    r.add_argument("--pgd", type=number)
    r.add_argument("--json", action="store_true")
    return p


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    args = parser().parse_args(argv)
    colored = supports_color(sys.stdout, args.color)
    try:
        if args.command == "analyze":
            kernel_dumps = list(args.kernel_dump)
            isf_args = list(args.isf or [])
            if not isf_args:
                raise SDKError("missing_argument", "--isf is required (pass one shared ISF/symbol directory or one per --kernel-dump).")
            if len(isf_args) == 1:
                isf_per_kernel = [isf_args[0]] * len(kernel_dumps)
            elif len(isf_args) == len(kernel_dumps):
                isf_per_kernel = isf_args
            else:
                raise SDKError("invalid_argument", "--isf count must be 1 or match the number of --kernel-dump flags.")

            progress = ProgressDisplay(color=args.color, quiet=args.quiet or args.json)
            try:
                progress.start(("runtime", "kernel"), header=not args.json)
                progress({"stage": "validating_inputs", "node_count": len(kernel_dumps)})
                if len(kernel_dumps) >= 2:
                    from .sdk.runner.cluster_pipeline import analyze_cluster

                    result = analyze_cluster(
                        list(zip(kernel_dumps, isf_per_kernel)),
                        list(args.pod_manifest),
                        list(args.pod_core_dir),
                        args.out,
                        verify_hashes=bool(getattr(args, "verify_hashes", False)),
                        timeout_seconds=args.timeout,
                        progress=progress,
                    )
                else:
                    from kernel_analyzer.common.capture import DumpCase
                    from kernel_analyzer.relations.kernel_io import choose_isf

                    isf_path = Path(isf_per_kernel[0]).resolve(strict=True)
                    if isf_path.is_dir():
                        case = DumpCase(kernel_dumps[0], verify_hashes=False)
                        try:
                            isf_path = choose_isf(isf_path, case.manifest)
                        finally:
                            case.close()
                    req = AnalysisRequest(
                        kernel_dumps[0],
                        isf_path,
                        tuple(args.pod_manifest),
                        tuple(args.pod_core_dir),
                        args.out,
                        verify_hashes=bool(getattr(args, "verify_hashes", False)),
                        timeout_seconds=args.timeout,
                        allow_empty_pods=True,
                    )
                    result = sdk.analyze(req, progress=progress)
            except BaseException as exc:
                progress({"stage": "failed", "code": getattr(exc, "code", type(exc).__name__)})
                raise
            finally:
                progress.close()
            summary = None if args.json else sdk.get_run_status(result.output_dir)
            print(
                render_json(result)
                if args.json
                else render(result, color=colored, summary=summary, elapsed=progress.elapsed)
            )
            status = result.status
        elif args.command == "inspect":
            from .presentation.inspect import render_inspection

            result = sdk.inspect_runtimes(tuple(args.pod_manifest), tuple(args.pod_core_dir))
            print(render_json(result) if args.json else render_inspection(result, colored))
            status = result["status"]
        elif args.command == "read-memory":
            result = sdk.read_memory(
                args.out, ReadRequest(args.input_id, args.space, args.address, args.size, args.pgd)
            )
            print(render_json(result) if args.json else render(result, color=colored))
            status = result.status
        else:
            if (args.category == "process" and getattr(args, "selected_fd", None) is not None
                    and args.section != "fd"):
                raise SDKError("unexpected_selection", "An additional selection belongs to fd.")
            if getattr(args, "tree", False) and args.category != "processes":
                raise SDKError("invalid_tree_category", "Use --tree with the processes query.")
            if args.category == "cluster":
                from .presentation.cluster import render_cluster, render_cluster_json
                from .sdk.query.cluster import query_cluster

                target_nodes = list(getattr(args, "named_nodes", None) or []) + list(getattr(args, "nodes", None) or [])
                out = getattr(args, "out", None) or getattr(args, "parent_out", None)
                if out is not None and out not in target_nodes:
                    target_nodes.append(out)
                if not target_nodes:
                    raise SDKError("missing_argument", "Provide at least two node analysis directories.")
                res = query_cluster(target_nodes)
                print(render_cluster_json(res) if getattr(args, "json", False) else render_cluster(res, color=colored))
                return 0
            out = getattr(args, "out", None) or getattr(args, "parent_out", None)
            if out is None:
                raise SDKError("missing_argument", "--out is required.")
            if args.category in ("nodes", "between", "net", "timeline") or (
                args.category == "pod" and getattr(args, "section", None) != "cri"
            ) or (
                args.category == "pods"
                and (
                    getattr(args, "pod_uid", None) is not None
                    or getattr(args, "state", None) is not None
                    or getattr(args, "node_name", None) is not None
                )
            ) or (
                args.category == "files"
                and (
                    getattr(args, "unlinked_only", False)
                    or getattr(args, "memfd_only", False)
                    or getattr(args, "pod_uid", None) is not None
                )
            ):
                from .sdk.query.k8s_views import query_between, query_files, query_net, query_nodes, query_timeline
                from .sdk.query.pods import query_pod_detail, query_pods
                from .sdk.query.reader import ResultReader

                with ResultReader(out) as reader:
                    run_status = reader.conn.execute("SELECT overall_status FROM analysis_runs").fetchone()[0]
                    if args.category == "pods":
                        if getattr(args, "pod_uid", None) is not None and getattr(args, "state", None) is None and getattr(args, "node_name", None) is None and reader.version >= 4:
                            result = query_pod_detail(reader, pod_uid=args.pod_uid, run_status=run_status)
                        else:
                            filt = QueryFilter(out, "pods", pod_uid=getattr(args, "pod_uid", None), limit=args.limit, offset=args.offset)
                            result = query_pods(reader, filt, run_status, state_filter=getattr(args, "state", None), node_filter=getattr(args, "node_name", None))
                    elif args.category == "pod":
                        result = query_pod_detail(reader, selector=getattr(args, "selector", None), pod_uid=getattr(args, "pod_uid", None), run_status=run_status)
                    elif args.category == "nodes":
                        result = query_nodes(reader, run_status)
                    elif args.category == "between":
                        result = query_between(reader, args.pod_a, args.pod_b, run_status)
                    elif args.category == "net":
                        result = query_net(
                            reader,
                            run_status,
                            pod_uid=getattr(args, "pod_uid", None),
                            unconsumed_only=bool(getattr(args, "unconsumed_only", False)),
                            limit=getattr(args, "limit", None),
                            offset=int(getattr(args, "offset", 0) or 0),
                        )
                    elif args.category == "files":
                        result = query_files(
                            reader,
                            run_status,
                            pod_uid=getattr(args, "pod_uid", None),
                            unlinked_only=bool(getattr(args, "unlinked_only", False)),
                            memfd_only=bool(getattr(args, "memfd_only", False)),
                            limit=getattr(args, "limit", None),
                            offset=int(getattr(args, "offset", 0) or 0),
                        )
                    else:
                        result = query_timeline(
                            reader,
                            run_status,
                            pod_uid=getattr(args, "pod_uid", None),
                            node_name=getattr(args, "node_name", None),
                            show_all=bool(getattr(args, "show_all", False)),
                            limit=getattr(args, "limit", None),
                            offset=int(getattr(args, "offset", 0) or 0),
                        )
                print(
                    render_json(result)
                    if getattr(args, "json", False)
                    else render(result, detail=getattr(args, "detail", False), color=colored)
                )
                return 0 if result.run_status == "complete" else 1 if result.run_status == "failed" else 2
            if args.category == "files" and (args.save_to is not None or args.kernel_dump is not None):
                if args.save_to is None or args.selector is None:
                    raise SDKError("missing_save_selection", "Use show files ID --save-to DIRECTORY.")
                if args.path_contains is not None or args.inode is not None or args.offset != 0 or args.limit != 100:
                    raise SDKError("conflicting_save_filters", "Save by file ID without search or pagination options.")
                result = sdk.save_file(out, args.selector, args.save_to, kernel_dump_dir=args.kernel_dump,
                                       include_contents=args.contents)
                from .presentation.recovery import render_file_save

                print(render_json(result) if getattr(args, "json", False) else render_file_save(result, colored))
                return 0
            req = QueryFilter(
                out,
                args.category or "overview",
                target_id=getattr(args, "target_id", None),
                host_pid=getattr(args, "pid", None),
                pod_uid=getattr(args, "pod_uid", None),
                container_id=getattr(args, "container_id", None),
                fd_number=(
                    number(args.selected_fd)
                    if args.category == "process" and args.section == "fd" and getattr(args, "selected_fd", None) is not None
                    else getattr(args, "fd", None)
                ),
                address=getattr(args, "va", None),
                size=getattr(args, "size", 64),
                goroutine_status=getattr(args, "status", None),
                goid=getattr(args, "goid", None),
                json_pointer=getattr(args, "pointer", None),
                detail_file=getattr(args, "detail_file", None),
                include_raw_detail=getattr(args, "detail", False),
                include_contents=getattr(args, "contents", False),
                include_related_resources=getattr(args, "tree", False),
                path_contains=getattr(args, "path_contains", None),
                inode_address=getattr(args, "inode", None),
                protocol=getattr(args, "protocol", None),
                ip=getattr(args, "ip", None),
                port=getattr(args, "port", None),
                thread_id=getattr(args, "tid", None),
                limit=getattr(args, "limit", 100),
                offset=getattr(args, "offset", 0),
                input_id=getattr(args, "input_id", None),
                address_space=getattr(args, "space", None),
                mm_pgd_physical=getattr(args, "pgd", None),
                engine=getattr(args, "engine", None),
                selector=getattr(args, "selector", None),
                section=getattr(args, "section", None),
                search_text=getattr(args, "search_text", None),
                show_all=bool(getattr(args, "show_all", False)),
            )
            if args.category == "summary" and not (out / "analysis.db").is_file():
                if any(
                    getattr(args, k, None) is not None
                    for k in (
                        "pid",
                        "fd",
                        "tid",
                        "target_id",
                        "pod_uid",
                        "container_id",
                        "va",
                        "pointer",
                        "input_id",
                        "space",
                        "pgd",
                    )
                ):
                    raise SDKError("unsupported_filter", "The summary query does not accept target filters.")
                result = sdk.get_run_status(out)
            else:
                result = sdk.query(req)
            print(
                render_json(result)
                if getattr(args, "json", False)
                else render(
                    result,
                    tree=getattr(args, "tree", False),
                    detail=getattr(args, "detail", False) or getattr(args, "contents", False),
                    color=colored,
                )
            )
            status = result.run_status
        return 0 if status == "complete" else 1 if status == "failed" else 2
    except KeyboardInterrupt:
        print("Analysis interrupted.", file=sys.stderr)
        return 130
    except (SDKError, OSError, ValueError, RuntimeError, KeyError, sqlite3.Error) as exc:
        value = {"status": "failed", "code": getattr(exc, "code", type(exc).__name__), "message": str(exc)}
        if getattr(args, "json", False):
            print(render_json(value))
        else:
            print(
                paint("ERROR", "red", supports_color(sys.stderr, args.color))
                + f" [{value['code']}] "
                + error_message(exc),
                file=sys.stderr,
            )
        return 1


if __name__ == "__main__":
    sys.exit(main())
