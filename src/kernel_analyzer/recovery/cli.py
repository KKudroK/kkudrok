"""File listing/export and explicit FD/VMA verification commands."""
import sys
from .file_selection import cli


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ('process-maps', 'process-fds', 'link-processes', 'verify'):
        import importlib
        modes = {'process-maps':'kernel_analyzer.common.vma_records',
                 'process-fds':'kernel_analyzer.common.fd_records',
                 'link-processes':'kernel_analyzer.recovery.file_process_links',
                 'verify':'kernel_analyzer.recovery.verification'}
        module = importlib.import_module(modes[args.pop(0)])
        previous = sys.argv
        try:
            sys.argv = [module.__file__, *args]
            return module.main()
        finally:
            sys.argv = previous
    return cli(args)
