"""Visible, configurable analysis bounds; reaching a bound remains partial."""
import argparse

CODE_LIMITS = {'max_pages_per_vma': 16384, 'max_compared_pages': 16384,
               'max_anon_exec_pages': 16384, 'max_threads': 4096}
PEEK_LIMITS = {'max_threads': 4096, 'max_argv_bytes': 65536,
               'max_env_bytes': 131072, 'max_stack_words': 64,
               'max_syscall_peek_bytes': 4096}


def positive(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError('limit must be positive')
    return number


def add_limits(parser, defaults):
    for name, default in defaults.items():
        parser.add_argument('--' + name.replace('_', '-'), type=positive,
                            default=default, help=f'Analysis bound (default: {default}); omissions are reported')


def selected(args, defaults):
    return {name: getattr(args, name) for name in defaults}
