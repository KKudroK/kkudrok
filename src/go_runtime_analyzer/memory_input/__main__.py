"""Migration notice for the retired standalone layer CLI."""
import sys


def main(argv=None):
    sys.stderr.write('Use python -m runtime_analyzer --core CORE --manifest MANIFEST --out DIRECTORY\n')
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
