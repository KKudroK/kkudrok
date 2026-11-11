"""Legacy helper imports resolve to the maintained forensic helpers."""
from kernel_analyzer.forensics import shared as _implementation


def __getattr__(name):
    return getattr(_implementation, name)
