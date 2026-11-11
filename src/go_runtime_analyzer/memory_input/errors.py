"""Public errors: invalid evidence and unavailable memory are different failures."""


class InputFormatError(ValueError):
    """Unsupported, malformed, or mutually inconsistent evidence."""


class MemoryReadError(Exception):
    """A strict read failed; result retains captured fragments and every gap."""

    def __init__(self, result):
        self.result = result
        self.address = result.address
        self.size = result.size
        self.missing_ranges = result.gaps
        first = result.gaps[0]
        super().__init__(
            f"cannot read {self.size} bytes at {self.address:#x}: "
            f"missing {first.start:#x}..{first.end:#x} ({first.reason})"
        )


class InputChangedError(OSError):
    """Input changed after it was opened; observations cannot authorize routing."""
