"""Input errors
"""



# The three analyzers share one set of input error classes so that a caller
# can handle a changed or malformed input the same way for every runtime.
from go_runtime_analyzer.memory_input.errors import (InputChangedError, InputFormatError,
                                                      MemoryReadError)

__all__ = ['InputChangedError', 'InputFormatError', 'MemoryReadError']
