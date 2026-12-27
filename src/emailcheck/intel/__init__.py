"""External intelligence sources.

Each source has one interface (a Protocol) and its implementations live in
their own files, so a source can be swapped (for example, a free API whose
terms forbid commercial use) without touching the analyzers. Tests use fake
implementations and never reach the network.
"""
