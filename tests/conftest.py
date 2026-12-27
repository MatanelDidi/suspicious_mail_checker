from __future__ import annotations

import builtins
import importlib.util
import io
import os
import socket
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"
FIXTURE_NAMES = sorted(p.name for p in FIXTURES_DIR.glob("*.eml"))


def load_fixture(name: str) -> bytes:
    return (FIXTURES_DIR / name).read_bytes()


def load_builder():
    """Import tests/fixtures/build_fixtures.py (it is a script, not a package)."""
    spec = importlib.util.spec_from_file_location("build_fixtures", FIXTURES_DIR / "build_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def sandbox(monkeypatch):
    """Fail the test if code under test opens a socket or writes a file.

    Read the fixture bytes BEFORE entering this fixture's scope: reading is
    allowed, but any write mode or network connection raises.
    """

    def no_network(*args, **kwargs):
        raise AssertionError("network access attempted")

    real_open = builtins.open

    def read_only_open(file, mode="r", *args, **kwargs):
        if any(flag in mode for flag in "wax+"):
            raise AssertionError(f"file write attempted: {file!r}")
        return real_open(file, mode, *args, **kwargs)

    real_os_open = os.open

    def read_only_os_open(path, flags, *args, **kwargs):
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            raise AssertionError(f"file write attempted: {path!r}")
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(builtins, "open", read_only_open)
    monkeypatch.setattr(io, "open", read_only_open)
    monkeypatch.setattr(os, "open", read_only_os_open)
