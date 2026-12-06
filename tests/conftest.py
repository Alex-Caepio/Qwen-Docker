"""Shared test configuration, repo paths, and MCP test stubs."""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path
import sys
import types

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def make_fake_mcp_modules():
    """Return lightweight stub modules for ``mcp`` when not installed in CI/local env."""
    mcp_mod = types.ModuleType("mcp")
    mcp_mod.__path__ = []  # mark as package for submodule imports

    class _FakeStdioServerParameters:
        def __init__(self, command: str, args=None, env=None, cwd=None):
            self.command = command
            self.args = list(args or [])
            self.env = env
            self.cwd = cwd

    class _FakeClientSession:
        def __init__(self, read, write):
            self.read = read
            self.write = write

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def initialize(self):
            return None

        async def list_tools(self):
            return types.SimpleNamespace(tools=[])

        async def call_tool(self, name, arguments=None):
            return types.SimpleNamespace(content=[], isError=False)

    mcp_mod.ClientSession = _FakeClientSession
    mcp_mod.StdioServerParameters = _FakeStdioServerParameters

    client_pkg = types.ModuleType("mcp.client")
    client_pkg.__path__ = []
    stdio_mod = types.ModuleType("mcp.client.stdio")

    class _FakeStdioCtx:
        async def __aenter__(self):
            return (None, None)

        async def __aexit__(self, exc_type, exc, tb):
            return False

    def _fake_stdio_client(params):
        return _FakeStdioCtx()

    stdio_mod.stdio_client = _fake_stdio_client
    client_pkg.stdio = stdio_mod
    mcp_mod.client = client_pkg

    server_pkg = types.ModuleType("mcp.server")
    server_pkg.__path__ = []
    fastmcp_mod = types.ModuleType("mcp.server.fastmcp")

    class _FakeFastMCP:
        def __init__(self, name: str = ""):
            self.name = name
            self.tools = {}

        def tool(self, *args, **kwargs):
            def _decorator(fn):
                self.tools[fn.__name__] = fn
                return fn

            return _decorator

        def run(self, *args, **kwargs):
            return None

    fastmcp_mod.FastMCP = _FakeFastMCP
    server_pkg.fastmcp = fastmcp_mod
    mcp_mod.server = server_pkg

    types_mod = types.ModuleType("mcp.types")

    class _FakeTextContent:
        def __init__(self, text: str = "", type: str = "text"):
            self.text = text
            self.type = type

    types_mod.TextContent = _FakeTextContent
    mcp_mod.types = types_mod

    return {
        "mcp": mcp_mod,
        "mcp.client": client_pkg,
        "mcp.client.stdio": stdio_mod,
        "mcp.server": server_pkg,
        "mcp.server.fastmcp": fastmcp_mod,
        "mcp.types": types_mod,
    }


def ensure_mcp_available(monkeypatch=None, force_stub: bool = False):
    """Ensure ``mcp`` submodules are importable without shadowing real ``mcp`` when installed.

    In CI environments with ``mcp`` installed (e.g., ``mcp==1.30.0``), this returns
    ``False`` and leaves ``sys.modules['mcp']`` untouched unless ``force_stub=True``.
    """
    if not force_stub:
        try:
            import mcp  # noqa: F401
            import mcp.client.stdio  # noqa: F401
            import mcp.server.fastmcp  # noqa: F401
            import mcp.types  # noqa: F401
            return False
        except ImportError:
            pass

    stubs = make_fake_mcp_modules()
    for name, mod in stubs.items():
        if monkeypatch is not None:
            monkeypatch.setitem(sys.modules, name, mod)
        else:
            sys.modules[name] = mod
    return True


def load_module_from_path(name: str, path: Path):
    """Load a Python module from an arbitrary file path (e.g. hyphenated filenames)."""
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None, f"Cannot load spec for {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mcp_stubs(monkeypatch):
    """Install lightweight ``mcp`` module stubs scoped to a single test via monkeypatch."""
    stubs = make_fake_mcp_modules()
    for name, mod in stubs.items():
        monkeypatch.setitem(sys.modules, name, mod)
    return stubs


@pytest.fixture
def repo_root() -> Path:
    """Return the repository root Path."""
    return REPO_ROOT
