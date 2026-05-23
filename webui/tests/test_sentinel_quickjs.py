from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def _load_sentinel_quickjs(name: str = "sentinel_quickjs_test"):
    repo_root = Path(__file__).resolve().parents[2]
    reg_dir = repo_root / "CTF-reg"
    if str(reg_dir) not in sys.path:
        sys.path.insert(0, str(reg_dir))
    module_path = reg_dir / "sentinel_quickjs.py"
    spec = importlib.util.spec_from_file_location(name, module_path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_resolve_node_binary_finds_homebrew_node_when_path_is_minimal(monkeypatch):
    sentinel_quickjs = _load_sentinel_quickjs("sentinel_quickjs_node_path_test")

    monkeypatch.delenv("OPENAI_SENTINEL_NODE_PATH", raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")

    node_binary = sentinel_quickjs._resolve_node_binary()

    assert node_binary != "node"
    assert Path(node_binary).is_file()
