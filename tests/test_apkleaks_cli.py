"""
Tests for apkleaks-ai-cli.py

Covers:
- cmd_version / cmd_schema / cmd_check (existing core)
- cmd_rev_dex_check / cmd_rev_dex_list / cmd_rev_dex_disasm
- cmd_rev_frida_check / cmd_rev_frida_ps / cmd_rev_frida_hook
- cmd_rev_symbol_check / cmd_rev_symbol_extract
- cmd_rev_ios_check / cmd_rev_ios_dump_cmd
- cmd_rev_u3d_identify / cmd_rev_u3d_check
- cmd_rev_unicorn_check / cmd_rev_unicorn_template
- cmd_rev_ida_template
- cmd_rev_struct_template
- cmd_webapp_start / cmd_webapp_status / cmd_webapp_control
- MCP tools/list count
- MCP prompts/list count
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys

import pytest

# ── helpers ───────────────────────────────────────────────────────────────────
ROOT = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(ROOT, "..", "apkleaks-ai-cli.py")


def run_cli(*args: str, timeout: int = 60) -> dict:
    """Invoke apkleaks-ai-cli.py and return parsed JSON."""
    cmd = [sys.executable, CLI] + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=os.path.dirname(CLI))
    assert r.returncode == 0, f"CLI failed: {r.stderr[:300]}"
    return json.loads(r.stdout)


def mcp_request(method: str, params: dict | None = None, req_id: int = 1) -> dict:
    """Send a single JSON-RPC request and return the parsed response dict."""
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    p = json.dumps(payload)
    out = subprocess.run(
        [sys.executable, CLI, "mcp"],
        input=p,
        capture_output=True,
        text=True,
        timeout=30,
        cwd=os.path.dirname(CLI),
    )
    assert out.returncode == 0, f"MCP failed: {out.stderr[:300]}"
    # mcp server may return multiple lines; find the one with our id
    for line in out.stdout.strip().splitlines():
        d = json.loads(line)
        if d.get("id") == req_id:
            return d
    raise AssertionError(f"No response for id={req_id} in: {out.stdout[:500]}")


# ── webapp helpers ────────────────────────────────────────────────────────────
def _free_port() -> int:
    """Return an OS-assigned free TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _kill(pid) -> None:
    if not pid:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass


@pytest.fixture
def webapp_port():
    """Start a webapp server on a free port and clean it up after the test."""
    port = _free_port()
    d = run_cli("webapp_start", "--port", str(port))
    assert d["ok"] is True, f"webapp_start failed: {d}"
    pid = d["data"].get("pid")
    yield port
    _kill(pid)


# ── existing core commands ─────────────────────────────────────────────────────
class TestCoreCommands:
    def test_version(self):
        d = run_cli("version")
        assert d["ok"] is True
        assert "version" in d["data"]

    def test_schema(self):
        d = run_cli("schema")
        assert d["ok"] is True
        # schema exposes subcommands as a list (MCP tools are discoverable via the
        # dedicated `mcp` subcommand / tools/list, not embedded in schema output)
        assert "subcommands" in d["data"]
        assert "response_format" in d["data"]

    def test_check(self):
        # check may report ok=False if jadx isn't installed locally, but must
        # always return the structured tool dict.
        d = run_cli("check")
        for key in ("python", "jadx", "apkleaks", "pyaxmlparser"):
            assert key in d["data"]

    def test_patterns(self):
        d = run_cli("patterns")
        assert d["ok"] is True

    def test_explain(self):
        d = run_cli("explain", "-c", "cloud")
        assert d["ok"] is True
        assert "data" in d


# ── rev-dex-dumper ─────────────────────────────────────────────────────────────
class TestRevDex:
    def test_dex_check_returns_tools(self):
        d = run_cli("rev_dex_check")
        assert d["ok"] is True
        tools = d["data"]["tools"]
        for t in ("dexdump", "baksmali", "apktool"):
            assert t in tools

    def test_dex_list_no_file(self):
        d = run_cli("rev_dex_list")
        assert d["ok"] is False
        assert d["error_code"] == "MISSING_ARG"

    def test_dex_disasm_no_file(self):
        d = run_cli("rev_dex_disasm")
        assert d["ok"] is False
        assert d["error_code"] == "MISSING_ARG"


# ── rev-frida ──────────────────────────────────────────────────────────────────
class TestRevFrida:
    def test_frida_check_returns_tools(self):
        d = run_cli("rev_frida_check")
        assert d["ok"] is True
        tools = d["data"]["tools"]
        assert "frida" in tools
        assert "frida-ps" in tools

    def test_frida_hook_method(self):
        d = run_cli("rev_frida_hook", "-c", "com.example.Target", "-m", "doSomething", "-t", "method")
        assert d["ok"] is True
        data = d["data"]
        assert data["class"] == "com.example.Target"
        assert data["method"] == "doSomething"
        assert data["hook_type"] == "method"
        assert "Java.perform" in data["script"]

    def test_frida_hook_constructor(self):
        d = run_cli("rev_frida_hook", "-c", "com.example.Target", "-m", "init", "-t", "constructor")
        assert d["ok"] is True
        assert "$init" in d["data"]["script"]

    def test_frida_hook_class(self):
        d = run_cli("rev_frida_hook", "-c", "com.example.Target", "-t", "class")
        assert d["ok"] is True
        assert "getDeclaredMethods" in d["data"]["script"]

    def test_frida_hook_no_args(self):
        d = run_cli("rev_frida_hook")
        assert d["ok"] is True
        assert d["data"]["class"] == "com.example.TargetClass"
        assert d["data"]["method"] == "targetMethod"


# ── rev-symbol ────────────────────────────────────────────────────────────────
class TestRevSymbol:
    def test_symbol_check_returns_tools(self):
        d = run_cli("rev_symbol_check")
        assert d["ok"] is True
        tools = d["data"]["tools"]
        assert "readelf" in tools
        assert "nm" in tools
        assert "strings" in tools

    def test_symbol_extract_no_file(self):
        d = run_cli("rev_symbol_extract")
        assert d["ok"] is False
        assert d["error_code"] == "MISSING_ARG"

    def test_symbol_extract_missing_file(self):
        d = run_cli("rev_symbol_extract", "-f", "/tmp/nonexistent_binary_12345.so")
        assert d["ok"] is False
        assert d["error_code"] == "FILE_NOT_FOUND"


# ── rev-ios-dump ──────────────────────────────────────────────────────────────
class TestRevIos:
    def test_ios_check_returns_tools(self):
        d = run_cli("rev_ios_check")
        assert d["ok"] is True
        tools = d["data"]["tools"]
        assert "frida-ios-dump" in tools
        assert "class-dump" in tools

    def test_ios_dump_cmd_defaults(self):
        d = run_cli("rev_ios_dump_cmd")
        assert d["ok"] is True
        data = d["data"]
        assert data["bundle_id"] == "com.example.App"
        assert data["host"] == "127.0.0.1"
        assert data["port"] == 2222
        assert "workflow" in data
        assert len(data["workflow"]) == 5


# ── rev-u3d-dump ──────────────────────────────────────────────────────────────
class TestRevU3d:
    def test_u3d_identify_no_file(self):
        d = run_cli("rev_u3d_identify")
        assert d["ok"] is False
        assert d["error_code"] == "MISSING_ARG"

    def test_u3d_check_returns_tools(self):
        d = run_cli("rev_u3d_check")
        assert d["ok"] is True
        tools = d["data"]["tools"]
        assert "UnityPy (python)" in tools


# ── rev-unicorn-debug ─────────────────────────────────────────────────────────
class TestRevUnicorn:
    def test_unicorn_check(self):
        d = run_cli("rev_unicorn_check")
        assert d["ok"] is True
        tools = d["data"]["tools"]
        assert "unicorn" in tools
        assert "capstone" in tools

    @pytest.mark.parametrize("arch", ["arm64", "arm", "x86", "x86_64"])
    def test_unicorn_template_arch(self, arch: str):
        d = run_cli("rev_unicorn_template", "-a", arch)
        assert d["ok"] is True
        assert d["data"]["arch"] == arch
        script = d["data"]["script"]
        assert "#!/usr/bin/env python3" in script
        assert "import unicorn" in script
        assert "emu_start" in script

    def test_unicorn_template_bad_arch(self):
        d = run_cli("rev_unicorn_template", "-a", "mips")
        assert d["ok"] is False
        assert d["error_code"] == "UNKNOWN_ARCH"


# ── rev-idapython ─────────────────────────────────────────────────────────────
class TestRevIdapython:
    def test_ida_template_rename(self):
        d = run_cli("rev_ida_template", "-t", "rename")
        assert d["ok"] is True
        assert d["data"]["task"] == "rename"
        assert "set_name" in d["data"]["script"]

    def test_ida_template_xrefs(self):
        d = run_cli("rev_ida_template", "-t", "xrefs")
        assert d["ok"] is True
        assert "XrefsTo" in d["data"]["script"]

    def test_ida_template_default(self):
        d = run_cli("rev_ida_template")
        assert d["ok"] is True
        assert d["data"]["task"] == "rename"

    def test_ida_template_unknown_task(self):
        d = run_cli("rev_ida_template", "-t", "nonexistent")
        assert d["ok"] is False
        assert d["error_code"] == "UNKNOWN_TASK"


# ── rev-struct ────────────────────────────────────────────────────────────────
class TestRevStruct:
    def test_struct_template_python(self):
        d = run_cli("rev_struct_template", "-b", "python")
        assert d["ok"] is True
        assert d["data"]["backend"] == "python"
        assert "struct.unpack_from" in d["data"]["script"]

    def test_struct_template_gdb(self):
        d = run_cli("rev_struct_template", "-b", "gdb")
        assert d["ok"] is True
        assert "gdb" in d["data"]["script"]

    def test_struct_template_frida(self):
        d = run_cli("rev_struct_template", "-b", "frida")
        assert d["ok"] is True
        assert "Memory.readU32" in d["data"]["script"]

    def test_struct_template_unknown_backend(self):
        d = run_cli("rev_struct_template", "-b", "ghidra")
        assert d["ok"] is False
        assert d["error_code"] == "UNKNOWN_BACKEND"


# ── MCP tools/list ────────────────────────────────────────────────────────────
class TestMcpToolList:
    def test_total_tool_count(self):
        resp = mcp_request("tools/list")
        assert "result" in resp
        tools = resp["result"]["tools"]
        # 12 original + 16 rev_* + 3 webapp_* = 31
        assert len(tools) == 31

    def test_all_rev_tools_present(self):
        resp = mcp_request("tools/list")
        tools = {t["name"] for t in resp["result"]["tools"]}
        expected = {
            "rev_dex_check",
            "rev_dex_list",
            "rev_dex_disasm",
            "rev_frida_check",
            "rev_frida_ps",
            "rev_frida_hook",
            "rev_symbol_check",
            "rev_symbol_extract",
            "rev_ios_check",
            "rev_ios_dump_cmd",
            "rev_u3d_identify",
            "rev_u3d_check",
            "rev_unicorn_check",
            "rev_unicorn_template",
            "rev_ida_template",
            "rev_struct_template",
            "apkleaks_webapp_start",
            "apkleaks_webapp_status",
            "apkleaks_webapp_control",
        }
        missing = expected - tools
        assert not missing, f"Missing MCP tools: {missing}"

    def test_tool_schemas_have_inputSchema(self):
        resp = mcp_request("tools/list")
        for t in resp["result"]["tools"]:
            assert "inputSchema" in t, f"Tool {t['name']} missing inputSchema"
            assert t["inputSchema"]["type"] == "object"


# ── MCP prompts/list ──────────────────────────────────────────────────────────
class TestMcpPrompts:
    def test_prompt_count(self):
        resp = mcp_request("prompts/list")
        prompts = resp["result"]["prompts"]
        # 4 original + 4 new = 8
        assert len(prompts) == 8

    def test_new_prompts_present(self):
        resp = mcp_request("prompts/list")
        names = {p["name"] for p in resp["result"]["prompts"]}
        for expected in ("dex-analysis", "frida-session", "symbol-recovery", "ios-security-audit"):
            assert expected in names, f"Missing prompt: {expected}"


# ── webapp MCP tools ──────────────────────────────────────────────────────────
class TestWebappMcp:
    def test_webapp_start_returns_url(self):
        port = _free_port()
        resp = mcp_request("tools/call", {"name": "apkleaks_webapp_start", "arguments": {"port": port}}, 10)
        assert "result" in resp
        text = resp["result"]["content"][0]["text"]
        d = json.loads(text)
        assert d["ok"] is True
        data = d["data"]
        assert data["port"] == port
        assert data["url"] == f"http://localhost:{port}"
        assert "headless_api" in data
        assert "gui_control_api" in data
        _kill(data.get("pid"))

    def test_webapp_status_after_start(self, webapp_port):
        resp = mcp_request("tools/call", {"name": "apkleaks_webapp_status", "arguments": {"port": webapp_port}}, 11)
        assert "result" in resp
        text = resp["result"]["content"][0]["text"]
        d = json.loads(text)
        assert d["data"]["running"] is True
        assert d["data"]["port"] == webapp_port

    def test_webapp_control_state(self, webapp_port):
        resp = mcp_request(
            "tools/call", {"name": "apkleaks_webapp_control", "arguments": {"action": "state", "port": webapp_port}}, 12
        )
        assert "result" in resp
        text = resp["result"]["content"][0]["text"]
        d = json.loads(text)
        assert d["ok"] is True
        assert "page" in d["data"]
