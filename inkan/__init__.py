"""Inkan v0.1 prototype: exact-action authority for AI agent tools."""
from .parse import parse, ParseError
from .check import check, CheckError
from .runtime import Inkan, Denied, AuditLog
from .toy import ToyHost
from .mcp import McpServer, serve_stdio, action_tool
from .stubgen import stub_from_tools, stub_from_json
from .autogen import policy_from_tools, policy_from_json
from .pending_queue import PendingQueue, default_queue_dir
from .warnings import policy_warnings
from .keys import generate_key_files, load_seed
# SeparateDriver: from inkan.driver_proc import SeparateDriver
from . import crypto

__all__ = ["parse", "ParseError", "check", "CheckError",
           "Inkan", "Denied", "AuditLog", "ToyHost",
           "McpServer", "serve_stdio", "action_tool",
           "stub_from_tools", "stub_from_json", "policy_from_tools",
           "policy_from_json", "crypto", "PendingQueue",
           "default_queue_dir", "policy_warnings",
           "generate_key_files", "load_seed"]
__version__ = "0.1.0"
