"""Inkan v0.1 prototype: exact-action authority for AI agent tools."""
from .parse import parse, ParseError
from .check import check, CheckError
from .runtime import Inkan, Denied, AuditLog
from .toy import ToyHost

__all__ = ["parse", "ParseError", "check", "CheckError",
           "Inkan", "Denied", "AuditLog", "ToyHost"]
__version__ = "0.1.0"
