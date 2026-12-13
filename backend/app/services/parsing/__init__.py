from dataclasses import dataclass
from typing import Callable
from app.services.parsing import firewall, json_generic, linux_auth, syslog_generic, windows
from app.services.parsing.base import Ctx, ParseError, Record


@dataclass(frozen=True)
class Parser:
    name: str
    version: str
    fn: Callable[[Record, Ctx], dict]


PARSERS = {p.name: p for p in (
    Parser("linux_auth", "1.0.0", linux_auth.parse),
    Parser("windows_json", "1.0.0", windows.parse),
    Parser("firewall_kv", "1.0.0", firewall.parse),
    Parser("syslog_generic", "1.0.0", syslog_generic.parse),
    Parser("json_generic", "1.0.0", json_generic.parse),
)}


def get_parser(name: str) -> Parser:
    if name not in PARSERS:
        raise KeyError(name)
    return PARSERS[name]


__all__ = ["PARSERS", "get_parser", "Ctx", "ParseError", "Record"]
