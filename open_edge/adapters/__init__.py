"""Replaceable stage functions; each depends on contracts, never another adapter."""
from dataclasses import dataclass
from typing import Callable
from .subfinder import discover
from .dnsx import resolve
from .naabu import scan
from .httpx import observe
from .tls import observe_tls


@dataclass(frozen=True)
class Adapters:
    discover: Callable = discover
    resolve: Callable = resolve
    scan: Callable = scan
    observe: Callable = observe
    tls: Callable = observe_tls
