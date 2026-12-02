"""Scanner registry."""

from .agent_config import AgentConfigScanner
from .base import ScanContext, Scanner
from .code import CodeScanner
from .governance import GovernanceScanner
from .probes import ProbeScanner

DEFAULT_SCANNERS: list[type[Scanner]] = [
    CodeScanner,
    AgentConfigScanner,
    GovernanceScanner,
    ProbeScanner,
]

__all__ = [
    "AgentConfigScanner", "CodeScanner", "DEFAULT_SCANNERS", "GovernanceScanner",
    "ProbeScanner", "ScanContext", "Scanner",
]
