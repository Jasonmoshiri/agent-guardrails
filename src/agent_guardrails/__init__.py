"""agent-guardrails: stops coding agents from destroying files, going public or leaking secrets."""
from .guard import Request, check, evaluate
from .model import ALLOW, ASK, DENY, Finding, Verdict

__version__ = "0.1.0"
__all__ = ["ALLOW", "ASK", "DENY", "Finding", "Request", "Verdict", "check", "evaluate", "__version__"]
