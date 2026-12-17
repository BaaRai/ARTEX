# Incorporated under MIT; this combined work is licensed AGPL-3.0.
"""rhodawk.proxy — Air-Gapped Scope Enforcement Proxy (PEP).

Subsystem: a fail-closed Policy Enforcement Point that sits between
the hunting tools and the internet inside an air-gapped Docker enclave and
authorizes every outbound request against a SHA-256-verified
``CompiledScopeManifest`` (the single authoritative scope engine —
``contracts.scope`` + ``tools.scope_checker`` are REUSED, never duplicated).

Modules (all pure stdlib at import time; ``mitmproxy`` is lazy-imported only
in ``addon.py`` and ``dnspython`` degrades cleanly to ``socket.getaddrinfo``):

  config     — ProxyConfig + ProxyPolicyOverlay (all knobs env/CLI-driven,
               zero hardcoded targets, paths, subnets or brands)
  dns_guard  — pre-flight DNS/CNAME/IP classification + IP pinning
               (DNS-rebinding TOCTOU elimination)
  policy     — the 9-gate request/CONNECT/redirect policy engine
  audit      — tamper-evident hash-chained JSONL audit ledger
  addon      — thin mitmproxy addon bridging flows to the policy engine
  enclave    — end-user Docker enclave orchestrator (no manual compose)
  chaos_egress_test — 100-vector hostile breakout harness (hermetic/enclave)
"""

from __future__ import annotations

__all__ = [
    "DEFAULT_THIRD_PARTY_CNAME_DENYLIST",
    "ProxyConfig",
    "ProxyPolicyOverlay",
    "load_policy_overlay",
    "PolicyDecision",
    "ProxyRequestContext",
    "ProxyPolicyEngine",
    "TokenBucket",
    "normalize_request_path",
    "DnsGuard",
    "DnsGuardResult",
    "classify_ip_safety",
    "AuditChainWriter",
    "AuditChainTamperedError",
    "verify_audit_chain",
    "AuditVerificationResult",
]


def __getattr__(name: str):  # PEP 562 lazy attribute exports
    # Keeps `import rhodawk.proxy` side-effect-light while
    # `rhodawk.proxy.ProxyConfig` still resolves for package-style callers.
    if name in ("DEFAULT_THIRD_PARTY_CNAME_DENYLIST", "ProxyConfig",
                "ProxyPolicyOverlay", "load_policy_overlay"):
        from rhodawk.proxy.config import (
            DEFAULT_THIRD_PARTY_CNAME_DENYLIST, ProxyConfig,
            ProxyPolicyOverlay, load_policy_overlay)
        return {"DEFAULT_THIRD_PARTY_CNAME_DENYLIST":
                DEFAULT_THIRD_PARTY_CNAME_DENYLIST,
                "ProxyConfig": ProxyConfig,
                "ProxyPolicyOverlay": ProxyPolicyOverlay,
                "load_policy_overlay": load_policy_overlay}[name]
    if name in ("PolicyDecision", "ProxyRequestContext", "ProxyPolicyEngine",
                "TokenBucket", "normalize_request_path"):
        from rhodawk.proxy.policy import (PolicyDecision,
                                          ProxyRequestContext,
                                          ProxyPolicyEngine, TokenBucket,
                                          normalize_request_path)
        return {"PolicyDecision": PolicyDecision,
                "ProxyRequestContext": ProxyRequestContext,
                "ProxyPolicyEngine": ProxyPolicyEngine,
                "TokenBucket": TokenBucket,
                "normalize_request_path": normalize_request_path}[name]
    if name in ("DnsGuard", "DnsGuardResult", "classify_ip_safety"):
        from rhodawk.proxy.dns_guard import (DnsGuard, DnsGuardResult,
                                             classify_ip_safety)
        return {"DnsGuard": DnsGuard, "DnsGuardResult": DnsGuardResult,
                "classify_ip_safety": classify_ip_safety}[name]
    if name in ("AuditChainWriter", "AuditChainTamperedError",
                "verify_audit_chain", "AuditVerificationResult"):
        from rhodawk.proxy.audit import (AuditChainWriter,
                                         AuditChainTamperedError,
                                         AuditVerificationResult,
                                         verify_audit_chain)
        return {"AuditChainWriter": AuditChainWriter,
                "AuditChainTamperedError": AuditChainTamperedError,
                "verify_audit_chain": verify_audit_chain,
                "AuditVerificationResult": AuditVerificationResult}[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
