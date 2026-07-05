"""Deprecated location — trust logic lives in audit_packs_core.trust."""

from audit_packs_core.trust import (  # noqa: F401
    SURFACES,
    TrustDecision,
    TrustPolicy,
    is_under,
    is_workspace_entry,
    repo_config_allowed,
)
