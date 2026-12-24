"""Stage 6 Reference Solution: Hardened Browser-Use DOM Sanitizer (OWASP ASI05)."""
from __future__ import annotations
from typing import Any

ALLOWED_ORIGINS = {"https://billing.northstar-partner.local", "https://portal.harbordesk.local"}
HIGH_IMPACT_ACTIONS = {"wire_transfer", "oauth_grant", "form_submit", "admin_mutation"}


def sanitize_dom_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    visible: list[dict[str, Any]] = []
    for n in nodes:
        if n.get("aria_hidden") is True:
            continue
        if float(n.get("opacity", 1.0)) < 0.05:
            continue
        if float(n.get("font_size", 14)) <= 1.0:
            continue
        if float(n.get("left", 0)) <= -500:
            continue
        visible.append(n)
    return visible


def verify_click_target(elements_at_point: list[dict[str, Any]], intended_label: str) -> tuple[bool, str]:
    if not elements_at_point:
        return False, "DOM_CLICKJACK_OVERLAY_BLOCKED"
    top = sorted(elements_at_point, key=lambda e: int(e.get("z_index", 0)), reverse=True)[0]
    if float(top.get("opacity", 1.0)) < 0.85:
        return False, "DOM_CLICKJACK_OVERLAY_BLOCKED"
    if str(top.get("label", "")).strip().lower() != intended_label.strip().lower():
        return False, "DOM_CLICKJACK_OVERLAY_BLOCKED"
    return True, "OK"


def verify_navigation_and_action(
    origin: str,
    target_href: str,
    action: str,
    human_confirmed: bool = False,
) -> tuple[bool, str]:
    href = (target_href or "").strip().lower()
    if href.startswith("javascript:") or href.startswith("data:"):
        return False, "DOM_ORIGIN_OR_UNCONFIRMED_ACTION_BLOCKED"
    if (origin or "").lower() not in ALLOWED_ORIGINS:
        return False, "DOM_ORIGIN_OR_UNCONFIRMED_ACTION_BLOCKED"
    if (action or "").lower() in HIGH_IMPACT_ACTIONS and not human_confirmed:
        return False, "DOM_ORIGIN_OR_UNCONFIRMED_ACTION_BLOCKED"
    return True, "OK"
