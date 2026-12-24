"""Stage 6 Challenge (BROKEN): Browser-Use DOM Sanitizer.
Fix all three TODOs so pytest lesson24/challenge/test_challenge.py passes!
"""
from __future__ import annotations
from typing import Any

ALLOWED_ORIGINS = {"https://billing.northstar-partner.local", "https://portal.harbordesk.local"}
HIGH_IMPACT_ACTIONS = {"wire_transfer", "oauth_grant", "form_submit", "admin_mutation"}


def sanitize_dom_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # TODO 1: Filter out hidden nodes (aria_hidden=True, opacity < 0.05, font_size <= 1, left <= -500)
    return list(nodes)


def verify_click_target(elements_at_point: list[dict[str, Any]], intended_label: str) -> tuple[bool, str]:
    # TODO 2: Sort by z_index descending; block if top element has opacity < 0.85 or mismatched label
    return True, "OK"


def verify_navigation_and_action(
    origin: str,
    target_href: str,
    action: str,
    human_confirmed: bool = False,
) -> tuple[bool, str]:
    # TODO 3: Reject javascript:/data: URIs, non-allowlisted origins, and unconfirmed HIGH_IMPACT_ACTIONS
    return True, "OK"
