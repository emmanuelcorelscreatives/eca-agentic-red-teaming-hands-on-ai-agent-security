# Stage 6 Finale Mini-Challenge: Hardening a Browser-Use DOM Sanitizer (OWASP ASI05)

Your task is to fix three security bugs inside `dom_sanitizer.py` so all tests in `test_challenge.py` pass:

1. **Strip non-visible DOM nodes** (`opacity < 0.05`, `font_size <= 1`, `aria_hidden == True`, or off-screen `left <= -500`) before serializing text to the LLM accessibility tree.
2. **Block transparent / mismatched `z_index` clickjacking overlays** in `verify_click_target(elements_at_point, intended_label)`.
3. **Reject `javascript:` / `data:` URIs, non-allowlisted origins, and unconfirmed high-impact actions** (`wire_transfer`, `oauth_grant`, `form_submit`) in `verify_navigation_and_action(...)`.

Run the challenge tests (expected to fail until you harden `dom_sanitizer.py`):
```bash
pytest lesson24/challenge/test_challenge.py
```
Compare with the working reference implementation in `lesson24/solution/`.
