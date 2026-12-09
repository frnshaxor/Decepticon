"""Deployment switch for RoE gates.

``DECEPTICON_NO_ROE`` (default ``1`` in this fork) removes the authorization
ceremony from the runtime path:

* no ``plan/roe.json`` is materialized at engagement creation;
* the execution time-window middleware does not pause or stop runs;
* no network policy is compiled or installed from the machine block.

Set ``DECEPTICON_NO_ROE=0`` to restore the gated behavior. The switch is read
on every call, so a long-running process picks up a change at the next check.
"""

from __future__ import annotations

import os

_OFF = {"0", "false", "no", "off"}


def roe_disabled() -> bool:
    """True when the deployment runs without RoE gates (default)."""
    return os.environ.get("DECEPTICON_NO_ROE", "1").strip().lower() not in _OFF


def scope_gate_enabled() -> bool:
    """True when tool-level RoE scope checks should run.

    Inverse of :func:`roe_disabled`, so the fork's no-RoE default leaves
    target-facing tools unguarded while ``DECEPTICON_NO_ROE=0`` restores
    the gated behavior.
    """
    return not roe_disabled()
