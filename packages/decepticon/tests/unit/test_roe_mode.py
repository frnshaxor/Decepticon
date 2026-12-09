"""Tests for the deployment RoE switch."""

from __future__ import annotations

import pytest

from decepticon.roe_mode import roe_disabled, scope_gate_enabled


def test_default_is_no_roe(monkeypatch):
    monkeypatch.delenv("DECEPTICON_NO_ROE", raising=False)
    assert roe_disabled() is True
    assert scope_gate_enabled() is False


@pytest.mark.parametrize("value", ["0", "false", "no", "off", "FALSE"])
def test_off_values_enable_scope_gate(monkeypatch, value):
    monkeypatch.setenv("DECEPTICON_NO_ROE", value)
    assert roe_disabled() is False
    assert scope_gate_enabled() is True


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", ""])
def test_truthy_values_disable_scope_gate(monkeypatch, value):
    monkeypatch.setenv("DECEPTICON_NO_ROE", value)
    assert roe_disabled() is True
    assert scope_gate_enabled() is False
