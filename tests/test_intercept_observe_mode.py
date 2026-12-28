"""The KNOXCALL_INTERCEPT observe-grammar, driven by the CROSS-LANGUAGE fixture
in ``sdk/fixtures/intercept-observe.json`` (PARITY §21.1).

Observe-only is the third state of the kill switch's variable: nothing is
rerouted, observations keep flowing. A spelling one SDK accepted and another
ignored would be an observe switch that reroutes production traffic in the SDK
that ignored it -- so every SDK walks this table, and the kill-switch table pins
that ``observe`` is not an off-spelling."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from knoxcall import intercept_observe_mode
from knoxcall._intercept import intercept_kill_switch

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "intercept-observe.json").read_text(encoding="utf-8")
)


def _set(monkeypatch: pytest.MonkeyPatch, value: str | None) -> None:
    if value is None:
        monkeypatch.delenv("KNOXCALL_INTERCEPT", raising=False)
    else:
        monkeypatch.setenv("KNOXCALL_INTERCEPT", value)


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["name"] for c in FIXTURE["cases"]])
def test_observe_grammar(monkeypatch: pytest.MonkeyPatch, case: dict) -> None:
    _set(monkeypatch, case["value"])
    assert intercept_observe_mode() is case["expect"]


def test_the_fixture_is_not_vacuous() -> None:
    assert {c["expect"] for c in FIXTURE["cases"]} == {True, False}


def test_no_value_is_both_observe_only_and_the_kill_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    for case in FIXTURE["cases"]:
        _set(monkeypatch, case["value"])
        assert not (intercept_observe_mode() and intercept_kill_switch()), case["name"]
