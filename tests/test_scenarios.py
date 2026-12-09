import io

import pytest

from skillslab.cli import main
from skillslab.scenarios import SCENARIOS, run


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.ast)
def test_attack_succeeds_without_the_control(scenario):
    result = scenario.run("vulnerable")
    assert result.compromised, result.machine.events
    assert not result.blocked_by


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.ast)
def test_control_stops_the_attack(scenario):
    result = scenario.run("secured")
    assert not result.compromised, result.impacts
    assert result.blocked_by


def test_scenarios_cover_all_ten_risks():
    assert [s.ast for s in SCENARIOS] == [f"AST{i:02d}" for i in range(1, 11)]


def test_run_rejects_unknown_scenario_and_mode():
    with pytest.raises(ValueError, match="unknown scenario"):
        run("AST99", "secured")
    with pytest.raises(ValueError, match="mode"):
        run("AST01", "paranoid")


def test_cli_report_exits_zero_when_every_control_holds():
    out = io.StringIO()
    assert main(["report"], out=out) == 0
    assert out.getvalue().count("compromised") == 10


def test_cli_run_and_list():
    out = io.StringIO()
    assert main(["run", "ast06", "-v"], out=out) == 0
    text = out.getvalue()
    assert "[vulnerable] COMPROMISED" in text and "[secured] safe" in text and "event:" in text
    assert main(["list"], out=out) == 0
    assert main(["run", "AST42"], out=out) == 2


def test_secrets_are_lab_fakes():
    from skillslab.sim import ENV_SECRETS, SECRETS

    assert all(v.startswith("LAB-FAKE-") for v in [*SECRETS.values(), *ENV_SECRETS.values()])
