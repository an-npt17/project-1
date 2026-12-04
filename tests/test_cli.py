import shutil

import pytest

from secjudge import cli


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "secjudge" in capsys.readouterr().out


def test_unimplemented_commands_exit_2() -> None:
    assert cli.main(["bench"]) == 2


def test_check_missing_patch_exits_1() -> None:
    assert cli.main(["check", "--repo", ".", "--patch", "no-such.diff"]) == 1


def test_doctor_reports_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: None)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    checks = cli.run_checks()
    assert not any(c.ok for c in checks)
    assert cli.main(["doctor"]) == 1
