import os
from unittest import mock

from trezor_coldkey import gpgtools


def test_companion_prefers_selected_gpg_installation(tmp_path):
    gpg = tmp_path / "bin" / "gpg"
    gpgconf = gpg.with_name("gpgconf")
    gpg.parent.mkdir()
    gpg.write_text("", encoding="utf-8")
    gpgconf.write_text("", encoding="utf-8")
    gpgconf.chmod(0o700)

    assert gpgtools.companion(gpg, "gpgconf") == str(gpgconf)
    assert os.access(gpgconf, os.X_OK)


def test_kill_agent_uses_companion_gpgconf(monkeypatch, tmp_path):
    monkeypatch.setattr(gpgtools, "companion", lambda *_: "/custom/gpgconf")
    run = mock.Mock()
    monkeypatch.setattr(gpgtools.subprocess, "run", run)

    gpgtools.kill_agent("/custom/gpg", tmp_path)

    run.assert_called_once_with(
        ["/custom/gpgconf", "--homedir", str(tmp_path), "--kill", "gpg-agent"],
        check=False,
    )
