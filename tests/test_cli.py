"""CLI wiring tests (src/cli.py previously had zero tests, including
the key-rotation procedure SECURITY.md tells the operator to run).

Parser shape + cmd_key_rotate prompt/confirm/backup/error paths.
rotate_key/replace_master_key are stubbed at their module seam; the
crypto itself is covered in test_hardening_p8.py.
"""
import os
import stat
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import src._vendor  # noqa: F401

import pytest

from src import cli


def test_parser_has_all_subcommands():
    parser = cli.build_parser()
    # Every documented command family parses and binds a handler.
    for argv in (["profile", "list"],
                 ["proxy", "list"],
                 ["key-rotate"],
                 ["setup", "check"],
                 ["sync", "status"],
                 ["sessions", "list", "--name", "p1"],
                 ["rpa", "list"]):
        args = parser.parse_args(argv)
        assert callable(args.func), argv


def test_parser_rejects_unknown_command():
    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["no-such-command"])


def _rotate_args(old="old-key", new="new-key"):
    import types
    return types.SimpleNamespace(old_key=old, new_key=new)


def test_key_rotate_identical_keys_refused():
    with pytest.raises(SystemExit):
        cli.cmd_key_rotate(_rotate_args(old="same", new="same"))


def test_key_rotate_confirm_mismatch_refused(monkeypatch):
    answers = iter(["old-key", "new-key", "different-key"])
    monkeypatch.setattr(cli, "_prompt_key", lambda prompt: next(answers))
    import types
    with pytest.raises(SystemExit):
        cli.cmd_key_rotate(types.SimpleNamespace(old_key="", new_key=""))


def test_key_rotate_wrong_old_key_message(monkeypatch, capsys):
    from src.security import crypto

    def boom(old, new):
        raise crypto.InvalidToken()

    monkeypatch.setattr(crypto, "rotate_key", boom)
    with pytest.raises(SystemExit):
        cli.cmd_key_rotate(_rotate_args())
    assert "no key file was changed" in capsys.readouterr().err


def test_key_rotate_success_backs_up_key_file(monkeypatch, tmp_path, capsys):
    from src.security import crypto
    from src import paths

    key_path = str(tmp_path / ".master.key")
    with open(key_path, "w") as fh:
        fh.write("old-key-material")
    monkeypatch.setattr(paths, "master_key_path", lambda: key_path)
    monkeypatch.setattr(crypto, "rotate_key", lambda old, new: 3)
    replaced = {}
    monkeypatch.setattr(crypto, "replace_master_key",
                        lambda new: replaced.setdefault("new", new))

    cli.cmd_key_rotate(_rotate_args(old="old-key", new="new-key"))

    assert replaced["new"] == "new-key"
    backup = key_path + ".bak"
    # Old-key backup is removed after verification (must not sit
    # beside the DBs); --keep-backup retains it.
    assert not os.path.exists(backup)
    out = capsys.readouterr().out
    assert "rotated 3" in out
    # Key material is never printed (the words "old-key backup"
    # in the status line are not the key value).
    assert "old-key-material" not in out
