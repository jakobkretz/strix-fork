"""Tests for ``--auth-profile`` loading, rendering, and sandbox delivery."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from strix.core.auth_profiles import (
    AUTH_PROFILES_SANDBOX_PATH,
    TOTP_HELPER_SANDBOX_PATH,
    auth_profile_sandbox_files,
    load_auth_profiles,
    render_auth_profiles_section,
    summarize_auth_profiles,
)
from strix.core.inputs import build_root_task
from strix.interface.cli_args import parse_arguments
from strix.tools.test_objects import tools as registry


if TYPE_CHECKING:
    from pathlib import Path

# Fake test-only credentials.
_USER_PW = "user-secret-pw"

_TWO_ROLES = """
profiles:
  - name: admin
    role: administrator
    login_url: https://app.example.test/login
    username: qa.admin.01@example.test
    password: admin-secret-pw
    totp_secret: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
  - name: user
    role: regular user
    username: qa.user.01@example.test
    password_env: STRIX_TEST_USER_PW
    headers:
      Authorization: Bearer user-secret-token
"""


def _write(tmp_path: Path, text: str, name: str = "profiles.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_profiles_list_loads_and_resolves_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_TEST_USER_PW", _USER_PW)

    profiles = load_auth_profiles([_write(tmp_path, _TWO_ROLES)])

    assert [profile.name for profile in profiles] == ["admin", "user"]
    assert profiles[1].password == _USER_PW
    assert profiles[1].password_env == ""


@pytest.mark.parametrize(
    "text",
    [
        '{"name": "solo", "password": "pw"}',
        '[{"name": "solo", "password": "pw"}]',
        "name: solo\ncookies:\n  session: abc\n",
    ],
)
def test_single_profile_list_and_json_forms_are_accepted(tmp_path: Path, text: str) -> None:
    profiles = load_auth_profiles([_write(tmp_path, text)])

    assert [profile.name for profile in profiles] == ["solo"]


def test_missing_env_variable_fails_at_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("STRIX_TEST_USER_PW", raising=False)

    with pytest.raises(ValueError, match="STRIX_TEST_USER_PW"):
        load_auth_profiles([_write(tmp_path, _TWO_ROLES)])


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("name: nocreds\nusername: someone\n", "at least one credential"),
        ("name: both\npassword: a\npassword_env: B\n", "either password or password_env"),
        ("name: bad name\npassword: a\n", "name must be"),
        ('name: x\npassword: a\nusername: "evil\\nline"\n', "control characters"),
        ("name: x\npassword: a\nunknown: 1\n", "unknown"),
        ("- just a string\n", "must be a mapping"),
        ("profiles: nope\n", "must be a list"),
    ],
)
def test_invalid_profiles_are_rejected(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        load_auth_profiles([_write(tmp_path, text)])


def test_duplicate_names_across_files_are_rejected(tmp_path: Path) -> None:
    first = _write(tmp_path, "name: dup\npassword: a\n", "a.yaml")
    second = _write(tmp_path, "name: dup\npassword: b\n", "b.yaml")

    with pytest.raises(ValueError, match="defined in both"):
        load_auth_profiles([first, second])


def test_summary_and_rendered_task_contain_no_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("STRIX_TEST_USER_PW", _USER_PW)
    summaries = summarize_auth_profiles(load_auth_profiles([_write(tmp_path, _TWO_ROLES)]))

    rendered = "\n".join(render_auth_profiles_section(summaries))
    serialized = json.dumps(summaries)

    for secret in ("admin-secret-pw", "user-secret-pw", "user-secret-token", "GEZDGNBV"):
        assert secret not in rendered
        assert secret not in serialized
    assert "admin (role: administrator; username: qa.admin.01@example.test" in rendered
    assert "headers Authorization" in rendered
    assert AUTH_PROFILES_SANDBOX_PATH in rendered
    assert TOTP_HELPER_SANDBOX_PATH in rendered
    assert "Test authorization across them" in rendered


def test_single_profile_gets_no_multi_role_hint(tmp_path: Path) -> None:
    summaries = summarize_auth_profiles(
        load_auth_profiles([_write(tmp_path, "name: solo\npassword: pw\n")])
    )

    rendered = "\n".join(render_auth_profiles_section(summaries))

    assert "Test authorization across them" not in rendered
    assert TOTP_HELPER_SANDBOX_PATH not in rendered


def test_root_task_lists_auth_profiles() -> None:
    summaries = [{"name": "admin", "role": "administrator", "has_password": True}]

    task = build_root_task({"targets": [], "auth_profiles": summaries})

    assert "Test Accounts (Auth Profiles):" in task
    assert "- admin (role: administrator; credentials: password)" in task


def test_root_task_without_profiles_is_unchanged() -> None:
    assert "Test Accounts" not in build_root_task({"targets": []})


def test_sandbox_files_carry_full_profiles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRIX_TEST_USER_PW", _USER_PW)
    files = auth_profile_sandbox_files(load_auth_profiles([_write(tmp_path, _TWO_ROLES)]))

    by_path = {entry["workspace_path"]: entry["content"] for entry in files}
    payload = json.loads(by_path[AUTH_PROFILES_SANDBOX_PATH])

    assert payload["profiles"][1]["password"] == _USER_PW
    assert payload["profiles"][1]["headers"] == {"Authorization": "Bearer user-secret-token"}
    assert "password_env" not in payload["profiles"][1]
    assert TOTP_HELPER_SANDBOX_PATH in by_path


def test_no_profiles_means_no_sandbox_files() -> None:
    assert auth_profile_sandbox_files([]) == []


def test_totp_helper_matches_rfc_6238_vector(tmp_path: Path) -> None:
    profiles = load_auth_profiles(
        [_write(tmp_path, _TWO_ROLES.split("  - name: user", maxsplit=1)[0])]
    )
    helper = {
        entry["workspace_path"]: entry["content"] for entry in auth_profile_sandbox_files(profiles)
    }[TOTP_HELPER_SANDBOX_PATH].decode("utf-8")
    namespace: dict[str, object] = {"__name__": "totp_helper"}
    exec(compile(helper, "totp.py", "exec"), namespace)  # noqa: S102
    namespace["time"] = SimpleNamespace(time=lambda: 59)

    totp = namespace["totp"]
    assert callable(totp)
    # RFC 6238 appendix B, SHA-1, T=59: 94287082 (8 digits) -> 287082 (6 digits).
    assert totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") == "287082"


def test_seeding_registers_profile_accounts(tmp_path: Path) -> None:
    registry.hydrate_test_objects_from_disk(tmp_path)
    summaries = [
        {"name": "admin", "role": "administrator", "username": "qa.admin.01@example.test"},
        {"name": "token-only", "role": "service"},
    ]

    assert registry.seed_auth_profile_accounts(summaries) == 1
    match = registry.matching_test_objects("login qa.admin.01@example.test")[0]
    assert match["source"] == "provisioned"
    stored = json.loads((tmp_path / "test_objects.json").read_text(encoding="utf-8"))
    assert stored["qa.admin.01@example.test"]["details"] == {
        "profile": "admin",
        "role": "administrator",
    }


def test_cli_flag_loads_profiles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path, "name: solo\npassword: pw\n")
    monkeypatch.setattr(
        sys,
        "argv",
        ["strix", "--target", "https://app.example.test", "--auth-profile", str(path), "-n"],
    )

    args = parse_arguments()

    assert args.auth_profile_paths == [str(path.resolve())]
    assert [profile.name for profile in args.auth_profiles] == ["solo"]


def test_cli_flag_reports_invalid_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path, "name: solo\n")
    monkeypatch.setattr(
        sys,
        "argv",
        ["strix", "--target", "https://app.example.test", "--auth-profile", str(path), "-n"],
    )

    with pytest.raises(SystemExit):
        parse_arguments()
