"""Structured test accounts ("auth profiles") for authenticated, multi-role scans.

An auth profile describes one account the agents may use against the target:
its role, how to log in, and the secrets needed to do so. Profiles are loaded
from YAML or JSON files passed with ``--auth-profile``.

Secrets stay out of the prompt, the scan config, and ``run.json``. Agents see a
summary (name, role, username, which kinds of credential exist), and the full
profiles, secrets included, are placed in the sandbox at
``AUTH_PROFILES_SANDBOX_PATH`` where tools and scripts can read them.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, cast

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator


AUTH_DIR_SANDBOX_PATH = "/workspace/.strix/auth"
AUTH_PROFILES_SANDBOX_PATH = f"{AUTH_DIR_SANDBOX_PATH}/profiles.json"
TOTP_HELPER_SANDBOX_PATH = f"{AUTH_DIR_SANDBOX_PATH}/totp.py"
SESSION_CHECK_SANDBOX_PATH = f"{AUTH_DIR_SANDBOX_PATH}/check_session.py"

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_MAX_PROFILES = 20
_MAX_FIELD_CHARS = 2000


def _single_line(value: str, field: str) -> str:
    """Reject control characters so a value cannot forge lines in the agent task."""
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError(f"{field} must not contain control characters")
    return value


class AuthProfile(BaseModel):
    """One test account the agents may use."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str
    role: str = ""
    login_url: str = ""
    username: str = ""
    password: str = Field(default="", repr=False)
    password_env: str = ""
    totp_secret: str = Field(default="", repr=False)
    totp_secret_env: str = ""
    headers: dict[str, str] = Field(default_factory=dict, repr=False)
    cookies: dict[str, str] = Field(default_factory=dict, repr=False)
    notes: str = Field(default="", max_length=_MAX_FIELD_CHARS)
    # Optional liveness probe: a page only a logged-in user of this profile sees.
    session_check_url: str = ""
    session_check_status: int | None = Field(default=None, ge=100, le=599)
    session_check_contains: str = ""
    session_check_absent: str = ""

    @model_validator(mode="after")
    def _validate(self) -> AuthProfile:
        if not _NAME_RE.match(self.name):
            raise ValueError(
                "name must be 1-64 characters of letters, digits, '_', '.' or '-', "
                "starting with a letter or digit"
            )
        for field in (
            "role",
            "login_url",
            "username",
            "session_check_url",
            "session_check_contains",
            "session_check_absent",
        ):
            value = getattr(self, field)
            if len(value) > _MAX_FIELD_CHARS:
                raise ValueError(f"{field} is longer than {_MAX_FIELD_CHARS} characters")
            _single_line(value, field)
        if self.session_check_url and not self.session_check_url.startswith(
            ("http://", "https://")
        ):
            raise ValueError("session_check_url must start with http:// or https://")
        if not self.session_check_url and (
            self.session_check_status is not None
            or self.session_check_contains
            or self.session_check_absent
        ):
            raise ValueError("session_check_* settings need session_check_url")
        if self.password and self.password_env:
            raise ValueError("set either password or password_env, not both")
        if self.totp_secret and self.totp_secret_env:
            raise ValueError("set either totp_secret or totp_secret_env, not both")
        for header in self.headers:
            _single_line(header, "header name")
        for cookie in self.cookies:
            _single_line(cookie, "cookie name")
        if not (
            self.password
            or self.password_env
            or self.headers
            or self.cookies
            or self.totp_secret
            or self.totp_secret_env
        ):
            raise ValueError(
                "needs at least one credential: password, password_env, headers, or cookies"
            )
        return self

    def resolve_env(self) -> AuthProfile:
        """Return a copy with ``*_env`` references replaced by their values."""
        updates: dict[str, str] = {}
        for value_field, env_field in (
            ("password", "password_env"),
            ("totp_secret", "totp_secret_env"),
        ):
            env_name = getattr(self, env_field)
            if not env_name:
                continue
            value = os.environ.get(env_name)
            if not value:
                raise ValueError(
                    f"profile '{self.name}': environment variable {env_name} "
                    f"(from {env_field}) is not set"
                )
            updates[value_field] = value
            updates[env_field] = ""
        return self.model_copy(update=updates) if updates else self

    def summary(self) -> dict[str, Any]:
        """Secret-free description, safe for prompts, logs, and ``run.json``."""
        return {
            "name": self.name,
            "role": self.role,
            "login_url": self.login_url,
            "username": self.username,
            "has_password": bool(self.password or self.password_env),
            "has_totp": bool(self.totp_secret or self.totp_secret_env),
            "header_names": sorted(self.headers),
            "cookie_names": sorted(self.cookies),
            "notes": self.notes,
            "session_check_url": self.session_check_url,
        }


def _profile_entries(data: Any, source: Path) -> list[Any]:
    if isinstance(data, dict) and "profiles" in data:
        entries: Any = cast("dict[str, Any]", data)["profiles"]
        if not isinstance(entries, list):
            raise ValueError(f"'{source}': 'profiles' must be a list")
        listed: list[Any] = entries  # pyright: ignore[reportUnknownVariableType]
        return listed
    if isinstance(data, list):
        items: list[Any] = data  # pyright: ignore[reportUnknownVariableType]
        return items
    if isinstance(data, dict):
        return [data]
    raise ValueError(f"'{source}': expected a profile, a list, or a 'profiles' list")


def _format_validation_error(error: ValidationError) -> str:
    parts: list[str] = []
    for item in error.errors():
        location = ".".join(str(part) for part in item.get("loc", ()))
        message = str(item.get("msg", "invalid value")).removeprefix("Value error, ")
        parts.append(f"{location}: {message}" if location else message)
    return "; ".join(parts)


def load_auth_profiles(paths: list[str | Path] | None) -> list[AuthProfile]:
    """Load and validate profiles from YAML or JSON files.

    ``*_env`` references are resolved here, so a missing variable fails the
    run at startup instead of halfway through a scan. Raises ``ValueError``
    with a user-facing message on any problem.
    """
    profiles: list[AuthProfile] = []
    seen: dict[str, Path] = {}
    for raw_path in paths or []:
        path = Path(raw_path).expanduser()
        if not path.is_file():
            raise ValueError(f"'{path}' is not an existing file")
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise ValueError(f"cannot read '{path}': {error}") from error
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as error:
            raise ValueError(f"'{path}' is not valid YAML or JSON: {error}") from error
        for index, entry in enumerate(_profile_entries(data, path)):
            if not isinstance(entry, dict):
                # ValueError, not TypeError: callers report every bad file the same way.
                raise ValueError(f"'{path}': profile #{index + 1} must be a mapping")  # noqa: TRY004
            try:
                profile = AuthProfile.model_validate(entry)
            except ValidationError as error:
                label = cast("dict[str, Any]", entry).get("name") or f"#{index + 1}"
                raise ValueError(
                    f"'{path}': profile {label}: {_format_validation_error(error)}"
                ) from error
            if profile.name in seen:
                raise ValueError(
                    f"profile name '{profile.name}' is defined in both "
                    f"'{seen[profile.name]}' and '{path}'"
                )
            seen[profile.name] = path
            profiles.append(profile.resolve_env())
    if len(profiles) > _MAX_PROFILES:
        raise ValueError(f"at most {_MAX_PROFILES} auth profiles are supported")
    return profiles


def summarize_auth_profiles(profiles: list[AuthProfile]) -> list[dict[str, Any]]:
    return [profile.summary() for profile in profiles]


_TOTP_HELPER = '''\
"""Print the current TOTP code for an auth profile: python3 totp.py <profile-name>"""

import base64
import hashlib
import hmac
import json
import struct
import sys
import time

PROFILES = "{profiles_path}"


def totp(secret: str, period: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret.replace(" ", "").upper() + "=" * (-len(secret) % 8))
    counter = struct.pack(">Q", int(time.time()) // period)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 10**digits
    return str(code).zfill(digits)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: python3 totp.py <profile-name>")
    with open(PROFILES, encoding="utf-8") as handle:
        profiles = {{entry["name"]: entry for entry in json.load(handle)["profiles"]}}
    profile = profiles.get(sys.argv[1])
    if profile is None:
        sys.exit(f"unknown profile: {{sys.argv[1]}} (known: {{', '.join(sorted(profiles))}})")
    if not profile.get("totp_secret"):
        sys.exit(f"profile {{sys.argv[1]}} has no totp_secret")
    print(totp(profile["totp_secret"]))


if __name__ == "__main__":
    main()
'''


_SESSION_CHECK_HELPER = '''\
"""Tell whether a session for an auth profile is still logged in.

usage: python3 check_session.py <profile-name> [--cookie "k=v; k2=v2"] [--header "Name: value"]...
                                 [--insecure]

Without --cookie/--header the profile's own static cookies and headers are sent.
Pass the session you are actually using (for example the cookies you got after
logging in) to check that one. Redirects are not followed: a redirect, 401 or 403
means the session is gone. Prints AUTHENTICATED or UNAUTHENTICATED with the
reason; exit code 0, 1, or 2 on usage/network errors.
"""

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request

PROFILES = "{profiles_path}"
LOGIN_HINTS = ("login", "signin", "sign-in", "sign_in", "auth", "sso")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _verdict(profile, status, location, body):
    expected = profile.get("session_check_status")
    contains = profile.get("session_check_contains") or ""
    absent = profile.get("session_check_absent") or ""
    if expected is not None and status != expected:
        return False, f"status {{status}}, expected {{expected}}"
    if expected is None:
        if status in (401, 403):
            return False, f"status {{status}}"
        if 300 <= status < 400:
            hint = " (login page)" if any(h in location.lower() for h in LOGIN_HINTS) else ""
            return False, f"redirect {{status}} to {{location or '?'}}{{hint}}"
        if status >= 400:
            return False, f"status {{status}}"
    if contains and contains not in body:
        return False, f"page does not contain {{contains!r}}"
    if absent and absent in body:
        return False, f"page contains {{absent!r}}"
    return True, f"status {{status}}"


def main():
    parser = argparse.ArgumentParser(description="Check an auth profile's session.")
    parser.add_argument("profile")
    parser.add_argument("--cookie", default=None, help="Cookie header value to send")
    parser.add_argument("--header", action="append", default=[], help="'Name: value'")
    parser.add_argument("--insecure", action="store_true", help="skip TLS verification")
    args = parser.parse_args()

    with open(PROFILES, encoding="utf-8") as handle:
        profiles = {{entry["name"]: entry for entry in json.load(handle)["profiles"]}}
    profile = profiles.get(args.profile)
    if profile is None:
        print(f"unknown profile: {{args.profile}} (known: {{', '.join(sorted(profiles))}})")
        sys.exit(2)
    url = profile.get("session_check_url")
    if not url:
        print(f"profile {{args.profile}} has no session_check_url")
        sys.exit(2)

    headers = {{}}
    if args.cookie is None and args.header == []:
        headers.update(profile.get("headers") or {{}})
        cookies = profile.get("cookies") or {{}}
        if cookies:
            headers["Cookie"] = "; ".join(f"{{k}}={{v}}" for k, v in cookies.items())
    if args.cookie:
        headers["Cookie"] = args.cookie
    for raw in args.header:
        name, sep, value = raw.partition(":")
        if not sep:
            print(f"bad --header {{raw!r}}, expected 'Name: value'")
            sys.exit(2)
        headers[name.strip()] = value.strip()

    context = ssl._create_unverified_context() if args.insecure else ssl.create_default_context()
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=context)
    )
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=20) as response:
            status, location = response.status, response.headers.get("Location", "")
            body = response.read(1_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        status, location = error.code, error.headers.get("Location", "") if error.headers else ""
        body = error.read(1_000_000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as error:
        print(f"ERROR: request to {{url}} failed: {{error}}")
        sys.exit(2)

    ok, reason = _verdict(profile, status, location, body)
    print(f"{{'AUTHENTICATED' if ok else 'UNAUTHENTICATED'}}: {{args.profile}} ({{reason}})")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
'''


def session_check_helper_source(profiles_path: str = AUTH_PROFILES_SANDBOX_PATH) -> str:
    return _SESSION_CHECK_HELPER.format(profiles_path=profiles_path)


def auth_profile_sandbox_files(profiles: list[AuthProfile]) -> list[dict[str, Any]]:
    """``extra_files`` entries that place the full profiles in the sandbox."""
    if not profiles:
        return []
    payload = {
        "profiles": [
            profile.model_dump(exclude={"password_env", "totp_secret_env"}) for profile in profiles
        ]
    }
    files: list[dict[str, Any]] = [
        {
            "workspace_path": AUTH_PROFILES_SANDBOX_PATH,
            "content": json.dumps(payload, indent=2).encode("utf-8"),
        }
    ]
    if any(profile.totp_secret for profile in profiles):
        files.append(
            {
                "workspace_path": TOTP_HELPER_SANDBOX_PATH,
                "content": _TOTP_HELPER.format(profiles_path=AUTH_PROFILES_SANDBOX_PATH).encode(
                    "utf-8"
                ),
            }
        )
    if any(profile.session_check_url for profile in profiles):
        files.append(
            {
                "workspace_path": SESSION_CHECK_SANDBOX_PATH,
                "content": session_check_helper_source().encode("utf-8"),
            }
        )
    return files


def _profile_lines(entry: dict[str, Any]) -> list[str]:
    details = [f"role: {entry.get('role') or 'unspecified'}"]
    if entry.get("username"):
        details.append(f"username: {entry['username']}")
    if entry.get("login_url"):
        details.append(f"login: {entry['login_url']}")
    credentials: list[str] = []
    if entry.get("has_password"):
        credentials.append("password")
    if entry.get("has_totp"):
        credentials.append("TOTP")
    if entry.get("header_names"):
        credentials.append("headers " + ", ".join(str(name) for name in entry["header_names"]))
    if entry.get("cookie_names"):
        credentials.append("cookies " + ", ".join(str(name) for name in entry["cookie_names"]))
    if credentials:
        details.append("credentials: " + "; ".join(credentials))
    lines = [f"- {entry['name']} ({'; '.join(details)})"]
    if entry.get("notes"):
        notes = " ".join(str(entry["notes"]).split())
        notes = "".join(char for char in notes if ord(char) >= 0x20 and ord(char) != 0x7F)
        lines.append(f"  notes: {notes}")
    return lines


def render_auth_profiles_section(summaries: list[Any] | None) -> list[str]:
    """Root-task lines describing the provided test accounts, without secrets.

    ``summaries`` comes from the scan config, which may have been read back from
    ``run.json``; entries that are not profile mappings are skipped.
    """
    usable = [
        cast("dict[str, Any]", entry)
        for entry in summaries or []
        if isinstance(entry, dict) and cast("dict[str, Any]", entry).get("name")
    ]
    if not usable:
        return []
    lines = ["\n\nTest Accounts (Auth Profiles):"]
    for entry in usable:
        lines.extend(_profile_lines(entry))
    lines.append(
        f"- Secrets for these accounts are in {AUTH_PROFILES_SANDBOX_PATH} "
        "(JSON, one entry per profile name). Read them from there when you log in "
        "or script requests; do not copy secrets into notes, reports, or messages."
    )
    if any(entry.get("has_totp") for entry in usable):
        lines.append(
            f"- For a current TOTP code run: python3 {TOTP_HELPER_SANDBOX_PATH} <profile-name>"
        )
    checked = [entry["name"] for entry in usable if entry.get("session_check_url")]
    if checked:
        lines.append(
            f"- To confirm a session is still logged in run: python3 {SESSION_CHECK_SANDBOX_PATH} "
            '<profile-name> [--cookie "<the cookies you are using>"] '
            f"(available for: {', '.join(checked)}). It prints AUTHENTICATED or UNAUTHENTICATED."
        )
    lines.append(
        "- Sessions expire during long scans. A redirect to a login page, a 401/403 on a "
        "request that worked before, or a login form in a response means the session is "
        "gone, not that the target is safe. Re-authenticate and repeat the request before "
        "you conclude a test is negative, and check the session again before reporting "
        "that an authenticated endpoint is not vulnerable."
    )
    if len(usable) > 1:
        lines.append(
            "- Several roles are provided. Test authorization across them: replay each "
            "role's requests with every other role's session (and with none) to find "
            "IDOR, broken function-level authorization, and privilege escalation. "
            "Load the `idor` and `broken_function_level_authorization` skills for this."
        )
    lines.append(
        "- These accounts are provisioned for this test; they are already registered "
        "as test objects."
    )
    return lines
