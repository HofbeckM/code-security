"""
Build profile: the project supplies the build command for compiled analysis.

Some analyzers (SonarScanner for .NET) must observe the build of the project:
``begin`` -> build -> ``end``. The build command is project specific and comes
from the command line, the central repository configuration or the optional
``.codeanalytics.yml`` of the scanned checkout - never from the code.

The build command executes code of the scanned repository (for a pull request:
code of a third party). It is therefore

* started as an argument list, never through a shell,
* run with a scrubbed environment (allowlist, no credentials),
* limited in time, and ended together with all its descendants.
"""

import os
import re
import shlex
import signal
import subprocess
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

from scripts import process_guard
from scripts.process_utils import redact
from utils.helpers import setup_logging

logger = setup_logging("build-profile")

KINDS = ("dotnet", "cli")
PROFILE_KEYS = ("type", "command", "working_dir", "timeout")

DEFAULT_BUILD_TIMEOUT = 1800
MAX_BUILD_TIMEOUT = 7200

# Names passed to the build as they are.
_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LANGUAGE",
        "TZ",
        "TMPDIR",
        "TERM",
        "JAVA_HOME",
        "GRADLE_USER_HOME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "npm_config_cache",
        "npm_config_update_notifier",
        "PIP_CACHE_DIR",
        "CARGO_HOME",
        "GOPATH",
        "GOCACHE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
)
# Families of settings (locale, .NET SDK and NuGet cache/behaviour variables).
_ENV_PREFIXES = ("LC_", "DOTNET_", "NUGET_")
# Even an allowlisted name is dropped if it looks like a credential.
_SECRET_NAME = re.compile(r"TOKEN|KEY|PASSW|SECRET|CREDENTIAL|AUTH", re.IGNORECASE)
# Set for every build: no lingering MSBuild worker nodes after the build.
_ENV_FIXED = {"MSBUILDDISABLENODEREUSE": "1", "DOTNET_CLI_USE_MSBUILD_SERVER": "0"}

_OUTPUT_TAIL_BYTES = 64 * 1024
_LOG_TAIL_LINES = 15
_LOG_LINE_MAX = 500


class BuildProfileError(ValueError):
    """The build profile is malformed or unusable."""


@dataclass(frozen=True)
class BuildProfile:
    """What to run between the analysis ``begin`` and ``end``."""

    kind: str
    command: tuple[str, ...]
    working_dir: str = "."
    timeout: int = DEFAULT_BUILD_TIMEOUT


def _command_argv(value: object) -> tuple[str, ...]:
    """Argument list from a list of strings, or a string split like a shell would
    split it (quotes are honoured, nothing else is interpreted)."""
    if isinstance(value, str):
        try:
            parts = shlex.split(value)
        except ValueError as exc:
            raise BuildProfileError(f"build command is not parseable: {exc}") from exc
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        parts = list(value)
    else:
        raise BuildProfileError("build command must be a list of strings or a string")
    if not parts or not parts[0].strip():
        raise BuildProfileError("build command is empty")
    if any("\0" in part for part in parts):
        raise BuildProfileError("build command contains a NUL character")
    return tuple(parts)


def _working_dir(value: object) -> str:
    if value is None:
        return "."
    if not isinstance(value, str) or not value.strip():
        raise BuildProfileError("working_dir must be a non-empty text")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise BuildProfileError(
            "working_dir must be relative to the repository and not contain '..'"
        )
    return value


def _timeout(value: object) -> int:
    if value is None:
        return DEFAULT_BUILD_TIMEOUT
    if isinstance(value, bool) or not isinstance(value, int):
        raise BuildProfileError("timeout must be a number of seconds")
    if not 1 <= value <= MAX_BUILD_TIMEOUT:
        raise BuildProfileError(f"timeout must be 1..{MAX_BUILD_TIMEOUT} seconds")
    return value


def make_profile(
    kind: object,
    command: object,
    working_dir: object = None,
    timeout: object = None,
) -> BuildProfile:
    """Validated profile; raises BuildProfileError."""
    if kind not in KINDS:
        raise BuildProfileError(
            f"build profile type must be one of: {', '.join(KINDS)}"
        )
    return BuildProfile(
        kind=str(kind),
        command=_command_argv(command),
        working_dir=_working_dir(working_dir),
        timeout=_timeout(timeout),
    )


def parse_build_profile(data: object) -> BuildProfile:
    """Profile from a mapping (YAML); unknown keys are an error, not ignored."""
    if not isinstance(data, Mapping):
        raise BuildProfileError("build_profile must be a mapping")
    unknown = sorted(str(key) for key in data if key not in PROFILE_KEYS)
    if unknown:
        raise BuildProfileError(f"unknown build_profile key(s): {', '.join(unknown)}")
    return make_profile(
        data.get("type"),
        data.get("command"),
        data.get("working_dir"),
        data.get("timeout"),
    )


def build_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """
    Scrubbed environment for programs that execute code of the scanned repo.

    Only allowlisted names are taken over, and none that looks like a
    credential (``*TOKEN*``, ``*KEY*``, ``*PASSWORD*``, ``*SECRET*``, ...), so
    ``SONAR_TOKEN``, ``DEFECTDOJO_*``, ``GITHUB_*`` and the like never reach it.
    """
    source = os.environ if base is None else base
    scrubbed = {
        name: value
        for name, value in source.items()
        if (name in _ENV_ALLOWLIST or name.startswith(_ENV_PREFIXES))
        and not _SECRET_NAME.search(name)
    }
    scrubbed.update(_ENV_FIXED)
    return scrubbed


def resolve_working_dir(repo_path: Path, working_dir: str) -> Path:
    """Directory of the build; must be a directory inside the repository."""
    root = repo_path.resolve()
    target = (root / working_dir).resolve()
    if target != root and root not in target.parents:
        raise BuildProfileError("working_dir leaves the repository")
    if not target.is_dir():
        raise BuildProfileError(f"working_dir does not exist: {working_dir}")
    return target


def _read_tail(path: Path) -> str:
    with path.open("rb") as stream:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - _OUTPUT_TAIL_BYTES))
        return stream.read().decode("utf-8", errors="replace")


def _stop_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def run_build(profile: BuildProfile, repo_path: Path) -> tuple[bool, str]:
    """
    Runs the build command of the profile; returns (success, output tail).

    The program is started without a shell in its own process group, with the
    scrubbed environment, no stdin, and output redirected to a file (a lingering
    build server must not keep a pipe open). Afterwards, whatever the outcome
    (success, failure, time limit), every descendant is ended, also one that
    detached itself with ``setsid``: this process is a subreaper, so they are
    found. The caller only continues when none is left alive.
    """
    try:
        cwd = resolve_working_dir(repo_path, profile.working_dir)
    except BuildProfileError as exc:
        logger.error("[build] %s", exc)
        return False, str(exc)
    argv = list(profile.command)
    process_guard.become_subreaper()
    logger.info("[build] %s (in %s)", redact(shlex.join(argv)), profile.working_dir)
    with tempfile.TemporaryDirectory(prefix="build-out-") as out_dir:
        out_file = Path(out_dir) / "output.log"
        try:
            with (
                out_file.open("wb") as sink,
                subprocess.Popen(
                    argv,
                    cwd=cwd,
                    env=build_environment(),
                    stdin=subprocess.DEVNULL,
                    stdout=sink,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                ) as proc,
            ):
                ok, note = _wait(proc, profile.timeout)
        except OSError as exc:
            logger.error("[build] cannot start %s: %s", argv[0], exc)
            return False, str(exc)
        output = _read_tail(out_file) + note
    survivors = process_guard.end_descendants()
    if survivors:
        ok = False
        output += f"\nprocesses of the build could not be ended: {survivors}"
    _log_result(ok, output)
    return ok, output


def _wait(proc: subprocess.Popen, timeout: int) -> tuple[bool, str]:
    try:
        code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_group(proc.pid, signal.SIGKILL)
        proc.wait()
        logger.error("[build] timeout after %ds, build killed", timeout)
        return False, f"\nTIMEOUT after {timeout}s"
    _stop_group(proc.pid, signal.SIGTERM)  # the rest follows in run_build
    return code == 0, "" if code == 0 else f"\nexit code {code}"


def _log_result(ok: bool, output: str) -> None:
    if ok:
        logger.info("[build] OK")
        return
    logger.error("[build] failed")
    lines = [line for line in output.strip().splitlines() if line.strip()]
    for line in lines[-_LOG_TAIL_LINES:]:
        logger.error("[build] > %s", redact(line[:_LOG_LINE_MAX]))


def dotnet_begin_args(
    project_key: str, project_name: str, host_url: str, settings_file: Path
) -> list[str]:
    """
    Arguments of ``dotnet-sonarscanner begin``.

    The .NET scanner ignores SONAR_TOKEN in its environment, and a token given as
    ``/d:sonar.token=`` would show up in the process list. It reads the token
    from the settings file instead (``/s:``, see ``dotnet_settings``).
    """
    return [
        "begin",
        f"/k:{project_key}",
        f"/n:{project_name}",
        f"/d:sonar.host.url={host_url}",
        f"/s:{settings_file}",
    ]


def dotnet_end_args() -> list[str]:
    """Arguments of ``dotnet-sonarscanner end``; the begin settings are kept."""
    return ["end"]


_SETTINGS_HEAD = (
    '<SonarQubeAnalysisProperties xmlns="http://www.sonarsource.com/'
    'msbuild/integration/2015/1">\n'
)


def _settings_text(body: str) -> str:
    return f"{_SETTINGS_HEAD}{body}</SonarQubeAnalysisProperties>\n"


def _write_settings(path: Path, body: str, flags: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(_settings_text(body))


@contextmanager
def dotnet_settings(token: str) -> Iterator[Path]:
    """
    Settings file holding the token for ``begin``; mode 0600, outside of the
    checkout, removed when the block ends.

    The scanner remembers the path and reads the file again during the build
    (and in ``end``), so it has to stay until the analysis is finished. Call
    ``blank_dotnet_settings`` after ``begin``: the build, which runs foreign
    code with the same user, then finds no token in it.
    """
    with tempfile.TemporaryDirectory(prefix="sonar-settings-") as directory:
        path = Path(directory) / "SonarQube.Analysis.xml"
        _write_settings(
            path,
            f'  <Property Name="sonar.token">{escape(token)}</Property>\n',
            os.O_CREAT | os.O_EXCL,
        )
        yield path


def blank_dotnet_settings(path: Path) -> None:
    """Replaces the settings file by an empty one (no token) after ``begin``."""
    _write_settings(path, "", os.O_TRUNC)


def dotnet_settings_untouched(path: Path) -> bool:
    """
    True if the settings file still is the blank one written after ``begin``.

    The build runs with the same user and could write analysis properties into
    the file (exclusions, for instance); ``end`` must not run on such a file.
    """
    try:
        return path.read_text(encoding="utf-8") == _settings_text("")
    except OSError:
        return False
