"""
Git hosting providers: clone URL, credentials and authentication.

Supported providers:
  azure_devops  Azure DevOps Services / Server ("https://host/org/project" or
                ".../project/_git/repo"); token: AZURE_DEVOPS_PAT
  github        github.com or GitHub Enterprise; token: GITHUB_TOKEN
  gitlab        gitlab.com or self-managed GitLab; token: GITLAB_TOKEN
  generic       any other Git server (Gitea, Bitbucket, ...); token: GIT_TOKEN,
                user name: GIT_USERNAME (default "git")

The provider is taken from the repository configuration ("provider") or
detected from the URL; self-hosted servers fall back to
global.default_provider. A repository can name its own token variable via
"token_env". SSH URLs (git@host:..., ssh://...) use the SSH setup of the
environment (e.g. a mounted key) and no token.
"""

import base64
import os
import re
from urllib.parse import urlparse

from scripts.config_manager import PROVIDERS, RepositoryConfig

# Default environment variable of the clone token per provider
TOKEN_ENV = {
    "azure_devops": "AZURE_DEVOPS_PAT",
    "github": "GITHUB_TOKEN",
    "gitlab": "GITLAB_TOKEN",
    "generic": "GIT_TOKEN",
}

_SSH_RE = re.compile(r"^(?:ssh://|[\w.-]+@[\w.-]+:)")
_GITHUB_PATH_RE = re.compile(r"^/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")


def is_ssh(url: str) -> bool:
    return bool(_SSH_RE.match(url.strip()))


def detect_provider(url: str, explicit: str = "", default: str = "generic") -> str:
    """Provider of a repository URL (explicit setting wins)."""
    if explicit:
        if explicit not in PROVIDERS:
            raise ValueError(f"Unknown provider '{explicit}' - allowed: {PROVIDERS}")
        return explicit
    host = (urlparse(url).hostname or "").lower()
    if is_ssh(url) and not host:
        host = url.split("@", 1)[-1].split(":", 1)[0].lower()
    if host == "github.com" or host.endswith(".github.com"):
        return "github"
    if host == "gitlab.com":
        return "gitlab"
    if host == "dev.azure.com" or host.endswith(".visualstudio.com"):
        return "azure_devops"
    if "/_git/" in url:
        return "azure_devops"
    return default if default in PROVIDERS else "generic"


def provider_of(repo: RepositoryConfig, default: str = "generic") -> str:
    return detect_provider(repo.url, repo.provider, default)


def clone_url(url: str, provider: str) -> str:
    """URL passed to "git clone"."""
    url = url.strip().rstrip("/")
    if is_ssh(url):
        return url
    if provider == "azure_devops":
        # "https://host/org/project" -> ".../project/_git/project" (repo named
        # like the project); URLs with "/_git/" are used unchanged.
        if "/_git/" in url:
            return url
        return f"{url}/_git/{url.split('/')[-1]}"
    if provider in ("github", "gitlab") and not url.endswith(".git"):
        return f"{url}.git"
    return url


def token_env_name(repo: RepositoryConfig, provider: str) -> str:
    return repo.token_env or TOKEN_ENV.get(provider, "GIT_TOKEN")


def token_for(repo: RepositoryConfig, provider: str) -> str:
    return os.getenv(token_env_name(repo, provider), "").strip()


def _basic(user: str, token: str) -> str:
    return base64.b64encode(f"{user}:{token}".encode()).decode()


def auth_args(provider: str, token: str, url: str = "") -> list[str]:
    """
    git -c options for token authentication over HTTPS.

    The token is sent as an HTTP header instead of being part of the URL, so
    it never ends up in .git/config, in the process list as part of the URL
    or in error messages. The credential helper is disabled so that no
    stored credentials of the host are used by accident.
    """
    if not token or (url and is_ssh(url)):
        return ["-c", "credential.helper="]
    user = {
        "azure_devops": "",
        "github": "x-access-token",
        "gitlab": "oauth2",
    }.get(provider, os.getenv("GIT_USERNAME", "").strip() or "git")
    return [
        "-c",
        "credential.helper=",
        "-c",
        f"http.extraHeader=Authorization: Basic {_basic(user, token)}",
    ]


def repo_auth_args(repo: RepositoryConfig, default_provider: str = "generic"):
    """(clone URL, git auth args) for a configured repository."""
    provider = provider_of(repo, default_provider)
    url = clone_url(repo.url, provider)
    return url, auth_args(provider, token_for(repo, provider), url)


def github_slug(url: str) -> str | None:
    """'https://github.com/owner/name(.git)' -> 'owner/name' (else None)."""
    if is_ssh(url):
        path = "/" + url.split(":", 1)[-1] if "://" not in url else urlparse(url).path
    else:
        path = urlparse(url).path
    match = _GITHUB_PATH_RE.match(path)
    return f"{match.group(1)}/{match.group(2)}" if match else None


def validate_url(url: str) -> str:
    """Checks a repository URL (HTTPS or SSH, no credentials in the URL)."""
    url = (url or "").strip().rstrip("/")
    if is_ssh(url):
        if " " in url:
            raise ValueError(f"Invalid repository URL: {url!r}")
        return url
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname or " " in url:
        raise ValueError(f"Invalid repository URL: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError(
            "Credentials do not belong in the URL - use a token variable "
            "(token_env, e.g. GITHUB_TOKEN)"
        )
    if not parsed.path.strip("/"):
        raise ValueError(f"Repository URL without path: {url!r}")
    return url
