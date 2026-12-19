"""Maintain Dependabot PRs using trusted base code; merge exact tested SHAs.

Never imports or executes code from the proposed PR. Only dependency declarations,
lock data, existing image references and existing Action pins may change. The
controller is run from the default branch by pull_request_target/workflow_run.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

import requests
import yaml
from packaging.requirements import Requirement
from packaging.version import Version

from scripts import versions

ROOT = Path(__file__).resolve().parents[1]
CONFIG = Path("config/dependency-updates.yaml")
BOT = "dependabot[bot]"
BOT_ID = 49699333
ACTION_PIN = re.compile(
    r"(?m)^([ \t]*-?[ \t]*uses:[ \t]*)([\w./-]+)@([a-f0-9]{40})"
    r"([ \t]*#[ \t]*)(v[\d.]+)[ \t]*$"
)
IMAGE_PIN = re.compile(r"[\w./:-]+:[\w.-]+@sha256:[a-f0-9]{64}")
DEPENDENCIES = {
    "pyproject.toml",
    "uv.lock",
    "deployment/airflow/requirements.in",
    "deployment/airflow/requirements.txt",
}


class NotEligible(ValueError):
    """Leave the PR open for a person; never relax a check to make it merge."""


class GitHub:
    """Small same-origin client; redirects cannot forward the workflow token."""

    def __init__(self):
        self.repo = os.environ["GITHUB_REPOSITORY"]
        if self.repo != "HofbeckM/code-security":
            raise NotEligible("This controller is scoped to HofbeckM/code-security")
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
                "Accept": "application/vnd.github+json",
            }
        )
        self.sync_session = None
        if token := os.getenv("GH_SYNC_TOKEN"):
            self.sync_session = requests.Session()
            self.sync_session.headers.update(
                {
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                }
            )

    def call(self, method, path, data=None):
        return self._request(self.session, method, path, data)

    def sync_call(self, method, path, data=None):
        """Use the separate app only for signed normalization and branch updates."""
        if self.sync_session is None:
            raise NotEligible(
                "Configure the repository-scoped dependency GitHub App first"
            )
        if (method, path) != ("POST", "/graphql") and not (
            method == "PUT"
            and re.fullmatch(
                rf"/repos/{re.escape(self.repo)}/pulls/\d+/update-branch", path
            )
        ):
            raise NotEligible(
                "The synchronization credential cannot perform this operation"
            )
        return self._request(self.sync_session, method, path, data)

    @staticmethod
    def _request(session, method, path, data):
        response = session.request(
            method,
            "https://api.github.com" + path,
            json=data,
            timeout=30,
            allow_redirects=False,
        )
        if not 200 <= response.status_code < 300:
            raise NotEligible(
                f"GitHub {method} {path.split('?')[0]} returned {response.status_code}"
            )
        return response.json() if response.content else None

    def repo_call(self, method, path, data=None):
        return self.call(method, f"/repos/{self.repo}{path}", data)

    def pages(self, path):
        result = []
        separator = "&" if "?" in path else "?"
        for page in range(1, 11):
            items = self.repo_call("GET", f"{path}{separator}per_page=100&page={page}")
            result.extend(items)
            if len(items) < 100:
                return result
        raise NotEligible("API result exceeds the bounded review size")

    def content(self, path, sha):
        item = self.repo_call("GET", f"/contents/{path}?ref={sha}")
        if (
            item.get("type") != "file"
            or item.get("encoding") != "base64"
            or item.get("size", 0) > 1024 * 1024
        ):
            raise NotEligible(f"Not a bounded regular text file: {path}")
        return base64.b64decode(item["content"]).decode("utf-8")


def same_major(old, new):
    """Allow stable forward minor/patch versions, not migrations or downgrades."""
    # ZAP stable images use a calendar date, not a semantic major version.
    if re.fullmatch(r"20\d{6}", old) and re.fullmatch(r"20\d{6}", new):
        return new >= old
    if "_" in old and "_" in new:
        left, right = old.split("_"), new.split("_")
        return len(left) == len(right) == 2 and all(
            same_major(a, b) for a, b in zip(left, right, strict=True)
        )
    pattern = (
        r"v?(\d+(?:\.\d+){0,3})"
        r"(-slim(?:-[a-z]+)?|-alpine(?:\d+\.\d+)?|-cli|-community|-python\d+\.\d+)?"
    )
    before, after = [re.fullmatch(pattern, v) for v in (old, new)]
    if not before or not after:
        return False
    left, right = [Version(m[1]) for m in (before, after)]
    return left.major == right.major and right >= left and before[2] == after[2]


def dependency_shape(text):
    """Normalize only existing dependency version constraints, never URLs/code."""
    data = tomllib.loads(text)
    project = data["project"]
    project["dependencies"] = [_requirement_shape(v) for v in project["dependencies"]]
    for section in (
        project.get("optional-dependencies", {}),
        data.get("dependency-groups", {}),
    ):
        for key, values in section.items():
            section[key] = [_requirement_shape(v) for v in values]
    return data


def _requirement_shape(value):
    req = Requirement(value)
    if req.url:
        raise NotEligible("Direct dependency URLs require manual review")
    return req.name.lower(), sorted(req.extras), str(req.marker)


def requirement_changes(old, new):
    """Keep requirement identities/operators and stable version boundaries."""
    if len(old) != len(new):
        raise NotEligible("Dependency identities changed")
    for left, right in zip(old, new, strict=True):
        if _requirement_shape(left) != _requirement_shape(right):
            raise NotEligible("Dependency identities changed")
        before, after = [
            sorted(Requirement(value).specifier, key=str) for value in (left, right)
        ]
        if len(before) != len(after) or any(
            a.operator != b.operator
            or not same_major(
                a.version.removesuffix(".*"), b.version.removesuffix(".*")
            )
            for a, b in zip(before, after, strict=True)
        ):
            raise NotEligible("Version boundary/major/prerelease requires review")


def stable_lock(old, new):
    """Require trusted package sources and no existing package's major downgrade."""
    sources = {json.dumps(p["source"], sort_keys=True) for p in old["package"]}
    old_versions = {p["name"]: p["version"] for p in old["package"]}
    for package in new["package"]:
        after = Version(package["version"])
        if after.is_prerelease or after.is_devrelease:
            raise NotEligible("Prerelease package requires manual review")
        for artifact in [package.get("sdist"), *(package.get("wheels") or [])]:
            if artifact is None:
                continue
            url = urlsplit(artifact.get("url", ""))
            if (
                url.scheme != "https"
                or url.hostname != "files.pythonhosted.org"
                or url.username is not None
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", artifact.get("hash", ""))
            ):
                raise NotEligible("Untrusted package artifact URL/hash")
        if json.dumps(package["source"], sort_keys=True) not in sources:
            raise NotEligible("A new package source requires manual review")
        if package["name"] in old_versions:
            before = Version(old_versions[package["name"]])
            if after < before or after.major != before.major:
                raise NotEligible(
                    f"Major/prerelease/downgrade requires review: {package['name']}"
                )


def validate_change(path, old, new):
    """Accept only existing dependency fields; everything else stays byte-identical."""
    if path == "pyproject.toml":
        if dependency_shape(old) != dependency_shape(new):
            raise NotEligible("Project metadata or dependency identities changed")
        before, after = [tomllib.loads(text) for text in (old, new)]
        requirement_changes(
            before["project"]["dependencies"], after["project"]["dependencies"]
        )
        for section in ("optional-dependencies", "dependency-groups"):
            a, b = [
                (
                    v.get("project", {}).get(section, {})
                    if section == "optional-dependencies"
                    else v.get(section, {})
                )
                for v in (before, after)
            ]
            for key, values in a.items():
                requirement_changes(values, b[key])
    elif path == "uv.lock":
        stable_lock(tomllib.loads(old), tomllib.loads(new))
    elif path.endswith("/requirements.in"):
        left = [line for line in old.splitlines() if line and not line.startswith("#")]
        right = [line for line in new.splitlines() if line and not line.startswith("#")]
        requirement_changes(left, right)
    elif path.endswith("/requirements.txt"):
        # Never executed. Recompiled independently from the reviewed .in file.
        pass
    elif path.endswith("Dockerfile") or "docker-compose" in Path(path).name:
        image_changes(old, new)
    elif path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
        action_changes(old, new)
    else:
        raise NotEligible(f"Not an automated dependency path: {path}")


def image_changes(old, new):
    """The surrounding Docker/Compose code and repository/variant stay fixed."""
    # These local build labels are reproduced from the verified upstream tag.
    local_tag = r"(\$\{IMAGE_PREFIX:-codeanalytics\}/(?:faraday|sonarqube):)[\w.-]+"
    old, new = [re.sub(local_tag, r"\1<generated>", value) for value in (old, new)]
    before, after = IMAGE_PIN.findall(old), IMAGE_PIN.findall(new)
    if len(before) != len(after) or IMAGE_PIN.sub("<image>", old) != IMAGE_PIN.sub(
        "<image>", new
    ):
        raise NotEligible("Changes outside literal image pins")
    for left, right in zip(before, after, strict=True):
        if versions.repository(left) != versions.repository(right):
            raise NotEligible("Image repository changed")
        if not same_major(
            left.split("@")[0].rsplit(":", 1)[1],
            right.split("@")[0].rsplit(":", 1)[1],
        ):
            raise NotEligible("Image major update or downgrade requires review")


def action_changes(old, new):
    """Only a stable Action SHA and its version comment may change."""

    def strip(match):
        return match[1] + match[2] + "@<pin> # <version>"

    if ACTION_PIN.sub(strip, old) != ACTION_PIN.sub(strip, new):
        raise NotEligible("Workflow code or permissions changed")
    left, right = list(ACTION_PIN.finditer(old)), list(ACTION_PIN.finditer(new))
    if len(left) != len(right) or any(
        a[2] != b[2] or not same_major(a[5], b[5])
        for a, b in zip(left, right, strict=True)
    ):
        raise NotEligible("Action identity/major update changed")


def verify_image(ref):
    """Verify public Docker Hub/GHCR pins without workflow credentials."""
    image, digest = ref.split("@")
    repo, tag = image.rsplit(":", 1)
    registry, auth_url, service = (
        "registry-1.docker.io",
        "https://auth.docker.io/token",
        "registry.docker.io",
    )
    parsed = urlsplit("https://" + repo)
    if parsed.hostname == "ghcr.io":
        if parsed.netloc != "ghcr.io" or parsed.query or parsed.fragment:
            raise NotEligible("Invalid public GHCR reference")
        repo = parsed.path[1:]
        registry, auth_url, service = "ghcr.io", "https://ghcr.io/token", "ghcr.io"
    else:
        if "." in repo.split("/")[0] or ":" in repo.split("/")[0]:
            raise NotEligible("Unsupported registry requires manual verification")
        repo = repo if "/" in repo else "library/" + repo
    token_response = requests.get(
        auth_url,
        params={"service": service, "scope": f"repository:{repo}:pull"},
        timeout=30,
        allow_redirects=False,
    )
    if token_response.status_code != 200:
        raise NotEligible("Anonymous registry authorization failed")
    response = requests.get(
        f"https://{registry}/v2/{repo}/manifests/{tag}",
        headers={
            "Authorization": "Bearer " + token_response.json()["token"],
            "Accept": (
                "application/vnd.oci.image.index.v1+json, "
                "application/vnd.docker.distribution.manifest.list.v2+json, "
                "application/vnd.oci.image.manifest.v1+json, "
                "application/vnd.docker.distribution.manifest.v2+json"
            ),
        },
        timeout=30,
        allow_redirects=False,
    )
    if (
        response.status_code != 200
        or response.headers.get("Docker-Content-Digest") != digest
    ):
        raise NotEligible("Image digest does not match the upstream tag")


def normalize(root, modified, github):
    """Import reviewed pins into the central manifest, then render with base code."""
    data = versions.load_manifest(root)
    import_pins(root, modified, data, github)
    # One reviewed Python image version applies to all images and CI interpreters.
    python_tag = data["images"]["python"].split("@")[0].rsplit(":", 1)[1]
    data["development"]["python"] = python_tag.removesuffix("-slim")
    (root / versions.MANIFEST).write_text(yaml.safe_dump(data, sort_keys=False))
    for path, text in versions.render(root, data).items():
        path.write_text(text)
    versions.validate_references(root, data, {})
    refresh_locks(root, modified, data)


def import_pins(root, modified, data, github):
    """Import only changed references, rejecting inconsistent duplicate updates."""
    image_keys = {versions.repository(v): k for k, v in data["images"].items()}
    imported_images, imported_actions = {}, {}
    for path in modified:
        text = (root / path).read_text()
        original = (ROOT / path).read_text()
        if path.endswith("Dockerfile") or "docker-compose" in Path(path).name:
            for old, ref in zip(
                IMAGE_PIN.findall(original), IMAGE_PIN.findall(text), strict=True
            ):
                if old == ref:
                    continue
                if (
                    versions.repository(ref) in imported_images
                    and imported_images[versions.repository(ref)] != ref
                ):
                    raise NotEligible("Conflicting image updates")
                imported_images[versions.repository(ref)] = ref
                key = image_keys.get(versions.repository(ref))
                if key is None:
                    raise NotEligible("Unmanaged image")
                if data["images"][key] != ref:
                    verify_image(ref)
                    data["images"][key] = ref
        if path.startswith(".github/workflows/"):
            for old, pin in zip(
                ACTION_PIN.finditer(original), ACTION_PIN.finditer(text), strict=True
            ):
                if old[3] == pin[3]:
                    continue
                if pin[2] in imported_actions and imported_actions[pin[2]] != pin[3]:
                    raise NotEligible("Conflicting Action updates")
                imported_actions[pin[2]] = pin[3]
                verify_action(github, pin)
                data["actions"][pin[2]] = {"sha": pin[3], "version": pin[5]}
    synchronize_codeql(data["actions"], imported_actions)


def synchronize_codeql(actions, imported_actions):
    """Keep the verified CodeQL release consistent across all action members."""
    # CodeQL's actions exchange version-specific analysis state. Use the same
    # verified release for every member, including copied pipeline templates.
    codeql = [
        name for name in imported_actions if name.startswith("github/codeql-action/")
    ]
    if codeql:
        pin = actions[codeql[0]]
        if any(actions[name] != pin for name in codeql):
            raise NotEligible("Conflicting CodeQL Action versions")
        for name in actions:
            if name.startswith("github/codeql-action/"):
                actions[name] = pin.copy()


def verify_action(github, pin):
    repo = "/".join(pin[2].split("/")[:2])
    tag = github.call("GET", f"/repos/{repo}/git/ref/tags/{pin[5]}")["object"]
    if tag["type"] == "tag":
        tag = github.call("GET", f"/repos/{repo}/git/tags/{tag['sha']}")["object"]
    if tag["type"] != "commit" or tag["sha"] != pin[3]:
        raise NotEligible("Action SHA does not match its upstream version tag")


def refresh_locks(root, modified, data):
    """Export/resolve data without build hooks or inherited service credentials."""
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if not any(secret in k for secret in ("TOKEN", "SECRET", "PASSWORD", "SSH_"))
    }
    if "uv.lock" in modified:
        subprocess.run(
            [
                "uv",
                "export",
                "--frozen",
                "--no-dev",
                "--no-emit-project",
                "--no-header",
                "--format",
                "requirements-txt",
                "--output-file",
                "agent/requirements.lock",
            ],
            cwd=root,
            env=clean_env,
            check=True,
            capture_output=True,
            timeout=60,
        )
    airflow = root / "deployment/airflow/requirements.in"
    if airflow.exists() and (
        any(p.startswith("deployment/airflow/") for p in modified)
    ):
        # Dependabot may compile for a different Python version. Seed uv with
        # the trusted lock, not the PR's requirements file (which can contain
        # pip options, additional indexes or platform-incomplete pins).
        lock = Path("deployment/airflow/requirements.txt")
        if not any(
            path in modified
            for path in (
                "deployment/airflow/requirements.in",
                "deployment/airflow/Dockerfile",
            )
        ):
            raise NotEligible("Airflow lock-only updates require manual review")
        shutil.copyfile(ROOT / lock, root / lock)
        tag = (
            data["images"]["airflow"]
            .split("@")[0]
            .rsplit(":", 1)[1]
            .split("-python")[0]
        )
        if "deployment/airflow/requirements.in" in modified and (
            re.search(r"(?m)^apache-airflow==(\S+)$", airflow.read_text())[1] != tag
        ):
            raise NotEligible("Airflow core must match the reviewed Docker image")
        airflow.write_text(
            re.sub(
                r"(?m)^apache-airflow==\S+$",
                f"apache-airflow=={tag}",
                airflow.read_text(),
            )
        )
        subprocess.run(
            [
                "uv",
                "pip",
                "compile",
                "--no-build",
                "--python-version",
                "3.12",
                "--generate-hashes",
                "--no-emit-index-url",
                "deployment/airflow/requirements.in",
                "-o",
                "deployment/airflow/requirements.txt",
            ],
            cwd=root,
            env=clean_env,
            check=True,
            capture_output=True,
            timeout=180,
        )
        stable_requirements(
            (ROOT / "deployment/airflow/requirements.txt").read_text(),
            (root / "deployment/airflow/requirements.txt").read_text(),
        )


def stable_requirements(old, new):
    pattern = r"(?m)^([a-zA-Z0-9_.-]+)(?:\[[^\]\n]+\])?==([^\s;]+)"
    before, after = [dict(re.findall(pattern, text)) for text in (old, new)]
    for name, value in after.items():
        # Already reviewed vendor constraints may include beta releases (such
        # as OpenTelemetry exporters). Only changes need a new stability check.
        if before.get(name) == value:
            continue
        version = Version(value)
        if version.is_prerelease or version.is_devrelease:
            raise NotEligible("Prerelease dependency requires review")
        if name in before and not same_major(before[name], value):
            raise NotEligible(f"Major/downgrade requires review: {name}")


def ensure_identity(pr, repo, default_branch):
    if (
        any(
            pr["user"].get(k) != v
            for k, v in {"login": BOT, "id": BOT_ID, "type": "Bot"}.items()
        )
        or pr["head"]["repo"]["full_name"] != repo
        or pr["base"]["ref"] != default_branch
        or not pr["head"]["ref"].startswith("dependabot/")
        or not is_open(pr)
    ):
        raise NotEligible("Not a same-repository Dependabot PR to the default branch")


def is_open(pr):
    return pr["state"] == "open" and not pr["draft"]


def ready_checks(checks, required):
    """Every required check must succeed on this exact SHA from the expected app."""
    latest = {}
    for check in checks:
        name = check["name"]
        if name not in latest or check["id"] > latest[name]["id"]:
            latest[name] = check
    return bool(required) and all(
        name in latest
        and latest[name]["status"] == "completed"
        and latest[name]["conclusion"] == "success"
        and latest[name]["app"]["slug"]
        == ("github-advanced-security" if name == "CodeQL" else "github-actions")
        for name in required
    )


def maintain(github, pr, policy, default_branch):
    number = pr["number"]
    ensure_identity(pr, github.repo, default_branch)
    sha = pr["head"]["sha"]
    if not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise NotEligible("Invalid head SHA")
    # A behind PR still reports its old base. Refresh it before comparing the
    # base with this trusted checkout; the head lease and identity guard apply.
    if pr.get("mergeable_state") == "behind":
        github.sync_call(
            "PUT",
            f"/repos/{github.repo}/pulls/{number}/update-branch",
            {"expected_head_sha": sha},
        )
        return
    if (
        pr["base"]["sha"]
        != subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    ):
        raise NotEligible("Default branch advanced; wait for the next controller run")
    files = github.pages(f"/pulls/{number}/files")
    if not files or len(files) > 25 or any(f["status"] != "modified" for f in files):
        raise NotEligible("Only a bounded set of existing files may change")
    tree = github.repo_call("GET", f"/git/trees/{sha}?recursive=1")
    modes = {item["path"]: item["mode"] for item in tree["tree"]}
    if tree.get("truncated") or any(
        modes.get(f["filename"]) not in {"100644", "100755"} for f in files
    ):
        raise NotEligible("Symlinks/submodules are not dependency files")
    additions = prepare_changes(github, files, sha)
    if additions:
        if any(f["path"].startswith(".github/workflows/") for f in additions):
            raise NotEligible(
                "Workflow pins require Dependabot to update every reference"
            )
        sha = commit_changes(github, pr, additions)
    finish_update(github, pr, sha, policy, default_branch)


def prepare_changes(github, files, sha):
    """Copy only trusted files, overlay accepted dependency data and re-render."""
    managed = {
        str(p.relative_to(ROOT))
        for p in versions.managed_paths(ROOT, versions.load_manifest(ROOT))
    } | DEPENDENCIES
    # Generated pins and inventories are accepted only if reproduced below.
    generated = {"config/versions.yaml", ".mise.toml", "agent/requirements.lock"}
    generated |= {
        path
        for path in managed - DEPENDENCIES
        if not (
            path.endswith("Dockerfile")
            or "docker-compose" in Path(path).name
            or path.startswith(".github/workflows/")
        )
    }
    with tempfile.TemporaryDirectory(prefix="dependabot-review-") as temp:
        root = Path(temp)
        tracked = (
            subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
            .decode()
            .split("\0")
        )
        for path in filter(None, tracked):
            source = ROOT / path
            if source.is_file() and not source.is_symlink():
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, root / path)
        original = {
            p: (root / p).read_text()
            for p in managed | generated
            if (root / p).is_file()
        }
        modified = []
        for item in files:
            path = item["filename"]
            if path not in managed | generated:
                raise NotEligible(f"Unexpected path: {path}")
            proposed = github.content(path, sha)
            if path in generated:
                continue
            validate_change(path, original[path], proposed)
            (root / path).write_text(proposed)
            modified.append(path)
        normalize(root, modified, github)
        # Human edits to generated files cannot ride along with an earlier bot PR.
        for item in files:
            if (
                item["filename"] in generated
                and github.content(item["filename"], sha)
                != (root / item["filename"]).read_text()
            ):
                raise NotEligible("Generated state differs from the trusted renderer")
        additions = []
        for path, base_text in original.items():
            rendered = (root / path).read_text()
            proposed = (
                github.content(path, sha)
                if path in {f["filename"] for f in files}
                else base_text
            )
            if rendered != proposed:
                additions.append(
                    {
                        "path": path,
                        "contents": base64.b64encode(rendered.encode()).decode(),
                    }
                )
        return additions


def commit_changes(github, pr, additions):
    """GitHub signs the bot commit; expectedHeadOid prevents branch races."""
    mutation = (
        "mutation($input:CreateCommitOnBranchInput!){"
        "createCommitOnBranch(input:$input){commit{oid}}}"
    )
    result = github.sync_call(
        "POST",
        "/graphql",
        {
            "query": mutation,
            "variables": {
                "input": {
                    "branch": {
                        "repositoryNameWithOwner": github.repo,
                        "branchName": pr["head"]["ref"],
                    },
                    "expectedHeadOid": pr["head"]["sha"],
                    "message": {
                        "headline": "chore: synchronize dependency pins",
                        "body": (
                            "Automated dependency-only synchronization "
                            "by the installed GitHub App."
                        ),
                    },
                    "fileChanges": {"additions": additions},
                }
            },
        },
    )
    if result.get("errors"):
        raise NotEligible("GitHub rejected the signed normalization commit")
    return result["data"]["createCommitOnBranch"]["commit"]["oid"]


def native_tests_passed(runs, pr, sha):
    """Dispatched branch checks cannot replace native PR workflows or approval."""
    latest = {}
    repo_id = pr["head"]["repo"]["id"]
    for run in runs:
        if run.get("event") != "pull_request" or run.get("head_sha") != sha:
            continue
        associated = any(
            item.get("number") == pr["number"]
            and item.get("head", {}).get("sha") == sha
            and item.get("head", {}).get("repo", {}).get("id") == repo_id
            and item.get("base", {}).get("repo", {}).get("id") == repo_id
            and item.get("base", {}).get("ref") == pr["base"]["ref"]
            for item in run.get("pull_requests", [])
        )
        if associated and (
            run["path"] not in latest or run["id"] > latest[run["path"]]["id"]
        ):
            latest[run["path"]] = run
    return all(
        (run := latest.get(f".github/workflows/{workflow}.yml"))
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        for workflow in ("ci", "integration", "codeql")
    )


def finish_update(github, pr, sha, policy, default_branch):
    """Require native PR tests, then approve and merge only the tested SHA."""
    number = pr["number"]
    runs = github.repo_call("GET", f"/actions/runs?head_sha={sha}&per_page=100")[
        "workflow_runs"
    ]
    if not native_tests_passed(runs, pr, sha):
        print(
            f"#{number}: waiting for native PR workflows; "
            "see docs/dependency-updates.md"
        )
        return
    checks = github.repo_call("GET", f"/commits/{sha}/check-runs?per_page=100")[
        "check_runs"
    ]
    if not ready_checks(checks, policy["required_checks"]):
        print(f"#{number}: waiting for all required checks on {sha}")
        return
    fresh = github.repo_call("GET", f"/pulls/{number}")
    ensure_identity(fresh, github.repo, default_branch)
    if fresh["head"]["sha"] != sha or fresh.get("mergeable_state") not in {
        "clean",
        "blocked",
    }:
        raise NotEligible("The tested head changed or the branch is not current")
    if fresh["base"]["sha"] != pr["base"]["sha"]:
        raise NotEligible("Default branch changed since validation")
    github.repo_call(
        "POST",
        f"/pulls/{number}/reviews",
        {
            "commit_id": sha,
            "event": "APPROVE",
            "body": (
                "Dependency-only diff and central pins verified by default-branch "
                "policy; all required checks passed on this commit."
            ),
        },
    )
    # Server branch rules remain authoritative. No admin bypass or direct push.
    result = github.repo_call(
        "PUT", f"/pulls/{number}/merge", {"sha": sha, "merge_method": "squash"}
    )
    if not result.get("merged"):
        raise NotEligible("GitHub branch rules did not permit the merge")
    print(f"#{number}: merged tested dependency update {sha}")


def main():
    config = yaml.safe_load((ROOT / CONFIG).read_text())
    policy = config.get("automerge", {})
    if not policy.get("enabled") or config["tool"] not in {"both", "dependabot"}:
        print("Dependabot automerge is disabled centrally")
        return
    validate_policy(policy)
    github = GitHub()
    repo = github.repo_call("GET", "")
    if repo["private"]:
        raise NotEligible(
            "Private repository: cost review required before hosted automation"
        )
    for candidate in github.pages("/pulls?state=open"):
        if candidate["user"]["login"] != BOT:
            continue
        try:
            maintain(
                github,
                github.repo_call("GET", f"/pulls/{candidate['number']}"),
                policy,
                repo["default_branch"],
            )
        except (
            NotEligible,
            requests.RequestException,
            ValueError,
            KeyError,
            OSError,
            subprocess.SubprocessError,
        ) as exc:
            print(
                f"#{candidate['number']}: left for review ({type(exc).__name__}: {exc})"
            )


def validate_policy(policy):
    """A missing or shortened allow-list must never approve an unchecked PR."""
    core = {
        "Lint and test",
        "Validate Compose files",
        "Analyze actions",
        "Analyze python",
        "CodeQL",
        "Build, start and scan the application",
        "Scanner and ticket lifecycle end-to-end",
        "Airflow orchestration end-to-end",
        "Build and verify every agent tool",
    }
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    images = workflow["jobs"]["images"]["strategy"]["matrix"]["include"]
    expected = core | {f"Build image {image['image']}" for image in images}
    required = policy.get("required_checks", [])
    if set(required) != expected or len(required) != len(expected):
        raise NotEligible("Required-check inventory differs from the full CI")


if __name__ == "__main__":
    main()
