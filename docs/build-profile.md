# Build profile

Some analyses need to watch the build of the project (SonarScanner for .NET: `begin`, build,
`end`). The command that builds the project is project specific, so the project supplies it;
nothing about a particular project is in this code base.

## Configuration

```yaml
build_profile:
  type: dotnet                          # dotnet | cli
  command: [dotnet, build, --no-incremental]
  working_dir: src                      # optional, relative to the checkout, default "."
  timeout: 1800                         # optional, seconds, 1..7200, default 1800
```

Sources, strongest first:

1. Command line (CI modes): `--build-profile dotnet|cli --build-command "dotnet build" [--build-dir src]`
2. The central configuration, `build_profile:` of a repository in `config/repositories.yaml`
3. `.codeanalytics.yml` in the root of the scanned checkout (see `ci-mode.md`)

The profile only changes how SonarQube is run. Quality gate settings are never read from the
repository file, and the profile cannot switch the gate or the SonarQube step off: a broken
profile (unknown key, empty command, invalid directory) stops the run with exit 1 instead of
being ignored.

`command` is either a list of strings or a string. A string is split like a shell would split
it (quotes), but **no shell is involved**: `;`, `|`, `$(...)`, `&&` and redirections are plain
characters in an argument. Wrap them in a script of the repository if you need them
(`command: [./build.sh]`).

## What runs

| `type` | Steps (native executor) |
|---|---|
| `dotnet` | `dotnet-sonarscanner begin` -> `command` -> `dotnet-sonarscanner end` |
| `cli` | `command`, then `sonar-scanner` |

`dotnet-sonarscanner` is the wrapper around `SonarScanner.MSBuild.dll` that the CI agent image
provides. A failing `begin` or build stops the run: there is no `end`, the SonarQube step
counts as failed (exit 1) and nothing from a half finished analysis is reported. With
`SCAN_EXECUTOR=docker` a profile is refused with a message, because the build needs the
project's toolchain.

## The build runs foreign code

The build command executes code of the scanned repository, for a pull request code of the
author of the change. Therefore:

* **Scrubbed environment.** Only an allowlist is passed on: `PATH`, `HOME`, `USER`, `LANG`,
  `LC_*`, `TZ`, `TMPDIR`, `JAVA_HOME`, `DOTNET_*`, `NUGET_*`, a few cache locations
  (`XDG_CACHE_HOME`, `npm_config_cache`, ...) and CA settings. Names containing `TOKEN`,
  `KEY`, `PASSW`, `SECRET`, `CREDENTIAL` or `AUTH` are dropped even if listed. So
  `SONAR_TOKEN`, `DEFECTDOJO_*`, `FARADAY_*`, `GITHUB_*`, `NVD_API_KEY` and `AZP_*` never reach
  the build. Consequence: a private package feed whose credentials come from the environment
  does not work in the build; use a feed that the agent can read without secrets.
* **Token only for `begin`/`end`.** The SonarQube token is never an argument and never reaches
  the build. For `cli` it is in the environment (`SONAR_TOKEN`) of `sonar-scanner`. The .NET
  scanner ignores `SONAR_TOKEN`, so for `dotnet` the `begin` step reads it from a settings file
  (`/s:`, mode 0600, in a private temporary directory outside the checkout). The scanner reads
  that file again during the build, so it stays until `end` is done, but the token is removed
  from it right after `begin`: the build finds an empty settings file. `end` runs with the token
  in its environment as well; the scanner keeps what it needs between `begin` and `end` itself.
* **No shell**, no standard input, own process group.
* **Time limit** (`timeout`, default 30 minutes). On expiry the whole process group is killed;
  leftover child processes are ended after a normal exit as well.
* **`working_dir`** must be relative, must not contain `..` and must resolve (symlinks
  included) to a directory inside the checkout.

The build still runs with the rights of the agent user and with network access, so this is
hardening, not a sandbox. Do not enable build profiles for pull requests of untrusted
authors on an agent that holds anything valuable besides the build.

## Image A and .NET

The CI agent image carries the .NET 10 (LTS) SDK, pinned by version and SHA256 in
`agent/Dockerfile`. It builds projects that target `net9.0` or older. For older target
versions the SDK restores the matching targeting pack from NuGet on the first build; the
packages go to the cache directory (`NUGET_PACKAGES`).

## Smoke test

`tests/dotnet_smoke.sh` builds the image, starts a throwaway SonarQube Community container
(bound to `127.0.0.1`, own Docker network), analyzes the synthetic project in
`tests/fixtures/dotnet_net9` (target `net9.0`, no dependencies, profile from its
`.codeanalytics.yml`), checks through the SonarQube API that the analysis arrived, and checks
that the token was in no process argument list while the analysis ran. It removes everything
it created. It needs Docker and internet access (NuGet, image pull); it is not part of
`make test`. Use it under the Docker lock of your host if other Docker work shares it.

The unit tests (`tests/test_build_profile.py`) use stub programs on `PATH` and cover the order
of the steps, the abort on build failure without `end`, the token-free argument lists and
build environment, the time limit and the sources of the profile.
