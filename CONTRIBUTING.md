# Contributing

Thanks for your interest in improving CodeAnalytics!

## Development setup

```bash
mise trust && mise install      # Python 3.12, Node 22, uv (pinned in .mise.toml)
make install-dev                # uv sync --frozen --all-extras
make lint                       # ruff + pylint
make test                       # pytest
make format                     # black
```

Without mise, any Python 3.12 with [uv](https://docs.astral.sh/uv/) works:
`uv sync --frozen --all-extras`.

## Guidelines

- Keep pull requests focused; describe what changes and why.
- Add tests for new behaviour (`tests/`). Trackers are tested against
  in-memory fakes of their APIs, see `tests/test_trackers.py`.
- Code style: black (line length 88), ruff and pylint must pass - the CI
  workflow runs the same checks.
- Dependencies: change `pyproject.toml`, then run `make lock` and commit
  `uv.lock`.
- New configuration options: document them in `config/repositories.yaml`,
  `.env.example` and the README.
- Never commit secrets, real hostnames, tokens or scan reports.

## License

By contributing you agree that your contributions are licensed under the
Apache License 2.0 (see LICENSE), the license of this project.
