"""Run inside the pipeline image: real depcheck parsing without npm or network."""

import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    """Check callable minimatch use in parser globs and gulp plugin matching."""
    assert shutil.which("npm") is None
    assert shutil.which("npx") is None
    cases = [
        ("app.js", "const _ = require('lodash'); require('express');\n"),
        ("app.ts", "import _ from 'lodash'; import express from 'express';\n"),
        ("app.jsx", "import _ from 'lodash'; import express from 'express';\n"),
    ]
    with TemporaryDirectory() as folder:
        root = Path(folder)
        for index, (filename, source) in enumerate(cases):
            project = root / str(index)
            project.mkdir()
            (project / "package.json").write_text(
                json.dumps({"dependencies": {"lodash": "*", "is-number": "*"}})
            )
            (project / filename).write_text(source)
            result = subprocess.run(
                ["depcheck", str(project), "--json"],
                capture_output=True, text=True, timeout=60, check=False,
            )  # fmt: skip
            data = json.loads(result.stdout)
            assert not data["invalidFiles"], data["invalidFiles"]
            assert data["dependencies"] == ["is-number"], data
            assert set(data["missing"]) == {"express"}, data
        project = root / "gulp"
        project.mkdir()
        (project / "package.json").write_text(
            json.dumps(
                {
                    "dependencies": {
                        "gulp-load-plugins": "*",
                        "gulp-rename": "*",
                        "is-number": "*",
                    }
                }
            )
        )
        (project / "gulpfile.js").write_text(
            "const plugins = require('gulp-load-plugins')();\nplugins.rename('out');\n"
        )
        result = subprocess.run(
            ["depcheck", str(project), "--json"],
            capture_output=True, text=True, timeout=60, check=False,
        )  # fmt: skip
        data = json.loads(result.stdout)
        assert not data["invalidFiles"], data["invalidFiles"]
        assert data["dependencies"] == ["is-number"], data
        assert not data["missing"], data
    print("JS, TypeScript, JSX and gulp depcheck fixtures passed with npm/npx absent")


if __name__ == "__main__":
    main()
