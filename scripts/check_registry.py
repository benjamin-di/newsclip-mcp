"""Bind the registry entry to the tagged wheel and the files served by PyPI."""

import json
import re
import sys
import zipfile
from email.parser import BytesParser
from pathlib import Path

NAME = "io.github.benjamin-di/newsclip-mcp"
MARKER = f"<!-- mcp-name: {NAME} -->"


def check_manifest(server: dict, version: str) -> None:
    (package,) = server["packages"]
    if (
        server["name"] != NAME
        or server["version"] != version
        or server["repository"]["url"] != "https://github.com/benjamin-di/newsclip-mcp"
        or package["version"] != version
        or package["registryType"] != "pypi"
        or package["identifier"] != "newsclip"
        or package["runtimeHint"] != "uvx"
        or package["transport"]["type"] != "stdio"
    ):
        raise ValueError("registry manifest does not match the release")


def check_wheel(version: str) -> None:
    with zipfile.ZipFile(f"dist/newsclip-{version}-py3-none-any.whl") as archive:
        metadata = archive.read(f"newsclip-{version}.dist-info/METADATA")
    body = BytesParser().parsebytes(metadata).get_payload(decode=True).decode("utf-8")
    if MARKER not in body.splitlines():
        raise ValueError("wheel is missing the registry ownership marker")


def check_pypi(version: str, release: dict, pypi: dict) -> None:
    info = pypi["info"]
    if info["version"] != version or info["name"] != "newsclip":
        raise ValueError("PyPI project or version mismatch")
    if MARKER not in info["description"].splitlines():
        raise ValueError("PyPI is missing the registry ownership marker")
    expected = {f"newsclip-{version}-py3-none-any.whl", f"newsclip-{version}.tar.gz"}
    assets = [a for a in release["assets"] if a["name"] in expected]
    files = pypi["urls"]
    if len(assets) != 2 or len(files) != 2:
        raise ValueError("unexpected distribution count")
    published = {f["filename"]: "sha256:" + f["digests"]["sha256"] for f in files}
    accepted = {a["name"]: a["digest"] for a in assets}
    if (
        set(accepted) != expected
        or any(not re.fullmatch(r"sha256:[0-9a-f]{64}", d) for d in accepted.values())
        or published != accepted
        or any(f["yanked"] for f in files)
    ):
        raise ValueError("PyPI distributions do not match the release")


if __name__ == "__main__":
    _, stage, version = sys.argv
    check_manifest(json.loads(Path("server.json").read_text()), version)
    if stage == "wheel":
        check_wheel(version)
    elif stage == "pypi":
        check_pypi(
            version,
            json.loads(Path("release.json").read_text()),
            json.loads(Path("pypi.json").read_text()),
        )
    else:
        raise SystemExit("expected wheel or pypi")
