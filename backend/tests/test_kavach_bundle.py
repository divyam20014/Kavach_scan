"""The offline bundle builder: contents, checksums, build-time dependency check, no network."""

from __future__ import annotations

import hashlib
import socket
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_offline_bundle as bundle  # noqa: E402


def make_wheel(folder: Path, name: str = "x", requires: str = "") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{name}-1.0-py3-none-any.whl"
    meta = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n{requires}"
    wheel = "Wheel-Version: 1.0\nGenerator: t\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name}-1.0.dist-info/METADATA", meta)
        z.writestr(f"{name}-1.0.dist-info/WHEEL", wheel)
        z.writestr(f"{name}-1.0.dist-info/RECORD", "")
    return path


def ok(_wheel: Path, _house: Path) -> None:
    return None


def test_bundle_contains_wheels_sums_and_scripts(tmp_path: Path) -> None:
    main = make_wheel(tmp_path / "dist", "app")
    house = tmp_path / "house"
    make_wheel(house, "dep1")
    make_wheel(house, "dep2")
    out = tmp_path / "b.zip"
    names = bundle.build(main, house, out, verify=ok)
    assert set(names) == {
        "wheel/app-1.0-py3-none-any.whl", "wheelhouse/dep1-1.0-py3-none-any.whl",
        "wheelhouse/dep2-1.0-py3-none-any.whl", "SHA256SUMS", "install.sh", "install.ps1", "README.txt",
    }  # fmt: skip
    with zipfile.ZipFile(out) as z:
        assert sorted(z.namelist()) == sorted(names)
        for line in z.read("SHA256SUMS").decode().splitlines():
            digest, member = line.split("  ", 1)
            assert hashlib.sha256(z.read(member)).hexdigest() == digest
        for script in ("install.sh", "install.ps1"):
            text = z.read(script).decode()
            assert "--no-index" in text and "app-1.0-py3-none-any.whl" in text


def test_the_main_wheel_is_not_duplicated_from_the_wheelhouse(tmp_path: Path) -> None:
    main = make_wheel(tmp_path / "house", "app")
    names = bundle.build(main, tmp_path / "house", tmp_path / "b.zip", verify=ok)
    assert [n for n in names if n.endswith("app-1.0-py3-none-any.whl")] == [
        "wheel/app-1.0-py3-none-any.whl"
    ]


def test_a_failing_check_stops_the_build_and_leaves_no_zip(tmp_path: Path) -> None:
    main = make_wheel(tmp_path / "dist", "app")

    def fail(_w: Path, _h: Path) -> None:
        raise bundle.BundleError("missing wheel for dep")

    out = tmp_path / "b.zip"
    with pytest.raises(bundle.BundleError, match="missing wheel"):
        bundle.build(main, tmp_path, out, verify=fail)
    assert not out.exists() and not list(tmp_path.glob("*.tmp"))


def test_the_real_check_names_the_missing_dependency(tmp_path: Path) -> None:
    probe = subprocess.run(
        [sys.executable, "-m", "pip", "--version"], capture_output=True, check=False
    )  # noqa: S603
    if probe.returncode != 0:
        pytest.skip("pip is not available")
    main = make_wheel(tmp_path / "dist", "app", "Requires-Dist: nosuchpackage-zzz\n")
    house = tmp_path / "house"
    house.mkdir()
    with pytest.raises(bundle.BundleError, match="nosuchpackage-zzz"):
        bundle.build(main, house, tmp_path / "b.zip")
    assert not (tmp_path / "b.zip").exists()


def test_readme_names_python_and_platform(tmp_path: Path) -> None:
    main = make_wheel(tmp_path / "dist", "app")
    out = tmp_path / "b.zip"
    bundle.build(main, tmp_path, out, verify=ok)
    text = zipfile.ZipFile(out).read("README.txt").decode()
    assert f"{sys.version_info.major}.{sys.version_info.minor}" in text and "must match" in text


def test_bad_inputs_are_refused(tmp_path: Path) -> None:
    with pytest.raises(bundle.BundleError):
        bundle.build(tmp_path / "missing.whl", tmp_path, tmp_path / "b.zip", verify=ok)
    main = make_wheel(tmp_path / "dist", "app")
    with pytest.raises(bundle.BundleError):
        bundle.build(main, tmp_path / "nohouse", tmp_path / "b.zip", verify=ok)


def test_the_script_never_opens_a_socket(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def deny(*_a: Any, **_k: Any) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", deny)
    main = make_wheel(tmp_path / "dist", "app")
    bundle.build(main, tmp_path, tmp_path / "b.zip", verify=ok)
