"""Tests for install/bundle.sh (Phase 11 packaging)."""
import hashlib
import pathlib
import subprocess
import tarfile

REPO = pathlib.Path(__file__).resolve().parents[2]
BUNDLE = REPO / "install" / "bundle.sh"


def _run_bundle(out_dir):
    res = subprocess.run(
        ["bash", str(BUNDLE), str(out_dir)],
        capture_output=True, text=True,
    )
    assert res.returncode == 0, f"bundle failed: {res.stderr}\n{res.stdout}"
    tars = sorted(out_dir.glob("defense-panel-*.tar.gz"))
    assert len(tars) == 1, f"expected one tarball, got {tars}"
    return tars[0]


def test_bundle_has_sha256_file(tmp_path):
    tgz = _run_bundle(tmp_path)
    sha_file = pathlib.Path(str(tgz) + ".sha256")
    assert sha_file.exists(), "missing .sha256 next to tarball"
    digest, name = sha_file.read_text().strip().split()
    assert name == tgz.name
    assert digest == hashlib.sha256(tgz.read_bytes()).hexdigest()
    check = subprocess.run(
        ["sha256sum", "-c", sha_file.name],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert check.returncode == 0, check.stderr


def test_bundle_contains_app_and_built_ui(tmp_path):
    tgz = _run_bundle(tmp_path)
    with tarfile.open(tgz) as tf:
        names = tf.getnames()
    top = names[0].split("/")[0]
    assert top.startswith("defense-panel-")
    rel = {n[len(top) + 1:] for n in names if n.startswith(top + "/")}
    for needed in (
        "install/install.sh",
        "install/uninstall.sh",
        "install/85-updates-watch.sh",
        "install/90-verify.sh",
        "install/bundle.sh",
        "install/files/defense-panel",
        "install/files/defense-panel.desktop",
        "install/files/defense-panel-updates.service",
        "install/files/defense-panel-updates.timer",
        "backend/app/main.py",
        "backend/app/services.py",
        "backend/app/updates.py",
        "backend/guides/08-updates.md",
        "backend/guides/en/08-updates.md",
        "backend/insights/en.yaml",
        "backend/requirements.txt",
        "frontend/package.json",
        "frontend/dist/index.html",
        "README.md",
    ):
        assert needed in rel, f"missing {needed} in bundle"


def test_bundle_excludes_local_artifacts(tmp_path):
    tgz = _run_bundle(tmp_path)
    with tarfile.open(tgz) as tf:
        names = tf.getnames()
    joined = "\n".join(names)
    for bad in (
        "/.git/",
        "/node_modules/",
        "/.venv/",
        "__pycache__",
        ".pytest_cache",
        "install/backup/",
        "install/manifests/",
    ):
        assert bad not in joined, f"bundle should not contain {bad}"
    assert not any(n.endswith(".dp-orig") or n.endswith(".dp-tmp") for n in names)
