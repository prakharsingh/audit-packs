import io
import os
import tarfile
import tempfile

import pytest
import yaml

from audit_packs_action.cli import (
    handle_pack_subcommand,
    pack_init,
    pack_install,
    pack_validate,
)
from audit_packs_action.engines import DeclarativeEngine


def test_declarative_engine_loading():
    with tempfile.TemporaryDirectory() as tmpdir:
        config_path = os.path.join(tmpdir, "my_scanner.yaml")
        cfg = {
            "id": "mock-scanner",
            "title": "Mock Scanner Plugin",
            "executable": "echo",
            "args": ["{target_dir}", "{output_file}"],
            "output_format": "sarif",
        }
        with open(config_path, "w") as fh:
            yaml.safe_dump(cfg, fh)

        # Initialize declarative engine
        engine = DeclarativeEngine(config_path)
        assert engine.name == "mock-scanner"
        assert engine.executable == "echo"
        assert engine.args_template == ["{target_dir}", "{output_file}"]


def test_pack_init_and_validate():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Initialize a pack
        ret = pack_init("my-test-pack", tmpdir)
        assert ret == 0

        pack_path = os.path.join(tmpdir, "my-test-pack")
        assert os.path.exists(os.path.join(pack_path, "controls.yaml"))
        assert os.path.exists(os.path.join(pack_path, "metadata.json"))

        # Validate the generated pack
        ret_val = pack_validate(pack_path)
        assert ret_val == 0

        # Test handle_pack_subcommand dispatch
        ret_val_sub = handle_pack_subcommand(["validate", pack_path])
        assert ret_val_sub == 0


def test_pack_publish_and_install():
    from audit_packs_action.cli import pack_publish, pack_install

    with tempfile.TemporaryDirectory() as tmpdir:
        # 1. Initialize a pack
        pack_dir = os.path.join(tmpdir, "source")
        os.makedirs(pack_dir, exist_ok=True)
        ret = pack_init("my-registry-pack", pack_dir)
        assert ret == 0

        # 2. Package / Publish the pack
        publish_dir = os.path.join(tmpdir, "publish")
        os.makedirs(publish_dir, exist_ok=True)
        ret_pub = pack_publish(os.path.join(pack_dir, "my-registry-pack"), publish_dir)
        assert ret_pub == 0

        tarball_path = os.path.join(publish_dir, "my-registry-pack-0.1.0.tar.gz")
        assert os.path.exists(tarball_path)

        # 3. Install the pack
        install_dir = os.path.join(tmpdir, "install")
        os.makedirs(install_dir, exist_ok=True)
        ret_inst = pack_install(tarball_path, install_dir)
        assert ret_inst == 0

        installed_pack_path = os.path.join(install_dir, "my-registry-pack")
        assert os.path.exists(installed_pack_path)
        assert os.path.exists(os.path.join(installed_pack_path, "controls.yaml"))
        assert os.path.exists(os.path.join(installed_pack_path, "metadata.json"))


# ---------------------------------------------------------------------------
# A.5: tar traversal + framework path sanitisation
# ---------------------------------------------------------------------------


def test_safe_framework_rejects_traversal():
    from audit_packs_action.cli import _safe_framework

    for bad in ("../evil", "/abs/path", "a/b", "..", "with space", ""):
        with pytest.raises(ValueError):
            _safe_framework(bad)
    assert _safe_framework("pci-dss") == "pci-dss"
    assert _safe_framework("nist800") == "nist800"


def test_pack_install_rejects_traversal_tar(tmp_path):
    """A tarball with a ../ member must not escape the extract dir."""
    tb = tmp_path / "evil.tar.gz"
    with tarfile.open(str(tb), "w:gz") as tar:
        data = b"framework: x\ncontrols: []\n"
        info = tarfile.TarInfo("../escape.yaml")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    # pack_install should exit cleanly (no valid controls.yaml after safe extract)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    rc = pack_install(str(tb), str(out_dir))
    # Either the traversal was blocked and controls.yaml wasn't found (rc=1),
    # or Python's filter="data" silently dropped it.
    assert not (tmp_path / "escape.yaml").exists(), "tar traversal escaped extract dir"
    assert rc == 1  # no valid controls.yaml inside the pack → clean failure


def test_pack_install_rejects_http_source():
    """Insecure http:// sources must be rejected without a network call."""
    rc = pack_install("http://evil.example.com/pack.tar.gz", output_dir="/tmp/unused")
    assert rc == 1


def test_pack_install_rejects_unsafe_framework_id(tmp_path):
    """A pack whose controls.yaml has a path-traversal framework id must be rejected."""
    tb = tmp_path / "bad.tar.gz"
    controls_yaml = b"framework: '../escape'\ncontrols: []\n"
    with tarfile.open(str(tb), "w:gz") as tar:
        info = tarfile.TarInfo("controls.yaml")
        info.size = len(controls_yaml)
        tar.addfile(info, io.BytesIO(controls_yaml))
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    rc = pack_install(str(tb), str(out_dir))
    assert rc == 1  # unsafe framework id rejected
    # Ensure nothing was written outside the install dir
    assert not (tmp_path / "escape").exists()
