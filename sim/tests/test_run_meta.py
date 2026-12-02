"""meta.json must not record local absolute paths (usernames, folder layout)."""
import os

from sim.run import REPO, public_path


def test_public_path():
    assert public_path("sim/configs/e2_full.yaml") == "sim/configs/e2_full.yaml"
    assert public_path(os.path.join(REPO, "sim", "configs", "e2_full.yaml")) == "sim/configs/e2_full.yaml"
    assert public_path("--jobs") == "--jobs"
    assert public_path("2") == "2"
    outside = os.path.abspath(os.path.join(REPO, "..", "somewhere", "exp"))
    assert public_path(outside) == "<outside repo>"
    assert public_path("C:/Users/someone/AppData/Local/Temp/x") == "<outside repo>"
