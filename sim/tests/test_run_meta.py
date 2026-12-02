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


def test_variant_cfgs_override_and_validate():
    import copy
    import pytest
    from sim import config
    from sim.run import variant_cfgs
    base = config.load("sim/configs/e2_robust.yaml")
    vs = variant_cfgs(base)
    assert [n for n, _ in vs] == ["s0.8", "s1.2"]
    assert [c["workload"]["dest_zipf_s"] for _, c in vs] == [0.8, 1.2]
    assert base["workload"]["dest_zipf_s"] == 1.0                  # base untouched
    assert variant_cfgs(config.load("sim/configs/e2_full.yaml"))[0][0] is None
    bad = copy.deepcopy(base)
    bad["variants"][0]["workload"] = {"nope": 1}
    with pytest.raises(ValueError):
        config.validate(bad)
