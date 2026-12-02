"""Config loading/validation. Templates live in sim/configs/; every run freezes a copy."""
from __future__ import annotations

import yaml

from sim.states import ALL_KINDS

REQUIRED = {
    "E2": ["exp_id", "desc", "seed", "n_reps", "workload", "firewall", "attack"],
    "E3": ["exp_id", "desc", "seed", "firewall", "e3"],
}


def load(path: str) -> dict:
    with open(path) as f:
        cfg = yaml.safe_load(f)
    validate(cfg)
    return cfg


def validate(cfg: dict) -> None:
    exp = cfg.get("exp_id")
    if exp not in REQUIRED:
        raise ValueError(f"exp_id must be one of {list(REQUIRED)}; got {exp!r}")
    missing = [k for k in REQUIRED[exp] if k not in cfg]
    if missing:
        raise ValueError(f"config missing keys: {missing}")
    fw = cfg["firewall"]
    for m in fw.get("m_bits", []):
        if m <= 0 or m & (m - 1) or m % 64:
            raise ValueError(f"m_bits must be powers of two and multiples of 64 (bits); got {m}")
    if exp == "E2":
        g = fw.get("m_grid")
        if not g or not {"min_log2", "max_log2", "eps_band"} <= set(g):
            raise ValueError("E2 firewall.m_grid needs min_log2, max_log2, eps_band")
        if not (6 <= int(g["min_log2"]) <= int(g["max_log2"]) <= 32):
            raise ValueError("m_grid log2 range must lie in [6, 32]")
        bad = [s for s in fw["states"] if s not in ALL_KINDS]
        if bad:
            raise ValueError(f"unknown states {bad}; allowed {ALL_KINDS}")
        names = [c["name"] for c in cfg["workload"]["conns_per_edge"]]
        if len(set(names)) != len(names):
            raise ValueError("conns_per_edge names must be unique")
        vs = cfg.get("variants") or []
        vnames = [str(v.get("name", "")) for v in vs]
        if any(not n for n in vnames) or len(set(vnames)) != len(vnames):
            raise ValueError("variants need unique, non-empty names")
        for v in vs:
            bad = set(v.get("workload", {})) - set(cfg["workload"])
            if bad:
                raise ValueError(f"variant {v['name']!r} overrides unknown workload keys {sorted(bad)}")
