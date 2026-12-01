"""E1 fidelity check: the Python Bloom hash must reproduce the kernel's filters bit-for-bit.

For every saved bpftool dump in test_outputs/test_bloom_configs/, recompute the bits that
the known inserted flows (10.0.0.1:10000.. -> 10.0.0.2:8080, k = 3) should set, and compare
with the dump. The filter size is inferred from the number of 64-bit words in the dump,
not from the filename (bloom_m11_n1000.json is known to hold a 2^12-bit run).

Run from the repo root:  python -m pytest sim/tests/test_fidelity.py -v
Read-only: never writes to test_outputs/.
"""
import glob
import importlib.util
import json
import os
import re

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DUMP_DIR = os.path.join(REPO, "test_outputs", "test_bloom_configs")
K = 3
START_PORT = 10000
DPORT = 8080


def _load_iw_sim():
    path = os.path.join(REPO, "scripts", "bloom_attacker_sim.py")
    spec = importlib.util.spec_from_file_location("iw_sim", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


iw = _load_iw_sim()
DUMPS = sorted(glob.glob(os.path.join(DUMP_DIR, "bloom_*.json")))


def _n_from_name(path):
    m = re.search(r"n(\d+)(?:_check)?\.json$", os.path.basename(path))
    assert m, f"cannot parse n from {path}"
    return int(m.group(1))


@pytest.mark.parametrize("path", DUMPS, ids=[os.path.basename(p) for p in DUMPS])
def test_dump_matches_python_hash(path):
    with open(path) as f:
        n_words = len(json.load(f))
    bits = n_words * 64
    words = iw.load_bloom_dump(path, n_words)
    dump_bits = {w * 64 + o for w, v in enumerate(words) for o in range(64) if (v >> o) & 1}

    predicted = set()
    for flow in iw.generate_real_flows(START_PORT, _n_from_name(path), DPORT):
        predicted.update(iw.bloom_bit_positions(flow, bits, K))

    assert predicted == dump_bits, (
        f"{os.path.basename(path)} ({bits} bits): "
        f"{len(predicted - dump_bits)} predicted bits missing, "
        f"{len(dump_bits - predicted)} unexpected bits set"
    )


def test_found_dumps():
    assert len(DUMPS) == 20, f"expected 20 saved dumps, found {len(DUMPS)}"
