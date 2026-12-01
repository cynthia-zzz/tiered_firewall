import numpy as np
import pytest

from sim import workload

# Small workload with a narrow source-port range (S = 2000) so real scans are fast in tests.
WCFG = {
    "n_hosts": 30, "n_dests": 400, "dest_zipf_s": 1.0,
    "dest_ports": {443: 0.85, 80: 0.15},
    "host_degree": {"dist": "lognormal", "mu": 2.5, "sigma": 0.8},
    "src_ports": {"lo": 40000, "hi": 41999},
}
CONNS = {"name": "t", "dist": "zipf_trunc", "s": 1.5, "max": 200}


@pytest.fixture(scope="session")
def small_wl():
    return workload.generate(WCFG, 2, 3600.0, np.random.default_rng(2026), CONNS)
