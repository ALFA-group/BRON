import json

import numpy as np
import pytest

from bron_cca.coevolution import run_cca
from bron_cca.environment import ModSimEnvironment
from bron_cca.modsim import HostNetwork, SIRModel, get_model, host_susceptibility, outbreak_ratio
from bron_cca.modsim.params import CveIndex, combine_exploit_probabilities


def _line_network():
    # entry h0 -> h1 -> h2 (and back), h0 runs cpe:a, h1 runs cpe:a, h2 runs cpe:b
    adjacency = np.array([[0, 1, 0], [1, 0, 1], [0, 1, 0]])
    return HostNetwork(
        hosts=["h0", "h1", "h2"],
        adjacency=adjacency,
        host_cpes=[["cpe:a"], ["cpe:a"], ["cpe:b"]],
        asset_values=np.array([1.0, 1.0, 5.0]),
        entry_host=0,
    )


CACHE = {
    "CAPEC-A": [{"cve": "CVE-1", "cpe": "cpe:a", "cvss": 5.0}],
    "CAPEC-B": [
        {"cve": "CVE-2", "cpe": "cpe:b", "cvss": 10.0},
        {"cve": "CVE-3", "cpe": "cpe:b", "cvss": 5.0},
    ],
    "CAPEC-NONE": [],
}


def test_combine_exploit_probabilities():
    assert combine_exploit_probabilities([]) == 0.0
    assert combine_exploit_probabilities([0.5, 0.5]) == pytest.approx(0.75)


def test_host_susceptibility_uses_bron_paths_and_patches():
    net = _line_network()
    index = CveIndex(CACHE)
    p = host_susceptibility(net, index, ["CAPEC-A", "CAPEC-B"])
    assert p.tolist() == pytest.approx([0.5, 0.5, 1.0])
    p_patched = host_susceptibility(net, index, ["CAPEC-A", "CAPEC-B"], ["cpe:b"])
    assert p_patched.tolist() == pytest.approx([0.5, 0.5, 0.0])


def test_sir_one_step_matches_hand_calculation():
    net = _line_network()
    model = SIRModel(beta0=0.4, delta=0.1, horizon=1)
    traj = model.simulate(net, np.array([0.5, 0.5, 1.0]))
    # h1 gets infected with prob beta0 * p_1 * x_0 = 0.4 * 0.5 * 1 = 0.2
    assert traj["I"][1].tolist() == pytest.approx([0.9, 0.2, 0.0])
    assert traj["R"][1].tolist() == pytest.approx([0.1, 0.0, 0.0])
    assert model.score(net, np.array([0.5, 0.5, 1.0])) == pytest.approx(1.0 + 0.2)


def test_states_stay_valid_probabilities():
    net = HostNetwork.synthetic_enterprise([f"cpe:{i}" for i in range(6)], seed=3)
    model = SIRModel(beta0=1.0, delta=0.3, horizon=50)
    traj = model.simulate(net, np.ones(net.n_hosts))
    total = traj["I"] + traj["R"]
    assert (traj["I"] >= 0).all() and (traj["R"] >= 0).all()
    assert (total <= 1.0 + 1e-9).all()


def test_patching_never_increases_score():
    net = _line_network()
    env = ModSimEnvironment(net, CACHE, SIRModel(beta0=0.5, delta=0.05, horizon=15))
    attack = ["CAPEC-A", "CAPEC-B"]
    unpatched = env.score(attack, [])
    for patch in (["cpe:a"], ["cpe:b"], ["cpe:a", "cpe:b"]):
        assert env.score(attack, patch) <= unpatched + 1e-12


def test_more_capecs_never_decrease_score():
    net = _line_network()
    env = ModSimEnvironment(net, CACHE, SIRModel(horizon=15))
    assert env.score(["CAPEC-A", "CAPEC-B"]) >= env.score(["CAPEC-A"]) >= env.score(["CAPEC-NONE"])


def test_no_exploitable_cves_leaves_only_foothold():
    net = _line_network()
    env = ModSimEnvironment(net, CACHE, SIRModel(horizon=10))
    # entry host stays compromised (infected or cleaned) and nothing else is reached
    assert env.score(["CAPEC-NONE"]) == pytest.approx(1.0)
    assert env.outbreak_ratio(["CAPEC-NONE"]) == 0.0


def test_outbreak_ratio_matches_spectral_formula():
    net = _line_network()
    p = np.array([0.5, 0.5, 1.0])
    lam = max(abs(np.linalg.eigvals(net.adjacency * p[None, :])))
    assert outbreak_ratio(net, p, 0.3, 0.05) == pytest.approx(0.3 * lam / 0.05)


def test_synthetic_enterprise_topology_and_roundtrip(tmp_path):
    net = HostNetwork.synthetic_enterprise(
        [f"cpe:{i}" for i in range(10)], n_workstations=6, n_subnets=2, n_servers=2, seed=1
    )
    assert net.n_hosts == 8
    assert net.roles.count("server") == 2
    ws0, ws1, ws2 = 0, 1, 2  # subnets 0, 1, 0
    assert net.adjacency[ws0, ws2] == 1 and net.adjacency[ws0, ws1] == 0
    assert net.adjacency[ws0, 6] == 1  # every workstation reaches the servers
    path = tmp_path / "net.json"
    net.save_json(path)
    loaded = HostNetwork.load_json(path)
    assert loaded.to_dict() == net.to_dict()


def test_get_model_registry():
    assert isinstance(get_model("sir", horizon=3), SIRModel)
    with pytest.raises(ValueError):
        get_model("unknown")


def test_run_cca_with_modsim_environment():
    net = HostNetwork.synthetic_enterprise(["cpe:a", "cpe:b", "cpe:c"], n_workstations=6, seed=0)
    cache = {
        "CAPEC-A": [{"cve": "CVE-1", "cpe": "cpe:a", "cvss": 9.0}],
        "CAPEC-B": [{"cve": "CVE-2", "cpe": "cpe:b", "cvss": 6.0}],
        "CAPEC-C": [{"cve": "CVE-3", "cpe": "cpe:c", "cvss": 3.0}],
        "CAPEC-D": [],
    }
    env = ModSimEnvironment(net, cache, SIRModel(horizon=10))
    _, _, history = run_cca(
        n_generations=3,
        pop_size=4,
        p_mut=0.1,
        p_cx=0.8,
        elite_size=0,
        tourn_size=2,
        capec_pool=list(cache),
        cpe_pool=["cpe:a", "cpe:b", "cpe:c"],
        seed=0,
        score_fn=env.score,
        extra_metrics_fn=env.generation_metrics,
    )
    json.dumps(history)
    assert len(history["attacker_reward"]) == 3
    assert all("mean_outbreak_ratio" in m for m in history["generation_metrics"])
    assert all(r >= 1.0 for r in history["attacker_reward"])  # foothold is always counted


def test_run_cca_requires_a_fitness():
    with pytest.raises(ValueError):
        run_cca(1, 2, 0, 0, 0, 2, ["a", "b", "c"], ["x", "y", "z"])
