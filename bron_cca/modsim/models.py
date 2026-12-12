"""Compartment models. Each malware type is a model; SIR (self-propagating worm) is first."""

from abc import ABC, abstractmethod
from typing import Dict, Type

import numpy as np

from .network import HostNetwork


class CompartmentModel(ABC):
    """A deterministic mod-sim: network + per-host susceptibility -> score.

    Subclasses add compartments (e.g. SIS for botnets, SEIR for APT dwell time,
    an Encrypted state for ransomware) without changing the coevolution loop.
    """

    name = "base"

    @abstractmethod
    def simulate(self, network: HostNetwork, susceptibility: np.ndarray) -> Dict[str, np.ndarray]:
        """Return state trajectories, each shaped (horizon + 1, n_hosts)."""

    @abstractmethod
    def score(self, network: HostNetwork, susceptibility: np.ndarray) -> float:
        """Attacker maximizes, defender minimizes."""

    def params(self) -> Dict[str, float]:
        return {}


class SIRModel(CompartmentModel):
    """Discrete-time mean-field SIR on a host graph.

    x_v(t+1) = x_v + (1 - x_v - r_v) * [1 - prod_u (1 - beta0 * A_uv * p_v * x_u)] - delta * x_v
    r_v(t+1) = r_v + delta * x_v
    J        = sum_v w_v * (x_v(T) + r_v(T))   (expected asset value ever compromised)
    """

    name = "sir"

    def __init__(self, beta0: float = 0.3, delta: float = 0.05, horizon: int = 20):
        if not 0.0 <= beta0 <= 1.0:
            raise ValueError("beta0 must be in [0, 1]")
        if not 0.0 <= delta <= 1.0:
            raise ValueError("delta must be in [0, 1]")
        if horizon < 0:
            raise ValueError("horizon must be >= 0")
        self.beta0 = float(beta0)
        self.delta = float(delta)
        self.horizon = int(horizon)

    def params(self) -> Dict[str, float]:
        return {"beta0": self.beta0, "delta": self.delta, "horizon": self.horizon}

    def simulate(self, network: HostNetwork, susceptibility: np.ndarray) -> Dict[str, np.ndarray]:
        n = network.n_hosts
        p = np.asarray(susceptibility, dtype=float)
        if p.shape != (n,):
            raise ValueError(f"susceptibility must have {n} entries")
        # transmission[u, v] = beta0 * A_uv * p_v
        transmission = self.beta0 * network.adjacency * p[None, :]

        x = np.zeros(n)
        r = np.zeros(n)
        x[network.entry_host] = 1.0  # attacker foothold
        xs, rs = [x.copy()], [r.copy()]
        for _ in range(self.horizon):
            escape = np.prod(1.0 - transmission * x[:, None], axis=0)
            new_infections = (1.0 - x - r) * (1.0 - escape)
            recoveries = self.delta * x
            x = np.clip(x + new_infections - recoveries, 0.0, 1.0)
            r = np.clip(r + recoveries, 0.0, 1.0)
            xs.append(x.copy())
            rs.append(r.copy())
        return {"I": np.array(xs), "R": np.array(rs)}

    def score(self, network: HostNetwork, susceptibility: np.ndarray) -> float:
        traj = self.simulate(network, susceptibility)
        compromised = traj["I"][-1] + traj["R"][-1]
        return float(np.dot(network.asset_values, compromised))


def outbreak_ratio(network: HostNetwork, susceptibility: np.ndarray, beta0: float, delta: float) -> float:
    """beta0 * lambda_max(A diag(p)) / delta. Above 1 the infection tends to spread
    through the network; below 1 it tends to die out."""
    p = np.asarray(susceptibility, dtype=float)
    matrix = network.adjacency * p[None, :]
    if not matrix.any():
        return 0.0
    lam = float(np.max(np.abs(np.linalg.eigvals(matrix))))
    if delta <= 0:
        return float("inf") if lam > 0 else 0.0
    return beta0 * lam / delta


MODEL_REGISTRY: Dict[str, Type[CompartmentModel]] = {"sir": SIRModel}


def get_model(name: str, **params) -> CompartmentModel:
    try:
        cls = MODEL_REGISTRY[name.lower()]
    except KeyError:
        raise ValueError(f"unknown model {name!r}; known: {sorted(MODEL_REGISTRY)}") from None
    return cls(**params)
