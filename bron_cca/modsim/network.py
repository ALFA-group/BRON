"""Host graph that the mod-sim models run on."""

import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np


@dataclass
class HostNetwork:
    """Hosts, who can reach whom, the software each host runs, and what each is worth.

    adjacency[u, v] = 1 means malware on host u can attempt to infect host v.
    """

    hosts: List[str]
    adjacency: np.ndarray
    host_cpes: List[List[str]]
    asset_values: np.ndarray
    entry_host: int = 0
    roles: List[str] = field(default_factory=list)

    def __post_init__(self):
        n = len(self.hosts)
        self.adjacency = np.asarray(self.adjacency, dtype=float)
        self.asset_values = np.asarray(self.asset_values, dtype=float)
        if self.adjacency.shape != (n, n):
            raise ValueError(f"adjacency must be {n}x{n}, got {self.adjacency.shape}")
        if len(self.host_cpes) != n or self.asset_values.shape != (n,):
            raise ValueError("host_cpes and asset_values need one entry per host")
        if not 0 <= self.entry_host < n:
            raise ValueError("entry_host must index a host")
        np.fill_diagonal(self.adjacency, 0.0)
        if not self.roles:
            self.roles = ["host"] * n

    @property
    def n_hosts(self) -> int:
        return len(self.hosts)

    def cpes(self) -> List[str]:
        """Every distinct CPE installed somewhere on the network."""
        seen: List[str] = []
        for cpes in self.host_cpes:
            for cpe in cpes:
                if cpe not in seen:
                    seen.append(cpe)
        return seen

    def cpe_counts(self) -> Dict[str, int]:
        """CPE -> number of hosts running it (the old flat network format)."""
        counts: Dict[str, int] = {}
        for cpes in self.host_cpes:
            for cpe in set(cpes):
                counts[cpe] = counts.get(cpe, 0) + 1
        return counts

    @classmethod
    def synthetic_enterprise(
        cls,
        cpe_catalog: Sequence[str],
        n_workstations: int = 16,
        n_subnets: int = 3,
        n_servers: int = 4,
        cpes_per_host: int = 3,
        workstation_value: float = 1.0,
        server_value: float = 5.0,
        seed: int = 0,
    ) -> "HostNetwork":
        """Workstations in subnets (fully connected inside a subnet), every workstation
        reaches every server, servers reach each other. Entry host is the first workstation."""
        if not cpe_catalog:
            raise ValueError("cpe_catalog cannot be empty")
        if n_workstations < 1 or n_subnets < 1:
            raise ValueError("need at least one workstation and one subnet")
        rng = random.Random(seed)
        catalog = list(cpe_catalog)
        k = min(cpes_per_host, len(catalog))

        hosts, roles, host_cpes, values = [], [], [], []
        subnet_of = []
        for i in range(n_workstations):
            subnet = i % n_subnets
            hosts.append(f"ws{i}-subnet{subnet}")
            roles.append("workstation")
            subnet_of.append(subnet)
            values.append(workstation_value)
            host_cpes.append(rng.sample(catalog, k))
        for j in range(n_servers):
            hosts.append(f"srv{j}")
            roles.append("server")
            subnet_of.append(-1)
            values.append(server_value)
            host_cpes.append(rng.sample(catalog, k))

        n = len(hosts)
        adjacency = np.zeros((n, n))
        for u in range(n):
            for v in range(n):
                if u == v:
                    continue
                ru, rv = roles[u], roles[v]
                if ru == "workstation" and rv == "workstation":
                    adjacency[u, v] = float(subnet_of[u] == subnet_of[v])
                else:
                    adjacency[u, v] = 1.0
        return cls(hosts, adjacency, host_cpes, np.array(values), entry_host=0, roles=roles)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hosts": list(self.hosts),
            "roles": list(self.roles),
            "adjacency": self.adjacency.astype(int).tolist(),
            "host_cpes": [list(c) for c in self.host_cpes],
            "asset_values": self.asset_values.tolist(),
            "entry_host": int(self.entry_host),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HostNetwork":
        return cls(
            hosts=list(data["hosts"]),
            adjacency=np.array(data["adjacency"], dtype=float),
            host_cpes=[list(c) for c in data["host_cpes"]],
            asset_values=np.array(data["asset_values"], dtype=float),
            entry_host=int(data.get("entry_host", 0)),
            roles=list(data.get("roles", [])),
        )

    @classmethod
    def load_json(cls, path) -> "HostNetwork":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def save_json(self, path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
