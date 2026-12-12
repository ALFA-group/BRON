"""Turn BRON data plus a generation's choices into model parameters."""

from typing import Dict, Iterable, List, Mapping, Sequence

import numpy as np

from .network import HostNetwork


class CveIndex:
    """Index of the BRON CAPEC cache: CAPEC -> CPE -> {CVE: exploit probability}.

    The cache rows are the ones `bron_client.build_capec_cache` returns:
    {"cve": ..., "cpe": ..., "cvss": ...}. Exploit probability is CVSS / score_scale,
    clipped to [0, 1].
    """

    def __init__(self, capec_cache: Mapping[str, Iterable[Mapping]], score_scale: float = 10.0):
        self.score_scale = float(score_scale)
        self._index: Dict[str, Dict[str, Dict[str, float]]] = {}
        for capec, rows in capec_cache.items():
            per_cpe: Dict[str, Dict[str, float]] = {}
            for row in rows or ():
                cpe, cve, score = row.get("cpe"), row.get("cve"), row.get("cvss")
                if cpe is None or cve is None or score is None:
                    continue
                prob = min(max(float(score) / self.score_scale, 0.0), 1.0)
                cves = per_cpe.setdefault(cpe, {})
                cves[cve] = max(prob, cves.get(cve, 0.0))
            self._index[capec] = per_cpe

    def exploitable_cves(
        self, capec_ids: Sequence[str], host_cpes: Iterable[str], patched: Iterable[str] = ()
    ) -> Dict[str, float]:
        """CVEs the attacker can use on one host: reachable from the CAPECs and
        affecting an unpatched CPE installed on that host."""
        live = set(host_cpes) - set(patched)
        found: Dict[str, float] = {}
        for capec in set(capec_ids):
            per_cpe = self._index.get(capec, {})
            for cpe in live:
                for cve, prob in per_cpe.get(cpe, {}).items():
                    found[cve] = max(prob, found.get(cve, 0.0))
        return found


def combine_exploit_probabilities(probs: Iterable[float]) -> float:
    """p = 1 - prod(1 - e_c): chance at least one exploit succeeds on a contact."""
    remaining = 1.0
    for e in probs:
        remaining *= 1.0 - e
    return 1.0 - remaining


def host_susceptibility(
    network: HostNetwork,
    index: CveIndex,
    capec_ids: Sequence[str],
    patched_cpes: Sequence[str] = (),
) -> np.ndarray:
    """p_v(a, d) for every host v."""
    patched = list(patched_cpes)
    values: List[float] = []
    for cpes in network.host_cpes:
        cves = index.exploitable_cves(capec_ids, cpes, patched)
        values.append(combine_exploit_probabilities(cves.values()))
    return np.array(values, dtype=float)
