"""Mathematical mod-sim environments for the BRON CCA.

The first environment is a network malware-propagation model (mean-field SIR on a
host graph). BRON supplies the model parameters: the attacker's CAPECs and the
defender's patched CPEs decide each host's susceptibility through the
CAPEC -> CWE -> CVE -> CPE path and CVSS scores.
"""

from .network import HostNetwork
from .params import CveIndex, host_susceptibility
from .models import MODEL_REGISTRY, CompartmentModel, SIRModel, get_model, outbreak_ratio

__all__ = [
    "HostNetwork",
    "CveIndex",
    "host_susceptibility",
    "MODEL_REGISTRY",
    "CompartmentModel",
    "SIRModel",
    "get_model",
    "outbreak_ratio",
]
