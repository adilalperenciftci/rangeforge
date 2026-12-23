"""Pinned source versions used by release measurements."""

from rangeforge import __version__

SIGMA_REPO = "https://github.com/SigmaHQ/sigma"
SIGMA_COMMIT = "7e5653f48a85fd2e12f79f2ead7451776e49dce0"
DATASET_REPO = "sbousseaden/EVTX-ATTACK-SAMPLES"
DATASET_COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"
ATTACK_VERSION = "20.1"


def report_provenance(rules: str = f"SigmaHQ {SIGMA_COMMIT}") -> str:
    """``rules`` names the rules that were loaded, which can differ from the pin."""
    return (
        f"RangeForge {__version__}; {rules}; "
        f"EVTX-ATTACK-SAMPLES {DATASET_COMMIT}; ATT&CK {ATTACK_VERSION}"
    )
