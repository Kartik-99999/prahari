#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 12 — inventory existing datasets against the contract.

  python scripts/phase12_inventory.py

Runs the incident-response corpus contract against every dataset PRAHARÍ has,
and produces the capability matrix, tier classification, licensing matrix and
blocker registry. Existing adapters are NOT modified — this only observes them.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from packages.datasets.contract import DatasetStatus, FieldRole  # noqa: E402
from packages.datasets.registry import build_registry, load_lock, resolve_status  # noqa: E402
from packages.research.corpus.capabilities import (  # noqa: E402
    CapabilityMatrix,
    Flag,
    build_registry as build_blockers,
)
from packages.research.corpus.provenance import LicenceStatus, Tier  # noqa: E402
from packages.research.corpus.synthetic import SCENARIOS  # noqa: E402

OUT = _REPO_ROOT / "experiments" / "phase12"

#: Documented provenance for each existing dataset. Licence/tier are recorded
#: facts, not guesses; anything unclear is BLOCKED rather than assumed benign.
DATASET_FACTS = {
    "cicids2017.ddos": {
        "tier": Tier.TIER_2_PUBLIC_REAL,
        "source": "Canadian Institute for Cybersecurity, CIC-IDS-2017",
        "licence": LicenceStatus.ATTRIBUTION,
        "acquisition": "MachineLearningCSV release, Friday-DDoS.csv",
        "independent": True,
    },
    "cicids2017.portscan": {
        "tier": Tier.TIER_2_PUBLIC_REAL,
        "source": "Canadian Institute for Cybersecurity, CIC-IDS-2017",
        "licence": LicenceStatus.ATTRIBUTION,
        "acquisition": "MachineLearningCSV release, Friday-PortScan.csv",
        "independent": True,
    },
    "ton_iot.network": {
        "tier": Tier.TIER_2_PUBLIC_REAL,
        "source": "UNSW Canberra, TON_IoT",
        "licence": LicenceStatus.RESEARCH_ONLY,
        "acquisition": "train_test_network.csv",
        "independent": True,
    },
    "hai.21_03": {
        "tier": Tier.TIER_1_CONTROLLED,
        "source": "HAI 21.03 hardware-in-the-loop ICS testbed",
        "licence": LicenceStatus.OPEN,
        "acquisition": "train*.csv.gz / test*.csv.gz",
        "independent": True,
    },
}

#: PRAHARÍ's own generators, recorded so their tier is never ambiguous.
INTERNAL = {
    "prahari.scenarios": {
        "tier": Tier.TIER_0_SYNTHETIC,
        "source": "PRAHARÍ scenario generators (s1, s2, ot, MC*)",
        "licence": LicenceStatus.OPEN,
        "acquisition": "generated in-repo",
        "independent": False,
    },
    "phase12.synthetic_ir": {
        "tier": Tier.TIER_0_SYNTHETIC,
        "source": "Phase 12 synthetic IR corpus (25 declared scenarios)",
        "licence": LicenceStatus.OPEN,
        "acquisition": "deterministically rendered from ScenarioSpec",
        "independent": False,
    },
}


def _flag(present: bool) -> Flag:
    return Flag.AVAILABLE if present else Flag.UNAVAILABLE


def assess_external(name, ad, lock) -> CapabilityMatrix:
    """Capability flags derived from the adapter's DECLARED field roles."""
    m = CapabilityMatrix(name)
    facts = DATASET_FACTS[name]
    st = resolve_status(ad, lock, deep=False)
    if st["status"] == DatasetStatus.MISSING.value:
        for c in m.flags:
            m.flags[c] = Flag.UNKNOWN
        return m
    ds = ad.build()
    s = ds.schema
    ts = bool(s.names(FieldRole.TIMESTAMP))
    ent = bool(s.names(FieldRole.ENTITY) or s.names(FieldRole.ENDPOINT_SRC)
               or s.names(FieldRole.ENDPOINT_DST))
    actor = any("user" in n.lower() or "account" in n.lower()
                for n in s.names(FieldRole.ENTITY))
    lab = bool(s.names(FieldRole.LABEL))
    m.set("timestamps", _flag(ts)).set("entities", _flag(ent))
    m.set("actors", _flag(actor))
    m.set("campaign_labels", Flag.UNAVAILABLE)
    m.set("incident_labels", Flag.UNAVAILABLE)
    m.set("benign_context", _flag(lab)).set("malicious_context", _flag(lab))
    m.set("multi_campaign", Flag.UNAVAILABLE)
    m.set("independent_provenance", _flag(facts["independent"]))
    m.set("annotation_provenance",
          Flag.PARTIAL if lab else Flag.UNAVAILABLE)
    m.set("licensing", Flag.AVAILABLE
          if facts["licence"] is not LicenceStatus.UNKNOWN else Flag.UNKNOWN)
    m.set("redistribution",
          Flag.AVAILABLE if facts["licence"] in (LicenceStatus.OPEN,
                                                 LicenceStatus.ATTRIBUTION)
          else Flag.PARTIAL)
    return m


def assess_synthetic() -> CapabilityMatrix:
    """The Phase 12 synthetic corpus satisfies the contract — by construction."""
    m = CapabilityMatrix("phase12.synthetic_ir")
    for c in ("timestamps", "entities", "actors", "campaign_labels",
              "incident_labels", "benign_context", "malicious_context",
              "multi_campaign", "annotation_provenance", "licensing",
              "redistribution"):
        m.set(c, Flag.AVAILABLE)
    # the one flag it can never have, and the reason this corpus is not evidence
    m.set("independent_provenance", Flag.UNAVAILABLE)
    return m


def assess_prahari_scenarios() -> CapabilityMatrix:
    m = CapabilityMatrix("prahari.scenarios")
    for c in ("timestamps", "entities", "actors", "campaign_labels",
              "incident_labels", "benign_context", "malicious_context",
              "multi_campaign", "annotation_provenance", "licensing",
              "redistribution"):
        m.set(c, Flag.AVAILABLE)
    m.set("independent_provenance", Flag.UNAVAILABLE)
    return m


def main() -> int:
    reg = build_registry()
    lock = load_lock()
    matrices, facts_out = {}, {}

    for name in DATASET_FACTS:
        matrices[name] = assess_external(name, reg[name], lock)
        facts_out[name] = {k: (v.value if hasattr(v, "value") else v)
                           for k, v in DATASET_FACTS[name].items()}
    matrices["prahari.scenarios"] = assess_prahari_scenarios()
    matrices["phase12.synthetic_ir"] = assess_synthetic()
    for name, f in INTERNAL.items():
        facts_out[name] = {k: (v.value if hasattr(v, "value") else v)
                           for k, v in f.items()}

    print(f"\n  {'dataset':<26}{'tier':<28}" +
          "".join(f"{c[:9]:>11}" for c in ("timestamps", "entities", "actors",
                                           "campaign", "incident", "multi")))
    for name, m in matrices.items():
        tier = facts_out[name]["tier"]
        print(f"  {name:<26}{tier:<28}"
              f"{m.flags['timestamps'].value[:9]:>11}"
              f"{m.flags['entities'].value[:9]:>11}"
              f"{m.flags['actors'].value[:9]:>11}"
              f"{m.flags['campaign_labels'].value[:9]:>11}"
              f"{m.flags['incident_labels'].value[:9]:>11}"
              f"{m.flags['multi_campaign'].value[:9]:>11}")

    print(f"\n  claim support:")
    print(f"  {'dataset':<26}{'detector':>10}{'c1':>6}{'e-actor':>9}"
          f"{'campaign sep':>14}{'incident q':>12}{'external':>10}")
    for name, m in matrices.items():
        r = m.claim_report()
        print(f"  {name:<26}"
              f"{str(r['detector_evaluation']['supported']):>10}"
              f"{str(r['c1_max_span']['supported']):>6}"
              f"{str(r['e_actor_infra']['supported']):>9}"
              f"{str(r['campaign_separation']['supported']):>14}"
              f"{str(r['incident_quality']['supported']):>12}"
              f"{str(r['external_validation']['supported']):>10}")

    blockers = build_blockers(matrices)
    print(f"\n  blocker registry: {len(blockers)} OPEN")
    by_class = {}
    for b in blockers:
        by_class.setdefault(b.blocker_id.split(":")[0], []).append(b.dataset)
    for k, v in sorted(by_class.items()):
        print(f"    {k}: {len(v)} dataset(s) — {', '.join(sorted(v))}")

    external_assembly = [n for n, m in matrices.items()
                         if m.satisfies("campaign_separation")[0]
                         and m.satisfies("external_validation")[0]]
    verdict = {
        "external_assembly_capable_datasets": external_assembly,
        "public_incident_corpus": (
            "AVAILABLE" if external_assembly else "PUBLIC_INCIDENT_CORPUS_UNAVAILABLE"),
        "independent_ot_assembly_validation": "OPEN_REQUIREMENT",
        "baseline_v2": "NOT_JUSTIFIED",
        "note": ("no corpus is BOTH independently sourced AND able to support "
                 "campaign separation; the synthetic corpus satisfies the contract "
                 "but is TIER_0 and is not evidence of generalization"),
    }
    print(f"\n  PUBLIC INCIDENT CORPUS : {verdict['public_incident_corpus']}")
    print(f"  INDEPENDENT OT ASSEMBLY: {verdict['independent_ot_assembly_validation']}")
    print(f"  BASELINE-V2            : {verdict['baseline_v2']}")

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "inventory.json").write_text(json.dumps({
        "generated_at": datetime(2026, 1, 1).isoformat(),
        "dataset_facts": facts_out,
        "capability_matrices": {k: v.to_dict() for k, v in matrices.items()},
        "blockers": [b.to_dict() for b in blockers],
        "synthetic_scenarios": {k: v.to_dict() for k, v in SCENARIOS.items()},
        "verdict": verdict,
    }, indent=2, default=str))
    print(f"\n  wrote {OUT/'inventory.json'}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
