#!/usr/bin/env python3
"""PRAHARÍ SENTINEL Phase 17 — the frozen production configuration.

ONE authoritative declaration of what PRAHARÍ runs in production, derived from
sixteen phases of evidence. Every entry carries the phase that decided it, so a
reader can trace any default back to the experiment that justifies it.

NOTHING HERE IS TUNED. Every numeric value is the value already in
`services/`; this module declares and hashes them, it does not choose them. A
threshold change would be a research change with its own phase, not a freeze.
"""

from __future__ import annotations

from enum import Enum


class Status(str, Enum):
    PRODUCTION = "PRODUCTION"
    RESEARCH_ONLY = "RESEARCH_ONLY"
    DISABLED = "DISABLED"
    REJECTED = "REJECTED"
    DEPRECATED = "DEPRECATED"
    EXPERIMENTAL = "EXPERIMENTAL"
    UNAVAILABLE = "UNAVAILABLE"
    UNVERIFIED = "UNVERIFIED"


#: The frozen production defaults. `evidence` names the deciding phase.
PRODUCTION_DEFAULTS = {
    "detector": {
        "value": "UEBA (classical, unsupervised)", "status": Status.PRODUCTION,
        "evidence": "Phase 0 baseline; Phase 11 external ROC-AUC 0.871 on HAI",
    },
    "raw_ueba_selection": {
        "value": "ON", "status": Status.PRODUCTION,
        "evidence": ("Phase 18 (REL-01): production selects on the raw UEBA "
                     "percentile rank — the selector Phases 8-16 validated. "
                     "Frozen regression: identical event sets AND byte-identical "
                     "incidents on all 8 frozen corpora"),
    },
    "fusion": {
        "value": "OFF", "status": Status.REJECTED,
        "evidence": ("Phases 5-7: recovers ZERO weak signals, no incident-assembly "
                     "channel, delta-TP = 0 at every coverage target"),
        "condition": ("Phase 18: run_fusion() is UNREACHABLE from the production "
                      "entry points. It remains callable by the evaluation "
                      "harnesses that produce the historical baseline claims "
                      "fusion_scenario1/2 and ot_detection"),
    },
    "anomaly_lift": {
        "value": "RETIRED", "status": Status.REJECTED,
        "evidence": ("Phase 5: weakest fusion operator tested; buries 69/87/100% "
                     "of malicious events below benign p99"),
        "condition": ("Phase 18 removed it from the production selection path; "
                      "there is deliberately NO fallback to fused_score"),
    },
    "gnn": {
        "value": "OFF", "status": Status.REJECTED,
        "evidence": ("Phases 3-4: a zero-parameter graph statistic beat the GCN; "
                     "a random graph reproduced the apparent insider gain"),
    },
    "temporal_neural_models": {
        "value": "OFF", "status": Status.REJECTED,
        "evidence": "Phase 2: temporal ordering did not justify the complexity",
    },
    "c1_max_span": {
        "value": "ON", "status": Status.PRODUCTION,
        "evidence": ("Phase 8: removes every transitive temporal violation; "
                     "Phase 10: byte-identical on s1/s2/OT"),
    },
    "e_actor_infra": {
        "value": "OFF", "status": Status.DISABLED,
        "evidence": ("Phase 14: splits one campaign into one incident per "
                     "compromised account for every N>=2; Phase 15 SEC-02"),
        "condition": ("may be considered ONLY where an authoritative "
                      "account-linkage source exists — never inferred from "
                      "usernames, hosts, IPs, graph proximity or co-occurrence"),
    },
    "m2_evidence_queue": {
        "value": "ON", "status": Status.PRODUCTION,
        "evidence": "Phase 16: EVIDENCE_LOSS 4->0 with FALSE_LINKAGE increase 0",
    },
    "m1_orphan_only": {
        "value": "OFF", "status": Status.RESEARCH_ONLY,
        "evidence": "Phase 16: equally effective but has NO intrinsic storage bound",
    },
    "m3_evidence_relations": {
        "value": "OFF", "status": Status.RESEARCH_ONLY,
        "evidence": ("Phase 16: relations across arbitrary temporal distance are "
                     "the easiest artefact to misread as incident membership"),
    },
}

#: Numeric parameters. FROZEN — these are read from services/, never chosen here.
FROZEN_PARAMETERS = {
    "TAU": {"value": 0.90, "meaning": "raw-UEBA percentile selection threshold",
            "source": "services/graph/incidents.py",
            "caveat": ("Phase 11 REFUTED calibration transfer: a fixed percentile "
                       "does not give a stable FPR across prevalence")},
    "CAMPAIGN_WINDOW_days": {"value": 30, "meaning": "OP3 merge window and C1 MAX_SPAN",
                             "source": "services/graph/incidents.py",
                             "caveat": ("Phase 16: this is the binding sparse-attack "
                                        "boundary on the tested corpus; NOT claimed "
                                        "universally optimal")},
    "MIN_EVENTS": {"value": 2, "meaning": "minimum component size for an incident",
                   "source": "services/graph/incidents.py",
                   "caveat": ("can strand sparse malicious activity — this is why "
                              "the M2 evidence layer exists (Phase 15 SEC-01)")},
    "OP1_WINDOW_hours": {"value": 48, "meaning": "pairwise similarity edge bound",
                         "source": "services/graph/fuse.py", "caveat": ""},
    "MAX_ENTITY_EVENTS": {"value": 1500, "meaning": "per-entity pairing cap",
                          "source": "services/graph/fuse.py",
                          "caveat": ("Phase 15 SEC-04: never binds at densities "
                                     "already costing gigabytes")},
    "PR_ALPHA": {"value": 0.85, "meaning": "PageRank damping (fusion only)",
                 "source": "services/graph/fuse.py",
                 "caveat": "inert once fusion is OFF"},
}

#: M2's bounds. Declared in Phase 16 as placeholders — NOT empirically optimised.
M2_CONTRACT = {
    "max_records": {"value": 10_000, "basis": "ENGINEERING_DEFAULT",
                    "empirically_optimised": False},
    "max_age_days": {"value": 90, "basis": "ENGINEERING_DEFAULT",
                     "empirically_optimised": False},
    "eviction": "oldest-first by (timestamp, event_ids); insertion-order independent",
    "duplicate_policy": "idempotent by content key; re-ingesting a record is a no-op",
    "ordering": "deterministic total order on (timestamp, event_ids)",
    "persistence": "in-memory per run; persistence is a deployment concern",
    "provenance": "every record carries corpus id, arm, reason and confidence",
    "failure_behaviour": ("bounded by construction; eviction never blocks assembly, "
                          "and the queue cannot create or alter an incident"),
    "query_semantics": "read-only; orphan records are queryable, never triageable",
    "note": ("These bounds are ENGINEERING DEFAULTS carried forward from Phase 16. "
             "They are NOT claimed to be scientifically optimal and should be set "
             "from real retention requirements before deployment."),
}

#: Research components, each classified so none can drift into production.
COMPONENT_MATRIX = {
    "MLP-AE": Status.REJECTED, "GRU": Status.REJECTED, "LSTM": Status.REJECTED,
    "Transformer": Status.REJECTED, "GCN": Status.REJECTED,
    "random graph controls": Status.RESEARCH_ONLY,
    "degree-preserving controls": Status.RESEARCH_ONLY,
    "anomaly-lift": Status.REJECTED,
    "fusion operators (F0-F5b)": Status.RESEARCH_ONLY,
    "raw UEBA percentile selection (production selector)": Status.PRODUCTION,
    "E-ACTOR-INFRA": Status.DISABLED,
    "M1 orphan observations": Status.RESEARCH_ONLY,
    "M2 bounded evidence queue": Status.PRODUCTION,
    "M3 evidence relations": Status.RESEARCH_ONLY,
    "C1 MAX_SPAN": Status.PRODUCTION,
    "experimental graph variants": Status.RESEARCH_ONLY,
    "torch": Status.RESEARCH_ONLY,
}

#: Security invariants carried into the freeze (Phase 15 S1-S12, Phase 16 S13-S16).
SECURITY_INVARIANTS = {
    "S1": "assembly cannot consume ground-truth labels",
    "S2": "input order does not affect output",
    "S3": "malformed required fields fail closed",
    "S4": "unknown actors never become known actors",
    "S5": "C1 final incidents obey MAX_SPAN",
    "S6": "assembly never creates new events",
    "S7": "assembly never silently deletes source events",
    "S8": "assembly cannot silently mutate event data",
    "S9": "every incident is provenance-traceable",
    "S10": "duplicate events cannot create arbitrary new identities",
    "S11": "resource growth is measurable",
    "S12": "E-ACTOR-INFRA limitations remain explicit",
    "S13": "M2 cannot create incidents",
    "S14": "M2 cannot merge incidents",
    "S15": "M2 cannot bypass MAX_SPAN",
    "S16": "M2 has bounded storage",
}

#: What PRAHARÍ explicitly does NOT claim.
NOT_CLAIMED = (
    "universal OT detection",
    "universal OT topology benefit",
    "external incident-assembly generalization",
    "external C1 generalization",
    "external E-ACTOR-INFRA validity",
    "a universal 10% operating point",
    "production scalability beyond tested limits (10k events / 5.76 GB)",
    "autonomous SOC operation",
    "GNN superiority",
    "temporal deep-learning superiority",
    "fusion superiority",
    "anomaly-lift superiority",
)


def production_config() -> dict:
    """The single authoritative production configuration."""
    return {
        "defaults": {k: {"value": v["value"], "status": v["status"].value,
                         "evidence": v["evidence"],
                         **({"condition": v["condition"]} if "condition" in v else {})}
                     for k, v in PRODUCTION_DEFAULTS.items()},
        "parameters": FROZEN_PARAMETERS,
        "m2_contract": M2_CONTRACT,
        "component_matrix": {k: v.value for k, v in COMPONENT_MATRIX.items()},
        "security_invariants": SECURITY_INVARIANTS,
        "not_claimed": list(NOT_CLAIMED),
    }


def config_hash() -> str:
    from packages.datasets.fingerprint import sha256_json

    return sha256_json(production_config())


def live_parameters() -> dict:
    """Read the parameters as they ACTUALLY are in services/, not as declared.

    The freeze is only meaningful if the declaration matches the code, so this
    reads the live values and `verify_parameters` compares them.
    """
    from services.graph import fuse as F
    from services.graph import incidents as INC

    return {
        "TAU": INC.TAU,
        "CAMPAIGN_WINDOW_days": INC.CAMPAIGN_WINDOW.days,
        "MIN_EVENTS": INC.MIN_EVENTS,
        "OP1_WINDOW_hours": F.WINDOW.total_seconds() / 3600,
        "MAX_ENTITY_EVENTS": F.MAX_ENTITY_EVENTS,
        "PR_ALPHA": F.PR_ALPHA,
    }


def verify_parameters() -> dict:
    """Does the frozen declaration match the live code?"""
    live = live_parameters()
    mismatches = {k: {"declared": FROZEN_PARAMETERS[k]["value"], "live": v}
                  for k, v in live.items()
                  if FROZEN_PARAMETERS[k]["value"] != v}
    return {"match": not mismatches, "mismatches": mismatches, "live": live}
