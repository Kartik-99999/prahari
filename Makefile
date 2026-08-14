PYTHON := .venv/bin/python
PIP    := .venv/bin/pip
SHELL  := /bin/bash

.PHONY: up down health fmt console generate replay consume spine-test graph-load graph-stats graph-killchain graph-verify ueba-score ueba-eval ueba-benchmark scenario2 ot-demo scale-bench fuse incidents incidents-eval attack-kb attack-rag attribute-baseline attribute-eval attribute-agent attribute-agent-live scenario2-agent-live score-agent attribute-corpus scenario2-agent attribute-compare respond soar-eval notify adversarial audit-build audit-verify audit-tamper-demo loop-summary brief attack stream api api-smoke phase7-declare phase7-weak phase7-compose phase7-multi phase7-mask phase7-forensics phase7-report phase7-all phase8-map phase8-compose8 phase8-compare phase8-order phase8-report phase8-all phase9-declare phase9-taxonomy phase9-rootcause phase9-ablate phase9-compare phase9-order phase9-report phase9-all phase10-declare phase10-run phase10-ablate phase10-order phase10-report phase10-all phase11-declare phase11-compat phase11-detect phase11-regress phase11-report phase11-all phase12-inventory phase12-validate phase12-report phase12-all phase13-verify phase13-run phase13-mutate phase13-report phase13-all phase14-declare phase14-inventory phase14-populations phase14-regress phase14-report phase14-all phase15-declare phase15-attacks phase15-minevents phase15-malformed phase15-mutate phase15-resources phase15-provenance phase15-report phase15-all phase16-verify phase16-reproduce phase16-sweep phase16-structures phase16-adversarial phase16-mutate phase16-resources phase16-report phase16-all phase17-audit phase17-config phase17-regression phase17-status phase17-report phase17-all phase18-callgraph phase18-regression phase18-status phase18-all

up:
	docker compose up -d

down:
	docker compose down

health:
	$(PYTHON) scripts/health_check.py

fmt:
	.venv/bin/ruff check --fix .
	.venv/bin/black .

console:
	cd console && npm run dev

# --- synthetic telemetry backbone -------------------------------------------

# Generate events.jsonl + ground_truth.json (no Redis needed).
generate:
	$(PYTHON) -m packages.scenario.generator --seed 42

# Compressed replay (default ~21 days -> ~2 min), clean stream first.
replay:
	$(PYTHON) -m services.ingest.replay --seed 42 --reset

# Drain + validate the stream and print the tally.
consume:
	$(PYTHON) -m services.ingest.consumer

# End-to-end spine proof: reset stream, start consumer in background, run a
# short compressed replay, then the consumer drains, prints the tally, and exits.
spine-test:
	@echo "[spine-test] resetting events:raw + launching consumer..."
	@$(PYTHON) -c "import redis,os; redis.from_url(os.getenv('REDIS_URL','redis://localhost:6379/0')).delete('events:raw')"
	@$(PYTHON) -m services.ingest.consumer --idle-timeout 5 --startup-grace 60 & \
	  CONSUMER_PID=$$!; \
	  sleep 2; \
	  $(PYTHON) -m services.ingest.replay --seed 42 --speed 2000000; \
	  wait $$CONSUMER_PID

# --- Neo4j provenance graph (correlation core) ------------------------------

# Clean reproducible load: clear the stream, wipe the graph, fresh seed=42
# replay, then ingest into Neo4j.
graph-load:
	$(PYTHON) -m services.ingest.replay --seed 42 --speed 1000000 --reset
	$(PYTHON) -m services.graph.ingest --reset

# Node counts by label + relationship counts by type.
graph-stats:
	$(PYTHON) -m services.graph.queries stats

# Malicious edges in temporal order (the reconstructed kill chain).
graph-killchain:
	$(PYTHON) -m services.graph.queries killchain

# All verification queries (counts, kill-chain, lateral path, crown jewel).
graph-verify:
	$(PYTHON) -m services.graph.queries all

# --- UEBA behavioural anomaly scoring ---------------------------------------

# Extract behavioural features -> unsupervised score -> write anomaly_score
# back onto the Neo4j graph. (Run `make graph-load` first.)
ueba-score:
	$(PYTHON) -m services.ueba.features
	$(PYTHON) -m services.ueba.score

# Evaluate scores against ground truth: metrics table, ROC/PR AUC, curve png.
ueba-eval:
	$(PYTHON) -m services.ueba.evaluate

# Public-benchmark detection on CIC-IDS-2017 (held-out, unsupervised). See data/README.md.
ueba-benchmark:
	$(PYTHON) -m services.ueba.benchmark

# G2 GENERALIZATION: held-out insider-exfil scenario (NO external C2) through the
# FROZEN loop (UEBA -> fusion -> incidents -> ATT&CK). Self-contained; --no-write
# everywhere, so the scenario-1 demo graph in Neo4j is never touched.
SCEN2_YAML := packages/scenario/scenario2.yaml
scenario2:
	$(PYTHON) -m packages.scenario.scenario2
	PRAHARI_SCENARIO_YAML=$(SCEN2_YAML) $(PYTHON) -m services.ueba.features --events data/scenario2/events.jsonl --out data/scenario2/ueba_features.csv
	$(PYTHON) -m services.ueba.score --features data/scenario2/ueba_features.csv --out data/scenario2/ueba_scores.csv --no-write
	PRAHARI_SCENARIO_YAML=$(SCEN2_YAML) $(PYTHON) -m services.graph.scenario2_eval

# G4/G7 IT+OT heterogeneity: a Modbus/SCADA substation with an unauthorized PLC
# setpoint/logic-download attack, mapped to OCSF and run through the FROZEN
# UEBA + graph fusion. Runs TWICE: [1] IT-only baseline, [2] with the OT-native
# behavioural features (G7) — both written to metrics_slate (ot_it_only / ot).
# Self-contained (--no-write); scenario-1 graph untouched.
OT_YAML := packages/scenario/ot_scenario.yaml
ot-demo:
	$(PYTHON) -m packages.scenario.ot_scenario
	@echo "--- [1/2] IT-only baseline (PRAHARI_OT_FEATURES=0) ---"
	PRAHARI_OT_FEATURES=0 PRAHARI_SCENARIO_YAML=$(OT_YAML) $(PYTHON) -m services.ueba.features --events data/ot/events.jsonl --out data/ot/ueba_features.csv
	$(PYTHON) -m services.ueba.score --features data/ot/ueba_features.csv --out data/ot/ueba_scores.csv --no-write
	PRAHARI_OT_SLATE_SECTION=ot_it_only PRAHARI_OT_PNG=skip PRAHARI_SCENARIO_YAML=$(OT_YAML) $(PYTHON) -m services.graph.ot_eval
	@echo "--- [2/2] with OT-native behavioural features (G7) ---"
	PRAHARI_SCENARIO_YAML=$(OT_YAML) $(PYTHON) -m services.ueba.features --events data/ot/events.jsonl --out data/ot/ueba_features.csv
	$(PYTHON) -m services.ueba.score --features data/ot/ueba_features.csv --out data/ot/ueba_scores.csv --no-write
	PRAHARI_SCENARIO_YAML=$(OT_YAML) $(PYTHON) -m services.graph.ot_eval

# G5 scalability: throughput (generate/feature/score events-per-sec) + peak RSS at
# 10k/100k/1M synthetic events, plus Neo4j ingest + query latency on a bounded,
# DEDICATED :ScaleEvent set (DETACH DELETEd afterwards — demo graph untouched).
scale-bench:
	$(PYTHON) scripts/scale_bench.py

# G6 real-but-SAFE SOAR connector: post an incident summary to a Slack/Discord/
# Teams webhook. DRY-RUN by default (prints payload, no egress); a real POST needs
# BOTH the PRAHARI_WEBHOOK_URL env var AND an explicit --send flag.
notify:
	$(PYTHON) -m services.soar.notify

# G6 adversarial robustness: off-hours-evasion what-if against the FROZEN detector.
adversarial:
	$(PYTHON) -m services.ueba.adversarial

# --- graph fusion + ranked incidents ----------------------------------------

# Diffuse anomaly heat via personalized PageRank; write fused_score to the graph.
fuse:
	$(PYTHON) -m services.graph.fuse

# Assemble + rank incidents from fused weak signals; persist Incident nodes.
incidents:
	$(PYTHON) -m services.graph.incidents

# Incident quality, weak-signal recovery, and MTTD vs ground truth.
incidents-eval:
	$(PYTHON) -m services.graph.evaluate_incidents

# --- ATT&CK attribution (KB + RAG + deterministic mapper) -------------------

# Build/cache the MITRE ATT&CK knowledge base (live STIX, subset fallback).
attack-kb:
	$(PYTHON) -m services.attribution.attack_kb

# Build the threat-intel RAG vector store + run the sanity query.
attack-rag:
	$(PYTHON) -m services.attribution.rag

# Run the deterministic behavioural->ATT&CK mapper; write inferred_technique.
attribute-baseline:
	$(PYTHON) -m services.attribution.mapper

# Technique-level accuracy vs ground truth (gt read here only).
attribute-eval:
	$(PYTHON) -m services.attribution.evaluate

# Run the live Claude attribution agent on the top incident (or fallback if no key).
attribute-agent:
	$(PYTHON) -m services.attribution.agent

# LIVE agent through the local `claude` CLI (Claude Code subscription auth) —
# no ANTHROPIC_API_KEY needed. Same tools + cite-or-abstain contract.
attribute-agent-live:
	$(PYTHON) -m services.attribution.agent --claude-cli

scenario2-agent-live:
	PRAHARI_SCENARIO_YAML=$(SCEN2_YAML) $(PYTHON) -m services.attribution.agent --claude-cli --no-write \
	  --events data/scenario2/events.jsonl --scores data/scenario2/ueba_scores.csv \
	  --incidents data/scenario2/incidents.json --report data/scenario2/attribution_report.json

# Score a live agent report against ground truth (technique-set recall + the
# honest per-malicious-event grounding number). See docs/LIVE_AGENT_RUN.md.
score-agent:
	$(PYTHON) -m scripts.score_agent_attribution --report data/attribution_report.json --gt data/ground_truth.json
	$(PYTHON) -m scripts.score_agent_attribution --report data/scenario2/attribution_report.json --gt data/scenario2/ground_truth.json

# G3: threat-intel corpus + agent status (corpus size, RAG retrieval probes,
# LIVE-vs-PENDING). Writes the threat_intel section into metrics_slate.json.
attribute-corpus:
	$(PYTHON) -m services.attribution.corpus_report

# G3: run the attribution agent on the held-out scenario-2 insider incident.
# --no-write so it never touches the scenario-1 demo graph in Neo4j. Runs LIVE if
# ANTHROPIC_API_KEY is set, else deterministic fallback (data-driven insider
# narrative). Requires `make scenario2` first (writes data/scenario2/incidents.json).
scenario2-agent:
	$(PYTHON) -m services.attribution.agent --force-fallback --no-write \
	  --events data/scenario2/events.jsonl --scores data/scenario2/ueba_scores.csv \
	  --incidents data/scenario2/incidents.json --report data/scenario2/attribution_report.json

# Compare agent vs ground truth vs the deterministic baseline.
attribute-compare:
	$(PYTHON) -m services.attribution.evaluate

# --- SOAR response (planner + orchestrator + blast-radius gates) ------------

# Plan the containment playbook then orchestrate it (auto / human-gated).
respond:
	$(PYTHON) -m services.soar.planner
	$(PYTHON) -m services.soar.orchestrator

# Automation-coverage metric (auto vs human-gated breakdown).
soar-eval:
	$(PYTHON) -m services.soar.evaluate coverage

# --- tamper-evident audit ledger + metrics slate ----------------------------

# Build the audit_ledger schema + append-only trigger (DDL migration).
audit-build:
	$(PYTHON) -m services.soar.audit build

# Verify the hash chain over the ledger.
audit-verify:
	$(PYTHON) -m services.soar.audit verify

# Demonstrate tamper detection (intact -> mutate one row -> chain BROKEN).
audit-tamper-demo:
	$(PYTHON) scripts/audit_tamper_demo.py

# MTTR + consolidated metrics slate + closed-loop breach-prevented counterfactual.
loop-summary:
	$(PYTHON) -m services.soar.evaluate loop

# STREAMING detection on the wire (Phase-2 slice): reset the stream, launch the
# long-running per-event scorer (warms up then scores live), replay the intrusion,
# and watch anomalies ALERT in real time as events arrive.
stream:
	@echo "[stream] resetting events:raw + launching streaming scorer..."
	@$(PYTHON) -c "import redis,os; redis.from_url(os.getenv('REDIS_URL','redis://localhost:6379/0')).delete('events:raw')"
	@$(PYTHON) -m services.ingest.stream_scorer --idle-timeout 6 & \
	  SCORER_PID=$$!; \
	  sleep 1; \
	  $(PYTHON) -m services.ingest.replay --seed 42 --speed 2000000; \
	  wait $$SCORER_PID

# Explainable one-page incident brief (Markdown) from computed data — no re-run,
# no model calls, no ground truth. `make brief INC=INC-002` for a specific one;
# `make brief ALL=1` for every incident. Writes data/briefs/<INC>.md.
brief:
	$(PYTHON) -m services.report.incident_brief $(if $(INC),--incident $(INC),) $(if $(ALL),--all,)

# ONE-COMMAND LIVE DEMO: replay a fresh seeded intrusion through the whole loop
# (ingest -> detect -> correlate -> attribute -> respond -> audit) with a clean
# staged SOC narrative in ~1 min. `make attack LIVE=1` uses the subscription-CLI
# agent instead of the deterministic mapper. No API key needed by default.
# Dates: the window is anchored to TODAY (whole-week shift -> identical numbers,
# current calendar dates). `make attack NOW=0` keeps the canonical May window.
attack:
	PRAHARI_ANCHOR_NOW=$(if $(filter 0,$(NOW)),0,1) $(PYTHON) scripts/attack_demo.py $(if $(LIVE),--live,)

# --- BFF API gateway --------------------------------------------------------

# Run the FastAPI backend-for-frontend (for the analyst console).
api:
	$(PYTHON) -m uvicorn services.api.main:app --port 8000 --reload

# Smoke-test every GET endpoint + one POST decision round-trip.
api-smoke:
	$(PYTHON) scripts/api_smoke.py

# --- SENTINEL research programme -------------------------------------------

# Phase 0: re-derive EVERY published number from the frozen code and compare it
# to experiments/baseline_v1.yaml within declared tolerances. Emits a
# provenance-stamped manifest (git revision, data hashes, feature flags, library
# versions) to experiments/results/. Exits non-zero on drift, so any later phase
# that silently moves a baseline number is caught. Blocked experiments (e.g. an
# absent dataset) are reported honestly rather than skipped.
freeze-baseline:
	$(PYTHON) scripts/freeze_baseline.py $(if $(ONLY),--only $(ONLY),) $(if $(VERBOSE),--verbose,)

# --- SENTINEL Phase 1: dataset foundation -----------------------------------

# What datasets exist, what is missing, do raw hashes match the lock (fast).
datasets-status:
	$(PYTHON) scripts/datasets_cli.py status

# Deep check: canonicalize, split, fingerprint, and run the validation battery
# (unique ids, label balance, NaN/Inf, split overlap, entity leakage,
# feature/ground-truth separation, and a determinism re-run). Non-zero on drift.
datasets-verify:
	$(PYTHON) scripts/datasets_cli.py verify $(if $(DATASET),--dataset $(DATASET),) $(if $(JSON),--json $(JSON),)

# Record the current fingerprints as the expected ones. Run deliberately.
datasets-lock:
	$(PYTHON) scripts/datasets_cli.py lock

# Print one dataset's canonical identity, schema roles, split and provenance.
dataset-show:
	$(PYTHON) scripts/datasets_cli.py show $(DATASET)

# Acquire the public datasets into the gitignored data/benchmark tree.
# Downloads are hash-checked against the fingerprint lock.
dataset-cicids2017:
	$(PYTHON) scripts/fetch_datasets.py cicids2017

dataset-ton-iot:
	$(PYTHON) scripts/fetch_datasets.py ton_iot

dataset-hai:
	$(PYTHON) scripts/fetch_datasets.py hai

datasets-fetch-all:
	$(PYTHON) scripts/fetch_datasets.py --all

# Public benchmark through the Phase-1 adapter. Reproduction of the published
# protocol — it does not retune anything.
benchmark-cicids2017:
	$(PYTHON) -c "import json,sys; sys.path.insert(0,'.'); \
	from packages.evaluation.runners import cicids_benchmark as b; r=b(); \
	print(json.dumps({k:v for k,v in r.items() if k!='subsets'}, indent=2))"

# SENTINEL test suite (dataset contract, hashing, splits, leakage, drift gates).
test:
	$(PYTHON) -m pytest tests/ -q

# --- SENTINEL Phase 2: temporal representation learning ---------------------
# Research only. Requires the optional torch extra:  pip install -e '.[research]'
# Nothing in services/ imports these; torch is NOT a PRAHARI runtime dependency.

# Quick end-to-end check of the Phase-2 pipeline (1 seed, 2 epochs).
phase2-smoke:
	$(PYTHON) scripts/phase2_experiment.py smoke

# The ladder (A1 classical, A2a MLP control, A2a' lag-1, A2b GRU, A2c LSTM,
# A2d Transformer) on HAI 21.03 under the strictly chronological temporal split.
phase2-run:
	$(PYTHON) scripts/phase2_experiment.py run --seeds $(if $(SEEDS),$(SEEDS),42,1,7,13,2024) --epochs $(if $(EPOCHS),$(EPOCHS),8) --train-stride 2 --tag main

# Temporal-necessity ablation: identical values, order destroyed inside each
# window. If scores do not degrade, the model was not using temporal order.
phase2-shuffle:
	$(PYTHON) scripts/phase2_experiment.py run --seeds $(if $(SEEDS),$(SEEDS),42,1,7,13,2024) --epochs $(if $(EPOCHS),$(EPOCHS),8) --train-stride 2 --tag shuffled --shuffle-context --models A2b_gru,A2c_lstm,A2d_transformer

# Sequence-length sensitivity.
phase2-seqlen:
	$(PYTHON) scripts/phase2_experiment.py seqlen --lengths 8,32,64,128 --seeds 42,1,7

# Aggregate seed distributions into the report tables.
phase2-report:
	$(PYTHON) scripts/phase2_report.py

# --- SENTINEL Phase 3: topology attribution ---------------------------------
# Research only (needs the optional torch extra). Downstream PRAHARI behaviour
# is FROZEN: TAU, PR_ALPHA, incident assembly and scoring are untouched, so any
# difference between arms is attributable to the fusion representation alone.

# G0 no-graph MLP · G1 identity GCN · G2 real graph · G3 random rewire ·
# G4 degree-preserving rewire · G7 anomaly-withheld · G8 incumbent PageRank.
phase3-prahari:
	$(PYTHON) scripts/phase3_experiment.py prahari $(if $(SCENARIO),--scenario $(SCENARIO),)

# G5 edge-type ablations, edge-deletion sweep, edge-type permutation, G6 temporal.
phase3-corrupt:
	$(PYTHON) scripts/phase3_experiment.py corrupt $(if $(SCENARIO),--scenario $(SCENARIO),)

# TON_IoT bipartite event<->entity graph. --attack-rate rebalances the 76.3%
# attack prevalence, which otherwise inverts the anomaly-detection assumption.
phase3-ton:
	$(PYTHON) scripts/phase3_experiment.py ton --attack-rate $(if $(RATE),$(RATE),0.10)

# The seven required tables, aggregated over seeds.
phase3-report:
	$(PYTHON) scripts/phase3_report.py

# --- SENTINEL Phase 4: OT topology attribution + precision -------------------
# Research only. FROZEN: UEBA, TAU, PR_ALPHA, incident assembly/scoring and the
# scenario generator are untouched; only the graph/fusion mechanism varies.

phase4-relations:
	$(PYTHON) scripts/phase4_experiment.py relations $(if $(VARIANTS),--variants $(VARIANTS),)

phase4-fusion:
	$(PYTHON) scripts/phase4_experiment.py fusion $(if $(VARIANTS),--variants $(VARIANTS),)

phase4-controls:
	$(PYTHON) scripts/phase4_experiment.py controls $(if $(VARIANTS),--variants $(VARIANTS),)

phase4-sparsify:
	$(PYTHON) scripts/phase4_experiment.py sparsify $(if $(VARIANTS),--variants $(VARIANTS),)

phase4-depth:
	$(PYTHON) scripts/phase4_experiment.py depth $(if $(VARIANTS),--variants $(VARIANTS),)

phase4-motifs:
	$(PYTHON) scripts/phase4_experiment.py motifs $(if $(VARIANTS),--variants $(VARIANTS),)

# Selects the graph configuration on INDEPENDENT dev OT scenarios, then
# evaluates the frozen seed-1337 scenario exactly once.
phase4-select:
	$(PYTHON) scripts/phase4_experiment.py select

phase4-report:
	$(PYTHON) scripts/phase4_report.py

# Regenerate the independent dev OT scenarios used for label-free selection.
phase4-devdata:
	@for s in 4242 777 31337; do \
	  mkdir -p data/ot_dev$$s; \
	  $(PYTHON) -m packages.scenario.ot_scenario --seed $$s --out data/ot_dev$$s/events.jsonl --ground-truth data/ot_dev$$s/ground_truth.json; \
	  PRAHARI_SCENARIO_YAML=$(OT_YAML) $(PYTHON) -m services.ueba.features --events data/ot_dev$$s/events.jsonl --out data/ot_dev$$s/ueba_features.csv; \
	  $(PYTHON) -m services.ueba.score --features data/ot_dev$$s/ueba_features.csv --out data/ot_dev$$s/ueba_scores.csv --no-write; \
	done

# --- SENTINEL Phase 5: cross-scenario fusion attribution ---------------------
# Zero-parameter, torch-free. FROZEN: UEBA, graph construction, TAU, PR_ALPHA,
# incident assembly/scoring and labels. ONLY the fusion operator varies, and the
# runner asserts it (identical graph + anomaly + TAU hashes across arms).

phase5-matrix:
	$(PYTHON) scripts/phase5_experiment.py matrix $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

# Ranks operators on INDEPENDENT dev scenarios, freezes the winner, then
# evaluates each frozen scenario exactly once.
phase5-select:
	$(PYTHON) scripts/phase5_experiment.py select

phase5-controls:
	$(PYTHON) scripts/phase5_experiment.py controls $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

phase5-analysis:
	$(PYTHON) scripts/phase5_experiment.py analysis $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

phase5-relations:
	$(PYTHON) scripts/phase5_experiment.py relations $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

phase5-report:
	$(PYTHON) scripts/phase5_report.py

# Regenerate the independent dev scenarios used for operator selection.
phase5-devdata:
	@for s in 4242 777 31337; do \
	  mkdir -p data/s1_dev$$s data/s2_dev$$s; \
	  $(PYTHON) -m packages.scenario.generator --seed $$s --out data/s1_dev$$s/events.jsonl --ground-truth data/s1_dev$$s/ground_truth.json; \
	  $(PYTHON) -m services.ueba.features --events data/s1_dev$$s/events.jsonl --out data/s1_dev$$s/ueba_features.csv; \
	  $(PYTHON) -m services.ueba.score --features data/s1_dev$$s/ueba_features.csv --out data/s1_dev$$s/ueba_scores.csv --no-write; \
	  $(PYTHON) -m packages.scenario.scenario2 --seed $$s --out data/s2_dev$$s/events.jsonl --ground-truth data/s2_dev$$s/ground_truth.json; \
	  PRAHARI_SCENARIO_YAML=$(SCEN2_YAML) $(PYTHON) -m services.ueba.features --events data/s2_dev$$s/events.jsonl --out data/s2_dev$$s/ueba_features.csv; \
	  PRAHARI_SCENARIO_YAML=$(SCEN2_YAML) $(PYTHON) -m services.ueba.score --features data/s2_dev$$s/ueba_features.csv --out data/s2_dev$$s/ueba_scores.csv --no-write; \
	done

# --- SENTINEL Phase 6: fusion vs no-fusion for incident assembly -------------
# Attribution only — Phase 6 selects nothing and uses the operator Phase 5 froze.
# FROZEN: UEBA, TAU, PR_ALPHA, graph, assembly implementation and scoring.

phase6-pipelines:
	$(PYTHON) scripts/phase6_experiment.py pipelines $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

# Pipeline D: one frozen event set fed to every arm, proving assembly is a pure
# function of the event set and fusion has no assembly channel.
phase6-assembly:
	$(PYTHON) scripts/phase6_experiment.py assembly $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

phase6-ranking:
	$(PYTHON) scripts/phase6_experiment.py ranking $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

phase6-workload:
	$(PYTHON) scripts/phase6_experiment.py workload $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

phase6-report:
	$(PYTHON) scripts/phase6_report.py

# --- SENTINEL Phase 7: weak-signal recovery + multi-campaign attribution -----
# Measurement only. NO new AI: the operator is the one Phase 5 froze, and every
# threshold, bucket edge, composition and masking policy is declared by
# `phase7-declare` BEFORE any test evaluation.
# FROZEN: UEBA, TAU, PR_ALPHA, graph construction, incident assembly, baseline_v1.

# MUST run first — writes experiments/phase7/phase7_selection_manifest.json.
phase7-declare:
	$(PYTHON) scripts/phase7_experiment.py declare

# EXPERIMENT 1 — does fusion recover events the raw detector scores too low?
# Buckets are raw-UEBA percentiles, never "what fusion detects".
phase7-weak:
	$(PYTHON) scripts/phase7_experiment.py weak $(if $(SCENARIOS),--scenarios $(SCENARIOS),)

# Build the declared multi-campaign streams from the EXISTING generators.
# Events are copied verbatim; only a declared timestamp offset is applied.
phase7-compose:
	$(PYTHON) scripts/phase7_experiment.py compose

# EXPERIMENT 2 — fusion vs no-fusion on two concurrent campaigns, with the
# assembly-only regression and the random / degree-preserving topology controls.
phase7-multi:
	$(PYTHON) scripts/phase7_experiment.py multi

phase7-mask:
	$(PYTHON) scripts/phase7_experiment.py mask

# WHY campaigns merged: reconstructs assembly's two merge stages.
phase7-forensics:
	$(PYTHON) scripts/phase7_experiment.py forensics

phase7-report:
	$(PYTHON) scripts/phase7_report.py

phase7-all: phase7-declare phase7-weak phase7-compose phase7-multi phase7-mask phase7-forensics phase7-report

# --- SENTINEL Phase 8: incident assembly integrity ---------------------------
# ASSEMBLY-ONLY correction. No new model, no new dependency. The detector, event
# scores, TAU, PR_ALPHA, the similarity graph and the incident scoring formula
# are the frozen production ones; the candidate assembler lives under
# packages/research/ and services/graph/incidents.py is NOT modified.

# Audit every operation that can make two events one incident.
phase8-map:
	$(PYTHON) scripts/phase8_experiment.py map

# Three-campaign stream (MC8). MC5 and MC7 are UNAVAILABLE and reported as such.
phase8-compose8:
	$(PYTHON) scripts/phase8_experiment.py compose8

# Current vs C1 MAX_SPAN vs C2 LINK_GAP, on an identical event set.
phase8-compare:
	$(PYTHON) scripts/phase8_experiment.py compare

phase8-order:
	$(PYTHON) scripts/phase8_experiment.py order $(if $(PERMUTATIONS),--permutations $(PERMUTATIONS),)

phase8-report:
	$(PYTHON) scripts/phase8_report.py

phase8-all: phase8-map phase8-compose8 phase8-compare phase8-order phase8-report

# --- SENTINEL Phase 9: stage-1 similarity integrity --------------------------
# ASSEMBLY-ATTRIBUTION phase. No new model, no new dependency. C1 MAX_SPAN is
# held FROZEN from Phase 8 so any difference is attributable to stage-1 alone.
# services/graph/{fuse,incidents}.py are NOT modified.

# MUST run first — freezes the candidate rule before held-out evaluation.
phase9-declare:
	$(PYTHON) scripts/phase9_experiment.py declare

# TABLE 1: every edge classified, and equality with production asserted.
phase9-taxonomy:
	$(PYTHON) scripts/phase9_experiment.py taxonomy

# TABLES 2-6: FIRST_CROSS_CAMPAIGN_EDGE, attribution, edge cuts, hubs.
phase9-rootcause:
	$(PYTHON) scripts/phase9_experiment.py rootcause

# TABLE 7: relation ablation plus random / degree-preserving controls.
phase9-ablate:
	$(PYTHON) scripts/phase9_experiment.py ablate

# TABLES 8-11: current vs C1 vs candidate vs candidate+OP3.
phase9-compare:
	$(PYTHON) scripts/phase9_experiment.py compare

phase9-order:
	$(PYTHON) scripts/phase9_experiment.py order $(if $(PERMUTATIONS),--permutations $(PERMUTATIONS),)

phase9-report:
	$(PYTHON) scripts/phase9_report.py

phase9-all: phase9-declare phase9-taxonomy phase9-rootcause phase9-ablate phase9-compare phase9-order phase9-report

# --- SENTINEL Phase 10: assembly-v2 operational validation -------------------
# VALIDATION ONLY. services/ is not modified. The detector, scores, selection,
# TAU and PR_ALPHA are frozen; the three arms differ only in assembly semantics
# and an equality gate aborts the run if any arm perturbs a frozen input.

# MUST run first — freezes workload proxies, cost regimes and dominance axes.
phase10-declare:
	$(PYTHON) scripts/phase10_experiment.py declare

phase10-run:
	$(PYTHON) scripts/phase10_experiment.py run

# Actor-state semantics: MISSING/UNKNOWN must never satisfy "distinct actor".
phase10-ablate:
	$(PYTHON) scripts/phase10_experiment.py ablate

phase10-order:
	$(PYTHON) scripts/phase10_experiment.py order $(if $(PERMUTATIONS),--permutations $(PERMUTATIONS),)

phase10-report:
	$(PYTHON) scripts/phase10_report.py

phase10-all: phase10-declare phase10-run phase10-ablate phase10-order phase10-report

# --- SENTINEL Phase 11: independent external validation ----------------------
# GENERALIZATION GATE. Nothing here selects a threshold, policy or preprocessing
# step: `phase11-declare` freezes and hashes the whole configuration and the
# evaluation consumes that manifest. External data is an evaluation target only.

# MUST run first — freezes UEBA/TAU/C1/E-ACTOR-INFRA and hashes them.
phase11-declare:
	$(PYTHON) scripts/phase11_experiment.py declare

# Which external dataset can exercise which claim, and why not.
phase11-compat:
	$(PYTHON) scripts/phase11_experiment.py compat

# External DETECTOR validation: event metrics, calibration transfer,
# prevalence shift and telemetry masking under the frozen budget.
phase11-detect:
	$(PYTHON) scripts/phase11_experiment.py detect

phase11-regress:
	$(PYTHON) scripts/phase11_experiment.py regress

phase11-report:
	$(PYTHON) scripts/phase11_report.py

phase11-all: phase11-declare phase11-compat phase11-detect phase11-regress phase11-report

# --- SENTINEL Phase 12: incident-response corpus foundation ------------------
# EVALUATION INFRASTRUCTURE. No model, no detector change, no tuning. Entirely
# additive: services/ and packages/datasets/ are untouched.

# Run the corpus contract against every existing dataset.
phase12-inventory:
	$(PYTHON) scripts/phase12_inventory.py

# Render + enforce the TIER 0 synthetic corpus and LOCK the Phase 13
# pre-registration by hash. Exits non-zero on any contract violation or leak.
phase12-validate:
	$(PYTHON) scripts/phase12_validate.py

phase12-report:
	$(PYTHON) scripts/phase12_report.py

phase12-all: phase12-inventory phase12-validate phase12-report

# --- SENTINEL Phase 13: pre-registered assembly falsification ----------------
# TIER 0 CONTROLLED. Executes the pre-registration locked in Phase 12; the
# runner refuses to start if that file's hash changed. Not external validation.

phase13-verify:
	$(PYTHON) scripts/phase13_experiment.py verify

phase13-run:
	$(PYTHON) scripts/phase13_experiment.py run

# The harness must prove its own gates: each deliberate corruption is either
# CAUGHT by a guard or confirms correct behaviour.
phase13-mutate:
	$(PYTHON) scripts/phase13_experiment.py mutate

phase13-report:
	$(PYTHON) scripts/phase13_report.py

phase13-all: phase13-verify phase13-run phase13-mutate phase13-report

# --- SENTINEL Phase 14: independent incident-response validation -------------
# The external track is expected to end UNAVAILABLE. The population track is
# TIER_0_CONTROLLED characterisation of the two Phase 13 risks — never external
# validation. The corpus is swept; no rule parameter is.

phase14-declare:
	$(PYTHON) scripts/phase14_experiment.py declare

# Candidate registry + two-track capability gate. A DOCUMENTED_NOT_ACQUIRED
# candidate is a research lead and is refused regardless of its documentation.
phase14-inventory:
	$(PYTHON) scripts/phase14_experiment.py inventory

# Families A/B/C: duration vs C1, actor count vs false separation, campaign
# count vs contamination.
phase14-populations:
	$(PYTHON) scripts/phase14_experiment.py populations

phase14-regress:
	$(PYTHON) scripts/phase14_experiment.py regress

phase14-report:
	$(PYTHON) scripts/phase14_report.py

phase14-all: phase14-declare phase14-inventory phase14-populations phase14-regress phase14-report

# --- SENTINEL Phase 15: adversarial security validation ----------------------
# NOT a feature phase. No threshold is tuned: a parameter changed to make an
# attack fail would be tuning against a test case. TIER_0_CONTROLLED.

phase15-declare:
	$(PYTHON) scripts/phase15_experiment.py declare

# 25 attacks x 5 targets x 3 arms, with every security invariant evaluated.
phase15-attacks:
	$(PYTHON) scripts/phase15_experiment.py attacks

# The MIN_EVENTS stranding attack — the primary security boundary.
phase15-minevents:
	$(PYTHON) scripts/phase15_experiment.py minevents

phase15-malformed:
	$(PYTHON) scripts/phase15_experiment.py malformed

# Corrupt the implementation and confirm each invariant NOTICES.
phase15-mutate:
	$(PYTHON) scripts/phase15_experiment.py mutate

phase15-resources:
	$(PYTHON) scripts/phase15_experiment.py resources $(if $(MAX_EVENTS),--max-events $(MAX_EVENTS),)

phase15-provenance:
	$(PYTHON) scripts/phase15_experiment.py provenance

phase15-report:
	$(PYTHON) scripts/phase15_report.py

phase15-all: phase15-declare phase15-attacks phase15-minevents phase15-malformed phase15-mutate phase15-resources phase15-provenance phase15-report

# --- SENTINEL Phase 16: sparse-attack evidence retention ---------------------
# Addresses SEC-01. The evidence layer is STRICTLY ADDITIVE: it never changes an
# incident. No threshold is widened and MIN_EVENTS is not lowered.

phase16-verify:
	$(PYTHON) scripts/phase16_experiment.py verify

# Mandatory: SEC-01 must reproduce before any mitigation is evaluated.
phase16-reproduce:
	$(PYTHON) scripts/phase16_experiment.py reproduce

phase16-sweep:
	$(PYTHON) scripts/phase16_experiment.py sweep

phase16-structures:
	$(PYTHON) scripts/phase16_experiment.py structures

phase16-adversarial:
	$(PYTHON) scripts/phase16_experiment.py adversarial

phase16-mutate:
	$(PYTHON) scripts/phase16_experiment.py mutate

phase16-resources:
	$(PYTHON) scripts/phase16_experiment.py resources $(if $(MAX_EVENTS),--max-events $(MAX_EVENTS),)

phase16-report:
	$(PYTHON) scripts/phase16_report.py

phase16-all: phase16-verify phase16-reproduce phase16-sweep phase16-structures phase16-adversarial phase16-mutate phase16-resources phase16-report

# ---------------------------------------------------------------------------
# SENTINEL Phase 17 — architecture freeze + release readiness.
# This phase INSPECTS and DECLARES. It changes nothing in services/.
# ---------------------------------------------------------------------------

phase17-audit:
	$(PYTHON) scripts/phase17_freeze.py audit

phase17-config:
	$(PYTHON) scripts/phase17_freeze.py config

phase17-regression:
	$(PYTHON) scripts/phase17_freeze.py regression

phase17-status:
	$(PYTHON) scripts/phase17_freeze.py status

phase17-report:
	$(PYTHON) scripts/phase17_report.py

phase17-all: phase17-audit phase17-config phase17-regression phase17-status phase17-report

# ---------------------------------------------------------------------------
# SENTINEL Phase 18 — REL-01 production-path reconciliation.
# Production now selects on the raw UEBA percentile; fusion is unreachable.
# ---------------------------------------------------------------------------

phase18-callgraph:
	$(PYTHON) scripts/phase18_reconcile.py callgraph

phase18-regression:
	$(PYTHON) scripts/phase18_reconcile.py regression

phase18-status:
	$(PYTHON) scripts/phase18_reconcile.py status

phase18-all: phase18-callgraph phase18-regression phase18-status
