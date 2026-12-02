# Plan: Ensembling, Live Running and Capturing

**Status as of:** 2026-11-29, after the first clean lab session (`session2`). Decisions D21 to D25 were accepted by the GL on 2026-11-29. Submission is in a few days, so section 5 is a three-day schedule with a hard cut line.
**Where this lives:** `docs/PLAN_LIVE_ENSEMBLE.md`. It records the evidence, the decisions it forces, and the work that follows. `docs/DECISIONS.md` holds the decisions once they are made.

---

## 1. Evidence so far (session2: one clean run, 1,474,123 packets, 147,412 windows)

Extraction and range check, normal traffic against the benign training data:

| Check | Result |
|---|---|
| Windows per phase | normal_light 16,376 · normal_busy 26,550 · http_flood 34,919 · syn_flood 31,858 · udp_flood 10,808 · icmp_flood 21,443 · port_scan 1,625 · unlabeled 3,833 (phase margins) |
| Range check, 25 computed features, 42,926 normal windows | **25 of 25 ok**, none outside, none to check; every median within 1.2 standard deviations of the benign mean |
| Flood windows look like what they are | ICMP: protocol 1, 42-byte frames. UDP: protocol 17, 106 bytes. SYN: SYN flag 0.7, 55 bytes. HTTP flood: HTTP 1, 139 bytes. Port scan: SYN, RST and ACK each 0.5, 56 bytes |

Scoring with the frozen models (13 neutralized features filled with benign medians), thresholds Low/Medium 0.05 and Medium/High 0.7:

| Phase | windows | Low | Medium | High | mean IF | mean AE | mean GMM | AUC fused | AUC IF | AUC AE | AUC GMM |
|---|---|---|---|---|---|---|---|---|---|---|---|
| normal_light | 16,376 | 62% | 38% | 0% | 0.16 | 0.00 | 0.00 | | | | |
| normal_busy | 26,550 | 65% | 35% | 0% | 0.14 | 0.00 | 0.01 | | | | |
| http_flood | 34,919 | 0% | 100% | 0% | 0.36 | 0.04 | 0.03 | 0.812 | 0.76 | 1.00 | 1.00 |
| syn_flood | 31,858 | 0% | 100% | 0% | 0.37 | 0.07 | 0.04 | 0.904 | 0.76 | 1.00 | 1.00 |
| udp_flood | 10,808 | 0% | 100% | 0% | 0.67 | 0.00 | 0.01 | 1.000 | 1.00 | 1.00 | 1.00 |
| icmp_flood | 21,443 | 0% | 100% | 0% | 0.52 | 0.45 | 1.00 | 1.000 | 0.99 | 1.00 | 1.00 |
| port_scan | 1,625 | 0% | 100% | 0% | 0.13 | 0.06 | 0.04 | 0.703 | 0.63 | 1.00 | 1.00 |

Normal traffic rated Medium or High: **36.1%**. Scoring speed: **143,579 windows in 4.0 s (36,039 windows/s)**, while the busiest flood produces about 600 windows per second. The per-model AUCs are printed to two decimals by the script, so 1.00 means 0.995 or higher.

## 2. What the evidence says

1. **The pipeline works.** Packets become rows that sit inside the benign range on every feature, and the models separate attack phases from normal traffic. Scoring is about 60 times faster than the busiest traffic needs, so every window can be scored in real time with no sampling.
2. **The autoencoder and the GMM separate every lab attack phase from normal traffic (AUC 0.99 or higher, printed as 1.00), including the port scan, but on very small normalized values. The isolation forest does not (0.63 to 0.76 on three phases), and equal-weight fusion inherits its weakness (0.70 to 0.90).** This matches the replay finding (decision #19) on a completely different data source.
3. **The risk levels are not usable as defined.** The fused score is the mean of three normalized scores. Normal windows have AE and GMM scores of about 0, so their fused score is just IF/3 (0.16/3 = 0.053 against a threshold of 0.05). Normal traffic is therefore "Medium" whenever the isolation forest scores it above 0.15, which is 36% of the time. Every attack phase is also "Medium", and nothing is ever "High": the ICMP flood scores 0.657, below 0.7. A dashboard would show almost the same level for browsing and for a flood. The cause is the isolation forest's scores for normal windows, which are bimodal: about half are exactly 0, but most of the rest sit near 0.50 (95th percentile 0.49 to 0.50, maximum 0.54). That is higher than the floods' typical isolation forest score (HTTP flood 0.36, SYN flood 0.38, port scan 0.13), so the forest cannot separate them, and those windows produce all of the false alarms.
4. **Take the AUC of about 1.00 with care.** It compares two narrow, synthetic classes in one lab (Locust browsing against hping3, nmap and Locust floods). It shows the pipeline separates floods and a scan from web browsing. It does not show accuracy on real traffic or on subtle attacks (replay AUC on non-flood attacks is about 0.79). The margins are small in the models' normalized units. For normal windows the AE score is exactly 0 in 6% of windows and a tiny positive number otherwise (95th percentile about 0.0000, maximum 0.003); the GMM score is exactly 0 in 16 to 17% of windows (median 0.006, maximum 0.035). For attacks the AE median is 0.0001 for the UDP flood, 0.04 for the HTTP flood and 0.06 to 0.07 for the scan and the SYN flood; the GMM median is 0.010 for the UDP flood (normal 95th percentile 0.008) and 0.022 to 0.043 for the others. A few thousandths separate the UDP flood from normal traffic, so the result is real but not robust to a change in the traffic. Thresholds therefore have to be set from benign data on the score scale itself (Phase A), not guessed.
5. **Do not tune on the lab.** The fusion and thresholds must be chosen on the replay validation data and only confirmed on the lab sessions. Choosing weights because they look best on session2 would fit the demo, not the problem.

## 3. The plan

### Phase A: ensembling (fusion and risk levels)

Goal: a combination rule and thresholds that make "Low / Medium / High" mean something, chosen on validation data, reported on test data, and confirmed on the lab.

- **A1. `ml/export_split_scores.py` (written).** Scores the validation and test splits once with the frozen models and saves the raw scores, so combiners can be compared in seconds.
- **A2. `ml/evaluate_combiners.py` (written, to be run on your data).** Compares seven candidates: the current equal-weight mean, the AE+GMM mean, the maximum of the normalized scores, three combinations of a benign-calibrated "surprise" per model (how rare a score is among benign windows), and a logistic regression on the surprises. Each is judged with a calibrate-then-measure split: half of the benign rows set the thresholds, the other half measures the false-alarm rate they really produce, repeated over random splits, by window group. Acceptance: a table where the winner is chosen on validation only; then the same table on the test split for the report.
- **A3. Risk levels with a meaning.** Define Medium and High by a false-alarm budget on benign validation data (for example, Medium is a score rarer than the 95th percentile of benign, High rarer than the 99.9th), instead of the arbitrary 0.05 and 0.7. Output: new thresholds in `ensemble/risk_engine.py`, updated `tests/test_risk_engine.py` (its threshold-drift guard must change on purpose), and a `docs/DECISIONS.md` entry with the evidence and a "not changed and why" note.
- **A4. Confirm on the lab.** Apply the chosen rule to session2 without changing anything. Targets (checks, not tuning goals): normal traffic rated Medium or High at the false-alarm budget; every flood phase flagged; floods reaching High. Report the scan honestly whatever it shows.
- **A5. Test-set numbers.** Final replay figures on the test set, by window group, with spread over seeds if models are retrained (see decision D25: they are not).

### Phase B: the live engine (real-time capture to dashboard)

Goal: run the lab, press go, and watch the dashboard react as traffic changes.

- **B1. `backend/live_engine.py`.** A reader takes packets from a FIFO that `tcpdump` fills from inside `lab-s`, runs `WindowExtractor` packet by packet, groups windows into small batches (at most every 100 ms), fills the neutralized features, scores with `score_batch(source="live")`, and broadcasts. The reader runs in a thread and hands results to the async loop through a queue. Acceptance: an integration test with a synthetic pcap and fake models yields the events in order.
- **B2. Rate limit for the dashboard (decision D23).** Up to about 600 windows per second cannot be drawn. The engine emits at most 4 events per second, each the highest-scoring window of its 250 ms interval, so attacks are never averaged away. Every window is still scored and counted.
- **B3. Mode switch.** `IDS_MODE=replay|live|playback` in `main.py`'s startup, default `replay`. A helper script `lab/live_feed.sh` creates the FIFO with the right owner and starts the capture. The backend itself never needs root.
- **B4. Playback mode (decision D24).** The same engine reading a recorded pcap at real time, for development and as the fallback demo. Its events carry a third source value, `"pcap"`, so a recording is never labeled live.
- **B5. Dashboard.** A badge for LIVE, PCAP and REPLAY, a banner saying lab traffic is not validated, and per-model bars. Needs the current `frontend/dashboard.html`.
- **B6. Soak test.** Ten minutes of the full phase sequence through the live engine. Acceptance: no events lost in the queue, end-to-end delay from packet to dashboard under about 2 seconds, and the process stays responsive.
- **B7. Security first.** Before any demo: remove the debug prints that expose the JWT secret in `main.py`, and make the WebSocket verify its token (the dashboard already sends it and expects code 4401 on rejection).

### Phase C: capturing more

- **C1. Session3, held out.** Rerun with different settings (user counts, phase order, request mix) and never use it for tuning. Purpose: show the Phase A rule holds on traffic it was not built on.
- **C2. More normal traffic.** Real sites are not only browsing. Add patterns the false-alarm rate could depend on: a nearly idle site, bulk downloads, plain HTTP mixed with HTTPS. Report the false-alarm rate per pattern.
- **C3. A non-flood attack.** For example a login brute force over HTTP. It will probably be harder to detect (replay AUC on non-flood attacks is about 0.79), and that is worth showing honestly.
- **C4. Dataset-PCAP check (still open).** Reproduce a small CICIoT2023 PCAP and compare it with the CSV rows of the same label, to separate "the extractor differs" from "the lab differs". The range check passing makes this less urgent, but it is the one test that would settle block size 20.

### Phase D: documentation and the viva

- Rewrite `docs/LIVE_CAPTURE_HANDOFF.md` as one current document; correct or fold `FEATURE_DEFINITIONS.md` into `EXTRACTION_SPEC.md`; update `README.md`, `docs/ARCHITECTURE.md` and `docs/API_CONTRACT.md` (the new `source` values, the live mode); a demo script and a rehearsal; module notes for every component (what it does, why, input, output, tests, limits) so every team member can explain it.
- Fold the session2 numbers into `docs/DECISIONS.md` once Phase A has made them decisions.

## 4. Decisions (accepted by the GL on 2026-11-29)

| ID | Proposal | Why |
|---|---|---|
| D21 | Fusion weights and thresholds are chosen on validation data, reported on test data, and only confirmed on lab sessions | tuning on the lab would fit the demo |
| D22 | Risk levels are defined by a benign false-alarm budget, not by 0.05 and 0.7 | the current levels mark 36% of normal traffic Medium and never reach High |
| D23 | The live engine emits at most 4 events per second: the highest-scoring window of each 250 ms | the dashboard cannot draw 600 events per second, and attacks must not be averaged away |
| D24 | `EventSource` gets a third value `"pcap"` for recorded lab playback | a recording must not be labeled live |
| D25 | The models are not retrained for the live path | the AE and GMM already separate the lab attack phases (AUC 0.99 or higher), and retraining would change replay too |

## 5. Three-day schedule and cut line

The schedule assumes each run-and-paste cycle with you takes a few hours at most. If your deadline is sooner than three days, tell me and the cut line moves up.

**Day 1: ensembling (Phase A).**
- You: run `export_split_scores.py` and `evaluate_combiners.py` on your data, and paste the table. Start a second lab session in the background (a repeat run, kept for confirmation only).
- Me: choose the winner with you, build `ml/fit_benign_calibration.py` (the benign surprise tables as a saved artifact), update `ensemble/risk_engine.py` and its tests so the risk levels follow a false-alarm budget, rerun on the test split, and add the decision entry.

**Day 2: the live engine (Phase B).**
- Me: `backend/live_engine.py` (live FIFO and recorded-pcap playback, at most 4 events per second), the `IDS_MODE` switch in `main.py`, the `"pcap"` source value, `lab/live_feed.sh`, and the security fixes (secret print removed, WebSocket token checked). Tests for all of it.
- You: run the tests, then the playback demo, then the live demo.

**Day 3: dashboard, confirmation, documents.**
- Me: the dashboard badge and banner; confirm the chosen rule on session2 and the repeat session without changing it; rewrite the handoff; update README, architecture and API contract; the demo script.
- You: rehearsal, final commit.

**Cut line.** If time slips, drop from the bottom and never from the top.
1. Must keep: Phase A, the live engine with playback, the security fixes, the documents.
2. Drop first: the soak test, the extra normal-traffic patterns (C2), the non-flood attack (C3), the dataset-PCAP check (C4).
3. Drop next: the per-model bars on the dashboard and the repeat-session confirmation.
4. Already out: retraining.

## 6. Risks

- **Combiner results on validation may not match the lab.** That is acceptable and informative; report both.
- **Thresholds defined by false-alarm budget move with the base rate.** State the base rate every time a precision or alert-volume figure is quoted.
- **The extractor is a reconstruction.** C4 is the evidence that would close that; until then it is stated as a limit.
- **The lab link is virtual,** so rates and timings are not those of a real network.

## 7. What can and cannot be claimed

- **Can:** the pipeline accepts packets captured in a controlled lab and scores them in real time; the models separate the lab's flood and scan phases from browsing, with the combination rule and thresholds chosen on validation data and confirmed on held-out lab sessions.
- **Cannot:** accuracy, precision or recall on real traffic; detection of subtle attacks; production readiness; detection of "zero-day" attacks; that a recording is live.
