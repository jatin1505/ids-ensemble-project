### 1. Benign-only training for all three models (not a supervised/unsupervised mix)
CICIoT2023 ships attack labels, which makes it tempting to train the sequence model as a
supervised classifier — it would likely score higher on paper. Rejected: if any one model is
trained on labeled attack types, its contribution is only valid for attack types it already saw,
which directly contradicts the "detects known and previously unseen, zero-day-style attacks"
claim (Expected Outcome #1). That claim only holds for the whole ensemble if every model learned
"normal" rather than memorizing "attack." All labels are held out until evaluation.

### 2. Weighted score fusion, not discrete vote-counting
Isolation Forest / Autoencoder / GMM don't output comparable numbers out of the box, and their
raw directions disagree (see #9 below). Normalizing each to [0,1] and combining via weighted sum
preserves confidence information that discrete voting throws away — the standard approach in
anomaly-ensemble literature. A learned meta-model (logistic regression over the three scores) is
a reasonable future-work mention, not the baseline.

### 3. Dataset replay, not live capture, for the baseline
FF180's Figure 1 shows CICIoT2023 and Live Capture as parallel input options, but the synopsis's
own Future Scope section frames live packet capture as what "moves beyond dataset replay toward
true real-time detection" — meaning replay *is* the Sem 1 baseline. The system reads held-out
CICIoT2023 rows and streams them over WebSocket at a controlled rate. Never describe this as live
network monitoring in the report or viva.

### 4. "Model-attributable," not "explainable," for the baseline
Concept drift/retraining and SHAP-based explainability are both explicitly Future Scope in FF180.
The baseline dashboard shows *which models* flagged a flow and how strongly (model-level
interpretability), not *which features* drove the decision (that's SHAP). Reserve
"explainable/XAI" for if SHAP is actually added later.

### 5. Cross-split duplicate rows found — dedup before use
Hashed every row across the Kaggle CICIoT2023 train/test/validation split. Found ~4.9% of test
rows (57,847) and ~4.9% of validation rows (57,744) are exact duplicates of rows in train; 12,422
rows overlap between test and validation. The split was done by random row shuffling, not
dedup-then-split. Since training is benign-only, this doesn't leak attack information into
training — but it does mean some evaluation rows were literally seen during training, inflating
apparent benign-reconstruction performance. `ml/preprocessing.py` drops any test/validation row
whose hash matches a train row before evaluation.

**Confirmed against the real dataset (2026-08-30):** rerunning `ml/preprocessing.py` against the
actual CICIoT2023 CSVs reproduced these exact numbers — 57,847 test duplicates dropped, 57,744
validation duplicates dropped. Not just an estimate from earlier EDA; verified by a real run.

### 6. LSTM dropped — no IP/timestamp/session ID exists in CICIoT2023's CSV format
The original plan required grouping flows by source IP, sorting by timestamp, and building
sliding windows so the LSTM could catch escalating patterns (e.g. a ramping DDoS). Checked the
actual data: the CSV schema is 46 numeric features + label — no IP, timestamp, or flow/session ID
column, in either the Kaggle mirror or the official UNB release. This is not a Kaggle
re-uploader's mistake — CIC's own pipeline (Mergecap → PySpark → TCPDump → DPKT) summarizes
packets into fixed-size windows before export, and that summarization step is what strips
per-packet identity/timing metadata by design (confirmed against the original CICIoT2023 paper
and the official UNB dataset page). Row order in the CSV is also fully shuffled — 24 distinct
attack classes appeared within the first 1,000 rows sampled, so there's no fallback "use file
order as a proxy for time" option either. Without source/time information, genuine per-device
temporal sequences cannot be reconstructed from this data.

### 7. PCAP-based re-extraction investigated and rejected as infeasible
The raw IP/timestamp information does exist, but only in CICIoT2023's PCAP files, which would
require re-implementing CIC's own feature-extraction pipeline (packet parsing, flow
reconstruction, statistical feature engineering) from scratch. Uncompressed PCAPs for this
dataset run into the hundreds of GB — not viable on student hardware — and the effort required
is comparable to a separate project, not an extension of this one. Rejected for this timeline.

### 8. LSTM replaced with Gaussian Mixture Model (GMM)
Evaluated three sequence-free alternatives — GMM, One-Class SVM, Local Outlier Factor (novelty
mode) — against: distinctness from IF (tree-based isolation) and AE (neural reconstruction),
training time on ~130K benign rows, per-row inference latency (matters directly for the
WebSocket real-time scoring loop), and explainability for the viva.
 
- **LOF** rejected: novelty-mode inference requires a k-NN lookup against the training set on
  every scored row — directly works against the real-time WebSocket design.
- **One-Class SVM** viable but weaker fit: RBF kernel training is roughly O(n²)–O(n³), so it
  needs subsampling to ~20-30K rows to stay practical, and results are sensitive to
  nu/gamma tuning — real, non-trivial extra work.
- **GMM** selected: a genuinely different detection angle (density estimation vs. isolation vs.
  reconstruction), fast to train on the full benign set (seconds–low minutes, no GPU needed —
  helps rather than hurts the student-hardware constraint), fast single-row inference (just
  evaluate the mixture density), and the cleanest three-sentence pitch for ensemble diversity in
  the viva: *"IF asks is this point easy to isolate, AE asks can I reconstruct this point, GMM
  asks how likely is this point under the distribution of normal traffic."*
Net effect: this also removed `ml/sequence_builder.py` entirely and removed the need for any
stateful per-source buffering in the backend/replay engine — a simplification, not just a swap.

### 9. Score-normalization correction: GMM needs the same sign flip as Isolation Forest
Originally only Isolation Forest was flagged as needing its raw score sign-flipped before fusion
(when the third model was LSTM, whose prediction error ran the same "higher = anomalous"
direction as the Autoencoder's reconstruction error). GMM's raw output (`score_samples()`,
log-likelihood) runs "higher = more normal," same direction as Isolation Forest, not the same
direction as the Autoencoder. `ensemble/score_normalization.py` must flip **both** IF and GMM
scores (`anomaly_score = -raw_score`) so all three agree on direction before normalization.

### 10. Dataset choice reaffirmed: staying on CICIoT2023
Checked current alternatives within a 5-6 year window: TII-SSRC-23 (2023), Edge-IIoTset (2022),
and Gotham Dataset 2025 (a newer IoT testbed that captures traffic separately per device — its
real advantage is that it *would* support genuine per-source sequences, unlike CICIoT2023).
Not switching: doing so would discard a completed EDA and a locked, validated model plan, and
Gotham would still require building a PCAP→CSV feature-extraction pipeline ourselves to get
anything beyond raw packets — the same scope problem decision #7 already ruled out. CICIoT2023
also remains the most widely cited IoT IDS benchmark from this period, which matters for the
report's related-work section. Noted as a genuine Future Scope item: "device-separated datasets
such as Gotham 2025 could enable real temporal sequence modeling in future work."

### 11. `ml/sequence_builder.py` removed from the repo
Direct consequence of #6/#8 — no model in the current design requires windowed/sequential input,
so the module has no purpose. All three models consume the same flat, scaled feature matrix.

### 12. LOW_MEDIUM_THRESHOLD recalibrated from real validation data (0.4 -> 0.05)
`ensemble/risk_engine.py`'s `LOW_MEDIUM_THRESHOLD` was a 0.4 placeholder (see #2/original TODO)
pending real fused-ensemble scores. Once `ml/export_validation_scores.py` and
`ml/fit_score_normalizer.py` produced real scores from the trained models, `ensemble/evaluate.py`
was extended with a threshold-sweep and confirmed the placeholder was badly miscalibrated, not
just imprecise.

**Evidence** (validation set: 1,119,107 rows, 26,176 benign / 1,092,931 attack, 2.34% benign; run
2026-08-30):

At the old threshold (0.4), the fused ensemble's per-attack-category recall was catastrophically
bimodal: 3 of 33 attack categories (the ICMP-flood family: DDoS-ICMP_Flood, DDoS-RSTFINFlood,
DDoS-ICMP_Fragmentation — together 25.7% of all attack rows) were caught at ~97-99.9% recall,
while every other category sat at 0.0000-0.03 recall, including large categories like
DDoS-UDP_Flood (129,846 rows, 8 caught). Overall recall was 0.2570 — almost exactly the ICMP-flood
share of total attacks, confirming the ensemble was essentially only detecting that one family.

A full threshold sweep on the fused score (0.05 to 0.70) showed this was a threshold problem, not
a model problem:

| threshold | precision | recall | F1 | F2 |
|---|---|---|---|---|
| 0.05 | 0.9905 | 0.9940 | 0.9922 | 0.9933 |
| 0.10 | 0.9945 | 0.9885 | 0.9915 | 0.9897 |
| 0.15 | 0.9966 | 0.7913 | 0.8822 | 0.8253 |
| 0.20 | 0.9977 | 0.5411 | 0.7016 | 0.5956 |
| 0.25 | 0.9980 | 0.3039 | 0.4659 | 0.3530 |
| 0.30 | 0.9990 | 0.2872 | 0.4461 | 0.3349 |
| 0.35 | 1.0000 | 0.2577 | 0.4098 | 0.3026 |
| 0.40 (old) | 1.0000 | 0.2570 | 0.4090 | 0.3019 |

At 0.05, precision and recall are simultaneously ~0.99 — not just a better aggregate number, but
confirmed via `ensemble/evaluate.py`'s per-category breakdown to hold across attack types, not
only the 3 ICMP-flood categories that were already easy at 0.4.

**Decision:** `LOW_MEDIUM_THRESHOLD` set to **0.05** — the best-F2 candidate tested. F2 (recall-
weighted) was used as the selection criterion per decision #1's own reasoning: a missed attack
costs more than a false alarm for this system. Only 0.05-0.40 in steps of 0.05 were swept; a finer
search just below 0.05 hasn't been done and might help marginally, but F2=0.9933 leaves little
room to improve.

**Explicitly NOT changed by this decision, still placeholders:**
- `MEDIUM_HIGH_THRESHOLD` (0.7) — Low/Medium is a binary attack-vs-benign question that a
  recall/precision sweep answers directly; Medium-vs-High is "how much MORE anomalous than
  'flagged' to count as High," which needs the fused score's percentile distribution among
  already-flagged rows, not binary recall/precision. That analysis hasn't been done.
- `MODEL_WEIGHTS` (equal 1/3 each) — the original evaluation run (at the old 0.4 threshold) showed
  Isolation Forest alone recalling far more than AE/GMM (0.7707 vs ~0.2565), which on its face
  argues for reweighting toward IF. Deliberately not acted on: that gap was measured at a threshold
  now known to be miscalibrated, so it may partly or fully be an artifact of the same problem this
  decision just fixed rather than a real gap in AE/GMM's standalone detection ability. Needs a
  per-model threshold sweep (not just the fused one) at the new threshold before reweighting.

**Next steps this decision opens up:** per-model (not just fused) threshold sweeps to inform
`MODEL_WEIGHTS`; a percentile-based analysis to calibrate `MEDIUM_HIGH_THRESHOLD`; rerunning both
after any model retraining, since these numbers are tied to this specific validation run.

### 13. Live capture added as a lab demonstration (partly reverses #3)
#3 made dataset replay the Sem 1 baseline and parked live capture as Future Scope; #7 rejected
rebuilding CIC's PCAP-to-CSV feature pipeline for the whole dataset. We now also feed the same
frozen models with packets captured from a small website we host ourselves in an isolated lab
(#14), because a live demonstration is expected to matter for the course evaluation. The replay
baseline is unchanged and is never relabeled as live (#20).

**What this is:** a lab demonstration with labeled traffic phases, showing that the pipeline
accepts features extracted from packets we capture and streams scores to the dashboard in real
time.

**What this is not:** production network monitoring, or a measurement of real-world accuracy. The
models were trained on IoT traffic, web-server traffic is a different distribution (domain
shift), and there is no labeled real traffic to measure against. Never present live scores as
validated accuracy.

**Status:** accepted 2026-11-14. Its pieces are #14 (lab), #15 (extractor), #16 (features), #17
(window size), #18 (evaluation reporting) and #20 (source field).

### 14. The lab is two network namespaces on one Linux machine, not virtual machines
Two Linux network namespaces joined by a virtual Ethernet pair on 192.168.77.0/24: `lab-s` runs
nginx (HTTP on 80, HTTPS on 443, self-signed certificate) and is where packets are captured;
`lab-t` generates the traffic. Scripts are in `lab/`, the guide is `docs/LAB_SETUP.md`.

**Why not VMs (the first plan):** the project machine runs native Ubuntu, so namespaces need no
hypervisor, run at full speed, and are isolated by construction: the only route in either
namespace is the cable between them. Verified: a request from `lab-t` to a public address fails.
`lab/run_phases.sh` adds a second guard (it refuses targets outside the lab prefix and `.1`
addresses).

**Traffic:** normal HTTPS visitors (Locust, light and busy), a paced HTTP flood (Locust, at most
500 requests/s, a new connection each), SYN, UDP and ICMP floods (hping3, about 2000 packets/s),
and a SYN port scan (nmap, at most 1000 packets/s). A phase log (CSV, with exit codes) records
which traffic ran when.

**Found while testing:** ApacheBench as the HTTP flood produced about 370,000 packets/s, 94% of a
dry-run capture and about 3.5 GB projected for a full session. It was replaced by the paced
Locust flood (dry run: about 250,000 packets, 90 MB). Phases also used to "succeed" silently
against a broken namespace; each phase now records its exit code and the script warns when one
fails.

**Limitation (state in the report):** the link is virtual: near-zero latency, effectively
unlimited bandwidth, no physical network card, so rates and timings differ from a real network.
TCP offloading is switched off so frames are at most 1514 bytes, like a normal Ethernet network.

### 15. The live extractor reconstructs the authors' older extraction pipeline
The "Supplementary material" folder of the dataset contains only four tool descriptions, no code.
The authors' `pcap2csv` code does exist, but it is a later, simplified version that does not
produce the released CSVs: it writes different columns and aggregates differently. On three points
the released CSVs contradict it: `Protocol Type` has a benign median of 6.5, which is no protocol
number; `Variance` is always in [0, 1] in steps of 1/10; `Number` is 5.5, 13.5 or 9.5, never 10.
The older logic survives as commented-out code in that script, and the authors' notebook shows the
original aggregation (a plain mean over consecutive rows of 10).

**Decision:** `live/feature_extractor.py` implements the older logic, because the models were
trained on the CSVs: IPv4 and ARP frames in capture order; per-packet values; running length
statistics (sum, min, max, mean, population standard deviation) over blocks of 20 packets;
`Magnitue`, `Radius` and `Variance` from the same block (the original code passed the same list
as "incoming" and "outgoing"); every 10 consecutive rows averaged. No flow tracking. The full
rules, and the evidence for each, are in `docs/EXTRACTION_SPEC.md`.

**Evidence:** every anomaly we measured in the CSVs is explained by this logic: `Magnitue²/AVG`
at most 2; `Radius/Std` = √2; `Variance` in tenths and 0 wherever `Std` is 0; `Covariance/Std²`
at least 1; `Std <= (Max-Min)/2` on every row; `Number` a constant 9.5 on flood rows (the mean of
0 to 19).

**Status:** reconstructed, not copied. Block size 20 rests on the `Number` evidence and the
commented code. Tested on hand-checked synthetic packets (29 tests) and run on lab captures
(plausible values in every phase). **Still pending:** reproducing a small dataset PCAP and
comparing it with the CSV rows of the same label, which separates "the extractor differs" from
"the lab traffic differs".

### 16. Which features the live path computes, and how the rest are handled
Of the 46 features, **25 are computed from packets**, **8 are forced to 0** (constant in the benign
training data: `Drate`, `ece_flag_number`, `cwr_flag_number`, `Telnet`, `SMTP`, `SSH`, `IRC`,
`DHCP`) and **13 are filled with their benign-training median** (`flow_duration`,
`Header_Length`, `Rate`, `Srate`, `ack_count`, `syn_count`, `fin_count`, `urg_count`,
`rst_count`, `IAT`, `Number`, `Weight`, `Covariance`), stored in `live/live_fill_values.json`.
The saved models are used unchanged.

**Evidence** (frozen models; 126,176 validation rows: all 26,176 benign plus 100,000 random
attack rows, seed 42; ROC-AUC):
- Filling the 12 unreproducible features: AE 0.990 -> 0.990, GMM 0.989 -> 0.987, equal-weight
  fusion 0.932 -> 0.950.
- Deriving `Magnitue` and `Radius` from `AVG` and `Std` costs nothing (every score within 0.001).
- Filling `Covariance` costs almost nothing (AE+GMM 0.988); filling `Variance` does (AE 0.990 ->
  0.928, all-three 0.950 -> 0.889). Retraining confirms it: without `Variance` the models reach AE
  0.963 and GMM 0.922; without `Covariance`, AE 0.993 and GMM 0.991. `Covariance` is heavy-tailed
  and slightly harmful to the GMM when kept.

**Not decided:** retraining on the 25 computed features (AE+GMM 0.991 against 0.988 frozen) would
mean new models, normalizer and thresholds, and would change the replay side too. Deferred until
the extractor is validated; if done, once.

**Fallback if `Variance` cannot be reproduced:** retrained 22-feature models (AE+GMM 0.963), then
a visualization-only live mode.

### 17. Live windows use 10 packets for all traffic
The released CSVs use windows of 10 packets for benign traffic and 14 attack types, and 100
packets for all DDoS, DoS and Mirai types (the paper's section 4). Live traffic cannot know in
advance what it is, and the models learned "normal" from windows of 10, so every live window is 10
packets. Consequence: live flood windows are not 100-packet averages like the dataset's flood
rows. This is a documented difference, not a defect.

### 18. Detection is reported separately for window-10 and window-100 attacks (refines #12)
The window size follows the attack label, so label information leaks into the features: flood
rows are smoother 100-packet averages, benign rows are 10-packet averages.

**Evidence** (frozen models; validation rows: 26,176 benign, 21,173 window-10 attack, 100,000
sampled window-100 attack; ROC-AUC against benign, window-10 / window-100): Isolation Forest
0.736 / 0.905, Autoencoder 0.796 / 0.994, GMM 0.787 / 0.993, all-three 0.748 / 0.935, AE+GMM
0.791 / 0.993. At the production threshold 0.05 the all-three fusion flags 39.8% of benign rows,
76.9% of window-10 attack rows and 99.8% of window-100 attack rows.

**Decision:** every reported detection result is split by window group. The overall figure from
#12 (recall 0.994) is dominated by flood rows. The fair comparison, with the same window size on
both sides, is benign against window-10 attacks (AUC about 0.79). Flood rows also differ for real
reasons (median `Std` about 0, 54-byte average frames, `Variance` about 0), not only through
averaging.

**Base rate:** precision at 0.05 depends on how much traffic is attack. From recall 0.994 and a
benign false-alarm rate of 0.398: precision is about 0.99 at 97.7% attacks (the validation mix)
but about 0.025 at 1% attacks. Expect a noisy dashboard on ordinary traffic; a separate documented
live threshold, or presenting live scores as relative risk, is AGL's task.

### 19. Fusion weights left equal: the finding, and why they were not changed
#12 left `MODEL_WEIGHTS` equal pending per-model results at the new threshold. Results since, all
on validation data and one seed: equal-weight fusion is never better than its best single model,
in any experiment or window group (AE 0.990 against all-three 0.932 on the full-feature models;
AE 0.993, AE+GMM 0.991 and all-three 0.966 on the 25-feature models; on window-10 attacks AE 0.796
against all-three 0.748). Isolation Forest is consistently the weakest model and pulls the
average down.

**Not changed, and why:** the weights, the normalizer bounds and the 0.05 threshold were all
chosen on the validation set, so tuning weights there too risks overfitting it. Weights will be
chosen on validation and reported on the test set, with a three-seed spread, and per-category and
per-window-group results will be checked, since an ensemble can still help on categories where the
models disagree. The finding is reported as found.

### 20. `RiskEvent.source` marks replayed rows and live traffic
`shared/schemas.py` gains `source: Literal["replay", "live"] = "replay"` on `RiskEvent` (type
`EventSource`). The default keeps every existing producer valid; live code sets `"live"`. The
WebSocket JSON now carries the field, so the dashboard can show which is which. This is the schema
half of #13's rule that replay is never presented as live. `model_name` and `model_breakdown` also
no longer trigger pydantic's protected-namespace warning (`protected_namespaces=()`). Tests:
`tests/test_schemas.py`.

### 21. The live alert rule is calibrated on benign data and leaves the isolation forest out of the decision
The replay rule averages the three normalized scores with equal weights. On the first clean lab session it rated 36.1% of normal windows Medium and never High: normal windows have autoencoder and GMM scores near 0, so the average was just the isolation forest's score divided by 3, and about half of normal windows get an isolation forest score near 0.50, higher than its score for the HTTP flood (0.36), the SYN flood (0.38) and the scan (0.13).

**Evidence** (validation split: 26,176 benign, 21,173 window-10 attack, 1,071,758 window-100 attack rows; five random calibrate/measure splits; the threshold is set from the calibration half of the benign rows and the false-alarm rate is measured on the held-out half, so the 5% and 1% budgets really held: realized rates 4.9% to 5.0% and 0.9% to 1.0%):

| rule | AUC all | window-10 | window-100 | flagged at 5% budget (window-10 / window-100) | flagged at 1% budget |
|---|---|---|---|---|---|
| equal mean (the replay rule) | 0.932 | 0.748 | 0.936 | 19.4% / 54.0% | 3.8% / 28.6% |
| AE + GMM mean | 0.989 | 0.794 | 0.993 | 35.9% / 98.8% | 19.3% / 66.3% |
| max of the three normalized scores | 0.921 | 0.741 | 0.925 | 18.2% / 52.3% | 3.7% / 28.5% |
| **benign-calibrated surprise, larger of AE and GMM (chosen)** | **0.990** | **0.824** | **0.993** | **39.0% / 98.9%** | **20.4% / 71.7%** |
| logistic regression on the three surprises | 0.993 | 0.822 | 0.996 | 40.0% / 99.4% | 21.9% / 94.0% |

**Decision:** a window is flagged when the larger of the autoencoder's and the GMM's surprise (how rare its score is among benign windows) passes the threshold that flags 5% of benign windows. `ensemble/calibrated_rule.py`, calibration from `ml/fit_benign_calibration.py`. The isolation forest is not in the decision; its own 5% flag is kept for display.
**Rejected:** the logistic regression. It trains on attack labels, which contradicts #1, and its gain on the hard window-10 attacks is within noise (AUC 0.822 against 0.824; 40.0% against 39.0% at 5%). Its advantage on floods at the 1% budget (94.0% against 71.7%) is noted, not adopted.
**Not changed:** the replay baseline still uses `ensemble/risk_engine.py` (#12), so earlier replay results stay comparable. The calibrated rule is used in live and playback mode.
**Pending:** the same table on the test split (`python ml/evaluate_combiners.py --split test`, with single-model rows) goes in the report. The rule was chosen on validation only; lab sessions confirm it (#22) and were not used to choose it.

### 22. The alert level is read from the share of flagged windows among the last 50
A single window says little, and showing the worst of many windows would flag normal traffic almost always: at a 5% per-window budget the worst of 14, 40 and 150 windows is flagged 51%, 87% and 100% of the time. So the dashboard receives a summary of the last 50 windows: `final_score` is the share the rule flagged, `risk_level` is Medium at 8 of 50 or more and High at 25 of 50 or more (Low while fewer than 20 windows have been seen), and `model_breakdown` holds the share each model flags on its own.

**Why these numbers:** if windows were independent, normal traffic (5% flagged) would reach 8 of 50 in 0.3% of readings and 25 of 50 essentially never, while window-10 attacks (about 39% flagged at 5%) reach 8 of 50 in 99.99% of readings and floods (about 99%) always reach 25.
**Caveat, and the check:** consecutive windows are correlated (a connection setup makes several unusual windows in a row), so the independence figures are optimistic. `ml/confirm_live_rule.py` measures the real share of time spent Low, Medium and High on the ordered lab phases. It confirms; it does not choose.
**Rate:** at most one summary event every 0.25 s (4 per second), however many windows arrive (up to about 600 per second). This replaces the earlier idea of sending the highest-scoring window of each 250 ms.

### 23. Run modes, the `pcap` source value and the WebSocket token check
`IDS_MODE` selects the engine: `replay` (default, unchanged), `live` (packets from a FIFO that `lab/live_feed.sh` fills from inside the lab) and `playback` (a recorded lab capture, `IDS_PCAP`). Events from playback carry `source: "pcap"`, so a recording is never presented as live (`EventSource` is now `replay`, `live` or `pcap`).
**Security fixes made in the same change:** `/ws` now verifies the login token (`backend/websocket_manager.py`, tests in `tests/test_websocket_auth.py`); until then the server accepted any connection although the dashboard sent a token and `main.py`'s comments said it was required. `backend/main.py` no longer prints `APP_JWT_SECRET` (and the other debug lines) at startup; a secret that appeared in an old log or screenshot should be rotated.
**Limits:** the live and playback engines need `ml/saved_models/benign_calibration.npz` (create it with `ml/fit_benign_calibration.py`) and `live/live_fill_values.json`. A failure in the engine task is printed at once (`[engine] stopped with an error`); the stream otherwise stays silent.
