# Running the system: replay, playback and live

Three modes share one backend and one dashboard. `IDS_MODE` chooses what feeds the stream.

| Mode | What you see | Event `source` |
|---|---|---|
| `replay` (default) | held-out dataset rows, scored one by one (the validated baseline) | `replay` |
| `playback` | a recorded lab capture played back at its real pace | `pcap` |
| `live` | the lab's traffic as it happens | `live` |

## One-time preparation

From the repo root, with the virtual environment active:

```
python ml/export_split_scores.py        # scores the validation and test splits once
python ml/fit_benign_calibration.py     # builds ml/saved_models/benign_calibration.npz
python ml/export_live_fill_values.py    # live/live_fill_values.json (already in git)
```

The `.env` file (`APP_JWT_SECRET`, `GOOGLE_CLIENT_ID`, ...) is unchanged. The stream now needs a valid login token, so sign in on the dashboard as before.

## Replay

```
./start_ids.sh
```

## Playback (the demo that needs no root and no lab)

```
IDS_MODE=playback IDS_PCAP=data/live/session2/session2_<time>.pcap ./start_ids.sh
```

Use the real file name (`ls data/live/session2/`). Optional: `IDS_PLAYBACK_SPEED=2` for double speed, `IDS_PLAYBACK_LOOP=0` to play once instead of repeating.

## Live

### Start capture from the admin dashboard

The live-capture view is admin-only and operates only on the fixed `lab-s` / `lab-t`
namespaces. First prepare the lab once:

```
bash lab/lab_setup.sh
sudo bash lab/install_dashboard_helper.sh
```

`lab_setup.sh` installs host packages and disables the system nginx service; read
`docs/LAB_SETUP.md` before running it. The helper installer must be run manually with
`sudo`. It installs a root-owned helper and fixed lab-up, lab-down, and packet-feed
scripts, then grants the current local user passwordless sudo for five allowlisted helper
actions. The web app never receives a general-purpose root command or arbitrary interface,
namespace, or target input.
Re-run the installer after updating any of these lab scripts so the root-owned copies are refreshed.

Start the backend and dashboard normally with `./start_ids.sh`, sign in with an admin
account, and open **Isolated lab**. Use **Start lab**, then **Start capture**. The dashboard
switches from replay to the live packet scorer when capture begins and returns to the
configured default mode when capture stops. Traffic generation remains CLI-only:

```
sudo bash lab/run_phases.sh
```

It targets only the isolated lab server and uses the existing rate-limited phases. Stop
capture from the dashboard, then use **Stop lab** when finished. Shutting down the backend
also stops a capture that the dashboard started.

### CLI alternative

The standalone mode remains available:

```
1)  sudo bash lab/lab_up.sh
2)  sudo bash lab/live_feed.sh
3)  IDS_MODE=live ./start_ids.sh
4)  sudo bash lab/run_phases.sh
```

Stop the capture and backend, then run `sudo bash lab/lab_down.sh`.

## What the dashboard shows in playback and live

A badge says "Live lab capture" or "Recorded lab capture", and a banner states that scores are not validated for this traffic type. Each live reading is a rolling summary of the last 50 windows of 10 packets, emitted at most four times per second; it is not an individual flow:

- the **score** is the share of those windows the rule flagged (0 to 1);
- the **level** is Low below 8 of 50 flagged, Medium from 8, High from 25;
- the **per-model bars** are the share each model flags on its own (the isolation forest is shown for comparison but is not part of the decision).

When traffic stops for a moment the state clears and a calm reading follows.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Backend prints `[engine] stopped with an error: FileNotFoundError ... benign_calibration.npz` | run `python ml/fit_benign_calibration.py` |
| `IDS_MODE=playback needs IDS_PCAP=...` | give the path to a lab `.pcap` file |
| `IDS_MODE must be replay, live or playback` | check the spelling of the variable |
| Live mode, dashboard stays empty | is `live_feed.sh` running, is the lab up, and did you start `run_phases.sh`? The feed script waits until the backend opens the FIFO |
| Dashboard shows its sign-in screen again and again | the stream now rejects a missing or invalid token (code 4401); sign in again |
| `ModuleNotFoundError: No module named 'live'` or `'backend'` | start from the repo root |

## Limits to state

The lab link is virtual, the traffic is synthetic, and the rule was chosen on replay data, not on this traffic. The lab shows that the pipeline works on captured packets; it is not a measurement of accuracy on real networks.
