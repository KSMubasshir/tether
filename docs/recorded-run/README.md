# Recorded run

For reviewers who cannot run the code, this is a recording of four commands from the repository root:
`make demo`, `make demo-distributed`, `make verify-deployments`, and `make evidence`.

**[Watch tether-demo.mp4](tether-demo.mp4)** (1920 × 1080, 75 seconds, H.264, no sound).

[![Still from the recording after make demo: the directory changes only the approved accounts, refuses the CFO, stops after revocation, and the auditor detects deleted entries](tether-demo-still.png)](tether-demo.mp4)

The commands ran in a pseudo-terminal on 2026-11-26, on Linux with Python 3.12, after `make setup`. All four exited
with status 0. Together they took 7.8 seconds. The video reveals the output one block at a time so it can be read.
It does not change the output. [transcript.txt](transcript.txt) is
the complete captured output, with terminal control codes removed.

What to look for:

- **`make demo`**: the shared $800 budget posts $450 instead of $850. The directory changes only the two approved
  accounts. A revocation with every push dropped refuses the second change. The auditor detects deleted log entries.
- **`make demo-distributed`**: the authority, bank, and wallet run as separate HTTPS services with their own keys.
- **`make verify-deployments`**: an offline check of the signed records from the two-host run (10 trials) and the
  four-guest run (5 trials).
- **`make evidence`**: the headline results recomputed from the archived trials.
