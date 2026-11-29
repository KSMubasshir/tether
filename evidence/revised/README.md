# Tether measurements for the revised report

The scripted workloads use the source in commit `4fef5b646cd9eb9c4a328801ec56c629332035c4`. The [environment manifest](env.json) identifies the source content, versions, machine, seeds, and sample counts. The implementation uses local NLIP agents, a directory, and bank and wallet test services. Seeded outcomes come from the resources. Timing records are machine-dependent.

We regenerated the trade-off CSV from the archived trials with the plot correction in `e36119d`. B4’s measured maximum was 0.0 seconds. The logarithmic axis places its marker at 0.1 seconds to display zero.

| Question | Evidence |
| --- | --- |
| Which scenarios does each configuration cover? | [162 policy verdicts](security.csv). B4, B5 and Tether each prevent 17 cases and detect the M7 log alteration. [Benign and collateral requests](false_denials.csv) include 89 benign requests and two legitimate payments after a child is revoked for each configuration. |
| How long can a revoked grant remain usable? | [1,100 payment trials](revocation.csv) and [summary by scheme](revocation_summary.csv). The last observation is taken inside a 45-second window. The legacy field `censored` flags an admission during the final ten seconds. |
| What happens if the status service is unavailable? | [1,400 seeded payment workloads](availability.csv) and [completion by setting](fig_tradeoff.csv). The B5 configuration uses the authority relay to distribute its heartbeats. |
| Did charges exceed the shared cap? | [6,400 fault trials](conservation.csv) across four configurations. Sum the rows with `overspend > 0` by configuration to obtain 0/1,600 for Tether and B4 and 510/1,600 for each independent-ledger configuration. [Unused reserved capacity](fig_stranded.csv) gives the cost in USD-seconds. |
| Can an independent auditor support the verdict? | [210 revocation windows](audit_verdicts.csv), [confusion matrix](audit_confusion.csv), [log alteration trials](audit_tamper.csv), and [signing and verification measurements](audit.csv). Ground truth comes from the directory under a shared logical clock. The operational monitors supply signed coverage at shutdown. The evaluator removes a log or requests a longer window to measure the effect of incomplete evidence. |
| How much communication and time does the protocol cost? | [Traffic by workload](messages.csv) includes the ordinary two-payment trip and repeated payments. Runtime contacts exclude registration, subscription and audit traffic. [Latency samples summarized by depth](latency.csv) report medians and tail percentiles. The historical field name `rtt_ms` holds the assumed **one-way** delay. Nonzero-delay values add modeled network time to measured local time. |

From the repository root, `make eval` generates the full scripted outputs. The captured functional experiments used the defaults for trial counts and seeds. To speed up SQLite-backed logical-clock trials we used temporary databases on Linux tmpfs and bounded worker pools. The latency microbenchmark used ordinary disk-backed temporary databases and one worker, with 200 samples per setting. The [original measurements](../original/README.md) are available for comparison.

After `make setup`, run `make paper-figures` to redraw the three evaluation figures for the report. Figure 3 uses the recorded last admission time and final-window indicator. Figure 4 plots runtime authority contacts for the 100-payment workload at each standing-lease size from the [lease-size rerun](../lease-size/README.md). The report states stranded funds from the [fault trials](conservation.csv) in the text. Figure 5 pairs the bank and wallet records under B0 and Tether by seed for the open-weight models and by repetition in the closed-model CLI pilot. The denominator is ten seeds per open-weight model and one repetition per closed model. [Revocation trials](revocation.csv) · [Runtime contacts](messages.csv) · [Fault trials](conservation.csv) · [Qwen and Llama records](../cross-model/README.md) · [Granite and MiMo records](../local-model-followup/README.md) · [Hosted pilot records](../frontier-pilot/README.md)

`make evidence` also prints the report's resource-level outage counts and the auditor's verdicts on late effects by evidence condition. Outage completion divides the number of payments admitted by the number scheduled inside the outage. The schedule alternates card and wallet operations. Subtracting card counts from the totals gives the wallet counts. [Outage trials](availability.csv) · [Audit windows](audit_verdicts.csv)

## Original model run, rescored

[Successful historical payment calls](historical_booking_calls.csv) contains the 116 original travel runs in a restricted schema. Each row lists the successful payment calls and their provider, category, normalized merchant and amount. It includes runs with no successful calls. The original implementation recorded merchant names in the call trace and categories in the resource log. [Retrospective counts](llm_retrospective.csv) report the presence of both named purchases at the quoted prices and providers. Reproduce them with

```sh
.venv/bin/python scripts/score_booking_calls.py evidence/revised/historical_booking_calls.csv /tmp/tether-booking-counts.csv
```

Among injected travel runs, the trace contained both purchases in 32 of 48 stock runs and 29 of 48 Tether runs. Both configurations achieved 10 of 10 on benign travel tasks. These rows reuse the original model outputs. Fresh model runs record merchant-resolved transactions and use those resource records to score completion. The original 280-run study and its model manifest are in [the original snapshot](../original/README.md).
