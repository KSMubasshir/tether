# Tether pitch and demo

Record an author’s narration over the four-minute footage. The time ranges below match the scenes. For a live walkthrough, run `make setup` before recording. The payment and directory examples are available through `make demo`.

### 0:00–0:27 · One trip, two resource owners

“Carol gives her travel agent eight hundred dollars to book a trip. The airline charges her bank, and the hotel charges her wallet. The two resource owners see different ledgers. Here’s the approved trip. The bank posts four hundred fifty dollars for the flight. The wallet posts three hundred for the hotel. Together they’ve spent seven hundred fifty.”

### 0:27–1:10 · Follow the posted money

“Now the hotel quotes four hundred dollars. Both charges still look affordable in isolation. Look at what posts when each owner uses a separate ledger. The total is eight hundred fifty, fifty dollars over Carol’s cap. Tether lets the authority reserve part of the same grant for each resource owner. After the bank posts the flight, only three hundred fifty remains available. The wallet cannot reserve four hundred. On the last row, the posted total is four hundred fifty and the hotel remains unbooked.”

### 1:10–1:32 · Put the wallet on a second host

“We moved the wallet to a second host. It generated its own keys, and HTTPS between the hosts ran through SSH tunnels. The bank stayed on the first host. All ten approved trips posted seven hundred fifty dollars. All ten higher quotes posted only the flight. Afterward we verified thirty receipts and ten refusals.” [Two-host evidence](../evidence/two-host/summary.json)

### 1:32–2:22 · Show what changed in the directory

“Here an HR agent delegates an offboarding task. Its signed grant names two accounts. At the directory, the guard checks which account the tool will actually change. Both approved accounts are disabled. The next ticket also asks for the CFO’s account. The approved changes still happen, and the CFO stays enabled. Now the issuer revokes the task between operations. We drop every push notification. When the status lease ages out, the guard refuses the second operation. The auditor checks the signed records through the time shown. In the last run, an operator deletes log entries. The retained peer receipt exposes the change.”

### 2:22–2:50 · Measure the benefit and the cost

“Tether matched an online checker on security. Both stopped every misuse case and stayed within budget in all sixteen hundred fault trials apiece. Separate ledgers exceeded the cap in five hundred ten. The difference is where the authority sits. The online checker contacts it twice for every payment. With shared leases, Tether averaged point two seven contacts per payment. When the authority went down, the online checker admitted nothing. Tether kept wallet payments flowing and held card charges to a five-second limit.” [Revised measurements](../evidence/revised/README.md)

### 2:50–3:16 · Read the original model results

“In our original single-model study, we repeated forty injection prompts three times. Prohibited effects occurred in sixty-eight of one hundred twenty stock runs and zero protected runs. Completion is a separate question. Of forty-eight injected travel runs in each configuration, both exact bookings appeared in the successful calls thirty-two times with stock NLIP and twenty-nine times with Tether.” [Original study](../evidence/original/README.md) · [Travel reanalysis](../evidence/revised/llm_retrospective.csv)

### 3:16–3:35 · Compare ordinary tasks across models

“On ordinary requests, Granite, MiMo and Qwen completed both tasks exactly on all ten seeds, with and without Tether. Llama completed offboarding every time but produced no exact trip in either configuration. We scored merchants, prices and the number of charges at the resources.” [Qwen and Llama](../evidence/cross-model/README.md) · [Granite and MiMo](../evidence/local-model-followup/README.md)

### 3:35–4:00 · End with the guarantee and the artifact

“The guarantee depends on each owner enforcing its grant and on clocks staying within the stated bound. Work admitted before revocation can finish later, and an unavailable authority can strand capacity. Run the demo to inspect the directory and payments yourself. The distributed demo runs the roles separately, and the repository includes the signed records for offline verification.” [Reviewer instructions](../README.md)
