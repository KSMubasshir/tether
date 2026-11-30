# Hackathon requirements (summarised from the official page, checked 2026-11-29)

Source: https://safe-ose.github.io/hackathons.html. Re-check the page before submitting, since the details can change.

## Focus Area 6: Single-agent access control and cross-agent privilege delegation

Design access control for a single agent, secure privilege delegation (one agent authorizing another to act for a
user, organization or upstream agent), or both, grounded in realistic use cases. The page lists these goals:

- Represent authorization policies or delegated authority: scope, purpose, duration, constraints, and
  delegation chains where applicable.
- Enforce least privilege, and support attenuation, expiration, revocation and policy conflicts.
- Provide tamper-evident accountability and auditability across agent boundaries.
- Demonstrate through realistic end-to-end use cases **and misuse scenarios**.

The page gives no example projects or extra deliverables for this area. The shared requirements below apply.

## Key dates

| Item | Date |
|---|---|
| Submission deadline | **2026-12-04 AoE** (extended from November 30) |
| Winner notification | 2027-01-20 |
| Workshop (NDSS SafeOSE '27) | 2027-03-22, Seoul |

## Deliverables (all focus areas)

- [ ] **Report**: ACM double-column, ≤ 5 pages main content + ≤ 2 pages refs/appendix (7 total).
      Single-blind, so author names and affiliations are included.
- [ ] **Open-source repo**: working implementation, evaluation artifacts, setup/usage instructions,
      steps to reproduce reported results. Permissive license (MIT / Apache-2.0 / BSD).
- [ ] **Runnable end-to-end demo** (scaled-down config or recorded run acceptable if special resources are needed).
- [ ] **3–5 minute pitch + demo video**, recorded and presented by the authors.
- [ ] Submit on HotCRP: https://safeose27-hackathon.hotcrp.com/

## Judging (shared across all areas)

| Weight | Criterion |
|---|---|
| 10% | Problem definition: importance, scope, assumptions, risks |
| 20% | Ecosystem-grounded use case: meaningful use of **NLIP** or related open standards |
| 30% | Design & implementation: technical quality, effectiveness, usability, innovation |
| 25% | Evaluation: realistic testing, baselines, efficiency, limitations, evidence |
| 15% | Reproducibility & clarity: runnable artifacts, docs, demo and report quality |

## Prizes and conditions

1st $2,500 · 2nd $1,000 · 3rd $800, plus certificates or plaques at NDSS '27. Monetary prizes are NSF-supported
and "may be limited to U.S.-based participants". Winners must release designs and artifacts under a permissive
open-source license. Strong submissions may be invited to present, with reports possibly in the proceedings.

Community Discord: https://discord.gg/NfCzHTEvWd
