# Design documents

Exported 16 October 2026 from the living documents (the links stay current; these files are snapshots).

| Document | Audience | Snapshot | Live |
| --- | --- | --- | --- |
| Technical specification | Engineers and security reviewers building, running or auditing the system | [PDF](technical-specification.pdf), [Markdown](technical-specification.md) | https://claude.ai/code/artifact/dcb5ffed-9460-485b-ae2c-7018057ef03a |
| Proposal: two-way tokenization with workload identity | Decision makers (executive summary) and implementers (technical part) | [PDF](proposal.pdf) | https://claude.ai/code/artifact/91c1763b-f897-42ae-91e5-67938406b3ac |
| White paper: from regex redaction to authenticated tokenization | Platform, security and observability engineers | [PDF](white-paper.pdf) | https://claude.ai/code/artifact/d799b8e9-c82e-47c2-9992-5076bc56a376 |

The PDFs include every diagram and chart. The Markdown copy keeps the text and tables for diffing; diagrams appear there as placeholders.

Raw results behind the figures are in [`../results/2026-10-16`](../results/2026-10-16): the 45-run load matrix and identity timings after the data-key change, the 15 October baselines, and the live test summaries.
