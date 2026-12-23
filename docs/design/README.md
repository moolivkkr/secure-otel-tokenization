# Design documents

| Document | Audience | Files | State |
| --- | --- | --- | --- |
| Technical specification | Engineers and security reviewers building, running or auditing the system | [PDF](technical-specification.pdf), [Word](technical-specification.docx), [HTML](technical-specification.html), [Markdown](technical-specification.md) (source) | Current, 23 December 2026 |
| Proposal: two-way tokenization with workload identity | Decision makers (executive summary) and implementers (technical part) | [PDF](proposal.pdf) | Snapshot, 16 October 2026 |
| White paper: from regex redaction to authenticated tokenization | Platform, security and observability engineers | [PDF](white-paper.pdf) | Snapshot, 16 October 2026 |
| An Elastic HSM for Internal Zero Trust, executive summary | Decision makers for the internal certificate authority | [PDF](An%20Elastic%20HSM%20for%20Internal%20Zero%20Trust%20Executive%20Summary.pdf), 6 pages | Added 21 October 2026 |
| Attested Elastic HSM on AWS Nitro Enclaves, technical architecture | PKI and security engineers | [PDF](Attested%20Elastic%20HSM%20on%20AWS%20Nitro%20Enclaves.pdf), 24 pages | Added 21 October 2026 |

- **The proposal and the white paper predate December.** They describe data keys wrapped with X25519 and a key store still to be chosen. The specification has what was built since: a post-quantum wrap and reveal keys in AWS KMS.
- **The two HSM papers are about a related system, not this one.** They propose a signing service for the intermediate CA key, in AWS Nitro Enclaves, for the CA that also issues the certificates of telemetry agents. They are not needed to run anything in this repository.

## Change the specification

Edit `technical-specification.md`, then export all formats:

```sh
PLAYWRIGHT=<path to the playwright package> scripts/export-spec.py
```

This needs Docker (pandoc runs in a container), Node.js with Playwright and its Chromium, and the network for the fonts. The script also draws the pictures in [`diagrams`](diagrams): change a diagram in the script, not in the SVG file. The charts read [`../results/2026-10-16`](../results/2026-10-16).

Raw results: [October](../results/2026-10-16) (45-run load matrix, identity timings, live tests), [December](../results/2026-12-22) (load matrix in containers).

The specification started as a claude.ai document. The files here are now the source; the online copy was not updated.
