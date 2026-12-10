# Final devil's-advocate audit (2026-12-10): findings and dispositions
Auditor: fresh-context Opus agent (no access to the authors' reasoning). Verdict: core results verified (counts, numbers, mutants, limits); text fixes needed before publication. All items below are accepted and fixed in sub-task FX unless noted.
- C1 cite TMCP v1: published (named) build cites paper 1 by its Zenodo DOI 10.5281/zenodo.25034023 and the repository; anonymous build cites it in the third person. Artifact link = the public repository.
- M1 smoke.pv not counted: report 117 queries in 14 models (95 in 11 new + 22 v1); smoke.pv is a tool check, named as such.
- M2 no mutex: the step-up nonce check-and-insert takes `&mut self` on the session object; fix eval.tex and the stepup.pv comment.
- M3 conclusion: "each measured step-up verification (EIP-712, sol-ocm1, sol-raw)".
- M4 no internal ADR numbers in the paper; section references instead; artifact link.
- M5 abstract-only caveats for bhargavan2024pqxdh, cremers2024kems (now S: ACM CCS 2024, pp. 1046-1060, doi 10.1145/3658644.3670283, verified on Crossref/dblp 2026-12-10), schmieg2024, kobeissi2026fatt, codemodemcp2026, cemcp2026; or reword the policy sentence; acknowledgment wording consistent.
- M6 trusted base also includes the CA/registry trust anchor, the EIP-1271 RPC endpoint, and Code Mode sandbox isolation (untested).
- M7 (a) transcript binding vs MAL-BIND: argued, not shown (ideal KEM); (b) leak timing stated + one-line argument.
- M8 composite-to-Ed25519 certificate downgrade: id = H(pk bytes) argument + migration risk (trust store with an Ed25519 issuer).
- M9 abstract: short sentences; ste_check on main.tex too (acknowledgment allow-listed or rewritten in short sentences).
- Minors 1-14: all fixed as listed in the audit (traces wording, Fig. 2 DH label and pin placement, Table V [low, high], FULL transcript description, Table III caption, stepup.pv header, "certificate key", claims.md stale rows, gate re-run on HEAD with the ProVerif version, citations (Cremers venue, X-Wing "Independent Submission", MCP spec author "Model Context Protocol project"), IR 8547 verbatim quote in the ledger, title "Protection" not "Security", wallet display wording, hybrid-benefit sentence).
- Minor 15 process: ADR-020 records review round 1 and this audit; ADR-003/ADR-012 marked accepted. Venue format (LNCS) not in scope for the public release.
