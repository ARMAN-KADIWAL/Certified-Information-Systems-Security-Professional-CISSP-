# Lab 2 — Security Governance and Risk Evaluation

Domain 01 — Security and Risk Management.

This educational lab evaluates synthetic vendor and vulnerability datasets using the supplied scoring heuristics, then creates a Markdown governance report. The final report generator was independently reconstructed after a truncated source.

## Run

From this lab directory:

```bash
mkdir -p reports
cd scripts
python3 third_party_risk_evaluator.py
python3 vulnerability_risk_assessor.py
python3 generate_governance_report.py
```

Python standard library only. The scripts expect the supplied CSV files in `data/` and create two JSON reports and one Markdown report in `reports/`.

## Verified sample results

All three scripts executed locally with exit code 0 and generated the expected reports.

- 5 vendors: 3 Medium, 2 Low; highest vendor score 49.6%.
- 8 vulnerabilities: 2 P1, 3 P2, 1 P3, 2 P4.
- Patches available for 6 findings; unavailable for 2.
- Average days open: 45.4 (not mean time to remediation).

## Scope and limitations

The records are synthetic examples, not verified CVE mappings or real vendor assessments. The tool processes existing CSV data; it does not scan systems. The risk weighting and thresholds are lab-specific heuristics, not an official CISSP or CVSS risk model. The input impact score is recorded but not included in the supplied composite formula. No actual policy, compliance, budget or KPI evidence was supplied, so those sections are marked not assessed. Cloud-lab execution remains unverified.
