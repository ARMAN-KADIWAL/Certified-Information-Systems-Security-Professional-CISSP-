# CISSP Study Portfolio

<p align="center">
  <img alt="Security study" src="https://img.shields.io/badge/Focus-Information_Security-1F6FEB?style=for-the-badge" />
  <img alt="Eight domains" src="https://img.shields.io/badge/Study_Roadmap-8_Domains-0D9488?style=for-the-badge" />
  <img alt="In progress" src="https://img.shields.io/badge/Status-In_Progress-D97706?style=for-the-badge" />
  <img alt="Practical learning" src="https://img.shields.io/badge/Method-Notes_%2B_Practice-6E56CF?style=for-the-badge" />
</p>

A personal learning portfolio for the Certified Information Systems Security Professional (CISSP) body of knowledge. The goal is to connect security principles with practical engineering, cloud infrastructure, software development and risk-based decision-making.

**Study repository — not a claim of ISC2 certification or exam completion.** This is an independent learning project, not an official ISC2 resource.

[Study roadmap](#eight-security-domains) · [Progress](docs/PROGRESS.md) · [Practice workflow](#how-to-use-this-repository) · [References](docs/REFERENCES.md)

## Eight security domains

The folder structure follows the ISC2 exam outline effective April 15, 2024. ISC2 has announced a revised outline effective April 15, 2027. Review the official outline appropriate for your exam date.

| Domain | Study focus | Status |
|---|---|---|
| [01 · Security and Risk Management](domains/01-security-and-risk-management/) | Governance, ethics, policy, risk decisions, business continuity and security awareness. | In progress |
| [02 · Asset Security](domains/02-asset-security/) | Information classification, ownership, handling, retention and lifecycle protection. | Planned |
| [03 · Security Architecture and Engineering](domains/03-security-architecture-and-engineering/) | Secure design, trust boundaries, cryptography and system protection. | Planned |
| [04 · Communication and Network Security](domains/04-communication-and-network-security/) | Segmentation, secure protocols, network architecture and communications. | Planned |
| [05 · Identity and Access Management (IAM)](domains/05-identity-and-access-management/) | Identity lifecycle, authentication, authorization and least privilege. | Planned |
| [06 · Security Assessment and Testing](domains/06-security-assessment-and-testing/) | Assessment planning, control verification, testing and reporting. | Planned |
| [07 · Security Operations](domains/07-security-operations/) | Logging, incident response, recovery, operational controls and change management. | Planned |
| [08 · Software Development Security](domains/08-software-development-security/) | Secure development lifecycle, software risk, code review and security testing. | Planned |

## Practical lab portfolio

| Lab | Domain | Implementation status |
|---|---|---|
| [Lab 1 — Understanding Security Concepts](domains/01-security-and-risk-management/lab-01-understanding-security-concepts/) | 01 · Security and Risk Management | Four scripts locally executed; cloud verification pending |
| [Lab 2 — Security Governance and Risk Evaluation](domains/01-security-and-risk-management/lab-02-security-governance-and-risk-evaluation/) | 01 · Security and Risk Management | Three scripts locally executed; cloud verification pending |

## Repository structure

```text
CISSP study portfolio/
├── domains/
│   ├── 01-security-and-risk-management/
│   ├── 02-asset-security/
│   ├── 03-security-architecture-and-engineering/
│   ├── 04-communication-and-network-security/
│   ├── 05-identity-and-access-management/
│   ├── 06-security-assessment-and-testing/
│   ├── 07-security-operations/
│   └── 08-software-development-security/
├── docs/
│   ├── PROGRESS.md
│   ├── STUDY_METHOD.md
│   └── REFERENCES.md
├── templates/
│   ├── STUDY_NOTE.md
│   └── LAB_REPORT.md
├── .gitignore
└── README.md
```

Each domain has a learning outline, a suggested practical exercise and a checklist. Add actual study notes and verified lab reports in that domain when the work is performed. Empty placeholder files and fabricated screenshots are not needed.

## How to use this repository

1. Review the official exam outline and select a domain.
2. Write original notes in the relevant domain folder using the [study-note template](templates/STUDY_NOTE.md).
3. Connect the concepts to an authorized, isolated exercise using the [lab report template](templates/LAB_REPORT.md).
4. Record actual results, limitations and lessons learned.
5. Update the [progress tracker](docs/PROGRESS.md) only after completing the corresponding work.

Use synthetic data. Do not commit credentials, confidential materials, proprietary exam questions, exam dumps or restricted course content.

## Related engineering portfolio

[Python Deep Dive](https://github.com/ARMAN-KADIWAL/python-deep-dive) — 94 organized Python labs spanning automation, databases, networking, testing and application development.

## Official references

- [ISC2 CISSP exam outline](https://www.isc2.org/certifications/cissp/cissp-certification-exam-outline)
- [ISC2 certification information](https://www.isc2.org/certifications/cissp)
- [Upcoming 2027 outline update](https://www.isc2.org/insights/2026/11/cissp-exam-outline-update)

See [references and version notes](docs/REFERENCES.md) for scope.
