#!/usr/bin/env python3
"""
Governance Report Generator
Populates the governance report template with assessment data
"""

import json
import re
from datetime import datetime, timedelta

class GovernanceReportGenerator:
    def __init__(self):
        from pathlib import Path
        self.root = Path(__file__).resolve().parent.parent
        self.reports = self.root / "reports"
        self.template = self.root / "templates" / "governance_report_template.md"

    def load_json(self, filename):
        with (self.reports / filename).open(encoding="utf-8") as file:
            return json.load(file)

    def replace_section(self, report, heading, content):
        level = len(heading.split()[0])
        pattern = (
            r"(?m)^" + re.escape(heading) +
            r"\s*\n[\s\S]*?(?=^#{1," + str(level) +
            r"} |\Z)"
        )
        return re.sub(pattern, lambda _: heading + "\n\n" + content + "\n\n", report)

    def generate_report(self):
        vendors = self.load_json("third_party_risk_assessment.json")
        vulnerabilities = self.load_json("vulnerability_assessment.json")

        vendor_list = vendors["vendor_assessments"]
        summary = vulnerabilities["summary"]
        counts = vendors["risk_summary"]
        total = vendors["total_vendors"]

        report = self.template.read_text(encoding="utf-8")

        rows = [
            "| Vendor risk category | Count | Percentage |",
            "|---|---:|---:|"
        ]
        for category in ("Critical", "High", "Medium", "Low"):
            count = counts.get(category, 0)
            percentage = count * 100 / total if total else 0
            rows.append(f"| {category} | {count} | {percentage:.1f}% |")

        executive = (
            f"- Vendors assessed: {total}\n"
            f"- Vulnerabilities assessed: {summary['total_vulnerabilities']}\n"
            f"- P1 vulnerabilities: {summary['priority_distribution'].get('P1 - Critical', 0)}\n"
            "- Overall governance maturity and compliance: Not assessed\n\n"
            + "\n".join(rows)
        )

        report = self.replace_section(report, "## Executive Summary", executive)

        vendor_rows = [
            f"- Total vendors assessed: {total}",
            f"- High or critical risk vendors: {counts.get('High', 0) + counts.get('Critical', 0)}",
            "",
            "| Vendor | Risk score | Category |",
            "|---|---:|---|"
        ]
        for vendor in vendor_list:
            vendor_rows.append(
                f"| {vendor['vendor_name']} | {vendor['risk_score']}% | "
                f"{vendor['risk_category']} |"
            )

        report = self.replace_section(
            report, "### 3. Third-Party Risk Management",
            "\n".join(vendor_rows)
        )

        vuln_rows = [
            f"- Total vulnerabilities: {summary['total_vulnerabilities']}",
            f"- Average days open: {summary['average_days_open']}",
            f"- Patches available: {summary['patch_status']['available']}",
            f"- Patches unavailable: {summary['patch_status']['not_available']}",
            "",
            "| Asset | Vulnerability | Risk score | Priority |",
            "|---|---|---:|---|"
        ]
        for vuln in vulnerabilities["vulnerabilities"]:
            vuln_rows.append(
                f"| {vuln['asset_name']} | {vuln['vulnerability_id']} | "
                f"{vuln['risk_score']}% | {vuln['priority']} |"
            )

        report = self.replace_section(
            report, "## Vulnerability Management Assessment",
            "\n".join(vuln_rows)
        )

        recommendations = vulnerabilities["recommendations"]
        actions = "\n".join(f"- {item}" for item in recommendations)
        report = self.replace_section(
            report, "## Recommendations and Action Plan",
            actions or "No recommendations generated."
        )

        # Do not invent compliance, budget, policy or KPI evidence.
        for heading in (
            "### 1. Security Policies and Procedures",
            "### 2. Risk Management Program",
            "## Compliance Assessment",
            "## Security Metrics and KPIs",
            "## Budget and Resource Requirements"
        ):
            report = self.replace_section(
                report, heading, "Not assessed in this sample-data exercise."
            )

        report = self.replace_section(
            report, "## Conclusion",
            "Review the vendor and vulnerability findings, validate the "
            "risk assumptions, and assign remediation owners."
        )

        replacements = {
            "[ORGANIZATION_NAME]": "Sample Organization",
            "[REPORT_DATE]": datetime.now().strftime("%Y-%m-%d"),
            "[ASSESSOR_NAME]": "ARMAN-KADIWAL",
            "[CONFIDENTIAL/INTERNAL/PUBLIC]": "TRAINING - SYNTHETIC DATA",
            "[VERSION_NUMBER]": "1.0",
            "[LINK_TO_THIRD_PARTY_ASSESSMENTS]": "[Vendor report](third_party_risk_assessment.json)",
            "[LINK_TO_VULNERABILITY_REPORTS]": "[Vulnerability report](vulnerability_assessment.json)"
        }

        # Replace original placeholders in a single pass to preserve Markdown links.
        report = re.sub(
            r"\[[A-Z][A-Z0-9_/]*\]",
            lambda match: replacements.get(match.group(), "Not assessed"),
            report
        )

        output = self.reports / "governance_assessment_report.md"
        output.write_text(report, encoding="utf-8")
        print(f"Governance report generated: {output}")
        return output


def main():
    generator = GovernanceReportGenerator()

    try:
        generator.generate_report()
    except (OSError, ValueError, KeyError) as error:
        print(f"Report generation failed: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
