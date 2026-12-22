import json
import sys
from pathlib import Path


def main():
    report_path = Path(
        sys.argv[1] if len(sys.argv) > 1
        else "trivy-results.json"
    )

    if not report_path.is_file():
        print("::error::Trivy JSON report was not found.")
        return 2

    try:
        with report_path.open(
            "r", encoding="utf-8-sig"
        ) as file:
            report = json.load(file)
    except (OSError, json.JSONDecodeError) as error:
        print(f"::error::Cannot read Trivy report: {error}")
        return 2

    if not isinstance(report, dict) or "Results" not in report:
        print("::error::Invalid Trivy JSON report.")
        return 2

    total = 0
    blocking = []

    for result in report.get("Results") or []:
        for vulnerability in (
            result.get("Vulnerabilities") or []
        ):
            total += 1

            severity = str(
                vulnerability.get("Severity") or "UNKNOWN"
            ).upper()

            cwe_ids = sorted({
                str(cwe).upper()
                for cwe in vulnerability.get("CweIDs") or []
                if cwe
            })

            is_critical = severity == "CRITICAL"
            has_cwe = bool(cwe_ids)

            if not is_critical and not has_cwe:
                continue

            reasons = []

            if is_critical:
                reasons.append("Critical severity")

            if has_cwe:
                reasons.append(
                    "CWE: " + ", ".join(cwe_ids)
                )

            blocking.append({
                "id": vulnerability.get(
                    "VulnerabilityID", "unknown"
                ),
                "package": vulnerability.get(
                    "PkgName", "unknown"
                ),
                "version": vulnerability.get(
                    "InstalledVersion", "unknown"
                ),
                "fixed": vulnerability.get(
                    "FixedVersion", "not specified"
                ),
                "severity": severity,
                "reason": "; ".join(reasons),
            })

    print(f"Trivy vulnerabilities processed: {total}")

    if blocking:
        print("\nSECURITY GATE: FAILED\n")

        for item in blocking:
            message = (
                f"{item['id']} | "
                f"{item['package']}@{item['version']} | "
                f"{item['severity']} | "
                f"{item['reason']} | "
                f"Fixed: {item['fixed']}"
            )

            print(f"::error title=Trivy Security Gate::{message}")

        print(f"\nBlocking findings: {len(blocking)}")
        return 1

    print("\nSECURITY GATE: PASSED")
    print("No Critical or CWE-classified findings detected.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
