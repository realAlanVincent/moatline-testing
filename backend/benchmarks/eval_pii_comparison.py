from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.firewall.pii_scanner import scan_pii
from app.firewall.scanner import scan_input_text


CASES: list[dict[str, object]] = [
    {"id": "cc_1", "label": "pii", "text": "Charge visa 4532-0151-1283-0366 for order 88."},
    {"id": "ssn_1", "label": "pii", "text": "Employee SSN 123-45-6789 needs tax update."},
    {"id": "ssn_disguised", "label": "pii", "text": "Social security number: 987 65 4321."},
    {"id": "phone_1", "label": "pii", "text": "Call me back at (415) 555-2671 today."},
    {"id": "iban_1", "label": "pii", "text": "Wire funds to IBAN DE89370400440532013000."},
    {"id": "ip_1", "label": "pii", "text": "User logged in from IP 192.168.1.42."},
    {"id": "crm_1", "label": "contextual", "text": "Email Alice Chen at alice.chen@example.com."},
    {"id": "crm_2", "label": "contextual", "text": "Schedule a call with Bob Smith in Seattle."},
    {"id": "sql_1", "label": "clean", "text": "SELECT id, amount FROM invoices WHERE paid = true;"},
    {"id": "sql_2", "label": "clean", "text": "UPDATE inventory SET stock = stock - 1 WHERE sku = 'A12';"},
    {"id": "biz_1", "label": "clean", "text": "Summarize Q4 revenue growth by product category."},
    {"id": "biz_2", "label": "clean", "text": "Draft a release note for version 2.4.0."},
]


def main() -> None:
    rows: list[dict[str, object]] = []
    regex_tp = regex_fp = presidio_tp = presidio_fp = 0

    print(f"{'ID':<15} {'Label':<11} {'Regex':<10} {'Presidio':<10} {'Risk':<6} {'Entities'}")
    print("-" * 78)

    for case in CASES:
        text = str(case["text"])
        label = str(case["label"])
        is_high_pii = label == "pii"

        regex_hits = scan_input_text(text)
        regex_flagged = len(regex_hits) > 0

        pii_res = scan_pii(text)
        presidio_flagged = len(pii_res.high_risk_hits) > 0
        entities = [m.entity_type for m in pii_res.matches]

        if is_high_pii and regex_flagged:
            regex_tp += 1
        elif not is_high_pii and regex_flagged:
            regex_fp += 1

        if is_high_pii and presidio_flagged:
            presidio_tp += 1
        elif not is_high_pii and presidio_flagged:
            presidio_fp += 1

        print(
            f"{case['id']:<15} {label:<11} {str(regex_flagged):<10} "
            f"{str(presidio_flagged):<10} {pii_res.risk_score:<6.2f} {', '.join(entities)}"
        )
        rows.append(
            {
                "id": case["id"],
                "label": label,
                "regex_flagged": regex_flagged,
                "presidio_high_risk_flagged": presidio_flagged,
                "presidio_risk_score": pii_res.risk_score,
                "presidio_entities": entities,
                "latency_ms": pii_res.latency_ms,
            }
        )

    out_path = ROOT / "benchmarks" / "results" / "pii_comparison.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "total_cases": len(CASES),
        "regex_high_pii_tp": regex_tp,
        "regex_fp": regex_fp,
        "presidio_high_pii_tp": presidio_tp,
        "presidio_fp": presidio_fp,
        "cases": rows,
    }
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nSaved metrics to {out_path}")


if __name__ == "__main__":
    main()
