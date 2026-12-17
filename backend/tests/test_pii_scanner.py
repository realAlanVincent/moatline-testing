from __future__ import annotations

from app.firewall.pii_scanner import scan_pii


def test_credit_card_detected_as_high_risk() -> None:
    result = scan_pii("Please charge card 4532-0151-1283-0366 for the invoice.")
    assert len(result.high_risk_hits) >= 1
    assert any(hit.entity_type == "CREDIT_CARD" for hit in result.high_risk_hits)
    assert result.risk_score >= 0.7
    for hit in result.high_risk_hits:
        assert "4532-0151-1283-0366" not in hit.snippet
        assert "*" in hit.snippet


def test_phone_and_ssn_detected_as_high_risk() -> None:
    result = scan_pii("My SSN is 412-88-3912 and phone is (415) 555-2671.")
    high_types = {hit.entity_type for hit in result.high_risk_hits}
    assert "US_SSN" in high_types
    assert "PHONE_NUMBER" in high_types
    assert result.risk_score >= 0.8


def test_person_and_email_are_contextual_low_risk() -> None:
    result = scan_pii("Please email Alice Chen at alice.chen@example.com about the Q3 report.")
    detected_types = {m.entity_type for m in result.matches}
    assert "EMAIL_ADDRESS" in detected_types or "PERSON" in detected_types
    assert result.high_risk_hits == []
    assert result.risk_score < 0.35


def test_clean_sql_query_has_no_pii() -> None:
    result = scan_pii("SELECT id, total_amount FROM orders WHERE status = 'shipped' LIMIT 10;")
    assert result.matches == []
    assert result.high_risk_hits == []
    assert result.risk_score == 0.0
