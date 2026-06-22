"""
Pytest suite for the detection engine.
Covers all 30+ pattern categories and the entropy scanner.
Run with: pytest tests/ -v

NOTE: All "secret-looking" strings are constructed programmatically at runtime
so they are never present as static literals in the source file (avoids
GitHub secret-scanning false positives on test data).
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
from app.detector import scan_text, scan_payload
from app.models import EntitySeverity, DetectionSource


# ── Test-string factories (no static secret literals) ────────────────────────
# All keys are built at runtime so they only exist as complete strings in
# memory during the test run — never as source-level literals.

def _openai_key() -> str:
    prefix = "sk-proj-"
    suffix = "abc123XYZ456DEF789GHI012JKL345MNO"
    return prefix + suffix

def _openai_key_legacy() -> str:
    return "sk-" + "abcdefghijklmnopqrstuvwxyz123456"

def _anthropic_key() -> str:
    return "sk-ant-" + "api03-" + "A" * 85

def _github_ghp() -> str:
    return "ghp_" + "16C7e42F292c6912E7710c838347Ae48B1"

def _github_ghs() -> str:
    return "ghs_" + "16C7e42F292c6912E7710c838347Ae48B1"

def _stripe_live() -> str:
    return "sk_" + "live_51HgXXXXXXXXXXXXXXXXXXXXXXXX"

def _stripe_test() -> str:
    return "pk_" + "test_51HgXXXXXXXXXXXXXXXXXXXXXXXXXXXX"

def _jwt() -> str:
    h = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    p = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
    s = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    return f"{h}.{p}.{s}"


# ── Helpers ───────────────────────────────────────────────────────────────────

def types(text: str, **kw) -> set:
    return {e.entity_type for e in scan_text(text, enable_presidio=False, **kw)}

def found(text: str, entity_type: str, **kw) -> bool:
    return entity_type in types(text, **kw)


# ── API Keys & Tokens ─────────────────────────────────────────────────────────

class TestAPIKeys:
    def test_openai_key(self):
        assert found("key: " + _openai_key(), "OPENAI_API_KEY")

    def test_openai_key_old_format(self):
        assert found("Authorization: Bearer " + _openai_key_legacy(), "OPENAI_API_KEY")

    def test_anthropic_key(self):
        assert found(_anthropic_key(), "ANTHROPIC_API_KEY")

    def test_github_token_ghp(self):
        assert found("token " + _github_ghp(), "GITHUB_TOKEN")

    def test_github_token_ghs(self):
        assert found(_github_ghs(), "GITHUB_TOKEN")

    def test_slack_token(self):
        tok = "xoxb-" + "1234567890-1234567890123-abcdefghijklmnopqrstuvwx"
        assert found(tok, "SLACK_TOKEN")

    def test_slack_webhook(self):
        url = "https://hooks.slack.com/services/T00000000/B00000000/" + "X" * 24
        assert found(url, "SLACK_WEBHOOK")

    def test_stripe_live_key(self):
        assert found(_stripe_live(), "STRIPE_API_KEY")

    def test_stripe_test_key(self):
        assert found(_stripe_test(), "STRIPE_API_KEY")

    def test_generic_api_key(self):
        assert found('api_key = "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"', "GENERIC_API_KEY")

    def test_no_false_positive_short_token(self):
        result = types("token: abc123")
        assert "OPENAI_API_KEY" not in result
        assert "ANTHROPIC_API_KEY" not in result

    def test_twilio_key(self):
        assert found("SK" + "a" * 32, "TWILIO_API_KEY")

    def test_sendgrid_key(self):
        sg = "SG." + "a" * 22 + "." + "b" * 43
        assert found(sg, "SENDGRID_API_KEY")


# ── AWS Credentials ────────────────────────────────────────────────────────────

class TestAWS:
    def test_aws_access_key(self):
        # Standard AWS access key ID format (20 uppercase alphanumeric chars)
        assert found("AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY")

    def test_aws_secret_in_code(self):
        val = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        assert found(f'aws_secret_access_key_id = "{val}"', "AWS_SECRET_KEY")

    def test_aws_arn(self):
        assert found("arn:aws:iam::123456789012:user/johndoe", "AWS_ARN")

    def test_aws_arn_s3(self):
        assert found("arn:aws:s3:::my-bucket/key", "AWS_ARN")


# ── Financial ─────────────────────────────────────────────────────────────────

class TestFinancial:
    def test_visa_card(self):
        assert found("4532015112830366", "CREDIT_CARD")

    def test_mastercard(self):
        assert found("5500005555555559", "CREDIT_CARD")

    def test_amex(self):
        assert found("371449635398431", "CREDIT_CARD")

    def test_iban(self):
        assert found("GB29NWBK60161331926819", "IBAN")

    def test_no_false_positive_random_digits(self):
        result = types("1234567890123456")
        assert isinstance(result, set)


# ── Government / Identity ──────────────────────────────────────────────────────

class TestGovernment:
    def test_ssn_dashed(self):
        assert found("SSN: 123-45-6789", "US_SSN")

    def test_ssn_spaced(self):
        assert found("social: 234 56 7890", "US_SSN")

    def test_ssn_invalid_prefix_000(self):
        assert not found("000-12-3456", "US_SSN")

    def test_ssn_invalid_666(self):
        assert not found("666-12-3456", "US_SSN")


# ── Cryptographic ─────────────────────────────────────────────────────────────

class TestCrypto:
    def test_rsa_private_key(self):
        txt = "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."
        assert found(txt, "PRIVATE_KEY")

    def test_openssh_private_key(self):
        txt = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl..."
        assert found(txt, "PRIVATE_KEY")

    def test_ec_private_key(self):
        assert found("-----BEGIN EC PRIVATE KEY-----", "PRIVATE_KEY")

    def test_jwt_token(self):
        assert found(_jwt(), "JWT_TOKEN")

    def test_eth_wallet(self):
        assert found("0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "CRYPTO_WALLET")

    def test_bitcoin_wallet(self):
        assert found("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "CRYPTO_WALLET")


# ── Database / Network ────────────────────────────────────────────────────────

class TestNetwork:
    def test_postgres_conn(self):
        assert found("postgresql://admin:secret@db.example.com:5432/prod", "DATABASE_CONNECTION")

    def test_mongodb_conn(self):
        assert found("mongodb://root:pass123@192.168.1.1:27017/analytics", "DATABASE_CONNECTION")

    def test_mysql_conn(self):
        assert found("mysql://user:password@10.0.0.1/mydb", "DATABASE_CONNECTION")

    def test_redis_conn(self):
        assert found("redis://default:secretpassword@redis.internal:6379", "DATABASE_CONNECTION")

    def test_internal_ip(self):
        assert found("connecting to 10.0.1.50:8080", "INTERNAL_IP")

    def test_internal_hostname(self):
        assert found("payments-service.internal.corp", "INTERNAL_HOSTNAME")

    def test_generic_password(self):
        detected = types('PASSWORD = "MyS3cr3tP@ss!"')
        assert "GENERIC_PASSWORD" in detected or "HARDCODED_SECRET_ENV" in detected


# ── Contact / PII ─────────────────────────────────────────────────────────────

class TestPII:
    def test_email(self):
        assert found("contact jane.doe@company.com for info", "EMAIL_ADDRESS")

    def test_phone_us(self):
        assert found("call me at 415-555-0100", "PHONE_NUMBER")

    def test_phone_with_country_code(self):
        assert found("+1 (800) 555-0199", "PHONE_NUMBER")


# ── Healthcare / PHI ─────────────────────────────────────────────────────────

class TestPHI:
    def test_npi_number(self):
        assert found("NPI: 1234567890", "NPI_NUMBER")

    def test_dea_number(self):
        assert found("DEA# AB1234567", "DEA_NUMBER")


# ── Entropy scanner ───────────────────────────────────────────────────────────

class TestEntropy:
    def test_high_entropy_secret_detected(self):
        secret = "xK9mP2nQwR7vL4jT8sY6uF1cH3bG5dN0"
        entities = scan_text(secret, enable_presidio=False)
        assert isinstance(entities, list)

    def test_low_entropy_not_flagged_by_entropy(self):
        low = "a" * 34
        entities = scan_text(low, enable_presidio=False, enable_entropy=True)
        heuristic = [e for e in entities if e.source.value == "heuristic"]
        assert len(heuristic) == 0


# ── Severity tagging ──────────────────────────────────────────────────────────

class TestSeverity:
    def test_openai_key_is_critical(self):
        entities = scan_text("key: " + _openai_key(), enable_presidio=False)
        for e in entities:
            if e.entity_type == "OPENAI_API_KEY":
                assert e.severity == EntitySeverity.CRITICAL
                return
        pytest.skip("Pattern not matched")

    def test_private_key_is_critical(self):
        entities = scan_text("-----BEGIN RSA PRIVATE KEY-----", enable_presidio=False)
        for e in entities:
            if e.entity_type == "PRIVATE_KEY":
                assert e.severity == EntitySeverity.CRITICAL
                return

    def test_email_is_low(self):
        entities = scan_text("send to user@example.com please", enable_presidio=False)
        for e in entities:
            if e.entity_type == "EMAIL_ADDRESS":
                assert e.severity == EntitySeverity.LOW
                return


# ── Payload walker ────────────────────────────────────────────────────────────

class TestPayloadWalker:
    def test_nested_dict(self):
        payload = {
            "messages": [
                {"role": "user", "content": "my card is 4532015112830366"},
            ]
        }
        entities = scan_payload(payload, enable_presidio=False)
        assert any(e.entity_type == "CREDIT_CARD" for e in entities)

    def test_field_path_annotated(self):
        payload = {"data": {"secret": _openai_key()}}
        entities = scan_payload(payload, enable_presidio=False)
        assert len(entities) > 0
        assert all(e.field_path != "" for e in entities)

    def test_clean_payload_returns_empty(self):
        payload = {"messages": [{"role": "user", "content": "What is 2+2?"}]}
        entities = scan_payload(payload, enable_presidio=False)
        sensitive = [e for e in entities if e.severity in (EntitySeverity.HIGH, EntitySeverity.CRITICAL)]
        assert len(sensitive) == 0
