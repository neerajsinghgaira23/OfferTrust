from pathlib import Path

import pytest
from fastapi import Request

from app.core.config import Settings
from app.core.init_db import init_db_and_seed
from app.core.limiter import demo_rate_limiter, get_client_ip
from app.models.models import (
    BlacklistEntry,
    Company,
    ConsentGrant,
    Offer,
    User,
    Verification,
)


def test_idempotent_seed_execution(db_session):
    """Verify that running init_db_and_seed multiple times is safe and creates all sample data."""
    # First execution
    init_db_and_seed(db_session)

    # Second execution (idempotent)
    init_db_and_seed(db_session)

    # 1. Demo users for all 4 roles exist
    candidate = db_session.query(User).filter(User.email == "candidate@offertrust.demo").first()
    hr = db_session.query(User).filter(User.email == "hr@acme.com").first()
    company_admin = db_session.query(User).filter(User.email == "company_admin@acme.com").first()
    admin = db_session.query(User).filter(User.email == "admin@offertrust.demo").first()

    assert candidate is not None and candidate.role == "candidate"
    assert hr is not None and hr.role == "hr"
    assert company_admin is not None and company_admin.role == "company_admin"
    assert admin is not None and admin.role == "admin"

    # 2. Demo company exists
    company = db_session.query(Company).filter(Company.domain == "acme.com").first()
    assert company is not None and company.name == "Acme Technologies Inc."
    assert hr.company_id == company.id

    # 3. One VERIFIED offer with consent grant to demo HR
    verified_offer = db_session.query(Offer).filter(
        Offer.file_name == "Acme_Principal_Architect_Offer.pdf"
    ).first()
    assert verified_offer is not None
    assert verified_offer.status == "verified"
    assert verified_offer.trust_score >= 90.0
    assert verified_offer.verdict == "Likely Genuine"

    ver = db_session.query(Verification).filter(Verification.offer_id == verified_offer.id).first()
    assert ver is not None and ver.status == "authentic"
    assert ver.hmac_stamp is not None

    grant = db_session.query(ConsentGrant).filter(
        ConsentGrant.offer_id == verified_offer.id,
        ConsentGrant.grantee_email == "hr@acme.com",
    ).first()
    assert grant is not None
    assert grant.status == "granted"

    # 4. One FLAGGED "Likely Fake" offer with visible signals
    fake_offer = db_session.query(Offer).filter(
        Offer.file_name == "Apex_Global_Scam_Offer.txt"
    ).first()
    assert fake_offer is not None
    assert fake_offer.status == "flagged"
    assert fake_offer.verdict == "Likely Fake"
    assert fake_offer.trust_score <= 35.0
    assert "payment_request" in fake_offer.analysis_json

    # 5. One PENDING offer in the HR queue
    pending_offer = db_session.query(Offer).filter(
        Offer.file_name == "Acme_Senior_Backend_Offer.pdf"
    ).first()
    assert pending_offer is not None
    assert pending_offer.status == "pending"
    assert pending_offer.company_id == company.id

    # 6. One ACTIVE evidence-backed blacklist entry
    bl_entry = db_session.query(BlacklistEntry).filter(
        BlacklistEntry.identifier == "scam-careers-recruitment.com"
    ).first()
    assert bl_entry is not None
    assert bl_entry.is_active is True
    assert bl_entry.status == "active"
    assert bl_entry.evidence_count >= 1


def test_demo_rate_limiter_generous_threshold(client, db_session):
    """Verify demo endpoints use a generous limit (60/min) rather than strict login limit (5/min)."""
    init_db_and_seed(db_session)
    demo_rate_limiter.reset()

    # Fire 10 rapid demo logins — should all succeed without 429
    for i in range(10):
        res = client.post("/api/auth/demo/candidate")
        assert res.status_code == 200

    demo_rate_limiter.reset()


def test_production_secrets_validation_fails_fast():
    """Verify that in production mode, missing secrets fail fast with descriptive ValueError."""
    # Missing JWT_SECRET
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(
            ENVIRONMENT="production",
            JWT_SECRET="",
            ENCRYPTION_KEY="8LxjZAeFXawaf39uFsQtLEI7LbB-mbi0lvHBdfxqBSw=",
            VERIFICATION_SECRET="secure_prod_verification_secret_key_123",
        )

    # Missing ENCRYPTION_KEY
    with pytest.raises(ValueError, match="ENCRYPTION_KEY"):
        Settings(
            ENVIRONMENT="production",
            JWT_SECRET="secure_prod_jwt_secret_key_1234567890",
            ENCRYPTION_KEY="",
            VERIFICATION_SECRET="secure_prod_verification_secret_key_123",
        )

    # Insecure default VERIFICATION_SECRET
    with pytest.raises(ValueError, match="VERIFICATION_SECRET"):
        Settings(
            ENVIRONMENT="production",
            JWT_SECRET="secure_prod_jwt_secret_key_1234567890",
            ENCRYPTION_KEY="8LxjZAeFXawaf39uFsQtLEI7LbB-mbi0lvHBdfxqBSw=",
            VERIFICATION_SECRET="offertrust-dev-verification-secret-key-32chars",
        )

    # Clean startup without GEMINI_API_KEY
    valid_prod = Settings(
        ENVIRONMENT="production",
        JWT_SECRET="secure_prod_jwt_secret_key_1234567890",
        ENCRYPTION_KEY="8LxjZAeFXawaf39uFsQtLEI7LbB-mbi0lvHBdfxqBSw=",
        VERIFICATION_SECRET="secure_prod_verification_secret_key_123",
        GEMINI_API_KEY="",  # Optional
    )
    assert valid_prod.ENVIRONMENT == "production"
    assert valid_prod.GEMINI_API_KEY == ""


def test_client_ip_forwarded_header_resolution():
    """Verify get_client_ip resolves the leftmost forwarded IP behind reverse proxies."""
    scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"203.0.113.195, 10.0.0.1")],
        "client": ("10.0.0.1", 5000),
    }
    req = Request(scope)
    resolved_ip = get_client_ip(req)
    assert resolved_ip == "203.0.113.195"


def test_cookies_secure_in_production(client, db_session, monkeypatch):
    """Verify cookies have Secure flag when ENVIRONMENT is production."""
    init_db_and_seed(db_session)
    from app.core.config import settings
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    res = client.post("/api/auth/demo/candidate")
    assert res.status_code == 200

    cookie_headers = res.headers.get_list("set-cookie")
    for cookie in cookie_headers:
        assert "secure" in cookie.lower()


def test_dockerfile_and_render_config_compliance():
    """Verify Dockerfile and render.yaml match free tier requirements."""
    dockerfile_path = Path("Dockerfile")
    render_yaml_path = Path("render.yaml")
    dockerignore_path = Path(".dockerignore")

    assert dockerfile_path.exists()
    assert render_yaml_path.exists()
    assert dockerignore_path.exists()

    df_content = dockerfile_path.read_text(encoding="utf-8")
    assert "python:3.11-slim" in df_content
    assert "appuser" in df_content
    assert "USER appuser" in df_content
    assert "--proxy-headers" in df_content
    assert '--forwarded-allow-ips="*"' in df_content or "--forwarded-allow-ips" in df_content

    ry_content = render_yaml_path.read_text(encoding="utf-8")
    assert "runtime: docker" in ry_content
    assert "plan: free" in ry_content
    assert "healthCheckPath: /health" in ry_content
    assert "sync: false" in ry_content
    assert "DEMO_MODE" in ry_content
    assert "ENVIRONMENT" in ry_content

    di_content = dockerignore_path.read_text(encoding="utf-8")
    assert ".env" in di_content
    assert "*.db" in di_content
    assert "uploads/" in di_content
