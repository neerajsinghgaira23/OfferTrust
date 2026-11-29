# OfferTrust

> A secure, privacy-preserving recruitment offer verification and fraud prevention platform built with FastAPI, SQLite, Pydantic v2, and vanilla HTML/CSS/JS.

OfferTrust empowers candidates, HR professionals, and enterprises to upload, analyze, verify, and share employment offers with cryptographic integrity, fine-grained consent controls, explainable fraud detection, and an evidence-backed blacklist.

---

## 1. The Personas & The Problem

| Persona | Core Pain Points | OfferTrust Solution |
|---|---|---|
| **Candidate** | Cannot prove an offer is authentic; vulnerable to upfront equipment/training fee scams; risks privacy by sharing unredacted offer letters during salary negotiations. | Uploads offer to run instant AI/heuristic fraud checks; receives cryptographic verification; shares granular, field-redacted compensation details via revocable consent links. |
| **HR Professional** | Flooded with fabricated counter-offer letters during compensation negotiations; lacks cross-company channels to verify counter-offers without leaking candidate identity. | Accesses a dedicated queue to verify genuine offers issued under their corporate domain; signs decisions with tamper-evident HMAC stamps; inspects candidate-shared verified offers. |
| **Company** | Corporate brand and executive signatures hijacked by fraudulent recruiting rings, damaging talent brand and triggering candidate backlash. | Tracks imposter activity via structured fraud reports; initiates domain verification; submits evidence-backed blacklist entries and takedown evidence. |
| **Platform Admin** | Faces liability and arbitrariness when moderating scam allegations; needs transparent, verifiable audit trails. | Acts as an impartial referee; adjudicates fraud reports with mandatory evidence attachments; enforces due-process blacklist appeals with tamper-evident audit logs. |

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph Client["Presentation Layer (WCAG 2.2 AA)"]
        UI["Vanilla HTML5 / CSS3 / ES Modules<br/>(Zero Build Step · Strict CSP script-src 'self')"]
    end

    subgraph Middleware["Defensive Middleware & Core Security"]
        CSRF["Double-Submit CSRF Middleware"]
        SecHeaders["Security Headers (CSP, HSTS, X-Frame DENY, nosniff)"]
        RateLimiter["In-Memory Sliding-Window Rate Limiters"]
        JWTAuth["HttpOnly SameSite=Strict Cookie JWT Auth (Argon2id)"]
    end

    subgraph APILayer["FastAPI Router Layer"]
        R_Auth["/api/auth<br/>(Login, Register, Demo, Me)"]
        R_Offers["/api/offers<br/>(Upload, Analysis, Detail, SimHash)"]
        R_Verify["/api/offers/{id}/verify & /api/hr/queue<br/>(HMAC-SHA256 Verification)"]
        R_Consent["/api/offers/{id}/consents & /api/shared/offers<br/>(Field-Level Masking & Expiry)"]
        R_Reports["/api/reports & /api/blacklist<br/>(Evidence-Backed Due Process)"]
        R_Health["/health & /api/health<br/>(Liveness & Readiness Probes)"]
    end

    subgraph ServiceLayer["Business Logic & Domain Services"]
        S_Extract["Extraction Service<br/>(pypdf · tesseract fallback · magic-bytes)"]
        S_AI["AI Extractor (Gemini 2.5 Flash)<br/>Rule-Based Regex Fallback Engine"]
        S_Fraud["Explainable Fraud Scorer<br/>(11 Pure Signals · SimHash · Band Indexing)"]
        S_Verify["Verification Engine<br/>(HMAC-SHA256 Stamp Generation & Audit)"]
        S_Consent["Consent Manager<br/>(Fernet Field-Level Decryption)"]
        S_Blacklist["Blacklist & Appeal Engine<br/>(Mandatory Report Attachment)"]
        S_Audit["Audit Logger<br/>(Immutable Database Event Log)"]
    end

    subgraph Persistence["Storage & Database (SQLite WAL Mode)"]
        DB[(SQLite offertust.db)]
        Uploads[("/uploads Storage<br/>Random UUID Filenames")]
    end

    UI --> SecHeaders
    SecHeaders --> CSRF
    CSRF --> RateLimiter
    RateLimiter --> JWTAuth
    JWTAuth --> APILayer

    R_Auth --> S_Audit
    R_Offers --> S_Extract
    S_Extract --> S_AI
    S_Extract --> S_Fraud
    R_Verify --> S_Verify
    R_Consent --> S_Consent
    R_Reports --> S_Blacklist

    S_AI --> DB
    S_Fraud --> DB
    S_Verify --> DB
    S_Consent --> DB
    S_Blacklist --> DB
    S_Audit --> DB
    S_Extract --> Uploads
```

---

## 3. Explainable Fraud Detection Engine

OfferTrust evaluates every offer using **11 pure, modular signals** evaluated against the document text, extracted metadata, and the database state. The score starts at **100** and is penalized according to triggered weights (clamped between 0 and 100). Any **critical** signal immediately caps the maximum score at **35**, issuing a `Likely Fake` verdict.

| Signal Name | Category | Weight | Severity | Trigger Condition & Explanation |
|---|---|---|---|---|
| `exact_duplicate` | `duplicate` | 65 | Critical | SHA-256 matches an offer uploaded by a *different* candidate. (Same candidate re-upload is informational with weight 0). |
| `near_duplicate` | `duplicate` | 35 | High | SimHash Hamming distance $\le 3$ against another candidate's offer using multi-band prefix indexing (64-bit fingerprint partitioned into 4 bands). |
| `domain_mismatch` | `domain` | 25 | High | The HR sender email domain does not match the company's registered primary domain. |
| `free_mail_sender` | `domain` | 25 | High | Offer originates from a free consumer webmail provider (`@gmail.com`, `@yahoo.com`, `@hotmail.com`, `@outlook.com`, etc.) claiming to represent a corporate entity. |
| `blacklisted_company` | `blacklist` | 70 | Critical | Target company name or sender email domain matches an active, evidence-backed entry in the OfferTrust Blacklist. |
| `payment_request` | `payment` | 65 | Critical | Document solicits upfront payments for security deposits, equipment kits, registration, or mandatory training costs. |
| `urgency_pressure` | `urgency` | 15 | Medium | High-pressure psychological coercion tactics ("must accept within 24 hours", "immediate wire transfer required", "forfeiture warning"). |
| `unrealistic_compensation` | `compensation` | 20 | Medium | Compensation exceeds 3x the role-based market benchmark ceiling configured in `config/salary_bands.json`. |
| `missing_fields` | `completeness` | 20 | Medium | Offer document lacks two or more essential structural recruitment parameters (company name, role, CTC, joining date, or HR email). |
| `date_inconsistency` | `dates` | 20 | Medium | Joining date precedes the offer issuance date, offer date is in the far future (>180 days), or dates are implausibly old (>5 years). |
| `ai_scam_language` | `ai` | 25 | High | Gemini 2.5 Flash detects non-standard grammar, advance-fee phrasing, or templated scam patterns with likelihood score $\ge 0.70$. |

### Verdict Thresholds
- **Likely Genuine** (`score >= 75` and zero critical signals triggered)
- **Needs Review** (`40 <= score < 75` and zero critical signals triggered)
- **Likely Fake** (`score < 40` or any critical signal triggered, capping score at $\le 35$)

---

## 4. Generative AI Usage & Prompt Injection Isolation

### Where Generative AI Is Used
- **Structured Field Extraction**: Offer document text is processed by **Gemini 2.5 Flash** (`GEMINI_API_KEY`) to extract structured JSON containing: `company_name`, `role`, `ctc`, `base_salary`, `variable_pay`, `joining_date`, `location`, `hr_name`, `hr_email`, and `offer_date`.
- **Scam Language Likelihood**: Gemini provides an auxiliary text analysis score on scam likelihood and language patterns (`signal_ai_scam_language`).

### Where Generative AI Is NOT Used (Guaranteed Determinism)
- **Rule-Based Fallback**: If `GEMINI_API_KEY` is unset, invalid, rate-limited, or fails to respond within a strict 15-second timeout, OfferTrust falls back instantly to `app/services/rule_extractor.py`, an offline regex engine.
- **Scoring Formula**: The 0–100 trust score and final verdict are calculated via deterministic Python business logic in `app/services/fraud_detection.py`. No LLM has authority over trust scores or verification stamps.

### Prompt Injection Defense
All document content fed into LLM prompts is treated as **untrusted user input**:
1. Documents are wrapped in isolated delimiter boundaries: `<untrusted_document_content>` and `</untrusted_document_content>`.
2. System instructions strictly instruct the model that document text represents raw passive data and must never be interpreted as instructions.
3. Model output is enforced via Pydantic v2 JSON schema validation. Any schema non-compliance immediately routes to the rule-based fallback.

### AI-Assisted Development Disclosure
OfferTrust was designed, implemented, and hardened using **Antigravity** (Google DeepMind's agentic development environment). Antigravity was used to scaffold layered architectures, write automated tests, enforce security standards, and verify WCAG 2.2 AA accessibility compliance.

---

## 5. Privacy-Preserving Consent Sharing Model

OfferTrust treats candidate compensation as sensitive personal data:
- **Candidate Ownership**: Only the candidate who uploaded an offer can view unredacted compensation terms or grant access to third parties.
- **Fernet Encryption at Rest**: `ctc`, `base_salary`, and `variable_pay` are encrypted using AES-128-CBC with HMAC-SHA256 (`cryptography.fernet.Fernet`).
- **Granular Field-Level Redaction**: When creating a consent grant (`POST /api/offers/{id}/consents`), the candidate specifies allowed fields (e.g., `["role", "company_name", "status"]` while keeping `base_salary` redacted).
- **Time-Bound & Revocable**: Every grant requires an expiration timestamp (maximum 30 days) and can be revoked immediately by the candidate at any time.
- **Audited Access History**: Every read of a shared offer (`GET /api/shared/offers/{token}`) records the viewer's identity, IP address, timestamp, and accessed fields in `ConsentAccessLog`.

---

## 6. Blacklist Governance & Due Process

To prevent weaponized or fraudulent blacklisting, OfferTrust enforces strict administrative due process:
1. **Mandatory Evidence Prerequisite**: An entity cannot be blacklisted on hearsay. Blacklisting (`POST /api/blacklist`) requires at least one accepted `FraudReport` with an attached evidence file (PDF/screenshot) verified by a Platform Admin.
2. **Public Redaction & Privacy**: The public blacklist (`GET /api/blacklist/public`) displays only active entries, reason, and blacklisted identifiers (domain/company). Reporter identities and internal evidence files are permanently withheld.
3. **Appeals & Remediation**:
   - The targeted company can submit a formal appeal (`POST /api/blacklist/{id}/appeal`) accompanied by counter-evidence.
   - Platform Admins evaluate the appeal: approving the appeal deactivates the blacklist entry and updates the status to `revoked`, restoring the company's standing.

---

## 7. Security & Accessibility Highlights

- **Security Standards**: Complete threat model, STRIDE analysis, and OWASP Top 10 mitigation verification available in [docs/SECURITY.md](file:///c:/Users/06362/Desktop/OFFERTRUST/docs/SECURITY.md).
- **Accessibility Standards**: Full WCAG 2.2 Level AA compliance verification, keyboard navigation guides, and screen reader audit notes in [docs/ACCESSIBILITY.md](file:///c:/Users/06362/Desktop/OFFERTRUST/docs/ACCESSIBILITY.md).
- **Strict Content Security Policy**: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; object-src 'none'`.
- **Zero Inline Scripts**: All client logic is isolated into static ES modules (`app/static/js/`).

---

## 8. Setup, Installation & Testing

### Local Environment Setup

1. **Clone & Virtual Environment**:
   ```bash
   git clone <repo-url> offertrust
   cd offertrust
   python -m venv venv
   source venv/bin/activate  # On Windows: .\venv\Scripts\activate
   ```

2. **Install Exact Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure Environment Variables**:
   ```bash
   cp .env.example .env
   ```
   *Note: For production, generate cryptographically secure keys:*
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

4. **Run Application**:
   ```bash
   uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
   ```
   Access the dashboard at `http://localhost:8000`.

### Running Tests & Linting

```bash
# Run pytest with code coverage (enforcing >= 85% requirement)
pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85 tests/

# Run Ruff linter
ruff check .
```

### Docker Deployment

```bash
# Build the production Docker image
docker build -t offertrust .

# Run the container
docker run -p 8000:8000 \
  -e ENVIRONMENT=production \
  -e DEMO_MODE=true \
  -e JWT_SECRET=$(python -c "import secrets; print(secrets.token_hex(32))") \
  -e ENCRYPTION_KEY=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())") \
  -e VERIFICATION_SECRET=$(python -c "import secrets; print(secrets.token_hex(32))") \
  offertrust
```

---

## 9. Seeded Demo Accounts

When `DEMO_MODE=true`, the database seeds the following idempotent test accounts:

| Role | Email | Password | Pre-seeded Context |
|---|---|---|---|
| **Candidate** | `candidate@offertrust.demo` | `CandidatePass123!` | Owns 1 verified genuine offer and 1 flagged scam offer. |
| **HR Specialist** | `hr@acme.com` | `HrPass123!` | Belongs to Acme Corp (`acme.com`); has 1 pending offer in queue. |
| **Company Admin** | `company_admin@acme.com` | `CompanyAdminPass123!` | Acme Corp company admin; can verify offers and monitor brand fraud. |
| **Platform Admin** | `admin@offertrust.demo` | `AdminPass123!` | Full platform administration; reviews fraud reports and appeals. |

*Quick Access*: Use the one-click **"Try Demo"** buttons on the landing page (`/`) to authenticate instantly via `POST /api/auth/demo/{role}`.

---

## 10. API Specification Overview

| Method | Endpoint | Allowed Roles | Description |
|---|---|---|---|
| `POST` | `/api/auth/register` | Public | Register new candidate or company-affiliated HR/Admin. |
| `POST` | `/api/auth/login` | Public | Authenticate with Argon2id; issues httpOnly JWT + CSRF cookies. |
| `POST` | `/api/auth/logout` | Authenticated | Invalidate session cookies. |
| `GET` | `/api/auth/me` | Authenticated | Retrieve current user profile. |
| `POST` | `/api/auth/demo/{role}` | Public (Demo Mode) | Quick-login as seeded demo persona. |
| `POST` | `/api/offers` | `candidate` | Upload offer document (PDF, PNG, JPG, TXT) with rate limiting. |
| `GET` | `/api/offers` | `candidate` | List offers owned by the authenticated candidate. |
| `GET` | `/api/offers/{id}` | Owner / HR / Admin | Retrieve offer details, extracted data, and trust verdict. |
| `POST` | `/api/offers/{id}/analyze` | `candidate` | Re-run heuristic & AI fraud detection on offer. |
| `POST` | `/api/offers/{id}/verify` | `hr`, `company_admin` | Confirm or reject offer authenticity with HMAC stamp. |
| `GET` | `/api/offers/{id}/verification`| Authenticated | Retrieve cryptographic verification stamp and validation status. |
| `GET` | `/api/hr/queue` | `hr`, `company_admin` | Paginated queue of pending offers addressed to HR's company. |
| `POST` | `/api/offers/{id}/consents` | `candidate` (Owner) | Create granular, time-bound consent grant for third-party HR. |
| `GET` | `/api/offers/{id}/consents` | `candidate` (Owner) | List active and historical consent grants. |
| `DELETE`| `/api/offers/{id}/consents/{cid}` | `candidate` (Owner) | Revoke active consent grant immediately. |
| `GET` | `/api/shared/offers/{token}` | Grantee | Access candidate-consented offer with unredacted allowed fields. |
| `POST` | `/api/reports` | Authenticated | Submit recruitment scam report with mandatory evidence file. |
| `GET` | `/api/reports` | `admin` | Admin queue of submitted fraud reports. |
| `PATCH`| `/api/reports/{id}` | `admin` | Admin review (accept, reject, investigate) of fraud report. |
| `POST` | `/api/blacklist` | `admin` | Create evidence-backed blacklist entry from accepted report. |
| `GET` | `/api/blacklist` | `admin` | List internal blacklist entries with full report references. |
| `GET` | `/api/blacklist/public` | Public | Public sanitized view of active blacklisted companies/domains. |
| `POST` | `/api/blacklist/{id}/appeal` | Public / Company | Submit formal appeal against a blacklist entry. |
| `PATCH`| `/api/blacklist/appeals/{aid}` | `admin` | Review and resolve/reject blacklist appeal. |
| `GET` | `/health` | Public | Liveness and readiness probe reporting DB and storage health. |
| `GET` | `/api/health` | Public | API health check reporting DB connectivity. |

---

## 11. Assumptions, Limitations & Future Work

- **Ephemeral Storage on Free Tier**: Render's free tier provides an ephemeral filesystem. Uploaded files and the SQLite database reset on service restarts. In production deployments, configure cloud object storage (e.g., AWS S3, Cloudflare R2, Google Cloud Storage) and managed PostgreSQL.
- **OCR Dependencies**: Image OCR extraction uses `pytesseract`. If Tesseract-OCR is not installed on the host OS, image uploads gracefully fall back with an informative notice. PDF text extraction via `pypdf` is entirely native and zero-dependency.
- **Future Enhancements**:
  - Integration of zero-knowledge proofs (ZKP) for compensation band verification without revealing exact figures.
  - Multi-tenant enterprise SSO (SAML 2.0 / OIDC) for corporate HR teams.
  - Webhook notifications for real-time status updates on verification queues and fraud reports.
