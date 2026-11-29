# OfferTrust Architecture & Security Design

## 1. Domain Models

- **User**: System identities categorized into four distinct roles:
  - `candidate`: Uploads offers, views their offer verification status, and manages consent grants.
  - `hr`: Submits offers for verification, views candidates with explicit consent, reports fraud.
  - `company_admin`: Manages company HR personnel, reviews company-wide offer verifications and reports.
  - `admin`: Platform-wide administrative capabilities, reviews fraud reports, manages blacklist entries, and monitors audit logs.
- **Company**: Represents hiring organizations. Includes verification status, domain constraints, and linked employees.
- **Offer**: Uploaded offer letters with metadata (company, candidate, role, dates, exact SHA-256 hash, SimHash fingerprint).
- **OfferCompensation**: Encrypted compensation details linked to offers using Fernet symmetric encryption.
- **Verification**: Status tracking of authenticity checks, matching confidence scores, and verification evidence.
- **ConsentGrant**: Granular, time-bound consent permissions allowing HR/companies to view candidate verified offers.
- **FraudReport**: Community and HR-submitted fraud complaints regarding fake offers, scams, or impersonation.
- **BlacklistEntry**: Evidence-backed registry of fraudulent recruiters, forged domains, or bad-actor entities.
- **AuditLog**: Append-only log recording actor, IP address, event type, resource ID, and tamper-resistant audit payload.

## 2. Security Controls

1. **Authentication**: Argon2id password hashing + JWT with expiration in `httpOnly`, `SameSite` cookies.
2. **Authorization**: Strict role-based dependencies applied to all routers.
3. **Data Protection**: Fernet encryption for monetary amounts and sensitive candidate compensation terms.
4. **Duplicate Protection**:
   - Level 1: Exact byte match using SHA-256.
   - Level 2: Near duplicate match using SimHash (64-bit Hamming distance).
5. **Anti-Tamper Audit Logging**: Every critical state transition and verification decision is recorded in `AuditLog`.
