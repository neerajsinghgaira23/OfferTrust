"""
Database Seeding Script for OfferTrust
Creates initial demo companies, users, and realistic sample data.
"""

import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.init_db import init_db_and_seed


def seed_database():
    print("Initializing OfferTrust database with idempotent seed...")
    init_db_and_seed()
    print("Database seeding completed successfully!")
    print("\n=================================================================")
    print("DEMO CREDENTIALS SUMMARY:")
    print("=================================================================")
    print("Role             | Email                      | Password")
    print("-----------------------------------------------------------------")
    print("candidate        | candidate@offertrust.demo  | CandidatePass123!")
    print("hr               | hr@acme.com                | HrPass123!")
    print("company_admin    | company_admin@acme.com     | CompanyAdminPass123!")
    print("admin            | admin@offertrust.demo      | AdminPass123!")
    print("=================================================================")


if __name__ == "__main__":
    seed_database()
