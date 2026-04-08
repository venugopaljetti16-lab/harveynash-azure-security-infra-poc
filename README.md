# Azure Security & Infrastructure POC

**Role:** Senior Infrastructure & Cloud Engineer (Security) — 12-Month Contract, Outside IR35 (Harvey Nash, Edinburgh hybrid, public sector)
**Context:** Azure security hardening across hybrid estates — Defender for Cloud, EntraID, Zero Trust implementation, Cyber Essentials/CAF compliance, and hybrid infrastructure security for a public sector client

## What It Demonstrates

Four production-grade components for Azure security and hybrid infrastructure:

### 1. Azure Security Posture Gate
- Defender for Cloud score: BLOCK when secure score < 70%
- Policy compliance: BLOCK when compliance < 80%
- Required Defender plans: BLOCK on missing plans (Servers, StorageAccounts, KeyVaults, SqlServers)
- Key Vault soft delete: BLOCK when not enabled — irreversible deletion risk
- Key Vault purge protection: BLOCK when not enabled — purge attack vector
- Diagnostic logs: BLOCK when not enabled — audit trail gap
- RBAC enforcement: WARN when Key Vault uses access policies instead of RBAC
- Security contacts: WARN when not configured — incident notifications unrouted

### 2. Zero Trust Readiness Validator
- Admin MFA: BLOCK when not enforced for privileged accounts — critical identity risk
- Legacy authentication: BLOCK when not blocked — Conditional Access bypass risk
- Conditional Access policies: BLOCK when fewer than 3 CA policies configured
- CA conditions: BLOCK on missing required conditions (MFA, compliant device, sign-in risk)
- PIM coverage: BLOCK when < 80% of privileged accounts enrolled in PIM
- All-user MFA: WARN when not enforced for all users
- Guest access review: WARN when not reviewed
- Lateral movement: WARN when network segmentation paths not fully mitigated

### 3. Hybrid Infrastructure Security Checker
- AD replication: BLOCK when Active Directory replication is unhealthy
- Domain Admin membership: BLOCK when DA group exceeds configured limit
- Patch compliance: BLOCK when last patch > 90 days; WARN when > 30 days
- SMBv1: BLOCK when not disabled — WannaCry/NotPetya attack vector
- Hypervisor segmentation: BLOCK when VMs not on isolated VLANs
- PKI certificate expiry: WARN when cert expires within 30 days
- NTLM: WARN when not restricted — credential relay attack surface
- LAPS: WARN when not deployed — shared local admin passwords

### 4. Vulnerability Remediation Tracker
- Critical SLA (7 days): BLOCK when patch available and not applied > 3 days
- High SLA (30 days): BLOCK when open > 30 days without remediation or accepted risk
- CAF-linked findings: BLOCK when CAF control-linked finding breaches SLA
- Accepted risk handling: WARN instead of BLOCK when risk formally accepted
- Approaching SLA: WARN when medium/low finding within 14 days of breach
- CVE tracking: WARN when critical finding has no CVE ID assigned
- Compliance summary: aggregates pass/warn/block/SLA-breached counts

## Tech Stack

- **Python 3.9+** — pure Python, no external dependencies
- **pytest** — 40 tests, 100% pass rate

## Running Tests

```bash
pip install pytest
cd harveynash-azure-security-infra-poc
pytest tests/test_azure_security_infra.py -v
```

## Key Patterns

- Azure security posture validation using Defender for Cloud score, policy compliance, and Key Vault hardening gates
- Zero Trust readiness assessment covering MFA, PIM, Conditional Access, legacy auth blocking, and lateral movement
- Hybrid infrastructure security baseline enforcement: AD health, SMBv1, patch age, PKI, Hyper-V segmentation
- Vulnerability remediation SLA tracking with severity-based gates, CAF alignment, and compliance summary reporting
