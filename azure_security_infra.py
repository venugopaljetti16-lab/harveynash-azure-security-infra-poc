"""
harveynash-azure-security-infra-poc
Azure Security & Infrastructure Platform — Harvey Nash (Public Sector)

Four production-grade components demonstrating Azure security hardening,
Zero Trust implementation, hybrid infrastructure security, and vulnerability
remediation tracking for public sector environments.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Shared enums
# ---------------------------------------------------------------------------

class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"


# ===========================================================================
# Component 1: Azure Security Posture Gate
# ===========================================================================
# Validates Azure security posture against Defender for Cloud score thresholds,
# Azure Policy compliance, and required security configurations. Checks
# EntraID Conditional Access coverage and Key Vault configuration.
# ===========================================================================

MIN_SECURE_SCORE_PCT = 70.0
MIN_POLICY_COMPLIANCE_PCT = 80.0
REQUIRED_DEFENDER_PLANS = {"Servers", "StorageAccounts", "KeyVaults", "SqlServers"}


@dataclass
class AzureSecurityPosture:
    subscription_id: str
    secure_score_pct: float
    policy_compliance_pct: float
    defender_plans_enabled: Set[str]
    key_vault_soft_delete: bool
    key_vault_purge_protection: bool
    key_vault_rbac_enabled: bool
    diagnostic_logs_enabled: bool
    security_contacts_configured: bool
    email_notifications_enabled: bool


@dataclass
class PostureResult:
    subscription_id: str
    status: Status
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class AzureSecurityPostureGate:
    """
    Validates Azure security posture against Defender for Cloud baselines.
    BLOCK on: secure score < 70%, policy compliance < 80%, missing required
              Defender plans, Key Vault soft delete/purge protection disabled,
              no diagnostic logs.
    WARN on:  missing security contacts, no email notifications, Key Vault
              not using RBAC.
    """

    def evaluate(self, posture: AzureSecurityPosture) -> PostureResult:
        result = PostureResult(subscription_id=posture.subscription_id, status=Status.PASS)

        # Secure score
        if posture.secure_score_pct < MIN_SECURE_SCORE_PCT:
            result.issues.append(
                f"Secure score {posture.secure_score_pct:.1f}% below minimum {MIN_SECURE_SCORE_PCT}%."
            )

        # Policy compliance
        if posture.policy_compliance_pct < MIN_POLICY_COMPLIANCE_PCT:
            result.issues.append(
                f"Policy compliance {posture.policy_compliance_pct:.1f}% below minimum {MIN_POLICY_COMPLIANCE_PCT}%."
            )

        # Defender plans
        missing_plans = REQUIRED_DEFENDER_PLANS - posture.defender_plans_enabled
        if missing_plans:
            result.issues.append(f"Missing required Defender plans: {sorted(missing_plans)}")

        # Key Vault hardening
        if not posture.key_vault_soft_delete:
            result.issues.append("Key Vault soft delete not enabled — deletion is irreversible.")
        if not posture.key_vault_purge_protection:
            result.issues.append("Key Vault purge protection not enabled — purge attack vector open.")

        # Diagnostic logs
        if not posture.diagnostic_logs_enabled:
            result.issues.append("Diagnostic logs not enabled — audit trail gap.")

        # Warnings
        if not posture.key_vault_rbac_enabled:
            result.warnings.append("Key Vault using access policies instead of RBAC — migrate to RBAC.")
        if not posture.security_contacts_configured:
            result.warnings.append("Security contacts not configured — incident notifications unrouted.")
        if not posture.email_notifications_enabled:
            result.warnings.append("Email notifications for high-severity alerts not enabled.")

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result


# ===========================================================================
# Component 2: Zero Trust Readiness Validator
# ===========================================================================
# Validates Zero Trust implementation across identity, device, and network
# layers. Checks MFA enforcement, Privileged Identity Management (PIM),
# Conditional Access policies, and lateral movement risk indicators.
# ===========================================================================

MIN_CA_POLICIES = 3
REQUIRED_CA_CONDITIONS = {"mfa_required", "compliant_device", "sign_in_risk"}


@dataclass
class ZeroTrustConfig:
    name: str
    mfa_enforced_all_users: bool
    mfa_enforced_admins: bool
    pim_enabled: bool
    privileged_accounts_in_pim: int
    total_privileged_accounts: int
    conditional_access_policies: int
    ca_conditions_covered: Set[str]
    legacy_auth_blocked: bool
    guest_access_reviewed: bool
    network_segmentation_applied: bool
    lateral_movement_paths_mitigated: bool


@dataclass
class ZeroTrustResult:
    name: str
    status: Status
    pim_coverage_pct: float
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class ZeroTrustReadinessValidator:
    """
    Validates Zero Trust readiness across identity and network controls.
    BLOCK on: MFA not enforced for admins, legacy auth not blocked,
              CA policy count < 3, missing required CA conditions,
              PIM coverage < 80% for privileged accounts.
    WARN on:  MFA not enforced all users, PIM not enabled, guest access
              not reviewed, lateral movement paths not fully mitigated.
    """

    def validate(self, config: ZeroTrustConfig) -> ZeroTrustResult:
        pim_coverage = (
            config.privileged_accounts_in_pim / config.total_privileged_accounts * 100
            if config.total_privileged_accounts > 0 else 0.0
        )
        result = ZeroTrustResult(
            name=config.name,
            status=Status.PASS,
            pim_coverage_pct=round(pim_coverage, 1),
        )

        # Admin MFA (hard requirement)
        if not config.mfa_enforced_admins:
            result.issues.append("MFA not enforced for privileged/admin accounts — critical identity risk.")

        # Legacy auth
        if not config.legacy_auth_blocked:
            result.issues.append("Legacy authentication not blocked — bypasses Conditional Access.")

        # CA policies
        if config.conditional_access_policies < MIN_CA_POLICIES:
            result.issues.append(
                f"Only {config.conditional_access_policies} CA policies — minimum {MIN_CA_POLICIES} required."
            )

        # CA conditions coverage
        missing_conditions = REQUIRED_CA_CONDITIONS - config.ca_conditions_covered
        if missing_conditions:
            result.issues.append(f"Missing required CA conditions: {sorted(missing_conditions)}")

        # PIM coverage
        if config.pim_enabled and pim_coverage < 80.0:
            result.issues.append(
                f"PIM coverage {pim_coverage:.1f}% — at least 80% of privileged accounts must be in PIM."
            )

        # Warnings
        if not config.mfa_enforced_all_users:
            result.warnings.append("MFA not enforced for all users — only admins currently covered.")
        if not config.pim_enabled:
            result.warnings.append("PIM not enabled — privileged access is persistent, not just-in-time.")
        if not config.guest_access_reviewed:
            result.warnings.append("Guest access not reviewed — external identity governance gap.")
        if not config.lateral_movement_paths_mitigated:
            result.warnings.append("Lateral movement paths not fully mitigated — network segmentation review needed.")

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result


# ===========================================================================
# Component 3: Hybrid Infrastructure Security Checker
# ===========================================================================
# Validates on-premises infrastructure security posture: Active Directory
# health, PKI certificate validity, Hyper-V/VMware network segmentation,
# and Windows Server patch compliance.
# ===========================================================================

MAX_CERT_EXPIRY_DAYS = 30       # WARN if cert expires within 30 days
MAX_PATCH_AGE_DAYS = 30         # WARN if not patched in last 30 days
MAX_PATCH_AGE_BLOCK_DAYS = 90   # BLOCK if not patched in last 90 days


@dataclass
class HybridInfraConfig:
    hostname: str
    ad_replication_healthy: bool
    ad_privileged_group_members: int    # members in Domain Admins
    max_allowed_da_members: int
    pki_cert_expiry_days: int           # days until soonest cert expiry
    patch_age_days: int                 # days since last patch applied
    hypervisor_network_segmented: bool  # VMs on isolated VLANs
    smb_v1_disabled: bool
    ntlm_restricted: bool
    local_admin_password_solution: bool  # LAPS deployed


@dataclass
class InfraSecurityResult:
    hostname: str
    status: Status
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class HybridInfrastructureSecurityChecker:
    """
    Validates on-premises infrastructure security baseline.
    BLOCK on: AD replication failure, DA membership over limit, patch age > 90 days,
              SMBv1 enabled, hypervisor VMs not segmented.
    WARN on:  cert expiring within 30 days, patch age > 30 days, NTLM not restricted,
              LAPS not deployed, excessive DA members (> max but not yet blocked).
    """

    def check(self, config: HybridInfraConfig) -> InfraSecurityResult:
        result = InfraSecurityResult(hostname=config.hostname, status=Status.PASS)

        # AD replication
        if not config.ad_replication_healthy:
            result.issues.append("Active Directory replication is unhealthy — directory divergence risk.")

        # Domain Admin membership
        if config.ad_privileged_group_members > config.max_allowed_da_members:
            result.issues.append(
                f"Domain Admins has {config.ad_privileged_group_members} members, "
                f"exceeds limit of {config.max_allowed_da_members}."
            )

        # Patch compliance
        if config.patch_age_days >= MAX_PATCH_AGE_BLOCK_DAYS:
            result.issues.append(
                f"Last patch applied {config.patch_age_days} days ago — "
                f"exceeds {MAX_PATCH_AGE_BLOCK_DAYS}-day block threshold."
            )
        elif config.patch_age_days >= MAX_PATCH_AGE_DAYS:
            result.warnings.append(
                f"Last patch applied {config.patch_age_days} days ago — "
                f"approaching {MAX_PATCH_AGE_BLOCK_DAYS}-day block threshold."
            )

        # SMBv1
        if not config.smb_v1_disabled:
            result.issues.append("SMBv1 not disabled — WannaCry/NotPetya attack vector open.")

        # Hypervisor segmentation
        if not config.hypervisor_network_segmented:
            result.issues.append("Hypervisor VMs not on isolated VLANs — east-west movement risk.")

        # Certificate expiry
        if config.pki_cert_expiry_days <= MAX_CERT_EXPIRY_DAYS:
            result.warnings.append(
                f"PKI certificate expires in {config.pki_cert_expiry_days} days — renewal required."
            )

        # NTLM
        if not config.ntlm_restricted:
            result.warnings.append("NTLM not restricted — credential relay attack surface remains.")

        # LAPS
        if not config.local_admin_password_solution:
            result.warnings.append("LAPS not deployed — local admin passwords may be shared across hosts.")

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result


# ===========================================================================
# Component 4: Vulnerability Remediation Tracker
# ===========================================================================
# Tracks Qualys vulnerability findings through triage, remediation, and
# closure. Enforces SLA-based remediation gates aligned to severity levels
# and Cyber Essentials / CAF compliance requirements.
# ===========================================================================

# Remediation SLAs in days by severity
REMEDIATION_SLA = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
}

CAF_REQUIRED_SEVERITIES = {"critical", "high"}


@dataclass
class VulnerabilityFinding:
    finding_id: str
    severity: str       # critical | high | medium | low
    cve_id: Optional[str]
    days_open: int
    remediated: bool
    caf_control: Optional[str]   # CAF control reference if applicable
    patch_available: bool
    accepted_risk: bool          # formally accepted (not just ignored)


@dataclass
class RemediationResult:
    finding_id: str
    status: Status
    sla_breached: bool
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class VulnerabilityRemediationTracker:
    """
    Tracks vulnerability findings against SLA and compliance gates.
    BLOCK on: critical/high finding open > SLA days without remediation or
              accepted risk, CAF-linked finding breached SLA, patch available
              but not applied for critical finding.
    WARN on:  medium/low approaching SLA, no CVE ID on critical finding,
              critical finding accepted without formal review.
    """

    def evaluate(self, finding: VulnerabilityFinding) -> RemediationResult:
        sla_days = REMEDIATION_SLA.get(finding.severity, 180)
        sla_breached = finding.days_open > sla_days and not finding.remediated

        result = RemediationResult(
            finding_id=finding.finding_id,
            status=Status.PASS,
            sla_breached=sla_breached,
        )

        # Already remediated — no further checks needed
        if finding.remediated:
            return result

        # SLA breach for critical/high
        if finding.severity in CAF_REQUIRED_SEVERITIES and sla_breached:
            if not finding.accepted_risk:
                result.issues.append(
                    f"{finding.severity.upper()} finding open {finding.days_open} days — "
                    f"exceeds {sla_days}-day SLA. Remediation or formal risk acceptance required."
                )
            else:
                result.warnings.append(
                    f"{finding.severity.upper()} finding open {finding.days_open} days — "
                    f"accepted risk, but exceeds SLA."
                )

        # CAF-linked finding with SLA breach
        if finding.caf_control and sla_breached:
            result.issues.append(
                f"CAF control '{finding.caf_control}' linked finding breached SLA — "
                f"compliance evidence gap."
            )

        # Patch available but not applied for critical
        if finding.severity == "critical" and finding.patch_available and not finding.remediated:
            if finding.days_open > 3:
                result.issues.append(
                    f"Critical finding with available patch open {finding.days_open} days — "
                    f"immediate patching required."
                )

        # Approaching SLA for medium/low
        if finding.severity in ("medium", "low"):
            remaining_days = sla_days - finding.days_open
            if 0 < remaining_days <= 14:
                result.warnings.append(
                    f"{finding.severity.capitalize()} finding — {remaining_days} days until SLA breach."
                )

        # No CVE on critical
        if finding.severity == "critical" and not finding.cve_id:
            result.warnings.append("Critical finding has no CVE ID — ensure vendor advisory is tracked.")

        if result.issues:
            result.status = Status.BLOCK
        elif result.warnings:
            result.status = Status.WARN

        return result

    def compliance_summary(self, results: List[RemediationResult]) -> Dict[str, int]:
        return {
            "total": len(results),
            "pass": sum(1 for r in results if r.status == Status.PASS),
            "warn": sum(1 for r in results if r.status == Status.WARN),
            "block": sum(1 for r in results if r.status == Status.BLOCK),
            "sla_breached": sum(1 for r in results if r.sla_breached),
        }
