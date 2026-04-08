"""
Tests for harveynash-azure-security-infra-poc
Azure Security & Infrastructure Platform — Harvey Nash (Public Sector)
"""

import pytest
from azure_security_infra import (
    # Component 1
    AzureSecurityPostureGate, AzureSecurityPosture,
    MIN_SECURE_SCORE_PCT, MIN_POLICY_COMPLIANCE_PCT, REQUIRED_DEFENDER_PLANS,
    # Component 2
    ZeroTrustReadinessValidator, ZeroTrustConfig,
    MIN_CA_POLICIES, REQUIRED_CA_CONDITIONS,
    # Component 3
    HybridInfrastructureSecurityChecker, HybridInfraConfig,
    MAX_CERT_EXPIRY_DAYS, MAX_PATCH_AGE_DAYS, MAX_PATCH_AGE_BLOCK_DAYS,
    # Component 4
    VulnerabilityRemediationTracker, VulnerabilityFinding,
    REMEDIATION_SLA,
    # Shared
    Status,
)


# ===========================================================================
# Component 1: AzureSecurityPostureGate
# ===========================================================================

class TestAzureSecurityPostureGate:

    def _posture(self, **kwargs):
        defaults = dict(
            subscription_id="sub-001",
            secure_score_pct=85.0,
            policy_compliance_pct=92.0,
            defender_plans_enabled=set(REQUIRED_DEFENDER_PLANS),
            key_vault_soft_delete=True,
            key_vault_purge_protection=True,
            key_vault_rbac_enabled=True,
            diagnostic_logs_enabled=True,
            security_contacts_configured=True,
            email_notifications_enabled=True,
        )
        defaults.update(kwargs)
        return AzureSecurityPosture(**defaults)

    def test_pass_strong_posture(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture())
        assert result.status == Status.PASS

    def test_block_low_secure_score(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(secure_score_pct=50.0))
        assert result.status == Status.BLOCK
        assert any("Secure score" in i for i in result.issues)

    def test_block_low_policy_compliance(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(policy_compliance_pct=60.0))
        assert result.status == Status.BLOCK
        assert any("Policy compliance" in i for i in result.issues)

    def test_block_missing_defender_plans(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(defender_plans_enabled={"Servers"}))
        assert result.status == Status.BLOCK
        assert any("Defender plans" in i for i in result.issues)

    def test_block_no_soft_delete(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(key_vault_soft_delete=False))
        assert result.status == Status.BLOCK
        assert any("soft delete" in i for i in result.issues)

    def test_block_no_purge_protection(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(key_vault_purge_protection=False))
        assert result.status == Status.BLOCK
        assert any("purge protection" in i for i in result.issues)

    def test_block_no_diagnostic_logs(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(diagnostic_logs_enabled=False))
        assert result.status == Status.BLOCK
        assert any("Diagnostic logs" in i for i in result.issues)

    def test_warn_no_rbac(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(key_vault_rbac_enabled=False))
        assert result.status == Status.WARN
        assert any("RBAC" in w for w in result.warnings)

    def test_warn_no_security_contacts(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(security_contacts_configured=False))
        assert result.status == Status.WARN

    def test_warn_no_email_notifications(self):
        gate = AzureSecurityPostureGate()
        result = gate.evaluate(self._posture(email_notifications_enabled=False))
        assert result.status == Status.WARN


# ===========================================================================
# Component 2: ZeroTrustReadinessValidator
# ===========================================================================

class TestZeroTrustReadinessValidator:

    def _config(self, **kwargs):
        defaults = dict(
            name="zt-prod",
            mfa_enforced_all_users=True,
            mfa_enforced_admins=True,
            pim_enabled=True,
            privileged_accounts_in_pim=8,
            total_privileged_accounts=10,
            conditional_access_policies=5,
            ca_conditions_covered=set(REQUIRED_CA_CONDITIONS),
            legacy_auth_blocked=True,
            guest_access_reviewed=True,
            network_segmentation_applied=True,
            lateral_movement_paths_mitigated=True,
        )
        defaults.update(kwargs)
        return ZeroTrustConfig(**defaults)

    def test_pass_full_zero_trust(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config())
        assert result.status == Status.PASS

    def test_block_admin_mfa_not_enforced(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(mfa_enforced_admins=False))
        assert result.status == Status.BLOCK
        assert any("admin" in i.lower() for i in result.issues)

    def test_block_legacy_auth_not_blocked(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(legacy_auth_blocked=False))
        assert result.status == Status.BLOCK
        assert any("Legacy" in i for i in result.issues)

    def test_block_insufficient_ca_policies(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(conditional_access_policies=1))
        assert result.status == Status.BLOCK
        assert any("CA policies" in i for i in result.issues)

    def test_block_missing_ca_conditions(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(ca_conditions_covered={"mfa_required"}))
        assert result.status == Status.BLOCK
        assert any("CA conditions" in i for i in result.issues)

    def test_block_low_pim_coverage(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(
            pim_enabled=True, privileged_accounts_in_pim=5, total_privileged_accounts=10
        ))
        assert result.status == Status.BLOCK
        assert any("PIM coverage" in i for i in result.issues)
        assert result.pim_coverage_pct == 50.0

    def test_warn_mfa_not_all_users(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(mfa_enforced_all_users=False))
        assert result.status == Status.WARN
        assert any("all users" in w for w in result.warnings)

    def test_warn_pim_not_enabled(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(pim_enabled=False))
        assert result.status == Status.WARN
        assert any("PIM" in w for w in result.warnings)

    def test_warn_guest_access_not_reviewed(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(guest_access_reviewed=False))
        assert result.status == Status.WARN

    def test_pim_coverage_100_pct(self):
        validator = ZeroTrustReadinessValidator()
        result = validator.validate(self._config(
            privileged_accounts_in_pim=10, total_privileged_accounts=10
        ))
        assert result.pim_coverage_pct == 100.0
        assert result.status == Status.PASS


# ===========================================================================
# Component 3: HybridInfrastructureSecurityChecker
# ===========================================================================

class TestHybridInfrastructureSecurityChecker:

    def _config(self, **kwargs):
        defaults = dict(
            hostname="dc01.corp.local",
            ad_replication_healthy=True,
            ad_privileged_group_members=3,
            max_allowed_da_members=5,
            pki_cert_expiry_days=90,
            patch_age_days=14,
            hypervisor_network_segmented=True,
            smb_v1_disabled=True,
            ntlm_restricted=True,
            local_admin_password_solution=True,
        )
        defaults.update(kwargs)
        return HybridInfraConfig(**defaults)

    def test_pass_secure_host(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config())
        assert result.status == Status.PASS

    def test_block_ad_replication_failed(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(ad_replication_healthy=False))
        assert result.status == Status.BLOCK
        assert any("replication" in i for i in result.issues)

    def test_block_excessive_da_members(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(ad_privileged_group_members=10, max_allowed_da_members=5))
        assert result.status == Status.BLOCK
        assert any("Domain Admins" in i for i in result.issues)

    def test_block_patch_age_too_old(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(patch_age_days=MAX_PATCH_AGE_BLOCK_DAYS))
        assert result.status == Status.BLOCK
        assert any("patch" in i.lower() for i in result.issues)

    def test_block_smb_v1_enabled(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(smb_v1_disabled=False))
        assert result.status == Status.BLOCK
        assert any("SMBv1" in i for i in result.issues)

    def test_block_hypervisor_not_segmented(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(hypervisor_network_segmented=False))
        assert result.status == Status.BLOCK
        assert any("Hypervisor" in i for i in result.issues)

    def test_warn_cert_expiring_soon(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(pki_cert_expiry_days=15))
        assert result.status == Status.WARN
        assert any("expires" in w for w in result.warnings)

    def test_warn_patch_age_approaching(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(patch_age_days=MAX_PATCH_AGE_DAYS))
        assert result.status == Status.WARN
        assert any("patch" in w.lower() for w in result.warnings)

    def test_warn_ntlm_not_restricted(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(ntlm_restricted=False))
        assert result.status == Status.WARN
        assert any("NTLM" in w for w in result.warnings)

    def test_warn_no_laps(self):
        checker = HybridInfrastructureSecurityChecker()
        result = checker.check(self._config(local_admin_password_solution=False))
        assert result.status == Status.WARN
        assert any("LAPS" in w for w in result.warnings)


# ===========================================================================
# Component 4: VulnerabilityRemediationTracker
# ===========================================================================

class TestVulnerabilityRemediationTracker:

    def _finding(self, **kwargs):
        defaults = dict(
            finding_id="CVE-2024-001",
            severity="high",
            cve_id="CVE-2024-1234",
            days_open=10,
            remediated=False,
            caf_control=None,
            patch_available=True,
            accepted_risk=False,
        )
        defaults.update(kwargs)
        return VulnerabilityFinding(**defaults)

    def test_pass_remediated_finding(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(remediated=True))
        assert result.status == Status.PASS
        assert result.sla_breached is False

    def test_pass_high_within_sla(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(severity="high", days_open=20))
        assert result.status == Status.PASS

    def test_block_critical_sla_breached(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(
            severity="critical", days_open=10, patch_available=True
        ))
        assert result.status == Status.BLOCK
        assert result.sla_breached is True
        assert any("patch" in i.lower() for i in result.issues)

    def test_block_high_sla_breached(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(severity="high", days_open=35))
        assert result.status == Status.BLOCK
        assert any("SLA" in i for i in result.issues)

    def test_block_caf_control_sla_breached(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(
            severity="high", days_open=35, caf_control="CAF-3.2.1"
        ))
        assert result.status == Status.BLOCK
        assert any("CAF" in i for i in result.issues)

    def test_warn_high_accepted_risk_sla_breached(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(
            severity="high", days_open=35, accepted_risk=True
        ))
        assert result.status == Status.WARN
        assert any("accepted risk" in w for w in result.warnings)

    def test_warn_medium_approaching_sla(self):
        tracker = VulnerabilityRemediationTracker()
        sla = REMEDIATION_SLA["medium"]
        result = tracker.evaluate(self._finding(severity="medium", days_open=sla - 7))
        assert result.status == Status.WARN
        assert any("days until SLA" in w for w in result.warnings)

    def test_warn_critical_no_cve_id(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(severity="critical", days_open=2, cve_id=None))
        assert result.status == Status.WARN
        assert any("CVE ID" in w for w in result.warnings)

    def test_compliance_summary_counts_correctly(self):
        tracker = VulnerabilityRemediationTracker()
        findings = [
            self._finding(finding_id="f1", remediated=True),
            self._finding(finding_id="f2", severity="high", days_open=35),
            self._finding(finding_id="f3", severity="medium", days_open=5),
        ]
        results = [tracker.evaluate(f) for f in findings]
        summary = tracker.compliance_summary(results)
        assert summary["total"] == 3
        assert summary["pass"] == 2  # remediated + medium within SLA
        assert summary["block"] == 1

    def test_pass_low_severity_within_sla(self):
        tracker = VulnerabilityRemediationTracker()
        result = tracker.evaluate(self._finding(severity="low", days_open=30))
        assert result.status == Status.PASS
