from sqlalchemy.orm import Session
from models import Finding, AssessmentHistory
import json
import random

def run_mock_scan(db: Session):
    db.query(Finding).delete()
    db.commit()

    findings = [
        Finding(
            cloud_provider="AWS",
            region="us-east-1",
            service_type="S3",
            resource_id="arn:aws:s3:::prod-customer-data-backup",
            finding_title="Public S3 Bucket (Over-permissive ACL)",
            why_it_matters="A public S3 bucket exposes sensitive data to the internet. Anyone can read, list, or download the contents without authentication.",
            evidence=json.dumps({"BlockPublicAcls": False, "BlockPublicPolicy": False, "Grantee": "AllUsers"}, indent=2),
            cis_benchmark="CIS AWS 1.4.0 - 2.1.1",
            is_compliant=False,
            risk_level="CRITICAL",
            remediation="Navigate to S3 Permissions. Enable 'Block all public access'."
        ),
        Finding(
            cloud_provider="AWS",
            region="Global",
            service_type="IAM",
            resource_id="arn:aws:iam::123456789012:user/admin-bot",
            finding_title="Root Account Access Keys Exist",
            why_it_matters="Root account access keys provide unrestricted access to the entire AWS environment and should never be used.",
            evidence=json.dumps({"AccessKeyActive": True, "LastUsed": "2024-04-10T15:20:00Z"}, indent=2),
            cis_benchmark="CIS AWS 1.4.0 - 1.4",
            is_compliant=False,
            risk_level="CRITICAL",
            remediation="Log in as Root. Delete the access keys immediately."
        ),
        Finding(
            cloud_provider="AWS",
            region="eu-central-1",
            service_type="EC2",
            resource_id="vpc-12345678",
            finding_title="Dangerous Security Group Rule (SSH Open)",
            why_it_matters="Port 22 (SSH) is exposed to the entire internet. Automated scanners can attempt to brute-force VMs.",
            evidence=json.dumps({"SecurityRule": "AllowSSH_All", "SourceAddressPrefix": "0.0.0.0/0", "DestinationPort": "22"}, indent=2),
            cis_benchmark="CIS AWS 1.4.0 - 5.2",
            is_compliant=False,
            risk_level="HIGH",
            remediation="Change Source from '0.0.0.0/0' to specific corporate IP addresses."
        ),
        Finding(
            cloud_provider="Azure",
            region="West Europe",
            service_type="EntraID",
            resource_id="tenant-id-xxx",
            finding_title="MFA Not Enforced for Admins",
            why_it_matters="Without MFA, compromised credentials will lead to immediate account takeover of highly privileged users.",
            evidence=json.dumps({"ConditionalAccessPolicies": "Missing MFA requirement for Global Admins"}, indent=2),
            cis_benchmark="CIS Microsoft Azure 1.3.0 - 1.1",
            is_compliant=False,
            risk_level="CRITICAL",
            remediation="Configure Entra ID Conditional Access to require MFA for all administrative roles."
        ),
        Finding(
            cloud_provider="AWS",
            region="ap-southeast-2",
            service_type="CloudTrail",
            resource_id="arn:aws:cloudtrail:ap-southeast-2:123456789012:trail/audit",
            finding_title="CloudTrail Log File Validation Disabled",
            why_it_matters="Without log file validation, there is no cryptographic guarantee that logs haven't been tampered with.",
            evidence=json.dumps({"LogFileValidationEnabled": False}, indent=2),
            cis_benchmark="CIS AWS 1.4.0 - 3.2",
            is_compliant=False,
            risk_level="MEDIUM",
            remediation="Enable log file validation in CloudTrail settings."
        )
    ]
    
    # Add random findings for visual chart population
    services = ["IAM", "S3", "EC2", "RDS", "KMS"]
    regions = ["us-east-1", "eu-central-1", "ap-southeast-2", "us-west-2", "Global"]
    
    for i in range(15):
        findings.append(Finding(
            cloud_provider="AWS",
            region=random.choice(regions),
            service_type=random.choice(services),
            resource_id=f"res-{i}",
            finding_title=f"Minor configuration drift {i}",
            why_it_matters="...",
            evidence="{}",
            cis_benchmark="CIS ...",
            is_compliant=False,
            risk_level=random.choice(["HIGH", "MEDIUM", "LOW"]),
            remediation="..."
        ))

    # Add passed resources for compliance score
    for i in range(120):
        findings.append(
            Finding(
                cloud_provider="AWS",
                region=random.choice(regions),
                service_type=random.choice(services),
                resource_id=f"resource-passed-{i}",
                finding_title="Resource Compliant",
                why_it_matters="",
                evidence="",
                cis_benchmark="",
                is_compliant=True,
                risk_level="PASSED",
                remediation=""
            )
        )

    db.add_all(findings)
    db.commit()

    # Calculate mock grade based on findings
    total = len(findings)
    passed = len([f for f in findings if f.is_compliant])
    compliance_pct = int((passed / total) * 100) if total > 0 else 0
    grade = "A" if compliance_pct > 90 else "B" if compliance_pct > 75 else "C" if compliance_pct > 60 else "D"
    
    # Save to history
    history = AssessmentHistory(
        provider="AWS",
        score_grade=grade,
        resources_scanned=total,
        status="Completed"
    )
    db.add(history)
    db.commit()
