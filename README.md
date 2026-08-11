# 🛡️ CloudAegis - Advanced CSPM

CloudAegis is an enterprise-grade Cloud Security Posture Management (CSPM) application designed to audit AWS and Azure environments. 
It identifies critical misconfigurations, overly permissive IAM roles, and exposed storage assets, correlating them into an advanced analytical dashboard.

## 1. Problem Statement
Security teams are overwhelmed by raw JSON logs and alerts from cloud providers.
**CloudAegis solves this by providing a unified, visual pane of glass**. It transforms raw API configuration data into actionable insights, showing exactly which regions and services carry the most risk.

## 2. Architecture

```text
[AWS SDK / Azure SDK] (Simulated Scanner)
           │
           ▼
[FastAPI Backend] (Python Engine)
           │
           ├──> Writes multi-dimensional data (Region, Service, Compliance)
           │
           ▼
[SQLite / PostgreSQL] (SQLAlchemy ORM)
           │
           ├──> Serves structured analytical data
           │
           ▼
[React + Chart.js Frontend] (Advanced UI)
           │
           └──> Renders Donut Charts, Regional Bar Charts, and Risk Metrics
```

## 3. Threat Model

| Component | Detail |
| :--- | :--- |
| **Asset** | Cloud Storage (S3/Blob), IAM Principals, VPC/VNet Configurations |
| **Threat Actor** | Malicious Insiders, Opportunistic Scanners, Compromised CI/CD |
| **Attack Surface** | Publicly accessible storage URLs, Exposed RDP/SSH ports, Stale access keys |
| **Trust Boundary** | The perimeter between the Public Internet and the Cloud Virtual Network |
| **Risk** | Mass data exfiltration, compute hijacking (Cryptomining), complete tenant takeover |
| **Mitigation** | Continuous posture auditing, Least Privilege IAM policies (CloudAegis) |

## 4. Detection & Analytics Logic
CloudAegis goes beyond simple rule-matching by aggregating data into visual analytics:
- **Compliance Tracking:** Tracks the percentage of resources passing CIS Benchmarks.
- **Regional Risk:** Maps vulnerabilities to specific data centers (e.g., `eu-central-1`) to identify shadow IT deployments.
- **Service Hotspots:** Identifies which services (e.g., IAM vs S3) have the highest concentration of critical alerts.

## 5. Security Limitations
- **Read-Only Auditing:** CloudAegis is an auditing tool. It will not automatically patch resources.
- **Mock Data Engine:** For demonstration and safety purposes, the internal scanner utilizes a highly realistic mock engine rather than requiring live production AWS IAM credentials.

---
*Built to showcase Full-Stack Software Engineering, Cloud Security Architecture, and Advanced Data Visualization.*
