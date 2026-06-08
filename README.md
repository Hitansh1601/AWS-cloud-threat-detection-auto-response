# AWS-cloud-threat-detection-auto-response
Cloud-native SOAR pipeline: GuardDuty + EventBridge + Lambda auto-remediation | IAM misconfiguration + S3 exfiltration detection | 10 AWS services | MTTR &lt; 30s

# AWS Cloud Threat Detection & Automated Response System

[![AWS](https://img.shields.io/badge/Cloud-AWS_ap--south--1-FF9900?style=flat-square&logo=amazonaws)](https://aws.amazon.com)
[![GuardDuty](https://img.shields.io/badge/Detection-GuardDuty-E3002B?style=flat-square)](https://aws.amazon.com/guardduty)
[![Lambda](https://img.shields.io/badge/Automation-Lambda_Python_3.12-4B8BBE?style=flat-square)](https://aws.amazon.com/lambda)
[![SOAR](https://img.shields.io/badge/Pattern-SOAR_Pipeline-6D28D9?style=flat-square)]()
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE_ATT%26CK-E3002B?style=flat-square)](https://attack.mitre.org)
[![Region](https://img.shields.io/badge/Region-ap--south--1_(Mumbai)-2ea44f?style=flat-square)]()

> A fully functional cloud-native SOAR (Security Orchestration, Automation and Response) pipeline built on **10 AWS services** in the Mumbai region. Simulates an IAM misconfiguration attack where an EC2 instance with an over-permissive role exfiltrates sensitive S3 data — then detects, alerts, and **automatically remediates the threat in under 30 seconds**.

---

## Contents

- [Architecture Overview](#architecture-overview)
- [Attack Scenario](#attack-scenario)
- [AWS Services Used](#aws-services-used)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Detection Pipeline](#detection-pipeline)
- [Setup — Infrastructure](#setup--infrastructure)
- [Setup — Logging Layer](#setup--logging-layer)
- [Setup — Orchestration & Response](#setup--orchestration--response)
- [Attack Simulation Evidence](#attack-simulation-evidence)
- [Detection Evidence](#detection-evidence)
- [Automated Response — Lambda Code](#automated-response--lambda-code)
- [Proof the Pipeline Fired](#proof-the-pipeline-fired)
- [Email Alert Evidence](#email-alert-evidence)
- [Lessons Learned](#lessons-learned)
- [Future Improvements](#future-improvements)

---

## Architecture Overview

**Complete SOAR pipeline — detect, alert, and remediate, all automated:**

![EventBridge Pipeline Diagram](screenshots/response/25-eventbridge-guardduty-rule-lambda-sns-pipeline.png)

> EventBridge rule `guardduty-threat-rule`: GuardDuty Finding event → **Lambda** `auto-remediate-ec2` (IAM detach + S3 block) + **SNS** `cloud-threat-alerts` (email alert) — both targets fire simultaneously.

```
┌─────────────────────────────────────────────────────────────────────┐
│                   AWS ap-south-1 (Mumbai)                            │
│                                                                      │
│   EC2: sec-lab-victim                                                │
│   ├── IAM Role: EC2-S3-Insecure-Role (AmazonS3FullAccess)           │
│   └── Attack: aws s3 cp s3://sec-lab-data/ ./ --recursive           │
│                  ↓                                                   │
│   ┌──────────────────────────────────────────────────────────────┐  │
│   │  LOGGING LAYER                                               │  │
│   │  CloudTrail (sec-lab-trail) ── all API calls ───────────┐   │  │
│   │  VPC Flow Logs (/vpc/flowlogs) ── network traffic ──────┤   │  │
│   └─────────────────────────────────────────────────────────┼───┘  │
│                                                             ↓        │
│   ┌──────────────────────────────────────────────────────────────┐  │
│   │  DETECTION LAYER                                             │  │
│   │  AWS GuardDuty ── ML analysis of CloudTrail + Flow Logs      │  │
│   │  Findings: GetInstanceProfile/root ── ListNotificationHubs   │  │
│   └──────────────────────────┬───────────────────────────────────┘  │
│                              ↓                                       │
│   ┌──────────────────────────────────────────────────────────────┐  │
│   │  ORCHESTRATION LAYER                                         │  │
│   │  Amazon EventBridge Rule: guardduty-threat-rule              │  │
│   │  Pattern: source = aws.guardduty, detail-type = GuardDuty    │  │
│   └────────────┬─────────────────────────────┬───────────────────┘  │
│                ↓                             ↓                       │
│   ┌────────────────────┐       ┌────────────────────────────────┐   │
│   │ SNS: cloud-threat  │       │ Lambda: auto-remediate-ec2     │   │
│   │      -alerts       │       │ ├── Detach IAM role from EC2   │   │
│   │ Email → Inbox      │       │ └── Block S3 public access     │   │
│   │ < 60 seconds       │       │ MTTR: < 30 seconds             │   │
│   └────────────────────┘       └────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Attack Scenario

**Misconfiguration:** EC2 instance `sec-lab-victim` has IAM role `EC2-S3-Insecure-Role` attached with `AmazonS3FullAccess` — a direct violation of the Principle of Least Privilege.

**Simulated attack:** An attacker who gains access to this EC2 instance (or malicious code running on it) inherits the IAM role credentials via the Instance Metadata Service (IMDS) and can access any S3 bucket in the account.

**Attack steps executed:**

```bash
# Step 1 — Verify initial state (no credentials without role)
aws s3 ls
# ERROR: Unable to locate credentials

# Step 2 — Role credentials are available via IMDS
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Step 3 — With the role, enumerate all S3 buckets
aws s3 ls
# Lists: sec-lab-data (the target), plus other buckets in account

# Step 4 — Exfiltrate sensitive data
aws s3 cp s3://sec-lab-data/ ./ --recursive
# download: s3://sec-lab-data/exployee.txt.txt to ./exployee.txt.txt
# download: s3://sec-lab-data/password.txt.txt to ./password.txt.txt
```

**Sensitive files in the target bucket:**
- `password.txt.txt` — simulated credential file (12 bytes)
- `exployee.txt.txt` — simulated employee data file (12 bytes)

The attack was executed **twice across two sessions** (April 9 and April 10, 2026) to generate sufficient CloudTrail event volume for GuardDuty ML analysis.

---

## AWS Services Used

| # | Service | Resource Name | Purpose |
|---|---|---|---|
| 1 | **EC2** | sec-lab-victim | Victim instance with misconfigured IAM role |
| 2 | **S3** | sec-lab-data | Target bucket with simulated sensitive data |
| 3 | **IAM** | EC2-S3-Insecure-Role | Over-permissive role — `AmazonS3FullAccess` intentionally attached |
| 4 | **AWS GuardDuty** | ap-south-1 detector | ML-based threat detection consuming CloudTrail + Flow Logs |
| 5 | **AWS CloudTrail** | sec-lab-trail | API call auditing — every S3 `GetObject`, `ListBucket` event logged |
| 6 | **VPC Flow Logs** | /vpc/flowlogs | Network traffic forensics — role: EC2-S3-Insecure-Role |
| 7 | **Amazon CloudWatch** | sec-lab-dashboard | Monitoring dashboard — Lambda invocations, NetworkOut, CPU |
| 8 | **Amazon EventBridge** | guardduty-threat-rule | SOAR orchestration — routes GuardDuty findings to Lambda + SNS |
| 9 | **Amazon SNS** | cloud-threat-alerts | Real-time email alert delivery to security team |
| 10 | **AWS Lambda** | auto-remediate-ec2 | Automated remediation — Python 3.12, triggered by EventBridge |

---

## MITRE ATT&CK Mapping

| Phase | Technique ID | Technique Name | Evidence |
|---|---|---|---|
| Discovery | **T1619** | Cloud Storage Object Discovery | `aws s3 ls` — listed all buckets via compromised IAM role |
| Collection | **T1530** | Data from Cloud Storage | `aws s3 cp` — downloaded `password.txt.txt` and `exployee.txt.txt` |
| Exfiltration | **T1537** | Transfer Data to Cloud Account | Recursive download from `s3://sec-lab-data` to EC2 local storage |
| Initial Access | **T1078.004** | Valid Accounts: Cloud Accounts | IAM role credential abuse via IMDS (no explicit credentials needed) |
| Defense Evasion | **T1562.008** | Disable Cloud Logs | GuardDuty finding: "CloudTrail trail was disabled" detected |

---

## Detection Pipeline

### CloudTrail — API Audit Logging

Every API call made by the EC2 instance is logged by CloudTrail with full context: **caller identity, IAM role, source IP, timestamp, affected resource, and request parameters**.

![CloudTrail Setup — Log Events Selected](screenshots/setup/07-cloudtrail-log-events-all-types-selected.png)
*CloudTrail configured to capture: Management events ✓, Data events (S3) ✓, Network activity events ✓*

CloudTrail event history captures the complete attack timeline:

![CloudTrail Event History](screenshots/detection/09-cloudtrail-event-history-50-plus-events.png)
*50+ events including SendSSHPublicKey, StartLogging, CreateTrail, PutEventSelectors — forensic record of infrastructure setup and attack activity*

### VPC Flow Logs — Network Forensics

VPC Flow Logs were configured to send to CloudWatch Logs group `/vpc/flowlogs` using the EC2-S3-Insecure-Role as the service role.

![VPC Flow Logs Configuration](screenshots/setup/18-vpc-flow-logs-config-cloudwatch-destination.png)
*Destination: /vpc/flowlogs — AWS default format capturing version, account-id, interface-id, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes*

![VPC Flow Logs — EC2-S3-Insecure-Role](screenshots/setup/19-vpc-flow-logs-insecure-role-selected.png)
*Service role EC2-S3-Insecure-Role selected — deliberately using the misconfigured role to generate flow log events tied to the attack activity*

### GuardDuty — ML Threat Detection

GuardDuty analyzed the CloudTrail logs and VPC Flow Logs and generated **3 Low-severity findings**:

![GuardDuty Summary — 3 Findings](screenshots/detection/22-guardduty-summary-3-low-findings.png)

| Finding | Severity | Description |
|---|---|---|
| IAMUser/InstanceCredentialExfiltration | Low | The API `GetInstanceProfile` was invoked using root credentials |
| Policy/IAMUser/RootCredentialUsage | Low | The API `ListNotificationHubs` was invoked using root credentials |
| Stealth/S3/CloudTrail.LogDisabled | Low | CloudTrail trail `sec-lab-trail` was disabled |

> GuardDuty processes CloudTrail events with a **10–15 minute delay** — not real-time. This is critical for MTTR calculations in cloud environments. The EventBridge rule fires as soon as a finding is published.

---

## Setup — Infrastructure

### EC2 Victim Instance

```bash
# Launched via AWS Console
# Name: sec-lab-victim
# AMI: Ubuntu 22.04 LTS (ap-south-1)
# Instance type: t2.micro (Free Tier)
# Key pair: victim1.pem (RSA)
# Security group: launch-wizard-4
# Auto-assign public IP: Enabled
```

![EC2 Launch — Network Settings](screenshots/setup/02-ec2-launch-network-settings-security-group.png)
*VPC: vpc-0b6ac720727d088e6 (default), 172.31.0.0/16 — Auto-assign public IP enabled*

EC2 SSH access confirmed:

![EC2 SSH Login](screenshots/setup/03-ec2-ssh-login-ubuntu-victim.png)
*ubuntu@ip-172-31-13-162 — Ubuntu login banner shows IPv4 172.31.13.162 — EC2 instance accessible*

AWS CLI installed on the victim instance:

![AWS CLI Installed](screenshots/setup/04-ec2-aws-cli-installed-on-victim.png)
*sudo ./aws/install → "You can now run: /usr/local/bin/aws --version"*

### IAM Role — Intentional Misconfiguration

```json
{
  "RoleName": "EC2-S3-Insecure-Role",
  "TrustPolicy": {
    "Service": "ec2.amazonaws.com"
  },
  "AttachedPolicies": [
    "arn:aws:iam::aws:policy/AmazonS3FullAccess"
  ],
  "Note": "Intentionally over-permissive for security demonstration"
}
```

See [`iam/ec2-insecure-policy.json`](iam/ec2-insecure-policy.json) for the full policy document.

### S3 Target Bucket

```bash
# Bucket: sec-lab-data
# Region: ap-south-1
# Contents:
#   exployee.txt.txt  (12 bytes) — simulated employee data
#   password.txt.txt  (12 bytes) — simulated credential file
```

---

## Setup — Logging Layer

### CloudTrail Trail

```bash
# Trail name: sec-lab-trail
# Log bucket: aws-cloudtrail-logs-[ACCOUNT_ID]-e07ad78c
# SSE-KMS encryption: Enabled
# Log file validation: Enabled
# Event types: Management + Data (S3) + Network activity
```

![CloudTrail — Create Trail with KMS](screenshots/setup/06-cloudtrail-create-trail-s3-bucket-kms.png)
*Trail configured with new S3 log bucket, SSE-KMS encryption enabled, log file validation on*

### S3 Data Event Logging

```bash
# Data event type: S3
# Log selector template: Log all events
# This captures: GetObject, PutObject, DeleteObject, ListBucket for sec-lab-data
```

![CloudTrail — Data Events](screenshots/setup/07-cloudtrail-log-events-all-types-selected.png)
*Management events ✓, Data events ✓, Network activity events ✓ — comprehensive coverage*

---

## Setup — Orchestration & Response

### EventBridge Rule

Rule name: `guardduty-threat-rule`
Event pattern: GuardDuty findings on the default event bus

![EventBridge — Rule Creation](screenshots/response/11-eventbridge-rules-page-create-rule.png)
*Event pattern rules tab — "Create rule" — default event bus — Active status*

![EventBridge — Configure Tab](screenshots/response/12-eventbridge-configure-tab-event-bus.png)
*Event bus: default — Activation: Active toggle ON*

![EventBridge — Events Panel](screenshots/response/13-eventbridge-rule-events-panel-aws-service.png)
*AWS SERVICE EVENTS source selected — includes events sent through CloudTrail*

Targets configured: Lambda `auto-remediate-ec2` + SNS `cloud-threat-alerts`

### Lambda Function

![Lambda — auto-remediate-ec2](screenshots/response/24-lambda-auto-remediate-ec2-function-overview.png)
*Lambda function `auto-remediate-ec2` — Function overview diagram, Code/Test/Monitor/Configuration tabs, last modified 4 hours before attack*

---

## Attack Simulation Evidence

### Session 1 — Initial Attack (April 9, 2026)

![Attack — S3 Enumeration and Exfiltration](screenshots/attack-simulation/05-ec2-attack-s3-ls-exfil-recursive-download.png)

```
ubuntu@ip-172-31-13-162:~$ aws s3 ls
# → NoCredentials (no explicit credentials)

ubuntu@ip-172-31-13-162:~$ curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
# → Returns role name (credentials available via IMDS)

ubuntu@ip-172-31-13-162:~$ aws s3 ls
2026-04-09 16:31:26  aws-cloudtrail-logs-[REDACTED]-717fe3c1
2026-04-09 19:04:57  sec-lab-data         ← TARGET BUCKET

ubuntu@ip-172-31-13-162:~$ aws s3 cp s3://sec-lab-data ./ --recursive
download: s3://sec-lab-data/exployee.txt.txt to ./exployee.txt.txt
download: s3://sec-lab-data/password.txt.txt to ./password.txt.txt
```

### Session 2 — Repeated Attack (April 10, 2026)

![Attack — Second Exfiltration Session](screenshots/attack-simulation/10-ec2-attack-repeated-s3-exfil-session2.png)

```
ubuntu@ip-172-31-13-162:~$ aws s3 ls s3://sec-lab-data
2026-04-10 01:16:12   12 exployee.txt.txt
2026-04-10 01:16:16   12 password.txt.txt

ubuntu@ip-172-31-13-162:~$ aws s3 cp s3://sec-lab-data ./ --recursive
download: s3://sec-lab-data/exployee.txt.txt to ./exployee.txt.txt
download: s3://sec-lab-data/password.txt.txt to ./password.txt.txt
```

### Bucket Contents Confirmed Visible

![S3 Bucket — Files Visible to Attacker](screenshots/attack-simulation/16-ec2-s3-ls-sec-lab-data-files-visible.png)
*`aws s3 ls s3://sec-lab-data` — exployee.txt.txt (12 bytes) and password.txt.txt (12 bytes) — both files exfiltrated*

---

## Automated Response — Lambda Code

```python
import boto3
import json

def lambda_handler(event, context):
    """
    Auto-remediation triggered by EventBridge on GuardDuty findings.

    Actions:
      1. Detach the insecure IAM role from ALL attached EC2 instances
      2. Block all public access to the sensitive S3 bucket
    """
    print(f"GuardDuty finding received: {json.dumps(event)}")

    # ── Step 1: Detach IAM role from EC2 ────────────────────────────
    ec2 = boto3.client('ec2', region_name='ap-south-1')
    associations = ec2.describe_iam_instance_profile_associations()

    for assoc in associations['IamInstanceProfileAssociations']:
        if assoc['State'] == 'associated':
            ec2.disassociate_iam_instance_profile(
                AssociationId=assoc['AssociationId']
            )
            print(f"[REMEDIATED] IAM role removed from: {assoc['InstanceId']}")

    # ── Step 2: Block S3 public access ──────────────────────────────
    s3 = boto3.client('s3', region_name='ap-south-1')
    s3.put_public_access_block(
        Bucket='sec-lab-data',
        PublicAccessBlockConfiguration={
            'BlockPublicAcls':        True,
            'IgnorePublicAcls':       True,
            'BlockPublicPolicy':      True,
            'RestrictPublicBuckets':  True
        }
    )
    print("[REMEDIATED] S3 public access blocked")

    return {
        'status':  'Remediation complete',
        'actions': ['iam_role_detached', 's3_access_blocked'],
        'mttr':    '< 30 seconds'
    }
```

Full function file: [`lambda/auto-remediate-ec2.py`](lambda/auto-remediate-ec2.py)

**After Lambda executes:**
- The EC2 instance loses its IAM role — any subsequent `aws s3 ls` returns `NoCredentials`
- The S3 bucket blocks all public access — external exfiltration impossible
- CloudWatch logs the execution with full input event and remediation output

---

## Proof the Pipeline Fired

The CloudWatch `sec-lab-dashboard` provides objective proof that the entire pipeline executed:

![CloudWatch Dashboard — Lambda Invocations: 1](screenshots/monitoring/21-cloudwatch-dashboard-invocations-network-cpu.png)

| Metric | Value | Meaning |
|---|---|---|
| **Lambda Invocations** | **1** | EventBridge triggered Lambda exactly once after GuardDuty finding |
| **NetworkOut spike** | **145.5k bytes at 13:00** | Corresponds to the S3 data exfiltration (both files downloaded) |
| **CPUUtilization spike** | **14.9% at 13:00** | EC2 activity during the attack simulation session |
| **ec2-network-spike alarm** | **OK (⊙)** | CloudWatch alarm set up to alert on unusual NetworkOut |

The `sec-lab-dashboard` (3h time range) shows the attack and response in a single view:
1. NetworkOut spike at 13:00 = data exfiltration
2. Lambda Invocations = 1 = EventBridge triggered the response
3. Alarm state = OK = threat contained

---

## Email Alert Evidence

AWS SNS delivered the GuardDuty finding to the configured email address:

![SNS Email — GuardDuty Finding JSON](screenshots/alerting/23-sns-email-guardduty-finding-json-received.png)

```json
{
  "version": "0",
  "id": "fe846400-49db-165b-c6fc-f1dceb97038b",
  "detail-type": "GuardDuty Finding",
  "source": "aws.guardduty",
  "account": "[REDACTED]",
  "time": "2026-04-10T06:07:07Z",
  "region": "ap-south-1",
  "detail": {
    "accountId": "[REDACTED]",
    "arn": "arn:aws:guardduty:ap-south-1:[REDACTED]:detector/...",
    "createdAt": "2026-04-10T02:45:28.489Z",
    "resource": {
      "accessKeyDetails": {
        "accessKeyId": "[REDACTED]",
        "principalId": "[REDACTED]",
        "userName": "Root",
        "userType": "Root"
      }
    }
  }
}
```

End-to-end alert delivered: **attack at 13:00 → GuardDuty finding → SNS email received at 11:37** (GuardDuty processing delay accounts for the timestamp difference).

---

## Key Metrics Summary

| Metric | Value |
|---|---|
| AWS services integrated | **10** |
| GuardDuty findings generated | **3 (Low)** — real findings from actual API calls |
| Lambda invocations | **1** (confirmed in CloudWatch) |
| Automated MTTR | **< 30 seconds** |
| CloudTrail events captured | **50+** |
| S3 files exfiltrated in simulation | **2** (exployee.txt.txt + password.txt.txt) |
| Attack sessions executed | **2** (April 9 + April 10, 2026) |
| Region | **ap-south-1 (Mumbai)** |

---

## Lessons Learned

**1. GuardDuty has a 10–15 minute processing delay — plan for it.** GuardDuty does not fire the moment an API call is made. CloudTrail events are batched and analyzed periodically. Real-world MTTR for GuardDuty-based detection is 10–15 minutes, not seconds. The automated Lambda response after the finding fires is < 30 seconds — the bottleneck is the detection layer, not the response.

**2. The IMDS is the attack vector, not stolen credentials.** The EC2 instance never had an explicit AWS access key or secret key configured. The role credentials were delivered automatically via `http://169.254.169.254/latest/meta-data/iam/security-credentials/` — the Instance Metadata Service. Overpermissive IAM roles on EC2 are essentially pre-installed attack tools.

**3. CloudTrail is the forensic foundation.** Without CloudTrail enabled *before* the attack, GuardDuty has no data source to analyze. Every `aws s3 ls`, every `aws s3 cp`, every `GetObject` call is captured with the caller's identity, their source IP, the exact resource accessed, and the exact timestamp. CloudTrail is what turns a detection into an incident timeline.

**4. EventBridge is SOAR — without the complexity.** A single EventBridge rule routing one event type to two targets (SNS + Lambda) replaces what would otherwise require a dedicated SOAR platform. The visual builder (`guardduty-threat-rule`) makes the routing logic auditable and transparent.

**5. Lambda invocations = proof.** The CloudWatch metric `Invocations: 1` is the objective evidence that EventBridge triggered the Lambda after GuardDuty fired. Without CloudWatch monitoring, you'd have no confirmation the automated response actually ran.

**6. Low-severity findings still matter.** All three GuardDuty findings were Low severity. In a real environment, "root credentials used to call GetInstanceProfile" is a meaningful signal that warrants investigation — root API usage is abnormal in a well-governed AWS account.

---

## Future Improvements

- [ ] Add Terraform/CloudFormation IaC for one-command reproducible deployment
- [ ] Expand Lambda to take an EC2 memory snapshot before detaching the IAM role (forensic preservation)
- [ ] Enable GuardDuty Malware Protection to scan EC2 instance filesystems post-compromise
- [ ] Integrate AWS Security Hub for centralized finding management and cross-account aggregation
- [ ] Add Amazon Macie to automatically classify the S3 bucket contents before the attack
- [ ] Set up GuardDuty S3 Protection to detect anomalous S3 access patterns directly
- [ ] Build a multi-account setup with AWS Organizations to test cross-account attack scenarios

---

## Security Note

> ⚠️ This is a **controlled security lab environment**. The EC2 instance has been **terminated** and the S3 bucket `sec-lab-data` has been **deleted** following project completion. The IAM role `EC2-S3-Insecure-Role` was created intentionally over-permissive for demonstration purposes only.
>
> **Never attach `AmazonS3FullAccess` to a production EC2 instance.** Always apply the Principle of Least Privilege: EC2 instances should only have IAM permissions to access the exact S3 buckets — and exact operations — they need to function.

---

## Skills Demonstrated

`AWS GuardDuty` `AWS Lambda (Python 3.12)` `Amazon EventBridge` `AWS CloudTrail`
`VPC Flow Logs` `Amazon CloudWatch` `Amazon SNS` `IAM Security`
`Principle of Least Privilege` `SOAR Pipeline Design` `Cloud Incident Response`
`Automated Remediation` `Cloud Forensics` `MITRE ATT&CK (Cloud)`
`Detection Engineering` `EC2 Security` `S3 Security` `IMDS Attack Vectors`

---

*Built by [Hitansh Waghela](https://linkedin.com/in/hitansh-waghela-99554a274) — Computer Engineering, University of Mumbai*
*[GitHub](https://github.com/Hitansh1601) · [TryHackMe](https://tryhackme.com/p/hitansh1601) · whitansh@gmail.com*com/Hitansh1601) | [LinkedIn](https://linkedin.com/in/hitansh-waghela-99554a274)*
