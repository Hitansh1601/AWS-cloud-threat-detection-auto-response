# AWS-cloud-threat-detection-auto-response
Cloud-native SOAR pipeline: GuardDuty + EventBridge + Lambda auto-remediation | IAM misconfiguration + S3 exfiltration detection | 10 AWS services | MTTR &lt; 30s

# AWS Cloud Threat Detection & Automated Response System

[![AWS](https://img.shields.io/badge/Cloud-AWS-orange)](https://aws.amazon.com)
[![GuardDuty](https://img.shields.io/badge/Detection-GuardDuty-red)](https://aws.amazon.com/guardduty)
[![Lambda](https://img.shields.io/badge/Automation-Lambda%20%7C%20Python%203.12-blue)](https://aws.amazon.com/lambda)
[![SOAR](https://img.shields.io/badge/Pattern-SOAR-purple)](https://github.com/Hitansh1601/aws-cloud-threat-detection-auto-response)
[![Region](https://img.shields.io/badge/Region-ap--south--1%20Mumbai-green)](https://aws.amazon.com)

> Cloud-native SOAR pipeline: GuardDuty detects IAM misconfiguration attack on S3, EventBridge
> routes findings to SNS email alert + Lambda auto-remediation — MTTR reduced to < 30 seconds.

---

## Overview

This project implements a complete Security Orchestration, Automation and Response (SOAR)
pipeline on AWS using 10 native cloud security services. The system simulates the #1 cause
of cloud breaches: an EC2 instance with an over-permissive IAM role accessing sensitive S3 data.

**The pipeline detects, alerts, and remediates — fully automatically, in under 30 seconds.**

This maps directly to enterprise SOC environments:
- GuardDuty = Splunk/Microsoft Sentinel for threat detection
- EventBridge = SOAR playbook triggers
- Lambda = Automated response scripts

---

## Attack Scenario

```
Misconfigured EC2 (AmazonS3FullAccess IAM role)
    |
    | aws s3 ls s3://sec-lab-data          <- Reconnaissance
    | aws s3 cp s3://sec-lab-data/password.txt.txt .  <- Exfiltration
    |
    v
CloudTrail logs every API call (evidence)
VPC Flow Logs capture network traffic
    |
    v
GuardDuty ML analysis (10-15 min processing)
    |
    v
EventBridge rule fires on GuardDuty Finding
    |
    +---------- SNS Email Alert (< 60 seconds)
    |
    +---------- Lambda auto-remediate-ec2
                    |-- Detach insecure IAM role from EC2
                    |-- Block S3 public access
                    MTTR: < 30 seconds
```

---

## Services Used (10 AWS Services)

| Service | Purpose |
|---|---|
| EC2 | Victim instance with misconfigured IAM role |
| S3 | Sensitive data target (sec-lab-data) |
| IAM | Over-permissive role (AmazonS3FullAccess on EC2) |
| GuardDuty | ML-based threat detection — CloudTrail + VPC Flow Logs |
| CloudTrail | API audit log — forensic evidence of every S3 access |
| VPC Flow Logs | Network traffic forensics — source IP, ports, bytes |
| CloudWatch | Centralized monitoring dashboards and alarms |
| EventBridge | SOAR orchestration — routes findings to SNS + Lambda |
| SNS | Real-time email alerts to security team |
| Lambda (Python 3.12) | Automated remediation — detach IAM, block S3 |

---

## MITRE ATT&CK Mapping

| Phase | Technique ID | Technique |
|---|---|---|
| Discovery | T1619 | Cloud Storage Object Discovery |
| Collection | T1530 | Data from Cloud Storage |
| Exfiltration | T1537 | Transfer Data to Cloud Account |
| Initial Access | T1078 | Valid Accounts (IAM credential abuse) |

---

## Key Results

| Metric | Value |
|---|---|
| MTTR (automated) | < 30 seconds |
| Services integrated | 10 AWS services |
| GuardDuty findings generated | Real (from actual API calls, not mocked) |
| Lambda invocations | 1 confirmed (CloudWatch dashboard) |
| CloudTrail events captured | 50+ events including CreateTrail, S3 data events |
| Region | ap-south-1 (Mumbai) |

---

## Setup Steps

### Step 1: Create EC2 Victim Instance
```
AWS Console > EC2 > Launch Instance
Name: sec-lab-victim
AMI: Ubuntu 22.04 LTS
Instance type: t2.micro (free tier)
Key pair: victim1.pem
```

### Step 2: Create Insecure IAM Role
```
IAM > Roles > Create role > Trusted entity: EC2
Attach: AmazonS3FullAccess (intentionally over-permissive)
Name: EC2-S3-Insecure-Role
Attach role to sec-lab-victim EC2 instance
```

### Step 3: Create S3 Target Bucket
```bash
aws s3 mb s3://sec-lab-data --region ap-south-1
# Upload simulated sensitive files
echo 'DB_PASSWORD=supersecret123' > password.txt.txt
aws s3 cp password.txt.txt s3://sec-lab-data/
```

### Step 4: Enable Detection Stack
```bash
# CloudTrail
aws cloudtrail create-trail --name sec-lab-trail --s3-bucket-name sec-lab-logs
aws cloudtrail start-logging --name sec-lab-trail

# GuardDuty
aws guardduty create-detector --enable --region ap-south-1
```

### Step 5: Deploy Lambda + EventBridge
See [lambda/auto-remediate-ec2.py](lambda/auto-remediate-ec2.py) for the full Python 3.12 code.

EventBridge rule: GuardDuty Finding → Lambda (auto-remediate-ec2) + SNS (cloud-threat-alerts)

### Step 6: Run Attack Simulation
```bash
# SSH into EC2 victim instance
ssh -i victim1.pem ubuntu@<EC2_PUBLIC_IP>

# Reconnaissance
aws s3 ls s3://sec-lab-data --region ap-south-1

# Data exfiltration
aws s3 cp s3://sec-lab-data/password.txt.txt . --region ap-south-1

# Wait 10-15 minutes for GuardDuty to process and fire
```

---

## Screenshots

### EventBridge Pipeline — GuardDuty → Lambda + SNS
![EventBridge Pipeline](screenshots/response/25-eventbridge-full-pipeline.png)
*Visual diagram showing GuardDuty Finding → Lambda auto-remediate-ec2 + SNS cloud-threat-alerts*

### CloudWatch — Lambda Invocation Confirmed
![CloudWatch Dashboard](screenshots/monitoring/21-cloudwatch-lambda-triggered.png)
*Lambda Invocations: 1 — proves EventBridge triggered Lambda. NetworkOut spike = exfiltration. sec-lab-dashboard.*

### GuardDuty Findings
![GuardDuty Findings](screenshots/detection/20-guardduty-findings-active.png)
*Real GuardDuty findings generated from actual S3 API calls — not mocked data*

### Attack Simulation — S3 Reconnaissance
![Attack Recon](screenshots/attack-simulation/18-attack-s3-reconnaissance.png)
*aws s3 ls command on sec-lab-data — simulating attacker reconnaissance from EC2*

### Attack Simulation — Data Exfiltration
![Attack Exfil](screenshots/attack-simulation/19-attack-s3-exfiltration.png)
*aws s3 cp command downloading password.txt.txt — simulating data exfiltration*

### CloudTrail — Forensic API Evidence
![CloudTrail Events](screenshots/detection/24-cloudtrail-attack-api-events.png)
*CloudTrail capturing every API call — CreateTrail, StartLogging, S3 access events (forensic evidence)*

### Lambda Auto-Remediation Code
![Lambda Code](screenshots/response/16-lambda-function-deployed.png)
*Python 3.12 Lambda function deployed — detaches IAM role + blocks S3 on GuardDuty finding*

---

## Lessons Learned

1. **GuardDuty has a processing delay** — findings appear 10-15 minutes after the API calls, not
   instantly. This is important for MTTR calculations in cloud environments.

2. **CloudTrail is the forensic foundation** — every S3 GetObject, ListBucket call is logged with
   caller identity, timestamp, and source IP. Without CloudTrail, GuardDuty cannot detect S3 events.

3. **Lambda MTTR vs manual MTTR** — automated Lambda remediation completes in < 30 seconds.
   Manual incident response takes hours. This is the core value of SOAR pipelines.

4. **EventBridge is the orchestration glue** — a single rule routing one event to two targets
   (SNS + Lambda) replaces complex custom alerting infrastructure.

5. **CloudWatch proves the pipeline worked** — Lambda Invocations: 1 on the dashboard is
   objective proof that EventBridge triggered Lambda after GuardDuty fired.

---

## Future Improvements

- [ ] Add Terraform IaC for one-command deployment
- [ ] Expand Lambda to snapshot EC2 for forensic analysis before remediation
- [ ] Add GuardDuty Malware Protection for EC2 filesystem scanning
- [ ] Integrate AWS Security Hub for centralized finding management
- [ ] Add Macie for automatic S3 sensitive data classification

---

> ⚠️ **Security Note:** This is a controlled lab. The EC2 instance has been terminated and the S3
> bucket deleted after project completion. The insecure IAM role was intentionally created for
> demonstration purposes only. Never use AmazonS3FullAccess on production EC2 instances.

---

## Skills Demonstrated

`AWS GuardDuty` `Lambda` `EventBridge` `CloudTrail` `VPC Flow Logs` `SNS`
`IAM Security` `SOAR` `Cloud Incident Response` `Python 3.12` `MITRE ATT&CK`
`Automated Remediation` `Cloud Forensics` `Detection Engineering`

---
*Built by Hitansh Waghela | Computer Engineering, University of Mumbai*
*whitansh@gmail.com | [GitHub](https://github.com/Hitansh1601) | [LinkedIn](https://linkedin.com/in/hitansh-waghela-99554a274)*
