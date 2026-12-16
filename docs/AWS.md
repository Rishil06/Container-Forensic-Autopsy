# AWS mode (optional)

## Status
**Implemented and tested on a real AWS account (free tier, region ap-south-1):**
S3 evidence storage (`evidence/storage.py::S3Storage`), versioned bucket, S3 Object Lock retention per object (Governance and Compliance), IAM policy with an explicit deny on delete for the collector, integrity verification against the bucket.

**Guidance only (not implemented, not tested):** CloudTrail, VPC Flow Logs, CloudWatch, Lambda, ECR. Lambda cannot see inside containers; use it only for post-ingest work.

The dashboard, API, agent and Falco still run on the Ubuntu host. Only the evidence files and the manifest are written to S3; the SQLite index stays local.

## What was tested (and what it showed)
| Test | Result |
|---|---|
| Full capture with `STORAGE_BACKEND=s3` (63 evidence records + 63 manifest entries in the bucket) | Verify: PASS, 63 VERIFIED |
| Collector key tries to delete an evidence object | Refused: AccessDenied (explicit deny) |
| Admin deletes a Governance-locked object from the console | **Succeeded** - admins hold the bypass permission. Governance protects against the collector and accidents, not against a privileged admin. |
| Verify that damaged case | Reports 62 VERIFIED, 1 MISSING (manifest entry), result FAIL - detected, not hidden |
| Admin tries to delete a Compliance-locked object | Refused: Access denied, even for the admin, until retention expires |

Trade-off: Governance can be undone by an admin; Compliance cannot be undone by anyone (including the account root) until retention ends, so use short retention while testing.

## 1. Bucket (Object Lock must be enabled at creation)
```bash
aws s3api create-bucket --bucket YOUR-EVIDENCE-BUCKET --region ap-south-1 \
  --create-bucket-configuration LocationConstraint=ap-south-1 --object-lock-enabled-for-bucket
aws s3api put-bucket-versioning --bucket YOUR-EVIDENCE-BUCKET --versioning-configuration Status=Enabled
aws s3api put-public-access-block --bucket YOUR-EVIDENCE-BUCKET --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```
(The tested bucket was created in the AWS console with Object Lock enabled; the commands above are the equivalent.)

## 2. IAM policy for the collector (no delete permission)
```json
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:ListBucket","s3:PutObjectRetention"],
  "Resource":["arn:aws:s3:::YOUR-EVIDENCE-BUCKET","arn:aws:s3:::YOUR-EVIDENCE-BUCKET/*"]},
 {"Effect":"Deny","Action":["s3:DeleteObject","s3:DeleteObjectVersion","s3:BypassGovernanceRetention"],
  "Resource":["arn:aws:s3:::YOUR-EVIDENCE-BUCKET/*"]}]}
```
The collector uses its own IAM user with only this policy. Keep admin credentials off the collector host.

## 3. Switch on
`.env`:
```
STORAGE_BACKEND=s3
S3_BUCKET=YOUR-EVIDENCE-BUCKET
S3_PREFIX=forensic-evidence
AWS_REGION=ap-south-1
S3_OBJECT_LOCK_MODE=GOVERNANCE      # or COMPLIANCE
S3_RETENTION_DAYS=30
```
Credentials: EC2 instance role, or `~/.aws/credentials` (needs a `[default]` header line) for the collector user.

## 4. Things to know
- Tests force local storage (`backend/tests/conftest.py`) so `pytest` never writes to the real bucket.
- S3 overwrites silently, so the code serialises ingest per case and writes the manifest entry only after the database insert succeeds (see docs/TESTING_FINDINGS.md).
- Cases created under one storage backend are not visible under the other; switching backends orphans older cases.
- Deleting in the S3 console with "Show versions" off only adds delete markers; versions remain under retention.
- Free-tier cleanup: empty and delete the bucket after retention expires, delete the collector access key, check Billing shows $0.00.

## 5. Infrastructure logs (guidance only)
Enable a CloudTrail trail and VPC Flow Logs; correlate with Falco manually by time window and ENI/IP. Confidence is limited: flow logs carry no container identity and aggregate over 1-10 minutes.
