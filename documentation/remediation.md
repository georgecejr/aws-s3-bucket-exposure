# Remediation

Ordered the way a platform team would take it. Containment first, then the design that makes the same file layout impossible, then the telemetry that would have shown it.

The controls below are the ones this bucket, these keys, and this card file call for.

## 1. Contain

Do these before rewriting the architecture.

- Disable the access keys for `pam-test` and `it-admin`. In IAM, key disable is immediate; deletion can follow after the CloudTrail review. Rotate anything else those users can mint (additional keys, registered MFA devices, console passwords).
- Reset the passwords in the export: the database account, the out-of-band management account, the backup portal, Microsoft 365, and Jira. Prefer a forced reset from the identity provider where one exists, and check those systems for sign-ins from the time the object was readable.
- Remove `shared/hl_migration_project.zip`, `migration-files/test-export.xml`, `migrate_secrets.ps1`, and `admin/website_transactions_export.csv` from the bucket. If versioning is on, delete the versions as well, or the previous version remains readable under the same policy.
- Turn on S3 Block Public Access at the account and on this bucket. The four settings are `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`. `RestrictPublicBuckets` makes an existing `Principal: "*"` statement stop granting anonymous access while the policy is still being edited. Confirm with an unsigned list and an unsigned get after the change. Both should fail.
- Open a CloudTrail review for both access key ids: `GetCallerIdentity`, `AssumeRole`, `GetBucketPolicy`, and any data events that exist. The object reads will be missing if data events were off. Record that gap in the ticket so "no GetObject events" is not written down as "no one downloaded the file."

## 2. Split the bucket's jobs

This bucket was doing three jobs.

| Job | Where it belongs |
|---|---|
| Public website | A site bucket, or CloudFront in front of a private bucket |
| Secrets migration | A private staging bucket in the security account, then Secrets Manager, then delete the source |
| Cardholder data | A dedicated data account, tokenized, with the CVV never written |

One bucket policy cannot express three trust models cleanly. The public read that the website needs is the same effect that published the archive, because both objects lived under principals of `*`.

## 3. Serve the site without a public bucket

Block Public Access stays on. CloudFront uses origin access control, and the bucket policy trusts that distribution only.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowCloudFrontRead",
      "Effect": "Allow",
      "Principal": { "Service": "cloudfront.amazonaws.com" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::SITE_BUCKET/*",
      "Condition": {
        "StringEquals": {
          "AWS:SourceArn": "arn:aws:cloudfront::794929857501:distribution/DISTRIBUTION_ID"
        }
      }
    }
  ]
}
```

There is no `Principal: "*"`, no `shared/*`, and no list permission for the public. The site bucket's inventory is `index.html` and `static/`. A CI check can reject a deploy that uploads any other prefix.

## 4. Replace the two IAM users

`pam-test` and `it-admin` are long-lived users whose keys were stored in objects. The replacement is a role.

- The migration job assumes a role via the pipeline's identity. The role can read the staging prefix and can `secretsmanager:CreateSecret` and `secretsmanager:PutSecretValue` on a name prefix. It cannot read `admin/`.
- Human admin work goes through IAM Identity Center, with short-lived credentials and MFA. An access key in a PowerShell file is the pattern this incident reused.
- Permission sets name the prefixes they need. A statement called "except admin" is replaced by a resource that is the prefix itself.
- Access Analyzer on the account, and the credential report, should show no active key older than the rotation standard for any user that still exists. The destination is for these two users to have no access keys at all.

The migration script can keep its retry logic. It should call `New-SECSecret` with credentials from the assumed role, and it should fail the build if a static key is present in the file. A secret scanner in CI (`gitleaks` or an equivalent) is the check that catches the next `migrate_secrets.ps1` before it is zipped into a bucket.

## 5. Payment data

This file stores the CVV, the PAN in clear text, and an application password on the same row.

- Stop writing it. PCI DSS requirement 3.3.1: sensitive authentication data, including the CVV, is not retained after authorization, including when encrypted.
- PCI DSS requirement 3.5.1: the PAN is unreadable wherever it is stored. A clear-text CSV fails that on its own.
- Tokenize at the processor. The development account should hold tokens or nothing.
- The column set also stores an application password beside the card. That is a second secret class in a file already in PCI scope. Passwords belong in the identity store.
- A copy of this file in a development bucket pulls that bucket, the IAM users who can read it, and any backup of the bucket into cardholder-data scope. Scope reduction is the reason the file should not be there.

Deletion and key disablement close the immediate exposure. The requirement numbers are why the cardholder file outranks every other object in the bucket.

## 6. Keep Block Public Access on

An SCP in the organization denies `s3:PutAccountPublicAccessBlock` and `s3:PutBucketPublicAccessBlock` when the request would set any of the four flags to false. A break-glass role in the security account is the exception, and its use is its own alert.

Account-level Block Public Access is the default for new accounts. This bucket shows why a development account is included, not exempted. The public statements were on a bucket whose name begins with `dev`.

## 7. See the next one

| Control | What it would have shown |
|---|---|
| S3 Block Public Access, account and bucket | The anonymous list and the anonymous get would have failed |
| IAM Access Analyzer for S3 | A public-read finding on `shared/*` and on the bucket list |
| AWS Config `s3-bucket-level-public-access-prohibited` and `s3-account-level-public-access-blocks-periodic` | The account and the bucket drifting from Block Public Access |
| AWS Config `access-keys-rotated` | Keys old enough to have been baked into a script |
| GuardDuty S3 protection, `Policy:S3/BucketAnonymousAccessGranted` | The public policy |
| GuardDuty `PenTest:IAMUser/KaliLinux` | Use of these keys from a Kali user agent, when GuardDuty is enabled |
| Macie | A sensitive-data finding for card numbers and for AWS credentials in this bucket |
| CloudTrail data events, or S3 server access logs shipped to a log archive | The anonymous get of the zip, the get of the export, and the get of the CSV |
| Secret scanning in CI | The keys inside `migrate_secrets.ps1` before the zip was uploaded |

The detection queries for the CloudTrail shape of this path are in [../detections/README.md](../detections/README.md).

## 8. Order of operations

1. Disable keys and reset the exported passwords.
2. Enable Block Public Access and confirm anonymous access fails.
3. Delete the secret objects and all versions.
4. Review CloudTrail for the two key ids and write down the data-event gap if it exists.
5. Move the site to CloudFront and a private bucket.
6. Recreate the migration on roles and Secrets Manager.
7. Turn on data events, Macie, Access Analyzer, and the SCP.

Rewriting the bucket policy before the keys are disabled leaves the keys valid. Deleting the CSV before Block Public Access is on is still right; do both in the same change window, keys first.
