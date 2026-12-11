# Assessment

Authorized review of the Huge Logistics development bucket in the Pwned Labs exercise [AWS S3 Enumeration Basics](https://pwnedlabs.io/explore/aws-s3-enumeration-basics). The lab's premise is a first look at a website recovered from a phished employee's bookmarks, with the company's cloud in scope. The environment is a lab account. The findings below are from that session.

The lab asks three things: become comfortable with the AWS CLI against S3, see the difference between listing a bucket, reading an object, and having no access, and leave with a clear picture of how the exposure is prevented. This write-up is organized around those three.

## Surface

The site is a static logistics page. Its stylesheet and icon are loaded from `https://s3.amazonaws.com/dev.huge-logistics.com/static/`. The bucket name is the site name. Bucket names are global, so the name in the HTML is enough to address the bucket directly. No wordlist was required.

A browser request for the bucket root returns `AccessDenied`. An unsigned CLI list of the same bucket returns the inventory. Both results are correct, and they come from the same policy. The explanation is in [policy-review.md](policy-review.md): anonymous `s3:ListBucket` is allowed only when the request carries delimiter `/` and a prefix on a short allow-list. The CLI sends those parameters for a normal list. A browser request to the bucket URL does not. A recursive list drops the delimiter, so it is denied, including a recursive list of `static/`.

Unsigned root listing returned:

| Key | Notes |
|---|---|
| `admin/` | Prefix |
| `migration-files/` | Prefix |
| `shared/` | Prefix |
| `static/` | Prefix |
| `index.html` | 5,347 bytes, last modified 2023-10-16 13:00:47 |

Anonymous listing and reading then succeeded for `static/` and `shared/`, and were denied for `admin/` and `migration-files/`.

## The public prefix

`shared/` contained `hl_migration_project.zip`. Inside it, `migrate_secrets.ps1` is a helper whose job is to read an export and create secrets in AWS Secrets Manager. The script contained long-lived AWS access keys for IAM user `pam-test`, with region `us-east-1`.

That is a complete foothold stored in a prefix the website policy treated as public content. The site does not need this object. The migration does not need this prefix.

`sts:GetCallerIdentity` with those keys returned:

```text
arn:aws:iam::794929857501:user/pam-test
```

The access key id and the secret are omitted here.

## What pam-test could see

With `pam-test`, listing succeeded for prefixes that anonymous callers could not list.

`admin/` contained:

- a zero-byte prefix placeholder
- `flag.txt`, the lab marker (32 bytes)
- `website_transactions_export.csv`, the cardholder export

Download of `admin/*` as `pam-test` was denied. The deny is explicit and is limited to `s3:Get*` for this user on that prefix. Listing was still allowed, so the object names were visible before any second credential was used.

`migration-files/` contained the migration design PDF, the implementation PDF, another copy of `migrate_secrets.ps1`, and `test-export.xml`. Those objects were readable by `pam-test`.

## The export

`test-export.xml` is a credentials export. The entries cover:

| Service class | What the entry was for |
|---|---|
| Oracle | Database account on an internal host |
| HP | Out-of-band management account for a server |
| AWS | IAM user `it-admin`, with an access key |
| Backup portal | Account used to schedule media pickup |
| Microsoft 365 | Global admin sign-in |
| Jira | Admin account |

Hostnames, URLs, usernames, and passwords from this file are omitted. The AWS account id on the AWS entry matches the lab account `794929857501`.

Each entry included an operational note (password rotation, restricting the cloud keys to production workloads, restricting the Microsoft 365 account to essential admin work and MFA). The notes describe the handling the file itself violates. The file is the handling failure: one object, six systems, clear text, in a bucket a lower-privilege user could read.

The non-AWS systems were not logged into. They are listed so the blast radius is visible.

## it-admin and the cardholder file

`sts:GetCallerIdentity` with the AWS entry returned:

```text
arn:aws:iam::794929857501:user/it-admin
```

`it-admin` could read `admin/`. The cardholder export is a CSV with these columns:

```text
network, credit_card_number, cvv, expiry_date, card_holder_name, validation, username, password, ip_address
```

Rows are omitted. The file is cardholder data, sensitive authentication data (the CVV), and application passwords in the same object, unencrypted, in the development bucket.

`flag.txt` was readable by the same user. Its contents are a lab checkpoint and are omitted.

## Impact

| Area | What the session demonstrated |
|---|---|
| Confidentiality | Anonymous read of a migration archive; IAM keys for two users; passwords for five further systems; a cardholder file |
| Identity | Long-lived access keys, checked into a script, then copied into an export, then left in S3 |
| Payment data | PAN in clear text, CVV retained, paired with a password and a source IP |
| Scope of the policy | Read and list for these two users. The keys are still treated as fully compromised, because the bucket policy is not the whole of their IAM permissions |
| Availability and integrity | No write or delete was required to reach the data, and none was attempted |

The path is short on purpose.

```text
site HTML
  -> bucket name
  -> anonymous read of shared/
  -> pam-test keys
  -> read of migration-files/test-export.xml
  -> it-admin keys
  -> read of admin/website_transactions_export.csv
```

Every hop is a normal S3 or STS call against an allow that should not have been there. There is no exploit of the S3 service. The control failed in the policy, the prefix layout, and the decision to store secrets and card data in the website bucket.

## What "prevented" means here

Prevention is the third learning outcome of the lab, and it is the part a reviewer can reuse.

- The website bucket would contain `index.html` and `static/`, and nothing else.
- `shared/` would not exist on a public principal.
- The migration script would assume a role, read from a private staging bucket, and write to Secrets Manager. It would not contain keys.
- The export would not be an object in S3 once the migration had run. The source would be deleted.
- `pam-test` would not have `s3:Get*` on `migration-files/`, and would not be able to list `admin/`.
- Card data, if this were a real merchant, would be tokenized, the CVV would not be stored, and the bucket would not be in the development account.
- Block Public Access at the account, plus an SCP that keeps a development account from turning it off, would have made the public statements inert.
- S3 data events, or server access logs in a separate account, are what make the anonymous read and the later object reads visible. A default management trail shows the two `GetCallerIdentity` calls and `GetBucketPolicy`. It does not show the object reads.

The concrete backlog is in [remediation.md](remediation.md). The detections that match this path are in [../detections/README.md](../detections/README.md).

## Limits

- The session confirmed access. It did not inventory the rest of the account (other buckets, attached policies beyond this bucket, roles these users can assume).
- Production-looking systems named in the export were not accessed.
- Raw captures contain keys, passwords, PANs, and CVVs. They are not in this repository. See [../evidence/README.md](../evidence/README.md).
- Detections are written for the events this activity produces. They were not deployed in the lab account, because that account does not ship logs to the author's SIEM.
