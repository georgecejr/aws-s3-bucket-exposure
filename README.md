# AWS S3 Bucket Exposure

### Huge Logistics development bucket

Cloud storage · Identity · Data protection · Detection

| | |
|---|---|
| **Status** | Complete |
| **Environment** | Development site and the S3 bucket behind it |
| **Asset** | `dev.huge-logistics.com` (S3, us-east-1) |
| **Account** | `794929857501` |
| **Identities** | anonymous, `pam-test`, `it-admin` |
| **Worked from** | Kali, AWS CLI, Splunk |

Huge Logistics kept a public website, a secrets-migration toolkit, and a cardholder export in the same development bucket. Anonymous callers could read the `shared/` prefix. That prefix held long-lived keys for `pam-test`. An export `pam-test` could read held the keys for `it-admin`, plus passwords for a database, out-of-band server management, a backup portal, Microsoft 365, and Jira. `it-admin` could read `admin/`, where the cardholder file stored the PAN, the CVV, the expiry, the cardholder name, a username, a password, and a source IP in clear text.

Sensitive authentication data was at rest in a development bucket. PCI DSS requirement 3.3.1 prohibits retaining the CVV after authorization. Requirement 3.5.1 requires the PAN to be unreadable wherever it is stored.

Supporting write-ups:

- [Investigation](documentation/investigation.md)
- [Bucket policy](documentation/policy-review.md)
- [Remediation](documentation/remediation.md)
- [Detections](detections/README.md)
- [Session evidence](evidence/README.md)

---

## 1. What this record is for

Show the work of a cloud security review on this bucket:

- Tie every access result to a statement in the bucket policy.
- Separate list, read, anonymous, and authenticated.
- Name the data, including payment data that should have stayed out of a development bucket.
- Say what to contain, what to redesign, and what to alert on.
- Keep the session captures with the finding they support.

---

## 2. Bucket layout

| Prefix | Role it was playing | Anonymous list | Anonymous read |
|---|---|---|---|
| `index.html` | Site object | Yes, when the list conditions match | Yes |
| `static/` | Stylesheet and icon | Yes, when the list conditions match | Yes |
| `shared/` | Migration archive | Yes | Yes |
| `migration-files/` | Export, script, design PDFs | Denied | Denied |
| `admin/` | Cardholder export | Denied | Denied |

`shared/` is the failure. It was granted the same anonymous read as the website.

![Exposure path](figures/exposure-path.png)

Unsigned listing of the bucket root returned the four prefixes. A recursive list was denied, which is what the prefix and delimiter conditions produce. The policy is on the left of the same session view.

![Unsigned listing and bucket policy](evidence/bucket-policy-and-listing.png)

---

## 3. Who could list, and who could read

![Access results](figures/access-results.png)

`pam-test` could list `admin/` and download was denied. `it-admin` could read it. That split is `ExplicitDenyAdminAccess`: deny `pam-test` `s3:Get*` on `admin/*`.

The statement `AllowAllExceptAdmin` grants both IAM users `s3:Get*` and `s3:List*` on the whole bucket. The Sid says admin is excluded. The exclude exists only in the separate deny, and only for one user, and only for get.

Full statement review: [policy-review.md](documentation/policy-review.md).

---

## 4. What was exposed

Session captures for the export and the cardholder file are below. The index of every capture is in [session evidence](evidence/README.md).

| Object | What it held |
|---|---|
| `shared/hl_migration_project.zip` | `migrate_secrets.ps1`, a migration helper with long-lived keys for `pam-test` and region `us-east-1` |
| `migration-files/test-export.xml` | Credentials for Oracle, HP out-of-band management, AWS user `it-admin`, a backup portal, Microsoft 365, and Jira |
| `migration-files/` PDFs and the same script | Secrets Manager migration design and implementation notes |
| `admin/website_transactions_export.csv` | Card brand, PAN, CVV, expiry, cardholder name, validation, username, password, IP address |

The script's job was to read an export and create secrets in AWS Secrets Manager. The source file and the keys were left in the bucket the website was using.

`migration-files/test-export.xml`, read with the `pam-test` keys:

![Credential export](evidence/credential-export.png)

`pam-test` could not download `admin/`. `it-admin`, taken from that export, could. The cardholder file:

![Cardholder export](evidence/cardholder-export.png)

---

## 5. Impact

Confidentiality is the demonstrated impact. The policy on these two users grants read and list, and the session confirmed a read of the export and then a read of the cardholder file.

A key that has been read is a compromised key, including when the bucket policy on display is limited to read and list. Anything else those users can do in the account was outside this review and should be assumed exposed until the keys are disabled and CloudTrail is checked.

The compliance point is specific. The CVV was stored after the point where PCI DSS 3.3.1 says sensitive authentication data is gone. The PAN was stored in clear text, which misses PCI DSS 3.5.1. A development bucket is the wrong place for either value, and the file also pairs each card with an application password.

One public prefix was enough. The website renders from `static/` and `index.html`. It does not need `shared/` to be world-readable.

---

## 6. What a default trail would miss

![Logging gap](figures/logging-gap.png)

`GetCallerIdentity` and `GetBucketPolicy` are management events. `ListObjects` and `GetObject` are data events. A trail that was never given S3 data events stays quiet while the archive, the export, and the cardholder file are read. That is true for the anonymous caller and for both IAM users.

CloudTrail reviewed in Splunk:

![CloudTrail review](evidence/cloudtrail-review.png)

Detections for the events this activity produces: [detections](detections/README.md).

---

## 7. Fix, in order

1. Disable both access keys. Reset every password that was in the export. Remove the cardholder file and the migration source from the bucket.
2. Turn on S3 Block Public Access at the account and the bucket. `RestrictPublicBuckets` stops a public bucket policy from granting anonymous access while the policy is still being rewritten.
3. Remove `Principal: "*"` from this bucket. Serve the site through CloudFront with origin access control.
4. Give the website, the migration, and payment data different buckets. Give payment data a different account.
5. Replace the `pam-test` and `it-admin` access keys with roles. Finish the move into Secrets Manager and delete the source objects.
6. Turn on CloudTrail data events for the buckets, Macie for card numbers and cloud credentials, and IAM Access Analyzer. Use an organization SCP so a development account cannot turn Block Public Access off.

Detail, including the policy shape that replaces this one: [remediation.md](documentation/remediation.md).

---

## 8. Scope and limits

In scope: the website, this bucket, and the two IAM users found in objects in the bucket.

Left untouched: the database, the management interface, the backup portal, Microsoft 365, and Jira named in the export. Those entries were recorded as exposed secrets and were not used.

---

George · [github.com/georgecejr](https://github.com/georgecejr)
