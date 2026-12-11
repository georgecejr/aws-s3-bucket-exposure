# AWS S3 Bucket Exposure

### Huge Logistics development bucket

Cloud storage · Identity · Data protection · Detection

| | |
|---|---|
| **Status** | Complete |
| **Environment** | Development site and the S3 bucket behind it |
| **Asset** | `dev.huge-logistics.com` (S3, us-east-1) |
| **Account** | `794929857501` |
| **Identities** | Anonymous, `pam-test`, `it-admin` |
| **Workstation** | AWS CLI |

The development bucket that serves the Huge Logistics website also held a secrets-migration toolkit and a cardholder export. An anonymous caller could read one prefix, `shared/`. That prefix contained long-lived keys for the IAM user `pam-test`. With those keys, a credential export was readable. The export contained passwords for a database, an out-of-band management interface, a backup portal, Microsoft 365, and Jira, and a second set of AWS keys for `it-admin`. `it-admin` could read `admin/`, where a CSV stored card numbers, CVVs, expiry dates, cardholder names, usernames, passwords, and source IP addresses in clear text.

Nothing in this path required a flaw in S3. Every call was allowed by the bucket policy. The failure is the layout of the bucket, the decision to store long-lived keys in objects, and a public statement that treated a migration archive the same way it treated the website.

Sensitive authentication data was at rest in a development bucket. PCI DSS requirement 3.3.1 prohibits retaining the CVV after authorization, including when the value is encrypted. Requirement 3.5.1 requires the PAN to be unreadable wherever it is stored.

| Document | What it covers |
|---|---|
| [Investigation](documentation/investigation.md) | The path, hop by hop, and what each hop proved |
| [Bucket policy](documentation/policy-review.md) | Why each allow and each deny produced the result it did |
| [Remediation](documentation/remediation.md) | Containment, the replacement design, and the order to do them in |
| [Detections](detections/README.md) | The CloudTrail events this activity produces, and the ones a default trail omits |
| [Session evidence](evidence/README.md) | Where each capture sits |

---

## Findings

Severity is based on what was readable at the time of the session, and on what that readability exposes.

| ID | Severity | Condition | Why it ranks there |
|---|---|---|---|
| F-1 | High | `shared/` allows anonymous `s3:GetObject`, and the object there is a migration archive containing long-lived IAM keys | Any caller on the internet can present those keys. The website does not need this prefix |
| F-2 | High | `pam-test` can read `migration-files/test-export.xml`, a clear-text export for six systems, including the keys for `it-admin` | One cloud user becomes the path to the database, server management, backups, the tenant, the ticket system, and a second cloud user |
| F-3 | Critical | `it-admin` can read `admin/website_transactions_export.csv` | The file is cardholder data and sensitive authentication data, plus an application password per row, in a development bucket |

![Exposure path](figures/exposure-path.png)

---

## How the bucket was reached

The site is static. Its stylesheet and icon load from `https://s3.amazonaws.com/dev.huge-logistics.com/static/`. An S3 bucket name is global, so the name in the HTML is a direct address. No guessing was required.

Two permissions are easy to treat as one, and they are not.

- **List** returns names. `s3:ListBucket` is a permission on the bucket. A prefix such as `admin/` is not a separate resource. It is a condition on the list request.
- **Read** returns bytes. `s3:GetObject` is a permission on the object key.

A caller can be allowed to see that a file exists and still be refused the file. A caller who already knows the key can be allowed to read it without ever being allowed to list. This bucket did both, for different callers.

An unsigned request is the anonymous principal, `Principal: "*"`. The policy allows that principal to list the bucket only when the request includes delimiter `/` and a prefix of `""`, `shared/`, or `static/`. A normal CLI list sends those parameters, so it succeeded and showed four prefixes plus `index.html`. A browser request to the bucket root does not send them, so it returns `AccessDenied`. A recursive list drops the delimiter, so it is denied as well, including a recursive list of `static/`. All three results come from the same statement. A browser check alone would have reported the bucket as closed.

![Unsigned listing and bucket policy](evidence/bucket-policy-and-listing.png)

`index.html` was 5,347 bytes, last modified 2023-10-16 13:00:47. Anonymous list and read then succeeded for `static/` and `shared/`, and were denied for `admin/` and `migration-files/`.

`shared/` is the break. It was given the same anonymous read as the website. The site renders from `index.html` and `static/`. It does not read `shared/`.

---

## Who could read what

![Access results](figures/access-results.png)

`shared/hl_migration_project.zip` contained `migrate_secrets.ps1`. The script's job is to read an export and create secrets in AWS Secrets Manager. It also contained long-lived access keys for IAM user `pam-test`, region `us-east-1`. `sts:GetCallerIdentity` confirmed the keys:

```text
arn:aws:iam::794929857501:user/pam-test
```

With that user, `admin/` and `migration-files/` became listable. They were not listable anonymously. `admin/` held `website_transactions_export.csv`. Download of `admin/*` as `pam-test` was denied. `migration-files/` was readable, including `test-export.xml`.

The export held the keys for a second user. `sts:GetCallerIdentity` confirmed:

```text
arn:aws:iam::794929857501:user/it-admin
```

`it-admin` could read `admin/`. The same session is below: both identities, the policy retrieval, and the cardholder object opening under `it-admin`.

![Caller identity and the cardholder object](evidence/caller-identity.png)

The statement named `AllowAllExceptAdmin` grants both users `s3:Get*` and `s3:List*` on the entire bucket. The name says admin is excluded. The JSON does not. The exclusion is a separate statement, `ExplicitDenyAdminAccess`, and it denies only `pam-test`, only `s3:Get*`, only on `admin/*`. An explicit deny overrides an allow, which is why `pam-test` could see the CSV and could not download it. The deny does not cover `migration-files/`, which is where the `it-admin` key was stored, and it does not cover `it-admin` at all. The control was written against the last file in the path and left the file that unlocks that path readable.

The full statement-by-statement account is in [policy-review.md](documentation/policy-review.md).

---

## What the objects contained

| Object | Role | Contents |
|---|---|---|
| `shared/hl_migration_project.zip` | Public migration leftover | `migrate_secrets.ps1`, with long-lived keys for `pam-test` |
| `migration-files/test-export.xml` | Source file for that migration | Clear-text credentials for six systems |
| `migration-files/` PDFs and the same script | Design record | Secrets Manager migration design and implementation notes, plus a second copy of the helper |
| `admin/website_transactions_export.csv` | Payment and account export | Card brand, PAN, CVV, expiry, cardholder name, validation, username, password, IP address |

The export, as read with `pam-test`:

![Credential export](evidence/credential-export.png)

Each entry is a different blast radius.

| System | What possession of that entry implies |
|---|---|
| Oracle | An account on an internal database host. Database credentials in the same file as cloud keys mean a data store and the cloud control plane were packaged together |
| HP out-of-band management | A management interface that sits beside the operating system. Access there is independent of whether the OS login is locked |
| AWS `it-admin` | A second IAM user in account `794929857501`, with an access key. This is the identity that could read the cardholder file |
| Backup portal | An account used to schedule media movement. Backup credentials are a path to copies of data that have already left the host |
| Microsoft 365 | A global administrator. That role covers tenant administration, mail, and files |
| Jira | An administrator on the ticket system. Tickets routinely accumulate further credentials and architecture detail |

Several entries carried an operational note: rotate the password, keep the cloud keys inside production use, require MFA on the Microsoft 365 admin. The notes describe the handling the file itself does not follow. One object, six systems, clear text, readable by `pam-test`.

The database, the management interface, the backup portal, Microsoft 365, and Jira were not logged into. They are listed because the file makes them part of the exposure whether or not those consoles were opened.

The cardholder file, as read with `it-admin`:

![Cardholder export](evidence/cardholder-export.png)

The columns are `network`, `credit_card_number`, `cvv`, `expiry_date`, `card_holder_name`, `validation`, `username`, `password`, `ip_address`. Three problems sit in that header.

1. The CVV is sensitive authentication data. PCI DSS 3.3.1 says it is not retained after authorization. Encryption does not create an exception. A development bucket is not a permitted resting place for a value that is not supposed to be stored at all.
2. The PAN is in clear text. PCI DSS 3.5.1 requires the PAN to be unreadable wherever it is stored. A CSV fails that on its own.
3. Each row also carries an application username and password. The file is a payment file and a credential store at the same time. Storing it here pulls the development bucket into cardholder-data scope.

---

## Why the path was this short

```text
site HTML
  -> bucket name
  -> anonymous read of shared/
  -> pam-test keys
  -> read of migration-files/test-export.xml
  -> it-admin keys
  -> read of admin/website_transactions_export.csv
```

Four decisions produced that chain.

1. **One bucket, three jobs.** The website, the secrets migration, and the cardholder export share a policy. The public read the site needs and the public read that published the archive are the same kind of statement, because both prefixes were placed under `Principal: "*"`.
2. **Long-lived keys lived in objects.** `pam-test` was in the script. `it-admin` was in the export. A key that has been read is a compromised key. The bucket policy shown for these users is read and list. Their other IAM permissions were not fully enumerated, so the keys are treated as exposing whatever else those users can do until the keys are disabled and CloudTrail is reviewed.
3. **`shared/` was published with the website.** Anonymous get on `static/*` and `index.html` is a site decision. Anonymous get on `shared/*` is how the keys left the account boundary. List on that prefix meant the archive did not have to be known in advance.
4. **The deny missed the hop that mattered.** `ExplicitDenyAdminAccess` stopped `pam-test` from downloading `admin/*` and left `migration-files/` readable. The object names under `admin/` stayed visible, because list was not denied.

---

## What a default trail would have shown

![Logging gap](figures/logging-gap.png)

CloudTrail has two event classes, and they answer different questions.

Management events record control-plane calls: `sts:GetCallerIdentity`, `s3:GetBucketPolicy`, changes to the bucket policy, changes to Block Public Access. A default trail records these. In this session they prove that both keys were presented and that the policy was read. They do not name the object.

Data events record object calls: `ListObjects`, `ListObjectsV2`, and `GetObject`. They are off unless someone turns them on for the bucket, or turns on S3 server access logging to a separate account. Until one of those is on, the anonymous read of the zip, the read of the export, and the read of the CSV leave no object-level record. That is true for the anonymous caller and for both IAM users. An empty search for `GetObject` on a management-only trail means the telemetry was not collected. It does not mean the file stayed unread. This session read it.

The event shapes and the three detections that match this path are in [detections](detections/README.md).

---

## What to change, in order

Containment comes before redesign. A new bucket policy does not revoke a key that has already been read.

1. Disable the access keys for `pam-test` and `it-admin`. Reset every password in the export. Remove the archive, the script, the export, and the cardholder file, including prior versions if versioning is on.
2. Turn on S3 Block Public Access at the account and on the bucket. `RestrictPublicBuckets` stops a `Principal: "*"` statement from granting anonymous access while the policy text is still being rewritten. Confirm with an unsigned list and an unsigned get. Both should fail.
3. Remove `Principal: "*"` from this bucket. Serve the site through CloudFront with origin access control, so the bucket trusts one distribution and nothing else.
4. Give the website, the migration, and the payment data different buckets. Give the payment data a different account. One policy cannot express three trust models cleanly.
5. Replace both IAM users' access keys with roles. The migration should assume a role, write to Secrets Manager, and delete the source object. A human admin should use IAM Identity Center, with short-lived credentials and MFA.
6. Turn on CloudTrail data events for buckets that can hold credentials or payment data, Macie for card numbers and cloud credentials, and IAM Access Analyzer. An organization SCP should stop a development account from turning Block Public Access off.

The control design, including the replacement bucket policy, is in [remediation.md](documentation/remediation.md).

---

## Scope

In scope: the website, this bucket, and the two IAM users recovered from objects in the bucket.

Left alone, and recorded only as exposed secrets: the database, the out-of-band management interface, the backup portal, Microsoft 365, and Jira. The rest of the account was not inventoried. Other buckets, identity-based policies beyond what this bucket reveals, and roles these users can assume remain open questions for the CloudTrail review that follows key disablement.

---

George · [github.com/georgecejr](https://github.com/georgecejr)
