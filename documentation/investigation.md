# Investigation

The development bucket `dev.huge-logistics.com` serves the Huge Logistics website and, in the same container, held a secrets-migration toolkit and a cardholder export. This document follows the path from the public page to that file, and records what each step proved.

The work used the AWS CLI against account `794929857501` in `us-east-1`. Calls made without credentials are called unsigned. AWS evaluates an unsigned call as the anonymous principal.

## 1. The site named its bucket

The page is a static logistics site. The stylesheet and the icon are loaded from:

```text
https://s3.amazonaws.com/dev.huge-logistics.com/static/
```

S3 bucket names are unique across all AWS accounts. A name either exists or it does not, and the name in the HTML is enough to address the bucket. There was no wordlist and no need for one. The environment name, `dev`, and the company name were already in the host that the browser was loading.

That is an ordinary way to host a static site, and it is also an ordinary way to disclose a bucket. The disclosure becomes a problem only when the bucket holds more than the site.

## 2. List and read are separate decisions

A caller who asks "what is in this bucket?" and a caller who asks "give me this object" exercise different permissions.

| Question | API | What a success returns |
|---|---|---|
| What keys exist? | `s3:ListBucket` (`ListObjectsV2`) | Names, sizes, and timestamps. The resource is the bucket. A prefix is a filter, not a separate resource |
| What is in this key? | `s3:GetObject` | The bytes. The resource is the object |

Because the prefix is a filter, a policy can allow a list of the bucket root and still deny a list of `admin/`. Because get is a different action, a policy can allow the list of `admin/` and deny the download. Both of those splits showed up in this session, for different callers. Reading the policy means tracking action, resource, and condition separately. The statement name is a label. It is not part of the decision.

## 3. Anonymous listing

An unsigned list of the bucket root returned:

| Key | Notes |
|---|---|
| `admin/` | Prefix |
| `migration-files/` | Prefix |
| `shared/` | Prefix |
| `static/` | Prefix |
| `index.html` | 5,347 bytes, last modified 2023-10-16 13:00:47 |

An unsigned list of `static/` and of `shared/` succeeded. An unsigned list of `admin/` and of `migration-files/` was denied. An unsigned recursive list of the bucket, and an unsigned recursive list of `static/`, were both `AccessDenied` on `ListObjectsV2`.

A browser request for the bucket root was also `AccessDenied`.

Those results look inconsistent and they are not. `ListBucketRootAndShared` allows anonymous `s3:ListBucket` only when the request carries delimiter `/` and a prefix of `""`, `shared/`, or `static/`.

| How the caller asked | What it sent | Result |
|---|---|---|
| Browser, bucket root URL | No prefix and no delimiter | Denied. The condition fails |
| CLI, ordinary list of the bucket, of `shared/`, or of `static/` | `delimiter=/` and a prefix on the allow-list | Allowed |
| CLI, recursive list | A prefix, and no delimiter | Denied. The condition fails |

A review that only opened the bucket in a browser would have closed the ticket. The CLI list is the same policy, exercised with the parameters the statement requires. The right-hand side of the capture is that pair of results. The left-hand side is the policy that produces them.

![Unsigned listing and the bucket policy](../evidence/bucket-policy-and-listing.png)

Anonymous `s3:GetObject` was allowed on `index.html`, on `static/*`, and on `shared/*`. The first two are the website. The third is not.

## 4. The public prefix

`shared/` contained `hl_migration_project.zip`. Inside the archive, `migrate_secrets.ps1` is a helper written to read an export and call AWS Secrets Manager. The helper contained long-lived access keys for IAM user `pam-test`, and it set the region to `us-east-1`.

Two facts make this the pivot, rather than a stray file.

- The object was covered by `PublicRead`, so no credentials were required to retrieve it.
- The same statement that allowed listing `shared/` meant the object name did not have to be known beforehand. Anonymous list and anonymous get together turn a prefix into a directory.

The site does not request anything under `shared/`. The migration does not need a public prefix. The script's purpose, moving secrets into Secrets Manager, is the opposite of leaving the source material and the keys in the website bucket.

`sts:GetCallerIdentity` with those keys returned:

```text
arn:aws:iam::794929857501:user/pam-test
```

That call proves the keys are live and names the principal they act as. It does not, by itself, show which objects were later read. Object reads are data events, covered in [the logging section](#8-what-the-trail-would-have-shown) below.

## 5. What changed once the caller was pam-test

`AllowAllExceptAdmin` grants `pam-test` and `it-admin` both `s3:Get*` and `s3:List*` on the bucket and on every object, with no prefix condition. Prefixes that anonymous callers could not list became listable.

`admin/` contained a zero-byte prefix marker and `website_transactions_export.csv`. Download of objects under `admin/` as `pam-test` was denied. The denial is `ExplicitDenyAdminAccess`: `pam-test`, action `s3:Get*`, resource `admin/*`. An explicit deny overrides the allow. List is a different action, so the deny did not hide the object name. Seeing `website_transactions_export.csv` in a listing is already a disclosure of the kind of data the prefix holds, even before a byte is downloaded.

`migration-files/` contained the migration design PDF, the implementation PDF, another copy of `migrate_secrets.ps1`, and `test-export.xml`. Those objects were readable. The deny does not mention `migration-files/`.

The session capture below shows the identity change, the policy as returned by `s3:GetBucketPolicy`, and the cardholder object once the second identity was in use.

![Caller identity, the bucket policy, and the cardholder object](../evidence/caller-identity.png)

The Sid `AllowAllExceptAdmin` describes a restriction the statement does not implement. There is no `NotResource`, no prefix condition, and no deny inside that statement. A reviewer who stopped at the Sid would have reported that both users were kept out of `admin/`. The session shows the opposite for `it-admin`, and it shows that `pam-test` could still list `admin/` and could still read the export.

## 6. The export

`test-export.xml` is a single clear-text inventory of credentials. The entries:

| Service class | What the entry represents |
|---|---|
| Oracle | A database account on an internal host |
| HP | An out-of-band management account for a server. This interface is reached without going through the operating system |
| AWS | IAM user `it-admin`, with an access key, in account `794929857501` |
| Backup portal | An account used to schedule pickup and delivery of backup media |
| Microsoft 365 | A global administrator for the tenant |
| Jira | An administrator for the ticket system |

![Credential export](../evidence/credential-export.png)

The operational notes on the entries ask for password rotation, for the cloud keys to stay on production work, and for MFA on the Microsoft 365 administrator. Those are the right controls. They were written into the file that violates them. Packaging six systems into one object means a single `GetObject` is a multi-system disclosure. The reader of this file does not need to be `it-admin` to learn the `it-admin` key. `pam-test` was enough.

The non-AWS systems were not accessed. Opening them was outside the scope of confirming what the bucket allowed. The entries still count as exposed, because the secret left the system it belongs to and became an S3 object.

## 7. it-admin and the cardholder file

`sts:GetCallerIdentity` with the AWS entry returned:

```text
arn:aws:iam::794929857501:user/it-admin
```

`it-admin` is not a principal on `ExplicitDenyAdminAccess`, so `AllowAllExceptAdmin` applies in full. `admin/website_transactions_export.csv` was readable. The columns are:

```text
network, credit_card_number, cvv, expiry_date, card_holder_name, validation, username, password, ip_address
```

![Cardholder export](../evidence/cardholder-export.png)

Read the header as three findings stacked in one object.

**The CVV should not have been stored.** PCI DSS requirement 3.3.1 treats the card verification code as sensitive authentication data and prohibits retaining it after authorization. The prohibition holds when the value is encrypted. A development bucket is not a storage location for a field the standard says not to keep.

**The PAN was readable.** Requirement 3.5.1 requires the primary account number to be unreadable anywhere it is stored. A clear-text CSV does not meet that. Tokenization at the processor is the design that keeps a development environment out of cardholder scope. A copy of production-shaped card data in `dev` does the reverse: it expands scope to the development account, the bucket, the IAM users who can read it, and any backup of the bucket.

**The row is also a credential.** `username` and `password` sit beside the card. A file that payment-card rules already cover is, in addition, an application-password store. Those passwords belong in the identity system that issues them, not in an export next to a PAN.

This is why F-3 in the summary is Critical while the key exposures are High. The keys are serious because of where they lead. The CSV is the data those keys led to, and the data class is payment data plus sensitive authentication data plus passwords.

## 8. What the trail would have shown

`GetCallerIdentity` and `GetBucketPolicy` are management events. A trail that records management events, which is the default, would show that `pam-test` and `it-admin` presented their keys, from which source address, and that the bucket policy was read.

`ListObjectsV2` and `GetObject` are data events. A management-only trail does not record them for anyone: not for the anonymous caller who took the zip, not for `pam-test` reading the export, and not for `it-admin` reading the CSV. S3 server access logs, delivered to a bucket in a separate account, are the other record of those reads. Neither is on unless it is turned on.

The practical consequence for the follow-up is narrow and important. After the keys are disabled, a search that finds no `GetObject` for this bucket is not evidence that the CSV was unread. The session read it. The search result means data events were not enabled, or the search is pointed at the wrong store. The ticket should say that explicitly so a later reader does not convert a telemetry gap into a clean bill of health.

Event fields and the detections that match this path are in [../detections/README.md](../detections/README.md). The diagram of what a default trail contains is in the [summary](../README.md).

## 9. Root cause

The path is short because each hop was an ordinary API call against an allow.

```text
site HTML
  -> bucket name
  -> anonymous read of shared/
  -> pam-test keys
  -> read of migration-files/test-export.xml
  -> it-admin keys
  -> read of admin/website_transactions_export.csv
```

The cause is four design choices, any one of which would have stopped the chain if it had gone the other way.

| Choice | What it produced here | The alternative that holds |
|---|---|---|
| Website, migration, and payment data in one bucket | The public-read shape required for a static site was available to apply to `shared/` | One bucket, one job. Payment data in another account |
| Long-lived access keys written into a script and an export | Whoever could read the object became the IAM user | A role assumed by the pipeline. No access key in the file. Source object deleted after Secrets Manager has the value |
| `Principal: "*"` on `shared/*` | The archive was readable without credentials | Public read, if any, limited to `index.html` and `static/*`, and preferably replaced by CloudFront origin access control with Block Public Access on |
| Deny scoped to `pam-test` `Get` on `admin/*` | The user who was supposed to be kept out of admin could still list it, and could read the export that contained a user who was not kept out | Prefix-scoped allows for each role, and a deny of both list and get for any principal who does not administer that prefix |

There is no S3 service defect in this result. The policy did what it says.

## 10. Limits

- The session established what this bucket allowed for the anonymous caller, for `pam-test`, and for `it-admin`. It did not list every bucket in the account, and it did not enumerate identity-based policies or roles those users can assume. Key disablement should be followed by that review, using CloudTrail management events for the two key ids.
- The database, the management interface, the backup portal, Microsoft 365, and Jira were not accessed.
- Session captures are stored with the section they support. The index is [../evidence/README.md](../evidence/README.md).

The remediation backlog, in the order a platform team would execute it, is [remediation.md](remediation.md).
