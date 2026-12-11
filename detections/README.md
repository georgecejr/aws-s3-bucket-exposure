# Detections

These are the CloudTrail signals for the path in the [investigation](../documentation/investigation.md). They are written for account `794929857501` and bucket `dev.huge-logistics.com`. The match logic is the CloudTrail record itself, so it can be implemented in CloudTrail Lake or in whatever store receives the trail. The examples use CloudTrail Lake SQL. Replace the event data store identifier with the organization's.

Two facts decide whether a rule can fire.

| Event class | Examples from this session | On a default trail? |
|---|---|---|
| Management | `sts:GetCallerIdentity`, `s3:GetBucketPolicy` | Yes |
| Data | `ListObjectsV2`, `GetObject` | No, until S3 data events are enabled for the bucket, or S3 server access logs are shipped to a log-archive account |

Rules 1 and 2 match data events. They stay silent until that telemetry exists. Rule 3 matches management events and can run today. Silence on rule 3 after the keys are disabled is the healthy state. Silence on rules 1 and 2, while data events are off, means the question was not asked.

Anonymous object access is recorded with this identity. There is no IAM user, and there is no access key.

```json
"userIdentity": {
  "type": "AWSAccount",
  "principalId": "ANONYMOUS_PRINCIPAL",
  "accountId": "anonymous"
}
```

---

## Rule 1. An anonymous caller listed or read this bucket

**Question.** Did anyone without credentials list `dev.huge-logistics.com` or read an object in it?

**Why this rule.** `PublicRead` and `ListBucketRootAndShared` make that a granted action. The first hop of this exposure is exactly that grant, used against `shared/`.

**Match.**

| Field | Value |
|---|---|
| `eventSource` | `s3.amazonaws.com` |
| `eventName` | `GetObject`, `ListObjects`, or `ListObjectsV2` |
| `requestParameters.bucketName` | `dev.huge-logistics.com` |
| `userIdentity.principalId` | `ANONYMOUS_PRINCIPAL` |

```sql
SELECT eventTime, eventName, sourceIPAddress,
       userIdentity.principalId,
       requestParameters.bucketName,
       requestParameters.key,
       requestParameters.prefix,
       errorCode
FROM cloudtrail_data_store
WHERE eventSource = 's3.amazonaws.com'
  AND eventName IN ('GetObject', 'ListObjects', 'ListObjectsV2')
  AND requestParameters.bucketName = 'dev.huge-logistics.com'
  AND userIdentity.principalId = 'ANONYMOUS_PRINCIPAL'
```

**What this session would have produced.** An unsigned list of the bucket root, an unsigned list of `shared/`, and an unsigned get of `hl_migration_project.zip`. Denied lists of `admin/` and `migration-files/` would appear as the same caller with `errorCode` set, which is a useful low-severity companion: someone is asking for prefixes the policy already hides from anonymous list.

**Tuning.** A deliberately public site will match `GetObject` of `static/*` and `index.html` for as long as those objects are public. Scope the alert to every other key, or retire the alert once Block Public Access is on and treat any remaining anonymous event as immediate. After origin access control is in place, anonymous success against this bucket should not happen at all.

---

## Rule 2. Someone read the export, the script, or the cardholder file

**Question.** Did any principal read the objects that held keys or cardholder data?

**Why this rule.** Rule 1 watches the anonymous caller. This rule watches the objects, whoever reads them. `pam-test` reading `test-export.xml` and `it-admin` reading the CSV are authenticated data events. They will not appear in rule 1.

**Match.**

| Field | Value |
|---|---|
| `eventSource` | `s3.amazonaws.com` |
| `eventName` | `GetObject` |
| `requestParameters.bucketName` | `dev.huge-logistics.com` |
| `requestParameters.key` | `migration-files/test-export.xml`, `admin/website_transactions_export.csv`, `shared/hl_migration_project.zip`, or any key ending in `migrate_secrets.ps1` |

```sql
SELECT eventTime, eventName, sourceIPAddress,
       userIdentity.arn,
       requestParameters.key,
       userAgent,
       errorCode
FROM cloudtrail_data_store
WHERE eventSource = 's3.amazonaws.com'
  AND eventName = 'GetObject'
  AND requestParameters.bucketName = 'dev.huge-logistics.com'
  AND (
        requestParameters.key IN (
          'migration-files/test-export.xml',
          'admin/website_transactions_export.csv',
          'shared/hl_migration_project.zip'
        )
        OR requestParameters.key LIKE '%migrate_secrets.ps1'
      )
```

**What this session would have produced.** The anonymous get of the zip, `pam-test` reading the export, and `it-admin` reading the CSV. A hit with an empty `errorCode` is a completed read.

**Tuning.** These keys should not be on a workload's steady schedule. Any success is a review. Keep the rule after the objects are deleted: a later `GetObject` means a version, a replica, or a copy came back.

Pair the rule with Macie on the bucket. Macie classifies card numbers and AWS credentials without being told the object key. CloudTrail answers "who read the file we already know about." Macie answers "a new file with the same contents just landed."

---

## Rule 3. These two keys were used

**Question.** Did `pam-test` or `it-admin` call AWS at all?

**Why this rule.** It is the detection that survives the data-event gap. It cannot name the CSV. It can show that the keys recovered from the script and the export were presented, which is the question to answer while data events are being turned on, and the question to keep answering after the keys are supposed to be dead.

**Match.**

| Field | Value |
|---|---|
| `userIdentity.arn` | `arn:aws:iam::794929857501:user/pam-test` or `arn:aws:iam::794929857501:user/it-admin` |

```sql
SELECT userIdentity.arn AS actor,
       COUNT(*) AS calls,
       MIN(eventTime) AS first_seen,
       MAX(eventTime) AS last_seen,
       ARRAY_AGG(DISTINCT eventName) AS apis,
       ARRAY_AGG(DISTINCT sourceIPAddress) AS sources
FROM cloudtrail_data_store
WHERE userIdentity.arn IN (
        'arn:aws:iam::794929857501:user/pam-test',
        'arn:aws:iam::794929857501:user/it-admin'
      )
GROUP BY userIdentity.arn
```

**What this session would have produced.** Both `GetCallerIdentity` calls, and `GetBucketPolicy`.

**Tuning.** After both keys are disabled, this rule should return nothing. A later event means a second key was missed or a new key was created. While a migration role is replacing these users, alert when `sourceIPAddress` is outside the build network. GuardDuty finding `PenTest:IAMUser/KaliLinux` covers the same keys when they are used from that class of workstation and GuardDuty is enabled. The two are complementary: this rule is specific to these two users, and GuardDuty is specific to the client.

---

## Controls that catch the condition

The three rules are about this bucket and these two users. The controls below catch the same class of mistake in the next bucket, without a custom query per object key.

| Control | What it would have raised here |
|---|---|
| S3 Block Public Access, account and bucket | The anonymous list and the anonymous get fail, because `RestrictPublicBuckets` stops a public bucket policy from granting access |
| IAM Access Analyzer | A finding for public read on the bucket policy |
| AWS Config `s3-bucket-level-public-access-prohibited` | The bucket is outside Block Public Access |
| AWS Config `s3-account-level-public-access-blocks-periodic` | The account is outside Block Public Access |
| AWS Config `access-keys-rotated` | Keys old enough to have been written into a script |
| GuardDuty S3 protection | `Policy:S3/BucketAnonymousAccessGranted` |
| GuardDuty | `Policy:S3/BucketBlockPublicAccessDisabled` if Block Public Access is later turned off |
| Macie | A sensitive-data finding for card numbers and for AWS credentials in the bucket |
| Security Hub | The Config and GuardDuty findings on one queue, with the bucket as the resource |

Data events have a cost, and they are worth it on the buckets that can hold credentials or payment data. They are not required on every bucket in the account for this exposure to have been visible. This bucket qualifies on both grounds: it held keys, and it held cardholder data.

## How to read an empty search

Search the management trail for `GetObject` on `dev.huge-logistics.com` and the result will be empty, because that event is not in a management trail. The session still read the CSV. On the trail that exists today, the evidence is the `it-admin` `GetCallerIdentity` that preceded the read. The object event appears when data events for this bucket are enabled, and not before.
