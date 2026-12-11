# Detections

Proposals for the telemetry this activity produces. They were not deployed in the lab account. The lab account does not ship logs to the author's SIEM. A quiet search against a management-only trail is an expected result, and it is not a clean bill of health.

Related CloudTrail practice on a different dataset (Boss of the SOC v3) is in [splunk-siem-lab](https://github.com/georgecejr/splunk-siem-lab). The queries below are written for Huge Logistics, account `794929857501`, bucket `dev.huge-logistics.com`.

## Telemetry

| Event | Trail type | What it proves |
|---|---|---|
| `sts:GetCallerIdentity` | Management | A key was used, and from where |
| `s3:GetBucketPolicy` | Management | The policy was read |
| `s3:ListObjects` / `ListObjectsV2` | Data event | The inventory was listed |
| `s3:GetObject` | Data event | An object was read |

Anonymous object access uses this identity shape in CloudTrail data events:

```json
"userIdentity": {
  "type": "AWSAccount",
  "principalId": "ANONYMOUS_PRINCIPAL",
  "accountId": "anonymous"
}
```

Until data events (or S3 server access logging) are on for the bucket, rules 1 and 2 have nothing to match. Rule 3 is the one a default trail can run today.

---

## Rule 1. Anonymous read or list of this bucket

**Question.** Did an unauthenticated principal list this bucket or read an object in it?

**Why this bucket.** `PublicRead` and `ListBucketRootAndShared` make that a granted action, not a probe that depends on a bug.

```spl
index=cloudtrail sourcetype=aws:cloudtrail eventSource="s3.amazonaws.com"
  eventName IN ("GetObject","ListObjects","ListObjectsV2")
| spath path=requestParameters.bucketName output=bucket
| where bucket="dev.huge-logistics.com"
| spath path=userIdentity.principalId output=principal
| spath path=userIdentity.accountId output=account
| where principal="ANONYMOUS_PRINCIPAL" OR account="anonymous"
| spath path=requestParameters.key output=object_key
| spath path=requestParameters.prefix output=prefix
| table _time, eventName, src, object_key, prefix, errorCode
```

**Would have matched.** The unsigned list of the bucket root, the unsigned list of `shared/`, and the unsigned get of `hl_migration_project.zip`.

**Tuning.** A public website on purpose will match `GetObject` of `static/*` and `index.html` forever. Scope the alert to keys outside those two, or retire the alert once Block Public Access is on and treat any remaining anonymous event as a page-the-channel event. `errorCode=AccessDenied` on `admin/` and `migration-files/` is useful as a separate low-severity hunt: someone is knocking on prefixes the policy already hides from anonymous list.

---

## Rule 2. Read of the export or the cardholder file

**Question.** Did anyone read the migration export or the cardholder object?

```spl
index=cloudtrail sourcetype=aws:cloudtrail eventSource="s3.amazonaws.com" eventName="GetObject"
| spath path=requestParameters.bucketName output=bucket
| spath path=requestParameters.key output=object_key
| where bucket="dev.huge-logistics.com"
  AND (object_key="migration-files/test-export.xml"
    OR object_key="admin/website_transactions_export.csv"
    OR like(object_key, "shared/%.zip")
    OR like(object_key, "%migrate_secrets.ps1"))
| spath path=userIdentity.arn output=actor
| table _time, actor, src, object_key, userAgent, errorCode
```

**Would have matched.** `pam-test` reading `test-export.xml`, and `it-admin` reading `website_transactions_export.csv`, and the anonymous get of the zip.

**Tuning.** These object keys should not be read by a workload on a schedule. Any hit is a review, including when `errorCode` is null. After the objects are deleted, keep the rule: a later `GetObject` means a version or a copy came back.

Pair it with a Macie sensitive-data finding for card numbers and AWS credentials in the same bucket. Macie does not depend on someone knowing the object key in advance. The CloudTrail rule covers the known keys; Macie covers the next file that lands with the same contents.

---

## Rule 3. These keys were used

**Question.** Did `pam-test` or `it-admin` call STS or S3 at all?

This one runs on a management trail. It is the detection that survives the data-event gap. It will not name the CSV. It will show that the keys from the script and the export were presented.

```spl
index=cloudtrail sourcetype=aws:cloudtrail
| spath path=userIdentity.arn output=actor
| where actor IN (
    "arn:aws:iam::794929857501:user/pam-test",
    "arn:aws:iam::794929857501:user/it-admin")
| stats count values(eventName) as apis earliest(_time) as first latest(_time) as last
    values(sourceIPAddress) as src values(userAgent) as agents by actor
| sort - count
```

**Would have matched.** Both `GetCallerIdentity` calls in the session, and `GetBucketPolicy`.

**Tuning.** After the keys are disabled, this rule should go quiet. A later event means a key was recreated or a second key was missed. While the users still exist for a migration, restrict the alert to `sourceIPAddress` outside the build network and to `userAgent` values that are not the pipeline. A Kali user agent on these two users is a page, and it lines up with GuardDuty `PenTest:IAMUser/KaliLinux` when that protection is on.

---

## Controls that do not need a custom query

Keep these even after the three rules are in the SIEM. They catch the condition, not only the object keys from this lab.

| Control | Finding this case maps to |
|---|---|
| IAM Access Analyzer | Public read on the bucket policy |
| GuardDuty S3 protection | `Policy:S3/BucketAnonymousAccessGranted` |
| GuardDuty | `Policy:S3/BucketBlockPublicAccessDisabled` if Block Public Access is later turned off |
| GuardDuty | `PenTest:IAMUser/KaliLinux` for key use from this workstation class |
| AWS Config | `s3-bucket-level-public-access-prohibited`, `s3-account-level-public-access-blocks-periodic`, `access-keys-rotated` |
| Macie | Card-number and AWS-credential identifiers in the bucket |
| Security Hub | The Config and GuardDuty findings in one place, with the bucket name as the resource |

## How to read an empty search

An empty management-trail search for `GetObject` means data events are off, or the search is pointed at the wrong index. The session read the CSV. On a default trail the visible evidence is the `it-admin` `GetCallerIdentity` that happened first. The object event itself is missing until data events are enabled.
