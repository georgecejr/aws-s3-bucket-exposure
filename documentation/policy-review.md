# Bucket policy

Retrieved in the session with `s3:GetBucketPolicy` on `dev.huge-logistics.com`. The left pane is the policy. The right pane is the unsigned list: the root list succeeds, and both recursive lists are denied.

![Bucket policy and unsigned listing](../evidence/bucket-policy-and-listing.png)

The document below is reconstructed from that retrieval and checked against the access results.

## How a statement is decided

AWS gathers every statement that matches the caller, the action, the resource, and the conditions.

- If any matching statement has `Effect: Deny`, the call is denied. An explicit deny overrides an allow.
- If no statement matches, the call is denied.
- The call is allowed only when at least one `Allow` matches and no `Deny` matches.

`Sid` is a name for people reading the policy. It is not an input to that decision. `AllowAllExceptAdmin` can say "except admin" and still grant access to `admin/`, which is what happened here.

`Principal: "*"` means every caller, including a caller who sends no credentials. An unsigned CLI request is that caller.

`s3:ListBucket` is a permission on the bucket. A prefix such as `admin/` is not its own resource. It is a condition (`s3:prefix`) on the list. That is why a policy can look as if it locked a folder and still allow a root list that reveals the folder's name.

`s3:GetObject` is a permission on the object. Being told the name and being handed the bytes are separate decisions. `pam-test` received the first on `admin/` and was refused the second.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PublicRead",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": [
        "arn:aws:s3:::dev.huge-logistics.com/shared/*",
        "arn:aws:s3:::dev.huge-logistics.com/index.html",
        "arn:aws:s3:::dev.huge-logistics.com/static/*"
      ]
    },
    {
      "Sid": "ListBucketRootAndShared",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::dev.huge-logistics.com",
      "Condition": {
        "StringEquals": {
          "s3:delimiter": "/",
          "s3:prefix": ["", "shared/", "static/"]
        }
      }
    },
    {
      "Sid": "AllowAllExceptAdmin",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "arn:aws:iam::794929857501:user/it-admin",
          "arn:aws:iam::794929857501:user/pam-test"
        ]
      },
      "Action": ["s3:Get*", "s3:List*"],
      "Resource": [
        "arn:aws:s3:::dev.huge-logistics.com",
        "arn:aws:s3:::dev.huge-logistics.com/*"
      ]
    },
    {
      "Sid": "ExplicitDenyAdminAccess",
      "Effect": "Deny",
      "Principal": {
        "AWS": "arn:aws:iam::794929857501:user/pam-test"
      },
      "Action": "s3:Get*",
      "Resource": "arn:aws:s3:::dev.huge-logistics.com/admin/*"
    }
  ]
}
```

The empty prefix is included because an unsigned root list succeeded. With `StringEquals` on `s3:prefix`, a root list matches only when `""` is one of the allowed values and the request also sends delimiter `/`. That is the CLI's normal list. The captured policy view showed `shared/` and `static/` on screen; the root-list result is what confirms the empty prefix is in the same condition.

## PublicRead

Anonymous `s3:GetObject` on three resources: everything under `shared/`, the single object `index.html`, and everything under `static/`.

`index.html` and `static/*` are the website. `shared/*` is not. Putting the migration archive in a resource the site policy already treats as public is how the keys left the account boundary. No list permission is required to read an object once the key is known, but in this bucket the list permission was public as well, so the archive did not have to be guessed.

## ListBucketRootAndShared

Anonymous `s3:ListBucket` on the bucket, only when both condition keys match:

- `s3:delimiter` is `/`
- `s3:prefix` is `""`, `shared/`, or `static/`

This is why three clients disagree.

| Client | Parameters it sends | Result |
|---|---|---|
| Browser, bucket root URL | No prefix, no delimiter | Denied |
| CLI, normal list of the bucket or of `shared/` or `static/` | `delimiter=/` and a prefix on the allow-list | Allowed |
| CLI, recursive list | Prefix set, delimiter omitted | Denied |

`admin/` and `migration-files/` are absent from the prefix allow-list, so an anonymous list of those prefixes is denied even with the delimiter set.

`s3:ListBucket` is a bucket-level action. The prefix is a condition, not a resource. A policy that "locks down folders" by prefix condition is easy to misread, because the resource is still the whole bucket.

## AllowAllExceptAdmin

Both IAM users receive `s3:Get*` and `s3:List*` on the bucket and on every object.

`s3:Get*` includes `GetObject`, `GetObjectVersion`, `GetObjectAttributes`, `GetObjectTagging`, and related reads. `s3:List*` includes `ListBucket` and the version and multipart lists. There is no prefix condition on this statement. That is why `pam-test` and `it-admin` could list `admin/` and `migration-files/` after anonymous callers could not.

The Sid says "except admin." The statement has no `NotResource`, no `StringNotLike` on `s3:prefix`, and no deny of its own. A reviewer who trusted the Sid would believe `admin/` was excluded for both users. It was not.

## ExplicitDenyAdminAccess

An explicit deny overrides the allow. This statement denies `pam-test` `s3:Get*` on `admin/*`.

What it does:

- `pam-test` cannot download `website_transactions_export.csv`.

What it leaves open:

- `pam-test` can still list `admin/`, because the deny is `s3:Get*` and the allow includes `s3:List*`.
- `pam-test` can still read `migration-files/`, which is where the `it-admin` key was.
- `it-admin` is not a principal on this deny, so the allow applies to that user in full, including `admin/*`.

The deny is aimed at the last object in the path and misses the object that makes the last hop possible.

## How the results map onto the statements

| Observation in the session | Statement that explains it |
|---|---|
| Unsigned root list returns four prefixes and `index.html` | `ListBucketRootAndShared` with prefix `""` |
| Unsigned recursive list is `AccessDenied` | Same statement; the recursive call does not send delimiter `/` |
| Unsigned read of `shared/hl_migration_project.zip` | `PublicRead` on `shared/*` |
| Unsigned list of `admin/` and `migration-files/` is denied | Prefixes are outside `ListBucketRootAndShared` |
| `pam-test` lists `admin/` | `AllowAllExceptAdmin` |
| `pam-test` cannot download `admin/*` | `ExplicitDenyAdminAccess` |
| `pam-test` reads `test-export.xml` | `AllowAllExceptAdmin`, and the deny does not cover `migration-files/` |
| `it-admin` reads the cardholder file | `AllowAllExceptAdmin`, and `it-admin` is outside the deny |

## Policy hygiene

Three changes would have made this document match the intent the Sids describe.

1. Delete `shared/*` from `PublicRead`. If a prefix has to be public, it should contain only site assets, and Block Public Access plus CloudFront origin access control is the better design. See [remediation.md](remediation.md).
2. Replace `AllowAllExceptAdmin` with two statements that name the prefixes each user actually needs. A migration user that must read `migration-files/` should not receive `s3:List*` on `admin/`.
3. If `admin/` must be unreadable to `pam-test`, deny `s3:ListBucket` for that prefix as well as `s3:GetObject`. Denying get while allowing list publishes the object names, including `website_transactions_export.csv`.

Sids are comments. Evaluation uses `Effect`, `Principal`, `Action`, `Resource`, and `Condition`.
