# Session evidence

The session used the AWS CLI against account `794929857501` in `us-east-1`.

| Capture | What it shows | Where it is discussed |
|---|---|---|
| [Unsigned listing and bucket policy](bucket-policy-and-listing.png) | Anonymous root list succeeds. Recursive lists are denied. The policy is in the same view | [Investigation, anonymous listing](../documentation/investigation.md) and [policy review](../documentation/policy-review.md) |
| [Caller identity and the admin object](caller-identity.png) | `pam-test`, then `it-admin`, the policy retrieval, and the cardholder object opening under `it-admin` | [Investigation, the two users](../documentation/investigation.md) |
| [Credential export](credential-export.png) | `migration-files/test-export.xml` as `pam-test` read it | [Investigation, the export](../documentation/investigation.md) |
| [Cardholder export](cardholder-export.png) | `admin/website_transactions_export.csv` as `it-admin` read it | [Investigation, the cardholder file](../documentation/investigation.md) |

The diagrams in [figures/](../figures/) are summaries of the same session: the path from the site to the cardholder file, the list and read results for each principal, and which of those calls a default CloudTrail trail records.
