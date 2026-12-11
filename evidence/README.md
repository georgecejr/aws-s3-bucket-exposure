# Session evidence

Worked from Kali with the AWS CLI against account `794929857501`, region `us-east-1`. CloudTrail was reviewed in Splunk.

| Capture | Where it sits in the write-up |
|---|---|
| [Unsigned listing and bucket policy](bucket-policy-and-listing.png) | [Investigation, surface](../documentation/investigation.md) and [policy review](../documentation/policy-review.md) |
| [Caller identity and the admin object](caller-identity.png) | [Investigation, the two IAM users](../documentation/investigation.md) |
| [Credential export](credential-export.png) | [Investigation, the export](../documentation/investigation.md) |
| [Cardholder export](cardholder-export.png) | [Investigation, the cardholder file](../documentation/investigation.md) |
| [CloudTrail review](cloudtrail-review.png) | [Detections](../detections/README.md) |

The diagrams in [figures/](../figures/) summarize the same session: the path, the access matrix, and which calls a default CloudTrail trail records.
