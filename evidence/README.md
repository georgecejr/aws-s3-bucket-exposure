# Evidence handling

The session was worked from Kali with the AWS CLI against lab account `794929857501`, region `us-east-1`.

## What is in this repository

The figures are original exhibits drawn from the session results. They are not screenshots of the lab portal.

| Exhibit | File | What it shows |
|---|---|---|
| Exposure path | [figures/exposure-path.png](../figures/exposure-path.png) | Site, public prefix, `pam-test`, the export, `admin/` |
| Access results | [figures/access-results.png](../figures/access-results.png) | List and read for anonymous, `pam-test`, and `it-admin` |
| Logging gap | [figures/logging-gap.png](../figures/logging-gap.png) | Which calls a default management trail contains |

The policy in [policy-review.md](../documentation/policy-review.md) is the policy retrieved in the session, reconstructed and checked against those results.

## What was withheld

Terminal captures from the session show live secret material. They are not published.

| Capture | Why it stays out |
|---|---|
| `test-export.xml` on screen | Passwords and an AWS secret access key for `it-admin` |
| `aws configure` / caller identity | Access key ids and a secret access key for `pam-test` |
| `website_transactions_export.csv` | PANs, CVVs, cardholder names, usernames, passwords, IP addresses |
| `flag.txt` | Lab checkpoint value |

Publishing them would not make the analysis stronger. A reviewer can check the work from the policy, the access matrix, and the data classes. Key material and card rows do not belong in a public repository, including when the environment is a lab.

Field names from the CSV and the service classes from the export are included, because those are the classification decision.

## A capture that belongs to a different case

One working screenshot is a Splunk search of `index=botsv3 sourcetype=aws:cloudtrail` on host `splunk.froth.ly`, about 6,571 events, account `622676721278`. That is Boss of the SOC v3. It is documented in [splunk-siem-lab](https://github.com/georgecejr/splunk-siem-lab). It is not telemetry for `dev.huge-logistics.com`, and it is not reproduced here.

## Lab portal

The exercise UI at `app.pwnedlabs.io` is behind a login. Additional portal screenshots were not pulled from that session. The public lab page is the source for the scenario statement and the learning outcomes:

[AWS S3 Enumeration Basics](https://pwnedlabs.io/explore/aws-s3-enumeration-basics)

The exhibits above cover the parts of the exercise the published record needs and the raw captures cannot show safely: the full path, the access matrix, and the logging gap.
