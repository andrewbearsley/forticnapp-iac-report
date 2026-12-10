# Readable reports for FortiCNAPP IaC scans

![License](https://img.shields.io/github/license/andrewbearsley/forticnapp-iac-report)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Turns <a href="https://www.fortinet.com/products/forticnapp" target="_blank">FortiCNAPP</a> (formerly Lacework) IaC scan results into reports people read. Input is the JSON from `lacework iac scan --save-result`.

Outputs: a short job log summary, GitLab test and code quality reports, Markdown for a GitHub job summary, and HTML. The HTML groups findings by severity or by PCI DSS 4.0 requirement. Give it several results and you get a period report for a compliance review.

![Period report grouped by PCI DSS requirement](docs/period-report.png)

## Install

Needs Python 3.10 or later. Standard library only.

```bash
git clone https://github.com/andrewbearsley/forticnapp-iac-report.git
cd forticnapp-iac-report
python3 forticnapp_iac_report.py --help
```

For a pipeline, copy `forticnapp_iac_report.py` into the repository you scan. Copy `pci-dss-4/` too if you want PCI grouping.

The scan needs the lacework CLI and its IaC component. Setup is in <a href="https://docs.fortinet.com/document/forticnapp/latest/administration-guide/340229/cli-commands-for-pipeline-integration" target="_blank">CLI commands for pipeline integration</a>.

## Quick start

Try it on the sample results in this repo:

```bash
python3 forticnapp_iac_report.py examples/results/scan-2.json --summary --min-severity high
python3 forticnapp_iac_report.py examples/results --group pci --map pci-dss-4/policy-map.tsv --html period.html
```

On your own code:

```bash
lacework iac scan --save-result iac-result.json
python3 forticnapp_iac_report.py iac-result.json --summary --min-severity high --html report.html
```

## Outputs

| Option | Writes | Shows in |
|---|---|---|
| `--summary` | Failed findings at or above `--min-severity`, as a short table. Passed checks go in a collapsed GitLab log section | Any CI job log |
| `--junit FILE` | JUnit XML, one test per check | GitLab pipeline Tests tab and merge request test summary. Most CI systems |
| `--codequality FILE` | GitLab Code Quality JSON | GitLab merge request widget. Pipeline Code Quality tab on Premium and Ultimate |
| `--markdown FILE` | Markdown tables | GitHub job summary (`$GITHUB_STEP_SUMMARY`), merge request notes |
| `--html FILE` | One-page HTML report | Any browser. Link it from a merge request with `artifacts:expose_as` |
| `--fail-on-match` | Exit code 1 if a failed finding at or above `--min-severity` is left | Build gate |

Add `--group pci --map pci-dss-4/policy-map.tsv` to group the HTML and Markdown by requirement.

With several results, the Markdown, JUnit and Code Quality outputs use the latest one.

## Period report

A PCI DSS assessment covers a period, usually the year since the last one. Some requirements have their own cadence. For example, 1.2.7 asks for a review of network security control configurations at least every six months.

Pass a folder of saved results to get a period report. It opens with a summary per requirement:

- how many scans ran its checks
- what is open at the latest scan
- what was fixed during the period

Below the summary, each finding shows the repository, resource, first-seen date and status.

```bash
python3 forticnapp_iac_report.py evidence/2026-h2/ --group pci --map pci-dss-4/policy-map.tsv --html pci-2026-h2.html
```

Keep the result files for the whole period. The GitLab example keeps them as job artifacts for a year. A storage bucket works too. A scheduled pipeline on the default branch adds evidence in months with few changes.

## PCI DSS 4.0 policy pack

`pci-dss-4/policies/` has custom Opal policies for Terraform on AWS, one per requirement:

| Policy | Requirement |
|---|---|
| `pci_dss_1_3_1_sg_public_ingress` | 1.3.1 Inbound traffic to the CDE is restricted |
| `pci_dss_3_5_1_rds_storage_encrypted` | 3.5.1 PAN is unreadable anywhere it is stored |
| `pci_dss_3_5_1_ebs_encrypted` | 3.5.1 PAN is unreadable anywhere it is stored |
| `pci_dss_4_2_1_lb_listener_https` | 4.2.1 Strong cryptography protects PAN in transit |
| `pci_dss_8_3_6_password_length` | 8.3.6 Password length and complexity |
| `pci_dss_10_3_2_cloudtrail_log_validation` | 10.3.2 Audit logs are protected from modification |

Run them with the built-in policies:

```bash
lacework iac scan --custom-policy-dir pci-dss-4/policies --save-result iac-result.json
```

Findings come back with IDs such as `c-opl-pci-dss-1-3-1-sg-public-ingress`. The report reads the requirement from that ID. The policy format is in <a href="https://docs.fortinet.com/document/forticnapp/latest/administration-guide/113434/writing-custom-opal-policies" target="_blank">Writing custom Opal policies</a>.

`pci-dss-4/policy-map.tsv` maps built-in AWS IaC policies, and their Checkov equivalents, to PCI DSS 4.0 requirements. Each row has a one-line rationale. Review it with your QSA before you rely on it.

## Pipelines

- GitLab: [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml). Scan, log summary, Tests tab, Code Quality widget, and an HTML report linked from the merge request. Keeps results for a year.
- GitHub Actions: [`examples/github-actions.yml`](examples/github-actions.yml). Scan, Markdown job summary, and the HTML report as an artifact.

On a merge request, GitLab shows the Code Quality widget, the test summary and a link to the HTML report:

![GitLab merge request with the report step results](docs/gitlab-merge-request.png)

The job log starts with the failed findings:

![GitLab job log with the severity summary](docs/gitlab-job-log.png)

Both examples run the scan with `|| true`. The CLI exits with 161 when findings pass the exit conditions in `.lacework/codesec.yaml`. The report step then sets the result with `--fail-on-match`.

![Scan report grouped by PCI DSS requirement](docs/scan-report.png)

## Sample data

`examples/results/` has two scans of the public <a href="https://github.com/andrewbearsley/lacework-iac-scan-example" target="_blank">lacework-iac-scan-example</a> repo. The second scan follows a commit that encrypts RDS and EBS and turns on CloudTrail log validation. The files keep only the fields the report reads.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Related

- <a href="https://github.com/andrewbearsley/forticnapp-lacework-skill" target="_blank">forticnapp-lacework-skill</a>, an AI agent skill for the lacework CLI and API
- <a href="https://docs.fortinet.com/document/forticnapp/latest/administration-guide/891097/gitlab" target="_blank">FortiCNAPP GitLab integration</a>
- <a href="https://docs.fortinet.com/document/forticnapp/latest/cli-reference" target="_blank">Lacework CLI reference</a>

## Disclaimer

This is an unofficial community project. It is not affiliated with, endorsed by, or sponsored by Fortinet. "FortiCNAPP" and "Lacework" are trademarks of their respective owners and are used here for descriptive purposes only.

The tool reads saved scan results and writes report files. It makes no API calls. The PCI policy pack and policy map support a review with your QSA. They don't replace the assessment, and they aren't an official mapping.

Use at your own risk. See [LICENSE](LICENSE) for the full warranty disclaimer.

## License

MIT. See [LICENSE](LICENSE).
