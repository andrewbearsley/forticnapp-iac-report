# Readable reports for FortiCNAPP IaC scans

![License](https://img.shields.io/github/license/andrewbearsley/forticnapp-iac-report)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Turns the JSON from `lacework iac scan --save-result` into reports people read: a short job log summary, GitLab test and code quality reports, Markdown for a GitHub job summary, and HTML grouped by severity or by PCI DSS 4.0 requirement. Several results in give a period report for a compliance review cycle.

A community resource from a Fortinet engineer. It is not an official Fortinet product and has no Fortinet support. The scanner is <a href="https://www.fortinet.com/products/forticnapp" target="_blank">FortiCNAPP</a> Code Security (formerly Lacework).

![Period report grouped by PCI DSS requirement](docs/period-report.png)

## Install

Python 3.10 or later, standard library only.

```bash
git clone https://github.com/andrewbearsley/forticnapp-iac-report.git
cd forticnapp-iac-report
python3 forticnapp_iac_report.py --help
```

For a pipeline, copy `forticnapp_iac_report.py` into the repository you scan, plus `pci-dss-4/` if you want PCI grouping.

The scan itself needs the FortiCNAPP CLI and its IaC component. Setup: <a href="https://docs.fortinet.com/document/forticnapp/latest/administration-guide/340229/cli-commands-for-pipeline-integration" target="_blank">CLI commands for pipeline integration</a>.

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
| `--summary` | Failed findings at or above `--min-severity` as a short table. Passed checks go in a collapsed GitLab log section | Any CI job log |
| `--junit FILE` | JUnit XML, one test per check | GitLab pipeline Tests tab and merge request test summary; most CI systems |
| `--codequality FILE` | GitLab Code Quality JSON | GitLab merge request widget; pipeline Code Quality tab on Premium and Ultimate |
| `--markdown FILE` | Markdown tables | GitHub job summary (`$GITHUB_STEP_SUMMARY`), merge request notes |
| `--html FILE` | One-page HTML report | Any browser. Link it from a merge request with `artifacts:expose_as` |
| `--fail-on-match` | Exit code 1 when a failed finding at or above `--min-severity` remains | Build gate |

`--group pci --map pci-dss-4/policy-map.tsv` groups the HTML and Markdown by requirement.

The Markdown, JUnit and Code Quality outputs use the latest result when you pass several.

## Period report

A PCI DSS assessment looks at a period, usually the year since the last one, not at a single scan. Some requirements carry their own cadence too: 1.2.7 asks for network security control configurations to be reviewed at least every six months.

Pass a folder of saved results and the HTML becomes a period report:

- a summary per requirement: how many scans ran its checks, what is open now, what was fixed in the period
- below it, each finding with the repository, resource, first-seen date and status

```bash
python3 forticnapp_iac_report.py evidence/2026-h2/ --group pci --map pci-dss-4/policy-map.tsv --html pci-2026-h2.html
```

Keep the result files for the period. The GitLab example keeps them as job artifacts for a year; a storage bucket works as well. A scheduled pipeline on the default branch gives regular evidence even in quiet months.

## PCI DSS 4.0 policy pack

`pci-dss-4/policies/` holds custom Opal policies, one per requirement, for Terraform on AWS:

| Policy | Requirement |
|---|---|
| `pci_dss_1_3_1_sg_public_ingress` | 1.3.1 Inbound traffic to the CDE is restricted |
| `pci_dss_3_5_1_rds_storage_encrypted` | 3.5.1 PAN is unreadable anywhere it is stored |
| `pci_dss_3_5_1_ebs_encrypted` | 3.5.1 PAN is unreadable anywhere it is stored |
| `pci_dss_4_2_1_lb_listener_https` | 4.2.1 Strong cryptography protects PAN in transit |
| `pci_dss_8_3_6_password_length` | 8.3.6 Password length and complexity |
| `pci_dss_10_3_2_cloudtrail_log_validation` | 10.3.2 Audit logs are protected from modification |

Run them beside the built-in policies:

```bash
lacework iac scan --custom-policy-dir pci-dss-4/policies --save-result iac-result.json
```

Findings come back with IDs such as `c-opl-pci-dss-1-3-1-sg-public-ingress`. The report reads the requirement from that name. Format reference: <a href="https://docs.fortinet.com/document/forticnapp/latest/administration-guide/113434/writing-custom-opal-policies" target="_blank">Writing custom Opal policies</a>.

`pci-dss-4/policy-map.tsv` maps built-in AWS IaC policy IDs (and their Checkov equivalents) to PCI DSS 4.0 requirements, with a one-line rationale per row. An engineer wrote it from the policy titles and the standard. It is a starting point for review with your QSA, not an official mapping, and it does not make a scan a PCI assessment.

## Pipelines

- GitLab: [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml). Scan, summary in the log, Tests tab, Code Quality widget, HTML report linked from the merge request, results kept for a year.
- GitHub Actions: [`examples/github-actions.yml`](examples/github-actions.yml). Scan, job summary in Markdown, HTML report as an artifact.

Both run the scan with `|| true`. The CLI exits 161 when findings pass the exit conditions in `.lacework/codesec.yaml`, and the report step then decides with `--fail-on-match`.

![Scan report grouped by PCI DSS requirement](docs/scan-report.png)

## Sample data

`examples/results/` holds two scans of the public <a href="https://github.com/andrewbearsley/lacework-iac-scan-example" target="_blank">lacework-iac-scan-example</a> repo, before and after a commit that encrypts RDS and EBS and turns on CloudTrail log validation. The files keep only the fields the report reads.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
