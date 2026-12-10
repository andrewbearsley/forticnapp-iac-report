# Readable reports for FortiCNAPP IaC scans

![License](https://img.shields.io/github/license/andrewbearsley/forticnapp-iac-report)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Turns <a href="https://www.fortinet.com/products/forticnapp" target="_blank">FortiCNAPP</a> (formerly Lacework) IaC scan results into reports for developers and for compliance reviews. Input is the JSON from `lacework iac scan --save-result`.

- Developers get a short summary in the job log, the GitLab Tests tab and Code Quality widget, or a GitHub job summary.
- Reviewers get an HTML report grouped by severity or by PCI DSS 4.0 requirement.
- Give it a folder of saved results and you get a period report: which requirements were checked, what is open, and what was fixed.

![Period report grouped by PCI DSS requirement](docs/period-report.png)

## How it works

1. The pipeline runs `lacework iac scan`. The scan runs on your runner, sends its results to your FortiCNAPP tenant, and saves a copy as JSON.
2. `forticnapp_iac_report.py` reads that JSON and writes the reports. It needs no credentials and makes no network calls.
3. On the default branch, an evidence job stores the result in the GitLab package registry. It then builds a period report from the results of the last 12 months. A weekly schedule adds a result in weeks with no commits.

```
Merge request or default branch:
  lacework iac scan ──> iac-result.json ──> report step ──> job log, Tests tab, Code Quality, HTML

Default branch only:
  iac-result.json ──> package registry ──> results of the last 12 months ──> PCI period report
```

## Requirements

| For | You need |
|---|---|
| The report step | Python 3.10 or later. No packages to install |
| The scan | The lacework CLI with its IaC component, and Checkov (the component runs it for part of its checks) |
| Credentials | A FortiCNAPP API key: `LW_ACCOUNT`, `LW_API_KEY`, `LW_API_SECRET`, and `LW_SUBACCOUNT` if your tenant uses one. Store them as CI/CD variables or secrets |
| PCI grouping | The `pci-dss-4/` folder from this repo |
| Evidence in GitLab | The package registry turned on for the project, and a weekly pipeline schedule on the default branch. No extra token: the job token reads and writes the registry |

CLI setup is in <a href="https://docs.fortinet.com/document/forticnapp/latest/administration-guide/340229/cli-commands-for-pipeline-integration" target="_blank">CLI commands for pipeline integration</a>.

## Quick start

Try it on the sample results in this repo. You don't need the CLI or credentials for this.

```bash
git clone https://github.com/andrewbearsley/forticnapp-iac-report.git
cd forticnapp-iac-report
python3 forticnapp_iac_report.py examples/results/scan-2.json --summary --min-severity high
python3 forticnapp_iac_report.py examples/results --group pci --map pci-dss-4/policy-map.tsv --html period.html
```

Open `period.html` in a browser.

On your own code:

```bash
lacework iac scan --custom-policy-dir pci-dss-4/policies --save-result iac-result.json
python3 forticnapp_iac_report.py iac-result.json --summary --min-severity high \
  --group pci --map pci-dss-4/policy-map.tsv --html report.html
```

## Add it to a pipeline

1. Copy `forticnapp_iac_report.py` and the `pci-dss-4/` folder into the repository you scan.
2. Add the FortiCNAPP credentials as CI/CD variables or repository secrets.
3. Add the job from the example for your CI system:
   - GitLab: [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml). `iac_report` runs on merge requests and the default branch, and fails a merge request that leaves findings. `pci_evidence` runs after it on the default branch.
   - GitHub Actions: [`examples/github-actions.yml`](examples/github-actions.yml). Runs on pull requests, on pushes to `main` and weekly. Writes a job summary.
4. In GitLab, add a weekly pipeline schedule on the default branch (Build > Pipeline schedules > New schedule). It needs no variables. A repository with no commits for months still gets fresh evidence.

On a merge request, GitLab shows the Code Quality widget, the test summary and a link to the HTML report:

![GitLab merge request with the report step results](docs/gitlab-merge-request.png)

The job log starts with the failed findings. The full list of checks is in a collapsed section below them:

![GitLab job log with the severity summary](docs/gitlab-job-log.png)

### Exit codes

| Code | From | Meaning |
|---|---|---|
| 161 | `lacework iac scan` | Findings broke the exit conditions in `.lacework/codesec.yaml`. The examples let the job continue. The report step then decides |
| 1 | the report step, with `--fail-on-match` | A failed finding at or above `--min-severity` is left. The job fails |
| 2 | the report step | The result file is missing or unreadable. Check the scan step output |

## Outputs

| Option | Writes | Shows in |
|---|---|---|
| `--summary` | Failed findings at or above `--min-severity`, then all checks in a collapsed section | Any CI job log |
| `--junit FILE` | JUnit XML, one test per check | GitLab pipeline Tests tab and merge request test summary. Most CI systems |
| `--codequality FILE` | GitLab Code Quality JSON | GitLab merge request widget. Pipeline Code Quality tab on Premium and Ultimate |
| `--markdown FILE` | Markdown tables | GitHub job summary (`$GITHUB_STEP_SUMMARY`), merge request notes |
| `--html FILE` | One-page HTML report | Any browser. Link it from a merge request with `artifacts:expose_as` |
| `--fail-on-match` | Exit code 1 if a failed finding at or above `--min-severity` is left | Build gate |

Other options:

- `--group pci --map pci-dss-4/policy-map.tsv` groups the HTML and Markdown by requirement.
- `--branch main` uses only results from that branch.
- `--min-severity` sets which failed findings count, in every output and the gate. The default is `low`.

Suppressed findings are left out of the reports. The HTML gives their count.

## Period report

A PCI DSS assessment covers a period, usually the year since the last one. Some requirements have a shorter cycle. For example, requirement 1.2.7 asks for a review of network security control configurations at least every six months.

Use results from the default branch only. A feature branch scan shows work in progress, not what you run.

### In GitLab: the evidence job

The `pci_evidence` job in the GitLab example runs in default-branch pipelines, after `iac_report`:

1. It uploads this pipeline's `iac-result.json` to the generic package `pci-evidence`, named by date and time.
2. It downloads the results of the last 12 months from that package.
3. It builds `pci-period-report.html` and links it from the pipeline as "PCI period report".

The results are in Deploy > Package registry > pci-evidence. Package files don't expire. A cleanup policy or a user with the Maintainer role can delete them, so limit who has that role. The same scans are also in the FortiCNAPP console, for a cross-check.

On the default branch, `iac_report` reports without failing. The code is already merged there, so the result goes into the evidence instead.

To build the report on your own machine, download the package files into a folder and run the report on it.

### Other CI systems, or results you already have

Collect the default-branch `iac-result.json` files into one folder, then run the report on it. GitHub Actions keeps artifacts for 90 days at most on public repositories, so copy results to a storage bucket from the job.

To pull `iac_report` results from earlier GitLab pipelines, use the collection script. It needs `curl`, `jq` and a GitLab token with `read_api`:

```bash
GITLAB_TOKEN=<token> sh examples/collect-gitlab-results.sh mygroup/myproject main evidence/myproject
```

### Run the report by hand

```bash
python3 forticnapp_iac_report.py evidence/ --branch main --group pci --map pci-dss-4/policy-map.tsv --html pci-period.html
```

The report opens with a table per requirement:

| Column | Meaning |
|---|---|
| Scans with the check | Scans in the period that ran at least one check mapped to the requirement |
| Open | Findings that fail in the latest scan of the repository |
| Fixed in period | Findings that failed in an earlier scan and are gone from a later one |

Below the table, findings are grouped by requirement, with the repository, resource, first-seen date and status. A fixed finding shows the date of the first scan without it.

A finding also counts as fixed when its resource was renamed or removed, or when a scan ran without the custom policies. Keep the scan command the same across the period.

The report lists failed findings. Passed checks show up only as the count in "Scans with the check". It is evidence that the checks ran and that issues were tracked. It doesn't cover requirements with no mapped check.

## PCI DSS 4.0 policy pack

`pci-dss-4/policies/` has custom Opal policies for Terraform on AWS. Their names start with the requirement number:

| Policy | Requirement |
|---|---|
| `pci_dss_1_3_1_sg_public_ingress` | 1.3.1 Inbound traffic to the CDE is restricted |
| `pci_dss_3_5_1_rds_storage_encrypted` | 3.5.1 PAN is unreadable wherever it is stored |
| `pci_dss_3_5_1_ebs_encrypted` | 3.5.1 PAN is unreadable wherever it is stored |
| `pci_dss_4_2_1_lb_listener_https` | 4.2.1 Strong cryptography protects PAN over open, public networks |
| `pci_dss_8_3_6_password_length` | 8.3.6 Passwords meet minimum length and complexity |
| `pci_dss_10_3_2_cloudtrail_log_validation` | 10.3.2 Audit logs are protected from modification |

Pass the folder to the scan with `--custom-policy-dir pci-dss-4/policies`. Findings come back with IDs such as `c-opl-pci-dss-1-3-1-sg-public-ingress`, and the report reads the requirement from that ID. To write your own, see <a href="https://docs.fortinet.com/document/forticnapp/latest/administration-guide/113434/writing-custom-opal-policies" target="_blank">Writing custom Opal policies</a>.

`pci-dss-4/policy-map.tsv` maps built-in AWS IaC policies to PCI DSS 4.0 requirements, with a one-line rationale per row. It also lists the matching Checkov IDs. `pci-dss-4/requirements.tsv` holds the short requirement titles the report shows.

Review the map with your QSA before you rely on it.

## Sample data

`examples/results/` has two scans of the public <a href="https://github.com/andrewbearsley/lacework-iac-scan-example" target="_blank">lacework-iac-scan-example</a> repo. The second scan follows a commit that encrypts RDS and EBS and turns on CloudTrail log validation. The files keep only the fields the report reads.

The screenshots come from a test pipeline that runs the report step on these files.

## Updates

Releases are tagged. To update the copy in your repository, download `forticnapp_iac_report.py` and `pci-dss-4/` from the release you want. `forticnapp_iac_report.py --version` prints the version you have.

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

The report step reads saved scan results and writes report files. The PCI policy pack and policy map support a review with your QSA. They don't replace the assessment, and they aren't an official mapping.

Use at your own risk. See [LICENSE](LICENSE) for the full warranty disclaimer.

## License

MIT. See [LICENSE](LICENSE).
