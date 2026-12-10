# Repo guidance

## What this is

This repo is a report tool for FortiCNAPP (formerly Lacework) IaC scans. It reads the JSON from `lacework iac scan --save-result` and writes reports for CI systems and people. It also holds a PCI DSS 4.0 policy pack and a policy map.

## Project structure

```
forticnapp_iac_report.py   # The tool. Standard library only
pci-dss-4/policies/        # Custom Opal policies, one per requirement
pci-dss-4/policy-map.tsv   # Built-in IaC policy to PCI DSS 4.0 requirement map
pci-dss-4/requirements.tsv # Short requirement titles the report shows
examples/                  # CI jobs, the GitLab result collector, sample results
tests/                     # unittest suite, run in GitHub Actions
docs/                      # README screenshots
README.md                  # Install and usage for humans
AGENTS.md                  # This file. CLAUDE.md points here.
LICENSE                    # MIT
```

## What goes in

Document what works:

- Options, and what each one writes
- Commands that run
- Fields the tool reads from the scan result

"The Markdown output uses the latest result" is the right level of detail.

## Style

- Write in STE-Lite: the ASD-STE100 writing rules, without its approved-word dictionary.
  - One instruction per sentence.
  - Active voice, present tense.
  - Procedure sentences of 20 words or fewer. Descriptive sentences of 25 words or fewer.
  - Positive commands. For a real prohibition, put "never" or "do not" directly before the verb.
  - One term for each concept in a file.
  - Plain, common technical words. Product, API and CLI names stay as they are.
- Casual tone. Contractions are fine.
- Refer only to public sources.
- Make sure no example, sample result or screenshot identifies a customer.
- Quote PCI DSS requirement text from the current standard. Check the requirement number and wording before a policy or map row goes in.

## Code

- Standard library only. Python 3.10 or later.
- Keep one file for the tool. A pipeline copies that one file.
- Add a test for each new output or option. Run `python3 -m unittest discover -s tests -v` before you push.

## Sample data

- Strip a result file to the fields the tool reads before it goes in `examples/`.
- Remove local paths, email addresses and tenant names. `gitCommitDetails` and `metadata` carry them.
