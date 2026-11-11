# AWS IAM Security Auditor

A Python-based command-line tool for auditing AWS Identity and Access Management (IAM) configurations, identifying potentially risky permissions, and generating structured security reports.

The auditor uses Boto3 to collect IAM configuration data, evaluate security rules, and produce JSON, HTML, and CSV reports.

**The standard IAM inspection workflow is read-only.** Credential report generation is optional and requires a separate AWS API request that must be explicitly enabled.

## Features

- Collects IAM users, groups, roles, managed policies, and access keys.
- Inspects IAM policy documents for potentially unrestricted administrative access.
- Detects broad wildcard permissions.
- Identifies potentially stale active access keys.
- Supports a configurable access-key inactivity threshold.
- Generates JSON, HTML, and CSV reports.
- Records collection errors and detection-rule errors.
- Supports AWS CLI profiles and configurable AWS regions.
- Provides optional IAM credential report collection.

## Security Detection Rules

| Rule | Finding ID | Severity | Description |
|---|---|---|---|
| Administrative access detection | `IAM-ADMIN-001` | CRITICAL | Identifies unrestricted administrative policy statements and the AWS-managed `AdministratorAccess` policy. |
| Wildcard permissions detection | `IAM-WILDCARD-001` | HIGH | Identifies broad wildcard actions applied across all resources. |
| Stale access-key detection | `IAM-KEY-001` | MEDIUM | Identifies active access keys that have not been used within the configured inactivity threshold. |

The default access-key inactivity threshold is **90 days**.

### Detection limitations

- Administrative and wildcard rules skip policy statements containing a `Condition`.
- The stale-key rule skips keys with missing or invalid last-used timestamps because missing information is not proof of inactivity.
- The current detection engine registers three rules. Privilege-escalation and risky trust-policy detection are not yet implemented.

## Architecture

The project follows a modular structure:

```text
aws-iam-security-auditor/
├── examples/
│   ├── iam-auditor-policy.json
│   └── sample-report.json
├── src/
│   └── auditor/
│       ├── analyzer/
│       │   ├── engine.py
│       │   └── rules/
│       ├── collector/
│       ├── models/
│       ├── reporters/
│       ├── aws_session.py
│       └── cli.py
├── tests/
├── .gitignore
├── LICENSE
├── pyproject.toml
└── README.md
```

## Requirements

- Python 3.10 or later.
- An AWS account with permission to inspect the intended IAM resources.
- AWS credentials available through the Boto3 credential provider chain, such as an AWS CLI profile, environment variables, or an attached IAM role.
- Network access to the relevant AWS endpoints.

## Installation

Clone or download the repository, then run the following commands from its root directory:

```bash
python -m venv .venv
```

Activate the virtual environment.

**Linux/macOS:**

```bash
source .venv/bin/activate
```

**Windows PowerShell:**

```powershell
.venv\Scripts\Activate.ps1
```

Install the project and development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Verify the command-line interface:

```bash
iam-auditor --help
```

## AWS Credentials and Permissions

The auditor uses Boto3 to obtain AWS credentials. You can configure an AWS CLI profile, use environment variables, or use an attached IAM role.

For example, to configure a dedicated AWS CLI profile:

```bash
aws configure --profile iam-auditor
```

You can verify the identity associated with that profile using:

```bash
aws sts get-caller-identity --profile iam-auditor
```

### Standard audit permissions

A sample IAM policy is provided at:

```text
examples/iam-auditor-policy.json
```

Attach an appropriately reviewed version of this policy to the IAM identity used for auditing.

The policy grants the specific IAM inspection actions required by the standard collectors. It does not grant IAM write or modification actions.

The policy uses `Resource: "*"` because the included IAM listing and inspection operations require broad resource scope. Review the permissions against your organization's security requirements before deployment.

The application uses `sts:GetCallerIdentity` to identify the AWS account and caller. This STS operation does not require an explicit IAM permission grant.

### Optional credential report permissions

Credential report collection is disabled by default.

If you explicitly enable it, the auditing identity also needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OptionalCredentialReportAccess",
      "Effect": "Allow",
      "Action": [
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport"
      ],
      "Resource": "*"
    }
  ]
}
```

**Security note:** Credential report generation requests AWS to generate or update the account-level IAM credential report. It does not modify IAM users or policies, but it is an AWS API action beyond ordinary read-only inspection. The report contains sensitive credential metadata. Enable this feature only when authorized, and protect the generated audit output.

## Usage

Display available command-line options:

```bash
iam-auditor --help
```

Run an audit using a configured AWS profile:

```bash
iam-auditor --profile iam-auditor --region us-east-1
```

Specify an output directory and access-key inactivity threshold:

```bash
iam-auditor \
  --profile iam-auditor \
  --region us-east-1 \
  --output-dir reports \
  --inactivity-days 90
```

Enable optional credential report collection:

```bash
iam-auditor \
  --profile iam-auditor \
  --region us-east-1 \
  --include-credential-report
```

### Command-line options

| Option | Description | Default |
|---|---|---|
| `--profile` | AWS CLI profile to use. | Boto3 default credential chain |
| `--region` | AWS region for the session. | Boto3/AWS configuration |
| `--output-dir` | Directory where audit reports are saved. | `reports` |
| `--inactivity-days` | Number of days used to identify potentially stale active access keys. | `90` |
| `--include-credential-report` | Explicitly enables credential report collection. | Disabled |

## Generated Reports

Each audit generates three report formats:

| File | Description |
|---|---|
| `iam_audit.json` | Structured audit results suitable for programmatic processing. |
| `iam_audit.html` | Human-readable HTML security report. |
| `iam_audit.csv` | Tabular findings and audit status information. |

By default, reports are saved in:

```text
reports/
```

The output directory can be changed using `--output-dir`.

**Treat generated reports as sensitive security information.** They may contain account details, resource identifiers, access-key metadata, findings, and collection errors. Do not publish real audit reports or commit them to a public repository.

## Audit Status and Exit Codes

The CLI uses the following exit codes:

| Exit code | Meaning |
|---|---|
| `0` | Audit completed without collection or detection-rule errors. Security findings may still exist. |
| `1` | Audit was incomplete because one or more collection or detection-rule errors occurred. |
| `2` | Audit could not start because of an AWS or runtime startup error. |

A successful audit does not mean the AWS account is free of security risks. It means the configured collection and analysis workflow completed without recorded errors.

## Running Tests

Install the development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run the test suite:

```bash
python -m pytest -v
```

Run Ruff lint checks:

```bash
ruff check src tests
```

## Security Considerations

- Use a dedicated IAM identity for auditing.
- Grant only the permissions required by the audit workflow.
- Keep AWS credentials outside the source code and repository.
- Do not commit `.env` files, AWS credentials, private keys, or real audit reports.
- Treat audit reports as sensitive security information.
- Enable credential report generation only when explicitly authorized.
- Review findings in the context of the account's architecture and operational requirements.

## Current Scope and Future Improvements

This release focuses on foundational IAM security auditing.

Potential future improvements include:

- Privilege-escalation path detection.
- Risky IAM role trust-policy analysis.
- Expanded policy-condition analysis.
- Additional detection rules and test coverage.

These are planned improvements, not currently implemented features.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.