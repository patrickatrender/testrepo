# GitHub App Installation Auditor

This app authenticates as a GitHub App, inspects every installation, and produces an audit report for repositories visible to each installation token.

## What the audit checks

For each repository, the audit records metadata and policy violations:

- `ARCHIVED_REPO`: repository is archived
- `ISSUES_DISABLED`: issues are disabled
- `WIKI_DISABLED`: wiki is disabled
- `MISSING_DEFAULT_BRANCH`: default branch is empty

## Required environment variables

- `GITHUB_APP_ID`: numeric GitHub App ID
- `GITHUB_APP_PRIVATE_KEY_PATH`: path to the app private key file (PEM)

## Usage

Run with default text output:

```bash
go run .
```

Use JSON output:

```bash
go run . --format json
```

Filter by installation owner and repo substring:

```bash
go run . --owner acme --repo api
```

Write output to a file:

```bash
go run . --format json --output reports/audit.json
```

Fail with exit code `3` when any violations are found (CI-friendly):

```bash
go run . --fail-on-violation
```

## Exit codes

- `0`: success
- `1`: runtime failure (API/auth/read/write/render)
- `2`: configuration/flag error
- `3`: audit completed and violations exist while `--fail-on-violation` is enabled
