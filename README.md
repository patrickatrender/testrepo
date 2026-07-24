# GitHub App Installation Auditor

This app authenticates as a GitHub App, inspects every installation, and produces an audit report for repositories visible to each installation token.

## What the audit checks

For each repository, the audit records metadata and policy violations. Every
violation carries a severity (`low`, `medium`, or `high`):

- `ISSUES_DISABLED` (low): issues are disabled
- `WIKI_DISABLED` (low): wiki is disabled
- `NO_DESCRIPTION` (low): repository has no description
- `NO_LICENSE` (medium): repository has no license
- `NON_STANDARD_DEFAULT_BRANCH` (medium): default branch is set but is not `main` or `master`
- `ARCHIVED_REPO` (high): repository is archived
- `MISSING_DEFAULT_BRANCH` (high): default branch is empty

Every report also includes a per-severity breakdown of the total violation
count. In text output it appears as a `By severity: high=… medium=… low=…`
line; in JSON it is the `severity_counts` object.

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

Use CSV output (one row per violation, plus a `PASS` row per clean repo):

```bash
go run . --format csv
```

Only report violations at or above a severity (`low`, `medium`, or `high`):

```bash
go run . --min-severity medium
```

Print only the aggregate counts in text output, without per-repository detail:

```bash
go run . --summary
```

Filter by installation owner and repo substring:

```bash
go run . --owner acme --repo api
```

Write output to a file:

```bash
go run . --format json --output reports/audit.json
```

Fail with exit code `3` when any violations are found (CI-friendly). Combine
with `--min-severity` to only fail on serious violations:

```bash
go run . --fail-on-violation --min-severity high
```

## Exit codes

- `0`: success
- `1`: runtime failure (API/auth/read/write/render)
- `2`: configuration/flag error
- `3`: audit completed and violations exist while `--fail-on-violation` is enabled
