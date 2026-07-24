package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fakeLister struct {
	installations []installation
	reposByInst   map[int64][]repo
	err           error
}

func (f fakeLister) ListInstallations(context.Context) ([]installation, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.installations, nil
}

func (f fakeLister) ListReposForInstallation(_ context.Context, installationID int64) ([]repo, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.reposByInst[installationID], nil
}

func TestParseConfig_Valid(t *testing.T) {
	getenv := func(key string) string {
		values := map[string]string{
			"GITHUB_APP_ID":               "12345",
			"GITHUB_APP_PRIVATE_KEY_PATH": "/tmp/key.pem",
		}
		return values[key]
	}

	cfg, err := parseConfig([]string{"--format", "json", "--owner", "Acme", "--repo", "api", "--fail-on-violation", "--min-severity", "medium"}, getenv)
	if err != nil {
		t.Fatalf("parseConfig() error = %v", err)
	}
	if cfg.AppID != 12345 {
		t.Fatalf("cfg.AppID = %d, want %d", cfg.AppID, 12345)
	}
	if cfg.Format != "json" {
		t.Fatalf("cfg.Format = %q, want %q", cfg.Format, "json")
	}
	if !cfg.FailOnViolation {
		t.Fatal("cfg.FailOnViolation = false, want true")
	}
	if cfg.MinSeverity != severityMedium {
		t.Fatalf("cfg.MinSeverity = %v, want %v", cfg.MinSeverity, severityMedium)
	}
}

func TestParseConfig_InvalidSeverity(t *testing.T) {
	getenv := func(key string) string {
		values := map[string]string{
			"GITHUB_APP_ID":               "12345",
			"GITHUB_APP_PRIVATE_KEY_PATH": "/tmp/key.pem",
		}
		return values[key]
	}

	_, err := parseConfig([]string{"--min-severity", "critical"}, getenv)
	if err == nil {
		t.Fatal("parseConfig() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "must be low, medium, or high") {
		t.Fatalf("parseConfig() error = %q, missing expected text", err.Error())
	}
}

func TestParseConfig_InvalidFormat(t *testing.T) {
	getenv := func(key string) string {
		values := map[string]string{
			"GITHUB_APP_ID":               "12345",
			"GITHUB_APP_PRIVATE_KEY_PATH": "/tmp/key.pem",
		}
		return values[key]
	}

	_, err := parseConfig([]string{"--format", "xml"}, getenv)
	if err == nil {
		t.Fatal("parseConfig() error = nil, want error")
	}
	if !strings.Contains(err.Error(), "must be text, json, or csv") {
		t.Fatalf("parseConfig() error = %q, missing expected text", err.Error())
	}
}

func TestBuildAuditReport_AppliesFiltersAndViolations(t *testing.T) {
	lister := fakeLister{
		installations: []installation{
			{ID: 1, AccountLogin: "acme", AccountType: "Organization"},
			{ID: 2, AccountLogin: "other", AccountType: "User"},
		},
		reposByInst: map[int64][]repo{
			1: {
				{Owner: "acme", Name: "api", HasIssues: true, HasWiki: false, DefaultBranch: "main", Description: "an api"},
				{Owner: "acme", Name: "frontend", HasIssues: true, HasWiki: true, DefaultBranch: "main", Description: "web", License: "MIT"},
			},
			2: {
				{Owner: "other", Name: "tool", HasIssues: false, HasWiki: false, DefaultBranch: ""},
			},
		},
	}

	report, err := buildAuditReport(context.Background(), lister, "acme", "api", severityLow)
	if err != nil {
		t.Fatalf("buildAuditReport() error = %v", err)
	}

	if report.InstallationCount != 1 {
		t.Fatalf("InstallationCount = %d, want %d", report.InstallationCount, 1)
	}
	if report.RepoCount != 1 {
		t.Fatalf("RepoCount = %d, want %d", report.RepoCount, 1)
	}
	if report.ViolationCount != 2 {
		t.Fatalf("ViolationCount = %d, want %d", report.ViolationCount, 2)
	}

	violations := report.Installations[0].Repos[0].Violations
	if len(violations) != 2 {
		t.Fatalf("violations = %#v, want two", violations)
	}
	// acme/api has issues + main branch but no wiki, description, or license.
	if violations[0].Code != "WIKI_DISABLED" || violations[0].Severity != severityLow {
		t.Fatalf("violations[0] = %#v, want low WIKI_DISABLED", violations[0])
	}
	if violations[1].Code != "NO_LICENSE" || violations[1].Severity != severityMedium {
		t.Fatalf("violations[1] = %#v, want medium NO_LICENSE", violations[1])
	}
}

func TestBuildAuditReport_MinSeverityFiltersLowViolations(t *testing.T) {
	lister := fakeLister{
		installations: []installation{
			{ID: 1, AccountLogin: "acme", AccountType: "Organization"},
		},
		reposByInst: map[int64][]repo{
			1: {
				// No wiki (low) and no license (medium); default branch present.
				{Owner: "acme", Name: "api", HasIssues: true, HasWiki: false, DefaultBranch: "main", Description: "an api"},
			},
		},
	}

	report, err := buildAuditReport(context.Background(), lister, "", "", severityMedium)
	if err != nil {
		t.Fatalf("buildAuditReport() error = %v", err)
	}

	if report.ViolationCount != 1 {
		t.Fatalf("ViolationCount = %d, want %d", report.ViolationCount, 1)
	}
	violations := report.Installations[0].Repos[0].Violations
	if len(violations) != 1 || violations[0].Code != "NO_LICENSE" {
		t.Fatalf("violations = %#v, want only NO_LICENSE at/above medium", violations)
	}
}

func TestBuildAuditReport_CountsViolationsBySeverity(t *testing.T) {
	lister := fakeLister{
		installations: []installation{
			{ID: 1, AccountLogin: "acme", AccountType: "Organization"},
		},
		reposByInst: map[int64][]repo{
			1: {
				// no issues (low), no wiki (low), no description (low),
				// no license (medium), archived (high), no default branch (high).
				{Owner: "acme", Name: "api", Archived: true},
			},
		},
	}

	report, err := buildAuditReport(context.Background(), lister, "", "", severityLow)
	if err != nil {
		t.Fatalf("buildAuditReport() error = %v", err)
	}

	if report.ViolationCount != 6 {
		t.Fatalf("ViolationCount = %d, want 6", report.ViolationCount)
	}
	want := severityBreakdown{Low: 3, Medium: 1, High: 2}
	if report.SeverityCounts != want {
		t.Fatalf("SeverityCounts = %+v, want %+v", report.SeverityCounts, want)
	}
}

func TestEvaluatePolicy_NonStandardDefaultBranch(t *testing.T) {
	base := repo{
		Owner:       "acme",
		Name:        "api",
		HasIssues:   true,
		HasWiki:     true,
		Description: "an api",
		License:     "MIT",
	}

	tests := []struct {
		name          string
		defaultBranch string
		wantCode      string // "" means no violation expected
	}{
		{name: "main passes", defaultBranch: "main", wantCode: ""},
		{name: "master passes", defaultBranch: "master", wantCode: ""},
		{name: "uppercase Main passes", defaultBranch: "Main", wantCode: ""},
		{name: "develop flagged", defaultBranch: "develop", wantCode: "NON_STANDARD_DEFAULT_BRANCH"},
		{name: "empty branch is missing-branch, not non-standard", defaultBranch: "", wantCode: "MISSING_DEFAULT_BRANCH"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := base
			r.DefaultBranch = tt.defaultBranch

			violations := evaluatePolicy(r, severityLow)

			var found string
			for _, v := range violations {
				if v.Code == "NON_STANDARD_DEFAULT_BRANCH" || v.Code == "MISSING_DEFAULT_BRANCH" {
					found = v.Code
				}
			}
			if found != tt.wantCode {
				t.Fatalf("branch %q: got code %q, want %q (violations=%#v)", tt.defaultBranch, found, tt.wantCode, violations)
			}
		})
	}
}

func TestBuildAuditReport_PropagatesErrors(t *testing.T) {
	wantErr := errors.New("boom")
	lister := fakeLister{err: wantErr}

	_, err := buildAuditReport(context.Background(), lister, "", "", severityLow)
	if !errors.Is(err, wantErr) {
		t.Fatalf("buildAuditReport() error = %v, want %v", err, wantErr)
	}
}

func TestRenderReport_JSON(t *testing.T) {
	report := auditReport{
		GeneratedAt:       "2026-01-01T00:00:00Z",
		InstallationCount: 1,
		RepoCount:         1,
		ViolationCount:    0,
		Installations: []installationReport{
			{
				InstallationID: 7,
				AccountLogin:   "acme",
				AccountType:    "Organization",
				Repos: []repoReport{
					{Owner: "acme", Name: "api", HasIssues: true, HasWiki: true, DefaultBranch: "main"},
				},
			},
		},
	}

	data, err := renderReport(report, "json", false)
	if err != nil {
		t.Fatalf("renderReport() error = %v", err)
	}

	var decoded auditReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.InstallationCount != 1 || decoded.RepoCount != 1 {
		t.Fatalf("decoded summary = %+v", decoded)
	}
}

func TestRenderReport_TextContainsSummary(t *testing.T) {
	report := auditReport{
		GeneratedAt:       "2026-01-01T00:00:00Z",
		InstallationCount: 2,
		RepoCount:         3,
		ViolationCount:    4,
		SeverityCounts:    severityBreakdown{Low: 1, Medium: 1, High: 2},
	}

	data, err := renderReport(report, "text", false)
	if err != nil {
		t.Fatalf("renderReport() error = %v", err)
	}

	out := string(data)
	for _, needle := range []string{"Installations: 2", "Repositories: 3", "Violations: 4", "By severity: high=2 medium=1 low=1"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("output missing %q: %q", needle, out)
		}
	}
}

func TestRenderReport_TextSummaryOnlyOmitsRepoDetail(t *testing.T) {
	report := auditReport{
		GeneratedAt:       "2026-01-01T00:00:00Z",
		InstallationCount: 1,
		RepoCount:         1,
		ViolationCount:    1,
		SeverityCounts:    severityBreakdown{Medium: 1},
		Installations: []installationReport{
			{
				InstallationID: 7,
				AccountLogin:   "acme",
				AccountType:    "Organization",
				Repos: []repoReport{
					{Owner: "acme", Name: "api", Violations: []violation{
						{Code: "NO_LICENSE", Message: "repository has no license", Severity: severityMedium},
					}},
				},
			},
		},
	}

	data, err := renderReport(report, "text", true)
	if err != nil {
		t.Fatalf("renderReport() error = %v", err)
	}

	out := string(data)
	if !strings.Contains(out, "Violations: 1") {
		t.Fatalf("summary output missing aggregate counts: %q", out)
	}
	if strings.Contains(out, "acme/api") || strings.Contains(out, "NO_LICENSE") {
		t.Fatalf("summary-only output should omit per-repo detail: %q", out)
	}
}

func TestRenderReport_CSV(t *testing.T) {
	report := auditReport{
		GeneratedAt: "2026-01-01T00:00:00Z",
		MinSeverity: severityLow,
		Installations: []installationReport{
			{
				InstallationID: 7,
				AccountLogin:   "acme",
				AccountType:    "Organization",
				Repos: []repoReport{
					{Owner: "acme", Name: "api", Violations: []violation{
						{Code: "NO_LICENSE", Message: "repository has no license", Severity: severityMedium},
					}},
					{Owner: "acme", Name: "frontend"},
				},
			},
		},
	}

	data, err := renderReport(report, "csv", false)
	if err != nil {
		t.Fatalf("renderReport() error = %v", err)
	}

	records, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
	if err != nil {
		t.Fatalf("csv.ReadAll() error = %v", err)
	}
	// header + one violation row + one PASS row.
	if len(records) != 3 {
		t.Fatalf("records = %d, want 3: %#v", len(records), records)
	}
	if records[1][5] != "NO_LICENSE" || records[1][4] != "medium" {
		t.Fatalf("violation row = %#v, want medium NO_LICENSE", records[1])
	}
	if records[2][5] != "PASS" {
		t.Fatalf("pass row = %#v, want PASS", records[2])
	}
}
