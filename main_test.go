package main

import (
	"context"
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

	cfg, err := parseConfig([]string{"--format", "json", "--owner", "Acme", "--repo", "api", "--fail-on-violation"}, getenv)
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
	if !strings.Contains(err.Error(), "must be text or json") {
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
				{Owner: "acme", Name: "api", HasIssues: true, HasWiki: false, DefaultBranch: "main"},
				{Owner: "acme", Name: "frontend", HasIssues: true, HasWiki: true, DefaultBranch: "main"},
			},
			2: {
				{Owner: "other", Name: "tool", HasIssues: false, HasWiki: false, DefaultBranch: ""},
			},
		},
	}

	report, err := buildAuditReport(context.Background(), lister, "acme", "api")
	if err != nil {
		t.Fatalf("buildAuditReport() error = %v", err)
	}

	if report.InstallationCount != 1 {
		t.Fatalf("InstallationCount = %d, want %d", report.InstallationCount, 1)
	}
	if report.RepoCount != 1 {
		t.Fatalf("RepoCount = %d, want %d", report.RepoCount, 1)
	}
	if report.ViolationCount != 1 {
		t.Fatalf("ViolationCount = %d, want %d", report.ViolationCount, 1)
	}

	violations := report.Installations[0].Repos[0].Violations
	if len(violations) != 1 || violations[0].Code != "WIKI_DISABLED" {
		t.Fatalf("violations = %#v, want one WIKI_DISABLED", violations)
	}
}

func TestBuildAuditReport_PropagatesErrors(t *testing.T) {
	wantErr := errors.New("boom")
	lister := fakeLister{err: wantErr}

	_, err := buildAuditReport(context.Background(), lister, "", "")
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

	data, err := renderReport(report, "json")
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
	}

	data, err := renderReport(report, "text")
	if err != nil {
		t.Fatalf("renderReport() error = %v", err)
	}

	out := string(data)
	for _, needle := range []string{"Installations: 2", "Repositories: 3", "Violations: 4"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("output missing %q: %q", needle, out)
		}
	}
}
