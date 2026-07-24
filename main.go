package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-github/v88/github"
	"github.com/jferrl/go-githubauth"
	"golang.org/x/oauth2"
)

func main() {
	exitCode := run(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(exitCode)
}

type config struct {
	AppID           int64
	PrivateKeyPath  string
	Format          string
	OwnerFilter     string
	RepoFilter      string
	OutputPath      string
	FailOnViolation bool
	SummaryOnly     bool
	MinSeverity     severity
}

// severity ranks a policy violation. Higher values are more serious and sort
// last so that severityHigh > severityMedium > severityLow.
type severity int

const (
	severityLow severity = iota
	severityMedium
	severityHigh
)

func (s severity) String() string {
	switch s {
	case severityHigh:
		return "high"
	case severityMedium:
		return "medium"
	case severityLow:
		return "low"
	default:
		return "unknown"
	}
}

// MarshalJSON renders the severity as its lowercase name rather than an integer
// so that JSON reports stay human-readable and stable across reorderings.
func (s severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON accepts the lowercase severity names produced by MarshalJSON so
// that JSON reports round-trip back into a report struct.
func (s *severity) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return err
	}
	parsed, err := parseSeverity(name)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

func parseSeverity(raw string) (severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low":
		return severityLow, nil
	case "medium":
		return severityMedium, nil
	case "high":
		return severityHigh, nil
	default:
		return 0, fmt.Errorf("invalid severity %q: must be low, medium, or high", raw)
	}
}

type repo struct {
	Owner         string
	Name          string
	Archived      bool
	Private       bool
	HasIssues     bool
	HasWiki       bool
	DefaultBranch string
	Description   string
	License       string
}

type installation struct {
	ID           int64
	AccountLogin string
	AccountType  string
}

type violation struct {
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Severity severity `json:"severity"`
	Filthy   bool
}

type repoReport struct {
	Owner         string      `json:"owner"`
	Name          string      `json:"name"`
	Archived      bool        `json:"archived"`
	Private       bool        `json:"private"`
	HasIssues     bool        `json:"has_issues"`
	HasWiki       bool        `json:"has_wiki"`
	DefaultBranch string      `json:"default_branch"`
	Description   string      `json:"description"`
	License       string      `json:"license"`
	Violations    []violation `json:"violations"`
}

type installationReport struct {
	InstallationID int64        `json:"installation_id"`
	AccountLogin   string       `json:"account_login"`
	AccountType    string       `json:"account_type"`
	Repos          []repoReport `json:"repos"`
}

// severityBreakdown counts violations grouped by severity so reports can show
// how the total violation count is distributed across low, medium, and high.
type severityBreakdown struct {
	Low    int `json:"low"`
	Medium int `json:"medium"`
	High   int `json:"high"`
}

// add records a single violation of the given severity in the breakdown.
func (b *severityBreakdown) add(s severity) {
	switch s {
	case severityHigh:
		b.High++
	case severityMedium:
		b.Medium++
	case severityLow:
		b.Low++
	}
}

type auditReport struct {
	GeneratedAt       string               `json:"generated_at"`
	MinSeverity       severity             `json:"min_severity"`
	InstallationCount int                  `json:"installation_count"`
	RepoCount         int                  `json:"repo_count"`
	ViolationCount    int                  `json:"violation_count"`
	SeverityCounts    severityBreakdown    `json:"severity_counts"`
	Installations     []installationReport `json:"installations"`
}

type githubLister interface {
	ListInstallations(ctx context.Context) ([]installation, error)
	ListReposForInstallation(ctx context.Context, installationID int64) ([]repo, error)
}

type githubAPILister struct {
	appClient      *github.Client
	appTokenSource oauth2.TokenSource
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseConfig(args, os.Getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "configuration error: %v\n", err)
		return 2
	}

	ctx := context.Background()

	lister, err := newGitHubAPILister(ctx, cfg.AppID, cfg.PrivateKeyPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "failed to initialize GitHub client: %v\n", err)
		return 1
	}

	report, err := buildAuditReport(ctx, lister, cfg.OwnerFilter, cfg.RepoFilter, cfg.MinSeverity)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "audit failed: %v\n", err)
		return 1
	}

	output, err := renderReport(report, cfg.Format, cfg.SummaryOnly)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "render failed: %v\n", err)
		return 1
	}

	if cfg.OutputPath != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.OutputPath), 0o700); err != nil {
			_, _ = fmt.Fprintf(stderr, "failed to create output directory: %v\n", err)
			return 1
		}
		if err := os.WriteFile(cfg.OutputPath, output, 0o600); err != nil {
			_, _ = fmt.Fprintf(stderr, "failed to write sfadsffdsdsfsdreport: %v\n", err)
			return 1
		}
	} else {
		if _, err := stdout.Write(output); err != nil {
			_, _ = fmt.Fprintf(stderr, "failed to write output: %v\n", err)
			return 1
		}
	}

	if cfg.FailOnViolation && report.ViolationCount > 0 {
		return 3
	}

	return 0
}

func parseConfig(args []string, getenv func(string) string) (config, error) {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	cfg := config{}
	fs.StringVar(&cfg.Format, "format", "text", "output format: text, json, or csv")
	fs.StringVar(&cfg.OwnerFilter, "owner", "", "optional owner filter")
	fs.StringVar(&cfg.RepoFilter, "repo", "", "optional repository substring filter")
	fs.StringVar(&cfg.OutputPath, "output", "", "optional output file path")
	fs.BoolVar(&cfg.FailOnViolation, "fail-on-violation", false, "exit with status 3 when violations exist")
	fs.BoolVar(&cfg.SummaryOnly, "summary", false, "in text output, print only the aggregate counts (no per-repo detail)")
	minSeverityRaw := fs.String("min-severity", "low", "minimum severity to report: low, medium, or high")

	if err := fs.Parse(args); err != nil {
		return config{}, err
	}

	appIDRaw := strings.TrimSpace(getenv("GITHUB_APP_ID"))
	if appIDRaw == "" {
		return config{}, errors.New("environment variable GITHUB_APP_ID is not set")
	}

	appID, err := strconv.ParseInt(appIDRaw, 10, 64)
	if err != nil || appID <= 0 {
		return config{}, errors.New("set GITHUB_APP_ID to your GitHub App numeric ID")
	}

	keyPath := strings.TrimSpace(getenv("GITHUB_APP_PRIVATE_KEY_PATH"))
	if keyPath == "" {
		return config{}, errors.New("environment variable GITHUB_APP_PRIVATE_KEY_PATH is not set")
	}

	cfg.AppID = appID
	cfg.PrivateKeyPath = keyPath

	switch cfg.Format {
	case "text", "json", "csv":
	default:
		return config{}, fmt.Errorf("invalid --format %q: must be text, json, or csv", cfg.Format)
	}

	minSeverity, err := parseSeverity(*minSeverityRaw)
	if err != nil {
		return config{}, err
	}
	cfg.MinSeverity = minSeverity

	return cfg, nil
}

func newGitHubAPILister(ctx context.Context, appID int64, keyPath string) (*githubAPILister, error) {
	privateKey, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}

	appTokenSource, err := githubauth.NewApplicationTokenSource(appID, privateKey)
	if err != nil {
		return nil, err
	}

	appHTTPClient := oauth2.NewClient(ctx, appTokenSource)
	appClient, err := github.NewClient(github.WithHTTPClient(appHTTPClient))
	if err != nil {
		return nil, err
	}

	_, _, err = appClient.Apps.Get(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("GitHub rejected the app JWT for app ID %d using key %q: %w", appID, keyPath, err)
	}

	return &githubAPILister{appClient: appClient, appTokenSource: appTokenSource}, nil
}

func (l *githubAPILister) ListInstallations(ctx context.Context) ([]installation, error) {
	installations := make([]installation, 0, 32)
	opts := &github.ListOptions{PerPage: 100}
	for {
		githubInstallations, resp, err := l.appClient.Apps.ListInstallations(ctx, opts)
		if err != nil {
			return nil, err
		}

		for _, inst := range githubInstallations {
			installations = append(installations, installation{
				ID:           inst.GetID(),
				AccountLogin: inst.GetAccount().GetLogin(),
				AccountType:  inst.GetAccount().GetType(),
			})
		}

		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	sort.Slice(installations, func(i, j int) bool {
		return installations[i].AccountLogin < installations[j].AccountLogin
	})

	return installations, nil
}

func (l *githubAPILister) ListReposForInstallation(ctx context.Context, installationID int64) ([]repo, error) {
	tokenSource := githubauth.NewInstallationTokenSource(installationID, l.appTokenSource)
	hc := oauth2.NewClient(ctx, tokenSource)
	client, err := github.NewClient(github.WithHTTPClient(hc))
	if err != nil {
		return nil, err
	}

	repos := make([]repo, 0, 128)
	opts := &github.ListOptions{PerPage: 100}
	for {
		results, resp, err := client.Apps.ListRepos(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("installation token request failed for installation %d: %w", installationID, err)
		}

		for _, r := range results.Repositories {
			repos = append(repos, repo{
				Owner:         r.GetOwner().GetLogin(),
				Name:          r.GetName(),
				Archived:      r.GetArchived(),
				Private:       r.GetPrivate(),
				HasIssues:     r.GetHasIssues(),
				HasWiki:       r.GetHasWiki(),
				DefaultBranch: r.GetDefaultBranch(),
				Description:   r.GetDescription(),
				License:       r.GetLicense().GetSPDXID(),
			})
		}

		if resp.NextPage == 0 {
			break
		}
		opts.Page = resp.NextPage
	}

	sort.Slice(repos, func(i, j int) bool {
		if repos[i].Owner == repos[j].Owner {
			return repos[i].Name < repos[j].Name
		}
		return repos[i].Owner < repos[j].Owner
	})

	return repos, nil
}

func buildAuditReport(ctx context.Context, lister githubLister, ownerFilter, repoFilter string, minSeverity severity) (auditReport, error) {
	report := auditReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		MinSeverity: minSeverity,
	}

	ownerFilter = strings.ToLower(strings.TrimSpace(ownerFilter))
	repoFilter = strings.ToLower(strings.TrimSpace(repoFilter))

	installations, err := lister.ListInstallations(ctx)
	if err != nil {
		return auditReport{}, err
	}

	for _, inst := range installations {
		if ownerFilter != "" && strings.ToLower(inst.AccountLogin) != ownerFilter {
			continue
		}

		repos, err := lister.ListReposForInstallation(ctx, inst.ID)
		if err != nil {
			return auditReport{}, err
		}

		instReport := installationReport{
			InstallationID: inst.ID,
			AccountLogin:   inst.AccountLogin,
			AccountType:    inst.AccountType,
		}

		for _, r := range repos {
			if repoFilter != "" {
				needle := strings.ToLower(r.Owner + "/" + r.Name)
				if !strings.Contains(needle, repoFilter) {
					continue
				}
			}

			violations := evaluatePolicy(r, minSeverity)
			instReport.Repos = append(instReport.Repos, repoReport{
				Owner:         r.Owner,
				Name:          r.Name,
				Archived:      r.Archived,
				Private:       r.Private,
				HasIssues:     r.HasIssues,
				HasWiki:       r.HasWiki,
				DefaultBranch: r.DefaultBranch,
				Description:   r.Description,
				License:       r.License,
				Violations:    violations,
			})

			report.RepoCount++
			report.ViolationCount += len(violations)
			for _, v := range violations {
				report.SeverityCounts.add(v.Severity)
			}
		}

		if len(instReport.Repos) > 0 {
			report.Installations = append(report.Installations, instReport)
		}
	}

	report.InstallationCount = len(report.Installations)
	return report, nil
}

// evaluatePolicy returns the policy violations for a repository whose severity
// is at least minSeverity. Checks are appended in ascending severity order and
// then filtered, so callers always receive a stable, low-to-high ordering.
func evaluatePolicy(r repo, minSeverity severity) []violation {
	violations := make([]violation, 0, 6)

	if !r.HasIssues {
		violations = append(violations, violation{
			Code:     "ISSUES_DISABLED",
			Message:  "issues are disabled",
			Severity: severityLow,
		})
	}
	if !r.HasWiki {
		violations = append(violations, violation{
			Code:     "WIKI_DISABLED",
			Message:  "wiki is disabled",
			Severity: severityLow,
		})
	}
	if strings.TrimSpace(r.Description) == "" {
		violations = append(violations, violation{
			Code:     "NO_DESCRIPTION",
			Message:  "repository has no description",
			Severity: severityLow,
		})
	}
	if strings.TrimSpace(r.License) == "" {
		violations = append(violations, violation{
			Code:     "NO_LICENSE",
			Message:  "repository has no license",
			Severity: severityMedium,
		})
	}
	if branch := strings.TrimSpace(r.DefaultBranch); branch != "" && !isStandardDefaultBranch(branch) {
		violations = append(violations, violation{
			Code:     "NON_STANDARD_DEFAULT_BRANCH",
			Message:  fmt.Sprintf("default branch %q is not main or master", branch),
			Severity: severityMedium,
		})
	}
	if r.Archived {
		violations = append(violations, violation{
			Code:     "ARCHIVED_REPO",
			Message:  "repository is archived",
			Severity: severityHigh,
		})
	}
	if strings.TrimSpace(r.DefaultBranch) == "" {
		violations = append(violations, violation{
			Code:     "MISSING_DEFAULT_BRANCH",
			Message:  "default branch is empty",
			Severity: severityHigh,
		})
	}

	filtered := violations[:0]
	for _, v := range violations {
		if v.Severity >= minSeverity {
			filtered = append(filtered, v)
		}
	}

	return filtered
}

// isStandardDefaultBranch reports whether name is one of the conventional
// default branch names. The comparison is case-insensitive so that "Main" and
// "MASTER" are treated the same as their lowercase forms.
func isStandardDefaultBranch(name string) bool {
	switch strings.ToLower(name) {
	case "main", "master":
		return true
	default:
		return false
	}
}

func renderReport(report auditReport, format string) ([]byte, error) {
	switch format {
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(data, '\n'), nil
	case "text":
		var b strings.Builder
		_, _ = fmt.Fprintf(&b, "Generated: %s\n", report.GeneratedAt)
		_, _ = fmt.Fprintf(&b, "Min severity: %s\n", report.MinSeverity)
		_, _ = fmt.Fprintf(&b, "Installations: %d\n", report.InstallationCount)
		_, _ = fmt.Fprintf(&b, "Repositories: %d\n", report.RepoCount)
		_, _ = fmt.Fprintf(&b, "Violations: %d\n", report.ViolationCount)
		_, _ = fmt.Fprintf(&b, "By severity: high=%d medium=%d low=%d\n", report.SeverityCounts.High, report.SeverityCounts.Medium, report.SeverityCounts.Low)

		if summaryOnly {
			return []byte(b.String()), nil
		}

		for _, inst := range report.Installations {
			_, _ = fmt.Fprintf(&b, "\n[%s/%s] installation=%d\n", inst.AccountLogin, inst.AccountType, inst.InstallationID)
			for _, r := range inst.Repos {
				status := "PASS"
				if len(r.Violations) > 0 {
					status = "FAIL"
				}
				_, _ = fmt.Fprintf(&b, "- %s/%s [%s]\n", r.Owner, r.Name, status)
				for _, v := range r.Violations {
					_, _ = fmt.Fprintf(&b, "  - [%s] %s: %s\n", v.Severity, v.Code, v.Message)
				}
			}
		}

		return []byte(b.String()), nil
	case "csv":
		return renderCSV(report)
	default:
		return nil, fmt.Errorf("unsupported format %q", format)
	}
}

// renderCSV emits one row per violation, plus a single PASS row for repositories
// that have no reported violations, so every audited repo appears at least once.
func renderCSV(report auditReport) ([]byte, error) {
	var b strings.Builder
	w := csv.NewWriter(&b)

	header := []string{"installation_id", "account_login", "owner", "repo", "severity", "code", "message"}
	if err := w.Write(header); err != nil {
		return nil, err
	}

	for _, inst := range report.Installations {
		instID := strconv.FormatInt(inst.InstallationID, 10)
		for _, r := range inst.Repos {
			if len(r.Violations) == 0 {
				if err := w.Write([]string{instID, inst.AccountLogin, r.Owner, r.Name, "", "PASS", ""}); err != nil {
					return nil, err
				}
				continue
			}
			for _, v := range r.Violations {
				row := []string{instID, inst.AccountLogin, r.Owner, r.Name, v.Severity.String(), v.Code, v.Message}
				if err := w.Write(row); err != nil {
					return nil, err
				}
			}
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}

	return []byte(b.String()), nil
}
