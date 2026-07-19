package main

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"github.com/google/go-github/v88/github"
	"github.com/jferrl/go-githubauth"
	"golang.org/x/oauth2"
)

func main() {
	ctx := context.Background()
	appID, err := strconv.ParseInt(os.Getenv("GITHUB_APP_ID"), 10, 64)
	if err != nil || appID == 0 {
		panic("set GITHUB_APP_ID to your GitHub App numeric ID")
	}

	keyPath := os.Getenv("GITHUB_APP_PRIVATE_KEY_PATH")
	if keyPath == "" {
		keyPath = "render-ai-reviewer.2026-07-19.private-key.pem"
	}

	privateKey, err := os.ReadFile(keyPath)
	if err != nil {
		panic(err)
	}
	appTokenSource, err := githubauth.NewApplicationTokenSource(appID, privateKey)
	if err != nil {
		panic(err)
	}

	appHTTPClient := oauth2.NewClient(ctx, appTokenSource)
	appClient, err := github.NewClient(github.WithHTTPClient(appHTTPClient))
	if err != nil {
		panic(err)
	}

	app, _, err := appClient.Apps.Get(ctx, "")
	if err != nil {
		panic(fmt.Errorf("GitHub rejected the app JWT for app ID %d using key %q: %w", appID, keyPath, err))
	}

	println(app.GetSlug())

	// list intstallations
	githubInstallations, _, err := appClient.Apps.ListInstallations(ctx, nil)
	if err != nil {
		panic(fmt.Errorf("GitHub rejected the app JWT for app ID %d using key %q: %w", appID, keyPath, err))
	}

	for _, installation := range githubInstallations {
		fmt.Printf("%s/%s\n", installation.GetAccount().GetLogin(), installation.GetAccount().GetType())
		tokenSource := githubauth.NewInstallationTokenSource(installation.GetID(), appTokenSource)
		hc := oauth2.NewClient(ctx, tokenSource)
		c, err := github.NewClient(github.WithHTTPClient(hc))
		if err != nil {
			panic(err)
		}
		repos, _, err := c.Apps.ListRepos(ctx, nil)
		if err != nil {
			panic(fmt.Errorf("installation token request failed for installation %d: %w", installation.GetID(), err))
		}
		for _, repo := range repos.Repositories {
			fmt.Printf("install %s/%s\n", repo.GetOwner().GetLogin(), repo.GetName())
		}
	}

	// installationTokenSource := githubauth.NewInstallationTokenSource(147277767, appTokenSource)

	// // InstallationTokenSource has the mechanism to refresh the token when it expires.
	// httpClient := oauth2.NewClient(ctx, installationTokenSource)

	// client, err := github.NewClient(github.WithHTTPClient(httpClient))
	// if err != nil {
	// 	panic(err)
	// }

	// installationRepos, _, err := client.Apps.ListRepos(ctx, nil)
	// if err != nil {
	// 	panic(fmt.Errorf("installation token request failed for installation 147277767: %w", err))
	// }

	// for _, repo := range installationRepos.Repositories {
	// 	fmt.Printf("install %s/%s\n", repo.GetOwner().GetLogin(), repo.GetName())
	// }
	// println(len(installationRepos.Repositories))
}
