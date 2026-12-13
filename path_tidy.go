package cloudflaresecrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	// tidyInterval is the minimum delay between periodic tidy passes and the
	// initial delay after backend load or leadership change.
	tidyInterval = time.Hour

	// tidyPassTimeout bounds the duration of a single background tidy pass so a
	// stalled upstream cannot hold the tidy lock indefinitely.
	tidyPassTimeout = 10 * time.Minute

	// maxTidyPages caps pagination per target as a safeguard against a
	// misbehaving API returning full pages without terminating.
	maxTidyPages = 1000
)

type tidyTarget struct {
	scope       tokenScope
	parentToken string
}

// tidyTargetResult records the outcome of tidying one Cloudflare token scope.
// By design it never includes an account_id so tidy/status does not disclose
// account identifiers.
type tidyTargetResult struct {
	TokenType   string `json:"token_type"`
	Listed      int    `json:"listed"`
	Matched     int    `json:"matched"`
	Deleted     int    `json:"deleted"`
	AlreadyGone int    `json:"already_gone"`
	TotalCount  int    `json:"total_count"`
	Error       string `json:"error"`
	rateLimited bool
}

// tidyPassResult records the summary of the most recently completed tidy pass.
type tidyPassResult struct {
	StartedAt  time.Time          `json:"started_at"`
	FinishedAt time.Time          `json:"finished_at"`
	Targets    []tidyTargetResult `json:"targets"`
}

func (p *tidyPassResult) toResponseData() map[string]any {
	targets := make([]map[string]any, len(p.Targets))
	for i, t := range p.Targets {
		targets[i] = map[string]any{
			"token_type":   t.TokenType,
			"listed":       t.Listed,
			"matched":      t.Matched,
			"deleted":      t.Deleted,
			"already_gone": t.AlreadyGone,
			"total_count":  t.TotalCount,
			"error":        t.Error,
		}
	}
	return map[string]any{
		"started_at":  p.StartedAt.UTC().Format(time.RFC3339),
		"finished_at": p.FinishedAt.UTC().Format(time.RFC3339),
		"targets":     targets,
	}
}

func pathTidy(b *cloudflareBackend) []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "tidy",
			Fields:  map[string]*framework.FieldSchema{},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{
					Callback:                  withFieldValidator(b.pathTidyUpdate),
					ForwardPerformanceStandby: true,
				},
			},
			HelpSynopsis: "Start a background tidy pass to delete expired obao- Cloudflare tokens.",
			HelpDescription: `Lists tokens across configured Cloudflare targets and deletes only tokens
whose name starts with "obao-" and whose expires_on timestamp is earlier than
the start of the pass. Returns HTTP 202 when started, or HTTP 409 if a pass is
already running.`,
		},
		{
			Pattern: "tidy/status",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{
					Callback:                  b.pathTidyStatusRead,
					ForwardPerformanceStandby: true,
				},
			},
			HelpSynopsis:    "Read the status and last pass summary of the token tidier.",
			HelpDescription: "Reports whether a tidy pass is currently running and the per-target counts from the most recently completed pass.",
		},
	}
}

func (b *cloudflareBackend) pathTidyUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.tidyMu.Lock()
	closed := b.tidyClosed
	alreadyRunning := b.tidyRunning
	b.tidyMu.Unlock()
	if closed {
		return nil, errors.New("backend is shutting down")
	}
	if alreadyRunning {
		return nil, logical.CodedError(http.StatusConflict, "a tidy pass is already running")
	}

	cfg, targets, err := b.snapshotTidyTargets(ctx, req.Storage, false)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errBackendNotConfigured
	}

	passStart := b.currentTime()
	passCtx, cancel := context.WithTimeout(context.Background(), tidyPassTimeout)
	done := make(chan struct{})

	b.tidyMu.Lock()
	if b.tidyClosed {
		b.tidyMu.Unlock()
		cancel()
		return nil, errors.New("backend is shutting down")
	}
	if b.tidyRunning {
		b.tidyMu.Unlock()
		cancel()
		return nil, logical.CodedError(http.StatusConflict, "a tidy pass is already running")
	}
	b.tidyRunning = true
	b.tidyLastStart = passStart
	b.tidyCancel = cancel
	b.tidyDone = done
	b.tidyMu.Unlock()

	go b.runTidyPass(passCtx, cancel, passStart, targets, done)

	return logical.RespondWithStatusCode(
		&logical.Response{Data: map[string]any{"started": true}},
		req,
		http.StatusAccepted,
	)
}

func (b *cloudflareBackend) pathTidyStatusRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	b.tidyMu.Lock()
	running := b.tidyRunning
	lastPass := b.tidyLastPass
	b.tidyMu.Unlock()

	var lastPassData any
	if lastPass != nil {
		lastPassData = lastPass.toResponseData()
	}

	return &logical.Response{
		Data: map[string]any{
			"running":   running,
			"last_pass": lastPassData,
		},
	}, nil
}

// periodicFunc is invoked by OpenBao's RollbackManager about once a minute on
// the active node only. It starts a background tidy pass once an hour unless
// disable_periodic_tidy is set or a pass is already running.
func (b *cloudflareBackend) periodicFunc(ctx context.Context, req *logical.Request) error {
	if req == nil || req.Storage == nil {
		return nil
	}

	now := b.currentTime()
	b.tidyMu.Lock()
	skip := b.tidyClosed || b.tidyRunning || now.Sub(b.tidyLastStart) < tidyInterval
	b.tidyMu.Unlock()
	if skip {
		return nil
	}

	cfg, targets, err := b.snapshotTidyTargets(ctx, req.Storage, true)
	if err != nil {
		return err
	}
	if cfg == nil || cfg.DisablePeriodicTidy {
		return nil
	}

	passStart := b.currentTime()
	passCtx, cancel := context.WithTimeout(context.Background(), tidyPassTimeout)
	done := make(chan struct{})

	b.tidyMu.Lock()
	if b.tidyClosed || b.tidyRunning || passStart.Sub(b.tidyLastStart) < tidyInterval {
		b.tidyMu.Unlock()
		cancel()
		return nil
	}
	b.tidyRunning = true
	b.tidyLastStart = passStart
	b.tidyCancel = cancel
	b.tidyDone = done
	b.tidyMu.Unlock()

	go b.runTidyPass(passCtx, cancel, passStart, targets, done)
	return nil
}

// clean cancels any in-flight tidy pass when the backend is unmounted or shut
// down and waits for its goroutine to exit.
func (b *cloudflareBackend) clean(ctx context.Context) {
	b.tidyMu.Lock()
	b.tidyClosed = true
	cancel := b.tidyCancel
	done := b.tidyDone
	b.tidyMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
}

// snapshotTidyTargets reads config and roles under a read lock and builds the
// deterministic ordered list of targets to tidy:
//  1. Config account (when both account parent token and account_id are set)
//  2. Distinct account_ids from account-context roles, sorted lexicographically
//     (when account parent token is set)
//  3. User context once (when user parent token is set)
//
// In OAuth mode the account parent token is the access token of the grant.
// With no usable grant the pass has no account targets, and the same goes for
// a failed refresh when there is a user context to tidy. periodic says the
// snapshot is for the scheduled pass, which disable_periodic_tidy turns off.
func (b *cloudflareBackend) snapshotTidyTargets(ctx context.Context, s logical.Storage, periodic bool) (*cloudflareConfig, []tidyTarget, error) {
	// A refresh talks to the token endpoint, which must not happen under
	// b.lock, so the access token is resolved before the lock is taken. It is
	// asked to outlive a whole pass.
	oauthToken, err := b.tidyOAuthToken(ctx, s, periodic)
	if err != nil {
		return nil, nil, err
	}

	b.lock.RLock()
	defer b.lock.RUnlock()

	cfg, err := getConfig(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	if cfg == nil {
		return nil, nil, nil
	}

	var targets []tidyTarget

	accountToken := cfg.APIToken
	if cfg.oauthEnabled() {
		accountToken = oauthToken
	}
	if accountToken != "" {
		if cfg.AccountID != "" {
			targets = append(targets, tidyTarget{
				scope:       tokenScope{Type: tokenTypeAccount, AccountID: cfg.AccountID},
				parentToken: accountToken,
			})
		}

		roleNames, err := s.List(ctx, "role/")
		if err != nil {
			return nil, nil, err
		}
		seen := make(map[string]struct{})
		if cfg.AccountID != "" {
			seen[cfg.AccountID] = struct{}{}
		}
		var extraAccounts []string
		for _, name := range roleNames {
			role, err := b.getRole(ctx, s, name)
			if err != nil {
				return nil, nil, err
			}
			if role == nil {
				continue
			}
			// Only account-context roles (empty token_type defaults to account).
			if role.TokenType != "" && role.TokenType != tokenTypeAccount {
				continue
			}
			if role.AccountID == "" {
				continue
			}
			if _, dup := seen[role.AccountID]; dup {
				continue
			}
			seen[role.AccountID] = struct{}{}
			extraAccounts = append(extraAccounts, role.AccountID)
		}
		slices.Sort(extraAccounts)
		for _, acctID := range extraAccounts {
			targets = append(targets, tidyTarget{
				scope:       tokenScope{Type: tokenTypeAccount, AccountID: acctID},
				parentToken: accountToken,
			})
		}
	}

	if cfg.UserAPIToken != "" {
		targets = append(targets, tidyTarget{
			scope:       tokenScope{Type: tokenTypeUser},
			parentToken: cfg.UserAPIToken,
		})
	}

	return cfg, targets, nil
}

// tidyOAuthToken returns the access token a tidy pass uses for account
// targets, or "" when the account context is not in OAuth mode or has no
// usable grant. A failure that a retry may fix is returned as an error. For a
// scheduled pass that is disabled it returns "" without touching the grant:
// the scheduler asks about once a minute, and no pass will follow.
func (b *cloudflareBackend) tidyOAuthToken(ctx context.Context, s logical.Storage, periodic bool) (string, error) {
	cfg, err := getConfig(ctx, s)
	if err != nil {
		return "", err
	}
	if cfg == nil || !cfg.oauthEnabled() || (periodic && cfg.DisablePeriodicTidy) {
		return "", nil
	}
	token, err := b.oauthAccessToken(ctx, s, cfg, tidyPassTimeout)
	if errors.Is(err, errOAuthNotAuthorized) {
		return "", nil
	}
	if err != nil && cfg.UserAPIToken != "" {
		// The user context does not depend on the grant, so its tidy goes on.
		b.Logger().Warn("tidy is skipping the account context: no access token", "error", err)
		return "", nil
	}
	return token, err
}

func (b *cloudflareBackend) runTidyPass(ctx context.Context, cancel context.CancelFunc, passStart time.Time, targets []tidyTarget, done chan struct{}) {
	var passResult *tidyPassResult
	defer func() {
		b.tidyMu.Lock()
		if passResult != nil {
			b.tidyLastPass = passResult
		}
		b.tidyRunning = false
		b.tidyCancel = nil
		b.tidyMu.Unlock()
		cancel()
		close(done)
	}()

	results := make([]tidyTargetResult, 0, len(targets))
	for _, target := range targets {
		res := b.tidyTarget(ctx, target, passStart)
		results = append(results, res)
		if res.Error != "" {
			b.Logger().Warn("tidy target finished with error",
				"token_type", res.TokenType,
				"listed", res.Listed,
				"matched", res.Matched,
				"deleted", res.Deleted,
				"already_gone", res.AlreadyGone,
				"error", res.Error)
		} else {
			b.Logger().Info("tidy target finished",
				"token_type", res.TokenType,
				"listed", res.Listed,
				"matched", res.Matched,
				"deleted", res.Deleted,
				"already_gone", res.AlreadyGone)
		}
	}

	passResult = &tidyPassResult{
		StartedAt:  passStart.UTC(),
		FinishedAt: b.currentTime(),
		Targets:    results,
	}

	runOutcome := metricOutcomeSuccess
	for _, res := range results {
		if res.rateLimited {
			runOutcome = metricOutcomeRateLimited
			break
		}
		if res.Error != "" {
			runOutcome = metricOutcomeError
		}
	}
	b.metrics.incTidyRun(runOutcome)
}

func (b *cloudflareBackend) tidyTarget(ctx context.Context, target tidyTarget, passStart time.Time) tidyTargetResult {
	tokenType := target.scope.Type
	if tokenType == "" {
		tokenType = tokenTypeAccount
	}
	res := tidyTargetResult{
		TokenType: tokenType,
	}

	client := b.newClient(target.parentToken)
	client.no429Retry = true

	var allTokens []tokenSummary
	var totalCount int

	// List every page before deleting anything so page offsets do not shift
	// underneath us mid-enumeration.
	for page := 1; ; page++ {
		tokens, info, err := client.listTokens(ctx, target.scope, page)
		if err != nil {
			res.Listed = len(allTokens)
			if totalCount > 0 {
				res.TotalCount = totalCount
			} else {
				res.TotalCount = res.Listed
			}
			res.rateLimited = isRateLimitedError(err)
			res.Error = tidyErrorString(err, target)
			return res
		}

		allTokens = append(allTokens, tokens...)
		if info != nil && info.TotalCount > 0 {
			totalCount = info.TotalCount
		}

		if len(tokens) == 0 {
			break
		}
		if info != nil && info.TotalPages > 0 {
			if page >= info.TotalPages {
				break
			}
		} else {
			perPage := listTokensPerPage
			if info != nil && info.PerPage > 0 {
				perPage = info.PerPage
			}
			if len(tokens) < perPage {
				break
			}
		}
		if page >= maxTidyPages {
			res.Listed = len(allTokens)
			if totalCount > 0 {
				res.TotalCount = totalCount
			} else {
				res.TotalCount = res.Listed
			}
			res.Error = fmt.Sprintf("exceeded maximum page limit (%d) while listing tokens", maxTidyPages)
			return res
		}
	}

	res.Listed = len(allTokens)
	if totalCount > 0 {
		res.TotalCount = totalCount
	} else {
		res.TotalCount = res.Listed
	}

	matched := make([]tokenSummary, 0)
	seenIDs := make(map[string]struct{})
	for _, tok := range allTokens {
		if !shouldTidyToken(tok, passStart) {
			continue
		}
		if _, dup := seenIDs[tok.ID]; dup {
			continue
		}
		seenIDs[tok.ID] = struct{}{}
		matched = append(matched, tok)
	}
	res.Matched = len(matched)

	for _, tok := range matched {
		found, err := client.deleteToken(ctx, target.scope, tok.ID)
		if err != nil {
			res.rateLimited = isRateLimitedError(err)
			res.Error = tidyErrorString(err, target)
			break
		}
		if found {
			res.Deleted++
		} else {
			res.AlreadyGone++
		}
		b.metrics.incTidyDeleted(res.TokenType, 1)
	}

	return res
}

// shouldTidyToken decides whether a listed token is eligible for deletion.
// A token is deleted ONLY when it has a non-empty ID, its name has the strict
// "obao-" prefix, it has a non-nil, non-zero expires_on timestamp, and that
// timestamp is strictly before the start of the tidy pass.
func shouldTidyToken(tok tokenSummary, passStart time.Time) bool {
	return tok.ID != "" &&
		strings.HasPrefix(tok.Name, tokenNamePrefix) &&
		tok.ExpiresOn != nil &&
		!tok.ExpiresOn.IsZero() &&
		tok.ExpiresOn.Before(passStart)
}

// tidyErrorString formats an error for tidy/status and logs without disclosing
// request URLs, account IDs (matched case-insensitively), or parent tokens.
func tidyErrorString(err error, target tidyTarget) string {
	if err == nil {
		return ""
	}
	var msg string
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Err != nil {
			msg = fmt.Sprintf("cloudflare API request failed: %s", urlErr.Err.Error())
		} else {
			msg = "cloudflare API request failed"
		}
	} else {
		msg = err.Error()
	}

	if target.scope.AccountID != "" {
		msg = scrubCaseInsensitive(msg, target.scope.AccountID)
		if escaped := url.PathEscape(target.scope.AccountID); escaped != target.scope.AccountID {
			msg = scrubCaseInsensitive(msg, escaped)
		}
	}
	if target.parentToken != "" {
		msg = strings.ReplaceAll(msg, target.parentToken, "[redacted]")
	}
	return msg
}

func scrubCaseInsensitive(s, needle string) string {
	if s == "" || needle == "" {
		return s
	}
	re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(needle))
	if err != nil {
		return s
	}
	return re.ReplaceAllLiteralString(s, "[redacted]")
}
