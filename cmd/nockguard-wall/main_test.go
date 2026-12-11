package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nocktechnologies/nockguard/internal/approval"
	"github.com/nocktechnologies/nockguard/internal/audit"
	"github.com/nocktechnologies/nockguard/internal/forward"
	"github.com/nocktechnologies/nockguard/internal/policy"
)

func TestVerifyReportsAuditFailureForWall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.audit.jsonl")
	if err := os.Mkdir(path+".audit-failing", 0700); err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = path
	w := httptest.NewRecorder()
	b.handleVerify(w, httptest.NewRequest(http.MethodGet, "/verify", nil))
	var rep verifyReport
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.AuditFailing {
		t.Fatalf("/verify did not report audit failure: %s", w.Body.String())
	}
	page, err := indexFS.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "last required audit write failed") || strings.Contains(string(page), "audit failing: calls refused") {
		t.Fatal("Wall failure label claims an unobservable call refusal")
	}
	if err := os.Remove(path + ".audit-failing"); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	b.handleVerify(w, httptest.NewRequest(http.MethodGet, "/verify", nil))
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.AuditFailing {
		t.Fatalf("/verify still reports failure after recovery: %s", w.Body.String())
	}
}

func TestBrokerUnregisterDoesNotDependOnBackgroundRunLoop(t *testing.T) {
	b := newBroker()
	c := make(chan event, 1)

	b.register(c)
	b.unregister(c)

	select {
	case _, ok := <-c:
		if ok {
			t.Fatal("client channel remains open after unregister")
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("unregister did not close client channel")
	}
}

func TestComputePulse(t *testing.T) {
	evs := []event{
		{Agent: "kit", Tool: "Read", Decision: "allow"},
		{Agent: "kit", Tool: "Bash: rm -rf /", Decision: "block", Reason: "destructive"},
		{Agent: "ash", Tool: "WebFetch", Decision: "ratelimit"},
		{Agent: "ash", Tool: "Read", Decision: "allow"},
		{Agent: "ash", Tool: "mcp__x", Decision: "deny"},
		{Agent: "bob", Tool: "Read", Decision: "allow"},
		{Agent: "bob", Tool: "Edit", Decision: "hide"},
		{Agent: "vale", Tool: "Read", Decision: "hide"},
	}

	// No filters: every event counted, bucketed by decision.
	p := computePulse(evs, "", "", "", nil, nil)
	if p.Hidden != 2 {
		t.Fatalf("hidden: got %d want 2", p.Hidden)
	}
	if p.Total != 8 {
		t.Fatalf("total: got %d want 8", p.Total)
	}
	if p.Approved != 3 || p.Pending != 0 || p.Blocked != 3 {
		t.Fatalf("buckets: approved=%d pending=%d blocked=%d want 3/0/3", p.Approved, p.Pending, p.Blocked)
	}
	// Threat tiers, derived from (decision, reason): the "rm -rf" block is
	// critical, the reasonless deny is high, and the ratelimit is low; the
	// two hides and three allows are none (not counted as caught).
	if p.Threats != 3 || p.Critical != 1 || p.High != 1 || p.Low != 1 {
		t.Fatalf("threats: threats=%d crit=%d high=%d low=%d want 3/1/1/1",
			p.Threats, p.Critical, p.High, p.Low)
	}
	// Top agents by volume; the tie at 2 (bob, kit) breaks by name, and the cap
	// of 3 drops vale.
	if len(p.TopAgents) != 3 {
		t.Fatalf("top agents: got %d want 3", len(p.TopAgents))
	}
	if p.TopAgents[0] != (agentCount{"ash", 3}) ||
		p.TopAgents[1] != (agentCount{"bob", 2}) ||
		p.TopAgents[2] != (agentCount{"kit", 2}) {
		t.Fatalf("top agents order: got %+v want ash/3, bob/2, kit/2", p.TopAgents)
	}

	// Decision filter respected: only allow events survive.
	if pa := computePulse(evs, "", "allow", "", nil, nil); pa.Total != 3 || pa.Approved != 3 || pa.Blocked != 0 || pa.Threats != 0 {
		t.Fatalf("decision filter: got %+v want total 3, approved 3, blocked 0, threats 0", pa)
	}

	// Text filter respected: case-insensitive substring over "agent tool".
	if pk := computePulse(evs, "KIT", "", "", nil, nil); pk.Total != 2 || pk.Approved != 1 || pk.Blocked != 1 {
		t.Fatalf("agent text filter: got %+v want total 2, approved 1, blocked 1", pk)
	}
	if pf := computePulse(evs, "webfetch", "", "", nil, nil); pf.Total != 1 || pf.Blocked != 1 || pf.Pending != 0 {
		t.Fatalf("tool text filter: got %+v want total 1, blocked 1, pending 0", pf)
	}

	// Severity filter respected. "threat" = any live catch (crit+high+low): the 3
	// allows and 2 hides drop, leaving the 3 tiered records.
	if pt := computePulse(evs, "", "", "threat", nil, nil); pt.Total != 3 || pt.Approved != 0 || pt.Threats != 3 {
		t.Fatalf("threat severity filter: got %+v want total 3, approved 0, threats 3", pt)
	}
	// Exact tier: only the critical "rm -rf" block.
	if pcrit := computePulse(evs, "", "", "critical", nil, nil); pcrit.Total != 1 || pcrit.Critical != 1 || pcrit.Blocked != 1 {
		t.Fatalf("critical severity filter: got %+v want total 1, critical 1, blocked 1", pcrit)
	}
	// "none" is a real severity (allows and hides), NOT the same as no filter.
	if pn := computePulse(evs, "", "", "none", nil, nil); pn.Total != 5 || pn.Approved != 3 || pn.Hidden != 2 || pn.Threats != 0 {
		t.Fatalf("none severity filter: got %+v want total 5, approved 3, hidden 2, threats 0", pn)
	}
	// "low" = the ratelimit only; hides are not threats.
	if pl := computePulse(evs, "", "", "low", nil, nil); pl.Total != 1 || pl.Low != 1 {
		t.Fatalf("low severity filter: got %+v want total 1, low 1", pl)
	}

	// Combined filters intersect (text ∩ decision).
	pc := computePulse(evs, "ash", "allow", "", nil, nil)
	if pc.Total != 1 || len(pc.TopAgents) != 1 || pc.TopAgents[0].Agent != "ash" {
		t.Fatalf("combined filter: got %+v want total 1, top agent ash", pc)
	}
	// Combined text ∩ severity: "ash" as a substring over "agent tool" catches
	// kit's "Bash: rm -rf /" (critical) too, plus ash's ratelimit (low) and
	// reasonless deny (high) — three threats; ash's allow drops as none.
	if pcs := computePulse(evs, "ash", "", "threat", nil, nil); pcs.Total != 3 || pcs.Threats != 3 || pcs.Critical != 1 || pcs.High != 1 || pcs.Low != 1 {
		t.Fatalf("combined text+severity filter: got %+v want total 3, threats 3, crit/high/low 1/1/1", pcs)
	}
}

func TestRateLimitRejectedAndUnknownDecisionRetained(t *testing.T) {
	got := computePulse([]event{{Decision: "allow"}, {Decision: "ratelimit"}, {Decision: "approval-denied"}, {Decision: "would-deny"}, {Decision: "future-review"}}, "", "", "", nil, nil)
	if got.Total != 5 || got.Approved != 2 || got.Blocked != 2 || got.RateLimited != 1 || got.Other != 1 || got.Pending != 0 {
		t.Fatalf("pulse = %+v, want two routine, two rejections, and one other decision", got)
	}
	sub := computePulse([]event{{Decision: "approval-granted"}, {Decision: "dispatch"}, {Decision: "dispatch"}, {Decision: "would-deny"}, {Decision: "allow"}}, "", "", "", nil, nil)
	if sub.Granted != 1 || sub.Dispatched != 2 || sub.WouldDeny != 1 || sub.Approved != 5 {
		t.Fatalf("pulse = %+v, want granted 1, dispatched 2, wouldDeny 1 as subsets of approved 5", sub)
	}
	if got.Granted != 0 || got.Dispatched != 0 || got.WouldDeny != 1 {
		t.Fatalf("pulse = %+v, want only the would-deny sub-count", got)
	}
	if got.High != 2 || got.Threats != 3 {
		t.Fatalf("pulse = %+v, want unknown decision high without counting it as rejected", got)
	}
}

func TestUnreadableRowsAreNotPulseThreats(t *testing.T) {
	got := computePulse([]event{{Decision: decisionUnparseable}}, "", "", "", nil, nil)
	if got.Total != 1 || got.Blocked != 0 || got.Other != 0 || got.High != 0 || got.Threats != 0 {
		t.Fatalf("pulse = %+v, want unreadable row counted in total only", got)
	}
}

func TestUnreadableRowClassifiedOnceForEveryView(t *testing.T) {
	ev := unparseableLockEvent(int64(7), "2026-10-13T00:00:00Z", "s1")
	if ev.Severity != forward.ThreatNone || ev.Bucket != "unreadable" {
		t.Fatalf("unreadable event classified as severity=%q bucket=%q", ev.Severity, ev.Bucket)
	}
	evs := []event{ev, classify(event{Decision: "block", Reason: "x"})}
	for _, severity := range []string{"threat", "high"} {
		filtered := filterEvents(evs, "", "", severity, nil, nil)
		got := computePulse(evs, "", "", severity, nil, nil)
		if len(filtered) != 1 || got.Total != 1 || got.Threats != 1 {
			t.Errorf("severity=%q: filtered=%d pulse=%+v", severity, len(filtered), got)
		}
	}
	filtered := filterEvents(evs, "", "", "none", nil, nil)
	got := computePulse(evs, "", "", "none", nil, nil)
	if len(filtered) != 1 || filtered[0].Decision != decisionUnparseable || got.Total != 1 || got.Threats != 0 || got.Other != 0 {
		t.Errorf("severity=none: filtered=%v pulse=%+v", filtered, got)
	}
}

func TestRoutineDecisionBucketsReachStreamAndPulse(t *testing.T) {
	var evs []event
	for _, decision := range []string{"allow", "would-deny", "observe", "dispatch", "state-write", "approval-granted", ""} {
		ev := classify(event{Decision: decision})
		if ev.Bucket != "approved" || ev.Severity != "none" {
			t.Errorf("%q classified as bucket=%q severity=%q", decision, ev.Bucket, ev.Severity)
		}
		blob, err := json.Marshal(ev)
		if err != nil || !bytes.Contains(blob, []byte(`"bucket":"approved"`)) {
			t.Errorf("%q stream JSON = %s, %v", decision, blob, err)
		}
		evs = append(evs, ev)
	}
	evs = append(evs, classify(event{Decision: "unseen-verdict"}))
	if got := computePulse(evs, "", "", "", nil, nil); got.Approved != 7 || got.Other != 1 || got.Blocked != 0 || got.High != 1 {
		t.Fatalf("pulse = %+v, want seven routine and one high other", got)
	}
}

func TestDemoReplayAndPulseUseSameWindow(t *testing.T) {
	b := newBroker()
	b.demo = true
	b.auditPath = "/unused/real-trail.jsonl"
	b.verifier = &verifier{mode: modeNone}
	for i := 0; i < maxWindow+1; i++ {
		decision := "allow"
		if i == maxWindow {
			decision = "ratelimit"
		}
		b.emit(event{Agent: "demo", Tool: fmt.Sprintf("tool-%d", i), Decision: decision})
	}
	var replay strings.Builder
	b.replayHistory(&replay)
	if strings.Contains(replay.String(), `"tool":"tool-0"`) || !strings.Contains(replay.String(), `"tool":"tool-500"`) {
		t.Fatal("demo replay did not keep the newest bounded window")
	}
	rec := httptest.NewRecorder()
	b.handlePulse(rec, httptest.NewRequest(http.MethodGet, "/pulse", nil))
	var p pulse
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Total != maxWindow || p.Blocked != 1 || p.RateLimited != 1 || p.Pending != 0 {
		t.Fatalf("demo pulse = %+v, want same %d rows as replay and one rate rejection", p, maxWindow)
	}
	rec = httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("demo evidence export status = %d, want conflict", rec.Code)
	}
}

// The stream marks where its history replay ends, so the page notifies only
// for rows after it.
func TestSSEMarksEndOfReplay(t *testing.T) {
	b := newBroker()
	b.demo = true
	b.verifier = &verifier{mode: modeNone}
	b.emit(event{Agent: "demo", Tool: "history", Decision: "block"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // return right after the replay
	rec := httptest.NewRecorder()
	b.handleSSE(rec, httptest.NewRequest(http.MethodGet, "/events", nil).WithContext(ctx))
	body := rec.Body.String()
	history := strings.Index(body, `"tool":"history"`)
	marker := strings.Index(body, "event: replayed\ndata: {}\n\n")
	if history < 0 || marker < history {
		t.Fatalf("SSE body = %q; want the history row, then the replayed marker", body)
	}
}

func TestContextNamesSourcesAndDemoScope(t *testing.T) {
	b := newBroker()
	b.auditPath = "/tmp/guard.jsonl"
	b.lockDB = "/tmp/lock.db"
	b.agent = "coder"
	rec := httptest.NewRecorder()
	b.handleContext(rec, httptest.NewRequest(http.MethodGet, "/context", nil))
	var got struct {
		GuardTrail, LockDB, Agent string
		Demo, Proof               bool
		Window                    int
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.GuardTrail != b.auditPath || got.LockDB != b.lockDB || got.Agent != "coder" || got.Demo || got.Proof || got.Window != maxWindow {
		t.Fatalf("context = %+v", got)
	}
	b.agent = ""
	rec = httptest.NewRecorder()
	b.handleContext(rec, httptest.NewRequest(http.MethodGet, "/context", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Agent != "from selected trail (unfiltered)" {
		t.Fatalf("unfiltered context = %+v, error %v", got, err)
	}
	b.demo = true
	rec = httptest.NewRecorder()
	b.handleContext(rec, httptest.NewRequest(http.MethodGet, "/context", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || !got.Demo {
		t.Fatalf("demo context = %+v, error %v", got, err)
	}
}

func TestContextReportsWhetherTrailExists(t *testing.T) {
	b := newBroker()
	b.auditPath = filepath.Join(t.TempDir(), "audit.jsonl")
	trailExists := func() bool {
		t.Helper()
		rec := httptest.NewRecorder()
		b.handleContext(rec, httptest.NewRequest(http.MethodGet, "/context", nil))
		var got struct {
			TrailExists *bool `json:"trailExists"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.TrailExists == nil {
			t.Fatalf("context = %s, error %v; want a trailExists field", rec.Body.String(), err)
		}
		return *got.TrailExists
	}
	if trailExists() {
		t.Fatal("trailExists = true before the trail file was created")
	}
	if err := os.WriteFile(b.auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !trailExists() {
		t.Fatal("trailExists = false for an existing (empty) trail file")
	}
}

// TestEmbeddedPageWiresSeverityFilter guards the embedded page against a
// front-end regression the Go test suite would otherwise miss entirely: the
// severity <select> must be present and the cosmetic CRIT/HIGH / THREATS ONLY
// toggles it replaced must be fully gone. A dangling getElementById on a removed
// id throws at script-parse time and renders the wall blank while every Go test
// still passes green, so this asserts the contract at the markup level.
func TestEmbeddedPageWiresSeverityFilter(t *testing.T) {
	page, err := indexFS.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	html := string(page)
	for _, want := range []string{`id="f-severity"`, `p.set('severity'`, `fSeverity`} {
		if !strings.Contains(html, want) {
			t.Errorf("embedded page missing severity-filter wiring: %q", want)
		}
	}
	// Removed cosmetic toggles and their CSS-only hiding must leave no trace — a
	// stale reference is a runtime throw, not a compile error.
	for _, gone := range []string{"t-threats", "t-crit", "body.threats", "body.crit"} {
		if strings.Contains(html, gone) {
			t.Errorf("embedded page still references removed toggle: %q", gone)
		}
	}
}

func TestEmbeddedPageShowsUnconfiguredVerification(t *testing.T) {
	page, err := indexFS.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	html := string(page)
	for _, want := range []string{
		"v.status === 'unconfigured'",
		"v.status === 'unanchored'",
		"v.status === 'no_rows'",
		"Audit chain verification is unconfigured",
		"v.public_key_source",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("embedded page must show unconfigured verification: missing %q", want)
		}
	}
}

func TestReplayHistoryLogsScannerErrors(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "audit-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	// Must exceed the shared trail-line cap (N9870 raised it to audit.MaxTrailLineBytes)
	// so the wall's replay scanner still errors and logs on a genuinely over-cap line.
	longLine := strings.Repeat("x", audit.MaxTrailLineBytes+1)
	if _, err := f.WriteString(longLine + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	previousWriter := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previousWriter) })

	b := newBroker()
	b.auditPath = f.Name()
	b.replayHistory(&bytes.Buffer{})

	if !strings.Contains(logs.String(), "error reading audit log") {
		t.Fatalf("expected scanner error log, got %q", logs.String())
	}
}

// exportEvents is the sample window shared by the export tests: a mix of
// decisions and agents so the filter and formula-escaping paths are exercised.
var exportEvents = []event{
	{Ts: "t1", Agent: "kit", Tool: "Read", Decision: "allow"},
	{Ts: "t2", Agent: "kit", Tool: "Bash: rm -rf /", Decision: "block", Reason: "destructive"},
	{Ts: "t3", Agent: "ash", Tool: "WebFetch", Decision: "ratelimit"},
	{Ts: "t4", Agent: "ash", Tool: "Read", Decision: "allow"},
	{Ts: "t5", Agent: "ash", Tool: "mcp__x", Decision: "deny"},
}

// TestFilterEventsMatchesPulse locks the invariant that the export and the
// pulse aggregate never disagree: filterEvents must return exactly as many rows
// as computePulse counts as Total, for the same filters. Both go through the
// single shared matches() predicate, so a drift here is a real regression.
func TestFilterEventsMatchesPulse(t *testing.T) {
	cases := []struct{ q, decision, severity string }{
		{"", "", ""},
		{"", "allow", ""},
		{"ash", "", ""},
		{"KIT", "", ""},         // case-insensitive
		{"webfetch", "", ""},    // matches tool, not agent
		{"DESTRUCTIVE", "", ""}, // matches reason only, case-insensitive
		{"ash", "allow", ""},    // combined
		{"nomatch", "", ""},     // empty result
		{"", "nonsense", ""},    // unknown decision → empty
		{"", "", "threat"},      // any live catch (crit+high+low)
		{"", "", "critical"},    // exact tier
		{"", "", "high"},
		{"", "", "low"},
		{"", "", "none"},        // allows only — distinct from no filter
		{"", "", "nonsense"},    // unknown tier → empty
		{"ash", "", "threat"},   // text ∩ severity
		{"", "deny", "high"},    // decision ∩ severity
		{"", "allow", "threat"}, // contradictory (allow is never a threat) → empty
	}
	for _, c := range cases {
		got := len(filterEvents(exportEvents, c.q, c.decision, c.severity, nil, nil))
		want := computePulse(exportEvents, c.q, c.decision, c.severity, nil, nil).Total
		if got != want {
			t.Fatalf("filterEvents/pulse drift for q=%q decision=%q severity=%q: rows=%d total=%d", c.q, c.decision, c.severity, got, want)
		}
	}
	// Parity alone passes when neither side searches the reason, so pin the
	// reason-only match absolutely: "destructive" is only in t2's reason.
	if got := filterEvents(exportEvents, normalizeQuery("DESTRUCTIVE"), "", "", nil, nil); len(got) != 1 || got[0].Ts != "t2" {
		t.Fatalf("reason-only q: got %+v, want only t2", got)
	}
	if got := filterEvents(exportEvents, "nomatch", "", "", nil, nil); len(got) != 0 {
		t.Fatalf("miss control: got %+v, want none", got)
	}
}

// TestPulseAndExportMatchReason drives /pulse?q= and /export?q= over a real
// audit file: a query found only in a row's reason counts and exports it.
func TestPulseAndExportMatchReason(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "audit-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []event{
		{Ts: "t1", Agent: "kit", Tool: "Read", Decision: "allow"},
		{Ts: "t2", Agent: "ash", Tool: "Bash", Decision: "block", Reason: "rule no-rm fired"},
	} {
		b, _ := json.Marshal(ev)
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = f.Name()

	for q, want := range map[string]int{"NO-RM": 1, "no-such-rule": 0} {
		rec := httptest.NewRecorder()
		b.handlePulse(rec, httptest.NewRequest(http.MethodGet, "/pulse?q="+q, nil))
		var p pulse
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if p.Total != want || p.Blocked != want {
			t.Fatalf("/pulse?q=%s = %+v, want total and blocked %d", q, p, want)
		}
		rec = httptest.NewRecorder()
		b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?q="+q, nil).WithContext(t.Context()))
		recs, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
		if err != nil {
			t.Fatalf("export is not valid CSV: %v", err)
		}
		if len(recs)-1 != want || (want == 1 && recs[1][0] != "t2") {
			t.Fatalf("/export?q=%s rows = %v, want %d (t2)", q, recs, want)
		}
		rec = httptest.NewRecorder()
		b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json&q="+q, nil).WithContext(t.Context()))
		var out []event
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("export is not valid JSON: %v", err)
		}
		if len(out) != want || (want == 1 && out[0].Ts != "t2") {
			t.Fatalf("/export?format=json&q=%s rows = %+v, want %d (t2)", q, out, want)
		}
	}
}

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{
		"":                  "",
		"Read":              "Read",
		"=cmd|'/c calc'!A1": "'=cmd|'/c calc'!A1",
		"+1":                "'+1",
		"-1":                "'-1",
		"@SUM(A1)":          "'@SUM(A1)",
		"Bash: rm -rf /":    "Bash: rm -rf /", // leading 'B', not a formula lead
		// OWASP also lists tab/CR/LF as formula-injection leads (a spreadsheet
		// swallows them to reach the operator behind).
		"\t=1+1": "'\t=1+1",
		"\r=1+1": "'\r=1+1",
		"\n=1+1": "'\n=1+1",
		// Full-width Unicode operators normalise back to ASCII on import; these
		// are multi-byte, so the byte-0 check the original used would miss them.
		"＝1+1":   "'＝1+1",
		"＋1":     "'＋1",
		"－1":     "'－1",
		"＠SUM()": "'＠SUM()",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Fatalf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestHandleExportCSV drives the endpoint over a real audit file and asserts
// the CSV header, that a formula-injection reason is neutralised, and that the
// row count equals what /pulse counts for the same filter (screen==file parity
// at the server layer).
func TestHandleExportCSV(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "audit-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	rows := []event{
		{Ts: "t1", Agent: "kit", Tool: "Read", Decision: "allow"},
		{Ts: "t2", Agent: "ash", Tool: "Edit", Decision: "block", Reason: "=DANGER()"},
		{Ts: "t3", Agent: "ash", Tool: "WebFetch", Decision: "ratelimit"},
	}
	for _, ev := range rows {
		b, _ := json.Marshal(ev)
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	b := newBroker()
	b.auditPath = f.Name()

	req := httptest.NewRequest(http.MethodGet, "/export?decision=block", nil).WithContext(t.Context())
	rec := httptest.NewRecorder()
	b.handleExport(rec, req)

	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Fatalf("content-type: got %q want text/csv", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "nockguard-wall.csv") {
		t.Fatalf("content-disposition: got %q", cd)
	}

	recs, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("export is not valid CSV: %v", err)
	}
	if len(recs) != 2 { // header + 1 filtered row
		t.Fatalf("csv rows: got %d want 2 (header + block row)", len(recs))
	}
	if got := strings.Join(recs[0], ","); got != "ts,agent,tool,decision,severity,reason,verification,source" {
		t.Fatalf("csv header: got %q", got)
	}
	// The block row's reason "=DANGER()" must be prefixed with a quote.
	if reason := recs[1][5]; reason != "'=DANGER()" {
		t.Fatalf("formula injection not neutralised: reason=%q", reason)
	}
	if verification := recs[1][6]; verification != "unsigned" {
		t.Fatalf("unsigned CSV verification = %q, want unsigned", verification)
	}
	// Server parity: exported data rows == pulse Total for the same filter.
	total := computePulse(loadEvents(b.auditPath), "", "block", "", nil, nil).Total
	if dataRows := len(recs) - 1; dataRows != total {
		t.Fatalf("export/pulse row parity: csv=%d pulse=%d", dataRows, total)
	}
}

func TestHandleExportJSON(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "audit-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []event{
		{Ts: "t1", Agent: "kit", Tool: "Read", Decision: "allow"},
		{Ts: "t2", Agent: "ash", Tool: "Edit", Decision: "block", Reason: "x"},
	} {
		b, _ := json.Marshal(ev)
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	b := newBroker()
	b.auditPath = f.Name()
	req := httptest.NewRequest(http.MethodGet, "/export?format=json&decision=allow", nil).WithContext(t.Context())
	rec := httptest.NewRecorder()
	b.handleExport(rec, req)

	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content-type: got %q want application/json", ct)
	}
	var out []event
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("json export not decodable: %v", err)
	}
	if len(out) != 1 || out[0].Decision != "allow" {
		t.Fatalf("json export: got %+v want 1 allow row", out)
	}
	// severity is derived on load, so the export carries it.
	if out[0].Severity == "" {
		t.Fatalf("expected derived severity on exported event, got empty")
	}
	if out[0].Verification != "unsigned" {
		t.Fatalf("unsigned export verification = %q, want unsigned", out[0].Verification)
	}
}

// TestHandleExportMarksTamperedRowsFailed proves the exported receipt is
// calculated when the export is requested, rather than reusing an old UI badge.
// A changed middle record must remain in the export and be explicitly failed.
func TestHandleExportMarksTamperedRowsFailed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"decision":"block"`, `"decision":"allow"`, 1)
	if tampered == string(data) {
		t.Fatal("tamper replacement did not change the trail")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NOCKGUARD_TEST_EXPORT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_EXPORT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	req := httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context())
	rec := httptest.NewRecorder()
	b.handleExport(rec, req)

	var out []event
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(out) != 3 {
		t.Fatalf("exported rows = %d, want 3", len(out))
	}
	if got := out[0].Verification; got != "verified" {
		t.Fatalf("first intact row verification = %q, want verified", got)
	}
	if got := out[1].Verification; got != "failed" {
		t.Fatalf("tampered export row verification = %q, want failed", got)
	}
}

func TestHandleExportMarksUnchangedRowsVerified(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	out := exportJSON(t, path, pub, nil, nil)
	if len(out) != 3 {
		t.Fatalf("exported rows = %d, want 3", len(out))
	}
	for i, ev := range out {
		if ev.Verification != "verified" {
			t.Fatalf("row %d verification = %q, want verified", i+1, ev.Verification)
		}
	}
}

func TestHandleExportProof(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())
	b := newBroker()
	b.auditPath = path
	b.verifier = &verifier{mode: modeEd25519, pub: pub}
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=proof&since=1h", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("proof without signing key: status %d", rec.Code)
	}
	b.proofSigner = priv
	// The proof excludes the capture second because audit rows use whole seconds.
	time.Sleep(time.Until(time.Now().UTC().Truncate(time.Second).Add(time.Second)))
	var snapshotAt time.Time
	b.afterExportSnapshot = func() { snapshotAt = time.Now().UTC() }
	before := time.Now().UTC()
	rec = httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=proof&since=1h", nil))
	after := time.Now().UTC()
	if rec.Code != http.StatusOK {
		t.Fatalf("proof status %d: %s", rec.Code, rec.Body.String())
	}
	if n, complete, err := audit.VerifyExport(rec.Body.Bytes(), pub, ""); err != nil || n != 3 || !complete {
		t.Fatalf("export proof: n=%d complete=%v err=%v", n, complete, err)
	}
	var proof audit.ExportProof
	if err := json.Unmarshal(rec.Body.Bytes(), &proof); err != nil {
		t.Fatal(err)
	}
	bound, err := time.Parse(time.RFC3339Nano, proof.Filters.Until)
	capturedAt, captureErr := time.Parse(time.RFC3339Nano, proof.CapturedAt)
	if err != nil || captureErr != nil || capturedAt.Before(before) || capturedAt.After(snapshotAt) || snapshotAt.After(after) || !bound.Equal(capturedAt.Truncate(time.Second).Add(-time.Nanosecond)) {
		t.Fatalf("signed capture = %q, upper = %q, snapshot %s within %s..%s: %v %v", proof.CapturedAt, proof.Filters.Until, snapshotAt, before, after, captureErr, err)
	}
	proof.Filters.Until = bound.Add(time.Second).Format(time.RFC3339Nano)
	tampered, _ := json.Marshal(proof)
	if _, _, err := audit.VerifyExport(tampered, pub, ""); err == nil {
		t.Fatal("tampered upper bound passed")
	}

	explicit := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	rec = httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=proof&until="+explicit, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("explicit bound proof status %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &proof); err != nil {
		t.Fatal(err)
	}
	bound, err = time.Parse(time.RFC3339Nano, proof.Filters.Until)
	capturedAt, captureErr = time.Parse(time.RFC3339Nano, proof.CapturedAt)
	if err != nil || captureErr != nil || !bound.Equal(capturedAt.Truncate(time.Second).Add(-time.Nanosecond)) {
		t.Fatalf("future bound = %q, captured_at = %q, want clamped safe time: %v %v", proof.Filters.Until, proof.CapturedAt, captureErr, err)
	}
	if _, complete, err := audit.VerifyExport(rec.Body.Bytes(), pub, ""); err != nil || !complete {
		t.Fatalf("clamped proof: complete=%v err=%v", complete, err)
	}

	past := "2020-01-01T00:00:00Z"
	rec = httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=proof&until="+past, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("past bound proof status %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &proof); err != nil {
		t.Fatal(err)
	}
	if proof.Filters.Until != past {
		t.Fatalf("past bound = %q, want %q", proof.Filters.Until, past)
	}
}

func TestHandleExportProofWaitsForConcurrentAppend(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := audit.New(path, audit.WithEd25519Key(priv))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Record(audit.Event{Agent: "probe", Tool: "first", Decision: "allow"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(time.Now().UTC().Truncate(time.Second).Add(time.Second)))
	b := newBroker()
	b.auditPath = path
	b.verifier = &verifier{mode: modeEd25519, pub: pub}
	b.proofSigner = priv
	entered := make(chan struct{})
	release := make(chan struct{})
	b.afterExportCheckpoint = func() { close(entered); <-release }
	snapshotReady := make(chan struct{})
	finishProof := make(chan struct{})
	b.afterExportSnapshot = func() { close(snapshotReady); <-finishProof }
	proofs := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=proof", nil))
		proofs <- rec
	}()
	<-entered
	appendDone := make(chan error, 1)
	go func() { appendDone <- a.Record(audit.Event{Agent: "probe", Tool: "second", Decision: "allow"}) }()
	select {
	case err := <-appendDone:
		t.Fatalf("append crossed locked proof snapshot: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	<-snapshotReady
	select {
	case err := <-appendDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("append remained blocked after proof snapshot")
	}
	close(finishProof)
	rec := <-proofs
	if rec.Code != http.StatusOK {
		t.Fatalf("proof status %d: %s", rec.Code, rec.Body.String())
	}
	if n, complete, err := audit.VerifyExport(rec.Body.Bytes(), pub, ""); err != nil || n != 1 || !complete {
		t.Fatalf("snapshot proof: n=%d complete=%v err=%v", n, complete, err)
	}
	var proof audit.ExportProof
	if err := json.Unmarshal(rec.Body.Bytes(), &proof); err != nil {
		t.Fatal(err)
	}
	bound, _ := time.Parse(time.RFC3339Nano, proof.Filters.Until)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("trail has %d rows, want 2", len(lines))
	}
	var appended audit.Event
	if err := json.Unmarshal([]byte(lines[1]), &appended); err != nil {
		t.Fatal(err)
	}
	appendedAt, err := time.Parse(time.RFC3339, appended.Time)
	if err != nil || !appendedAt.After(bound) {
		t.Fatalf("post-snapshot row time %q is inside upper bound %q: %v", appended.Time, proof.Filters.Until, err)
	}
}

func TestHandleExportHMACSnapshot(t *testing.T) {
	key := []byte("test-export-hmac-key-32-bytes-pad")
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeHMACTrail(t, path, key, sampleTrailEvents())

	t.Setenv("NOCKGUARD_TEST_EXPORT_HMAC", string(key))
	v, err := newVerifier("", "NOCKGUARD_TEST_EXPORT_HMAC", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d: %s", rec.Code, rec.Body.String())
	}
	var out []event
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(out) != 3 {
		t.Fatalf("exported rows = %d, want 3", len(out))
	}
	for i, ev := range out {
		if ev.Verification != "verified" {
			t.Fatalf("HMAC row %d verification = %q, want verified", i+1, ev.Verification)
		}
	}
}

func TestHandleExportUsesOneTrailSnapshotAcrossRotation(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	replacement := []byte(`{"ts":"new","agent":"mallory","tool":"Rotate","decision":"allow"}` + "\n")
	// Negative control: the former two-read sequence verifies the old file, then
	// loads the replacement at line 1 and falsely calls that new row verified.
	t.Setenv("NOCKGUARD_TEST_EXPORT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_EXPORT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	stale := v.verify(path)
	if err := os.WriteFile(path, replacement, 0o644); err != nil {
		t.Fatalf("install negative-control replacement: %v", err)
	}
	rotated := loadEvents(path)
	if len(rotated) != 1 || exportVerification(stale, rotated[0].auditLine) != "verified" {
		t.Fatal("negative control did not reproduce stale-snapshot false verification")
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove negative-control replacement: %v", err)
	}
	if err := os.Remove(path + ".hwm"); err != nil {
		t.Fatalf("remove negative-control checkpoint: %v", err)
	}
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	out := exportJSON(t, path, pub, nil, func() {
		if err := os.WriteFile(path, replacement, 0o644); err != nil {
			t.Fatalf("rotate trail: %v", err)
		}
	})
	if len(out) != 3 {
		t.Fatalf("exported snapshot rows = %d, want 3", len(out))
	}
	for i, ev := range out {
		if ev.Agent == "mallory" {
			t.Fatal("replacement row was exported from outside the verified snapshot")
		}
		if ev.Verification != "verified" {
			t.Fatalf("snapshot row %d verification = %q, want verified", i+1, ev.Verification)
		}
	}
}

func TestHandleExportDoesNotIncludeAppendAfterSnapshot(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	out := exportJSON(t, path, pub, nil, func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatalf("open trail for append: %v", err)
		}
		defer f.Close()
		if _, err := f.WriteString(`{"ts":"later","agent":"eve","tool":"Append","decision":"allow"}` + "\n"); err != nil {
			t.Fatalf("append trail: %v", err)
		}
	})
	for i, ev := range out {
		if ev.Agent == "eve" {
			t.Fatal("post-snapshot append was exported without verification")
		}
		if ev.Verification != "verified" {
			t.Fatalf("snapshot row %d verification = %q, want verified", i+1, ev.Verification)
		}
	}
	if got := exportVerification(verifyReport{ChainIntact: boolptr(true), EntriesVerified: len(out)}, len(out)+1); got != "unsigned" {
		t.Fatalf("post-snapshot row verification = %q, want unsigned", got)
	}
}

// TestHandleExportReadsCheckpointBeforeTrail proves a normal append cannot
// pair an older trail with a newer checkpoint, which would falsely report a
// truncated/tampered chain. The negative control constructs that unsafe pair.
func TestHandleExportReadsCheckpointBeforeTrail(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())
	oldTrail, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	out := exportJSON(t, path, pub, func() {
		appendSignedTrail(t, path, priv, audit.Event{Agent: "eve", Tool: "Append", Decision: "allow"})
		newHWM, err := os.ReadFile(path + ".hwm")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := audit.VerifyEd25519Bytes(oldTrail, newHWM, pub); err == nil {
			t.Fatal("negative control accepted an old trail with a newer checkpoint")
		}
	}, nil)
	if len(out) != 4 {
		t.Fatalf("exported rows = %d, want 4", len(out))
	}
	for i, ev := range out {
		if ev.Verification != "verified" {
			t.Fatalf("append-safe row %d verification = %q, want verified", i+1, ev.Verification)
		}
	}
}

func TestHandleExportRejectsOversizedSnapshot(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxExportTrailBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NOCKGUARD_TEST_EXPORT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_EXPORT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v
	readStarted := false
	b.beforeExportRead = func() { readStarted = true }
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized export status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	if readStarted {
		t.Fatal("oversized trail reached the read path")
	}
}

func TestHandleExportAcceptsAtLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxExportTrailBytes); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = &verifier{mode: modeHMAC, key: []byte("test-key")}
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusOK {
		t.Fatalf("at-limit export status = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHandleExportRejectsGrowthPastLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxExportTrailBytes); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = &verifier{mode: modeHMAC, key: []byte("test-key")}
	b.beforeExportRead = func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Write([]byte{'x'}); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("grown export status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestHandleExportUnsignedTrailOverLimitStreamsLastWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxWindow; i++ {
		if _, err := fmt.Fprintf(f, `{"ts":"t%d","agent":"a","tool":"Read","decision":"allow"}`+"\n", i); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	b := newBroker()
	b.auditPath = path
	b.exportTrailLimit = 1024
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() <= b.exportTrailLimit {
		t.Fatalf("test trail size = %d, want over test cap %d", info.Size(), b.exportTrailLimit)
	}
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusOK {
		t.Fatalf("unsigned oversized export status = %d: %s", rec.Code, rec.Body.String())
	}
	var out []event
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if len(out) != maxWindow {
		t.Fatalf("exported rows = %d, want %d", len(out), maxWindow)
	}
	if out[0].Ts != "t1" || out[maxWindow-1].Ts != "t500" {
		t.Fatalf("exported window = %q..%q, want t1..t500", out[0].Ts, out[maxWindow-1].Ts)
	}
	for i, ev := range out {
		if ev.Verification != "unsigned" {
			t.Fatalf("row %d verification = %q, want unsigned", i+1, ev.Verification)
		}
	}
}

func TestHandleExportMissingTrailAndCheckpointIsEmpty(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	t.Setenv("NOCKGUARD_TEST_EXPORT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_EXPORT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = filepath.Join(t.TempDir(), "missing.jsonl")
	b.verifier = v
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("missing trail export = (%d, %q), want (200, [])", rec.Code, rec.Body.String())
	}
}

func TestHandleExportMissingTrailWithCheckpointReportsTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NOCKGUARD_TEST_EXPORT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_EXPORT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusConflict {
		t.Fatalf("missing trail with checkpoint status = %d, want %d: %s", rec.Code, http.StatusConflict, rec.Body.String())
	}
	var receipt struct {
		Verification string  `json:"verification"`
		ChainIntact  *bool   `json:"chain_intact"`
		Status       string  `json:"status"`
		Detail       *string `json:"detail"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &receipt); err != nil {
		t.Fatalf("decode tamper receipt: %v", err)
	}
	if receipt.Verification != "failed" {
		t.Fatalf("receipt verification = %q, want failed", receipt.Verification)
	}
	if receipt.ChainIntact == nil || *receipt.ChainIntact {
		t.Fatalf("receipt chain_intact = %v, want false", receipt.ChainIntact)
	}
	if receipt.Status != statusTampered {
		t.Fatalf("receipt status = %q, want %q", receipt.Status, statusTampered)
	}
	if receipt.Detail == nil || !strings.Contains(*receipt.Detail, "truncated") {
		t.Fatalf("receipt detail = %v, want truncation detail", receipt.Detail)
	}
}

func TestHandleExportMissingTrailWithCheckpointIsEmptyWhenVerificationDisabled(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	b := newBroker()
	b.auditPath = path
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("unsigned missing trail export = (%d, %q), want (200, [])", rec.Code, rec.Body.String())
	}
}

func TestHandleExportCreatesNoTempFile(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())
	before, err := filepath.Glob(filepath.Join(os.TempDir(), "nockguard-wall-export-*.jsonl*"))
	if err != nil {
		t.Fatal(err)
	}
	_ = exportJSON(t, path, pub, nil, nil)
	after, err := filepath.Glob(filepath.Join(os.TempDir(), "nockguard-wall-export-*.jsonl*"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(before, "\n") != strings.Join(after, "\n") {
		t.Fatalf("export changed temp-file set: before=%v after=%v", before, after)
	}
}

func TestHandleExportSerializesConcurrentRequests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"agent":"a","decision":"allow"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = &verifier{mode: modeHMAC, key: []byte("test-key")}
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	b.afterExportCheckpoint = func() {
		entered <- struct{}{}
		<-release
	}
	done := make(chan struct{}, 2)
	run := func() {
		rec := httptest.NewRecorder()
		b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil))
		done <- struct{}{}
	}
	go run()
	<-entered
	go run()
	select {
	case <-entered:
		t.Fatal("second export entered capture while first was active")
	case <-time.After(100 * time.Millisecond):
	}
	release <- struct{}{}
	<-done
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("second export did not enter after first completed")
	}
	release <- struct{}{}
	<-done
}

func exportJSON(t *testing.T, path string, pub ed25519.PublicKey, afterCheckpoint, afterSnapshot func()) []event {
	t.Helper()
	t.Setenv("NOCKGUARD_TEST_EXPORT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_EXPORT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v
	b.afterExportCheckpoint = afterCheckpoint
	b.afterExportSnapshot = afterSnapshot
	rec := httptest.NewRecorder()
	b.handleExport(rec, httptest.NewRequest(http.MethodGet, "/export?format=json", nil).WithContext(t.Context()))
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d: %s", rec.Code, rec.Body.String())
	}
	var out []event
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	return out
}

// --- audit-chain verification (N9868) ---------------------------------------

// writeSignedTrail records the given events into an Ed25519-signed trail through
// the REAL auditor, so the .hwm sidecar and chain are produced exactly as in
// production. Tests then tamper the file in place to synthesize a chain break.
func writeSignedTrail(t *testing.T, path string, priv ed25519.PrivateKey, evs []audit.Event) {
	t.Helper()
	a, err := audit.New(path, audit.WithEd25519Key(priv))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	for _, ev := range evs {
		if err := a.Record(ev); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func appendSignedTrail(t *testing.T, path string, priv ed25519.PrivateKey, ev audit.Event) {
	t.Helper()
	a, err := audit.New(path, audit.WithEd25519Key(priv))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	if err := a.Record(ev); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// writeHMACTrail records the given events into an HMAC-signed trail through the
// REAL auditor (WithSigningKey), so the .hwm sidecar and chain are produced
// exactly as in production — the symmetric counterpart to writeSignedTrail.
func writeHMACTrail(t *testing.T, path string, key []byte, evs []audit.Event) {
	t.Helper()
	a, err := audit.New(path, audit.WithSigningKey(key))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	for _, ev := range evs {
		if err := a.Record(ev); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func sampleTrailEvents() []audit.Event {
	return []audit.Event{
		{Agent: "kit", Tool: "Read", Decision: "allow"},
		{Agent: "ash", Tool: "Bash", Decision: "block", Reason: "secret-exfil"},
		{Agent: "vale", Tool: "WebFetch", Decision: "ratelimit", Reason: "rate"},
	}
}

func doVerify(t *testing.T, b *broker) verifyReport {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/verify", nil).WithContext(t.Context())
	w := httptest.NewRecorder()
	b.handleVerify(w, req)
	res := w.Result()
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/verify status = %d, want 200", res.StatusCode)
	}
	var rep verifyReport
	if err := json.NewDecoder(res.Body).Decode(&rep); err != nil {
		t.Fatalf("decode /verify: %v", err)
	}
	return rep
}

// TestVerifyEndpoint proves /verify reports a clean chain as intact and flags a
// tampered chain with the break index, sourcing the trusted key SERVER-SIDE by
// env-var name (decision b) — never a request parameter.
func TestVerifyEndpoint(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	t.Setenv("NOCKGUARD_TEST_AUDIT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_AUDIT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	// Clean trail: chain intact, all three entries verified, no break.
	rep := doVerify(t, b)
	if rep.ChainIntact == nil || !*rep.ChainIntact {
		t.Fatalf("clean trail: chain_intact = %v, want true", rep.ChainIntact)
	}
	if rep.EntriesVerified != 3 {
		t.Fatalf("clean trail: entries_verified = %d, want 3", rep.EntriesVerified)
	}
	if rep.Verdict != "PROTECTED" || rep.PublicKeySource != "NOCKGUARD_TEST_AUDIT_PUB" {
		t.Fatalf("clean trail: verdict/source = %q/%q, want PROTECTED/env source", rep.Verdict, rep.PublicKeySource)
	}
	if rep.BreakAt != nil {
		t.Fatalf("clean trail: break_at = %v, want nil", *rep.BreakAt)
	}

	// Tamper the MIDDLE entry — flip the recorded block to allow. A mid-line edit
	// yields a deterministic break at entry 2.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"decision":"block"`, `"decision":"allow"`, 1)
	if tampered == string(data) {
		t.Fatal("tamper replacement did not change the trail")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}

	rep = doVerify(t, b)
	if rep.ChainIntact == nil || *rep.ChainIntact {
		t.Fatalf("tampered trail: chain_intact = %v, want false", rep.ChainIntact)
	}
	if rep.BreakAt == nil || *rep.BreakAt != 2 {
		t.Fatalf("tampered trail: break_at = %v, want 2", rep.BreakAt)
	}
	if rep.EntriesVerified != 1 {
		t.Fatalf("tampered trail: entries_verified = %d, want 1 (the entry before the break)", rep.EntriesVerified)
	}
	if rep.Detail == nil || *rep.Detail == "" {
		t.Fatal("tampered trail: expected a non-empty detail")
	}
}

func TestVerifyEndpointDoesNotProtectEmptyTrail(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	pubEnv := "NOCKGUARD_TEST_EMPTY_TRAIL_PUB"
	t.Setenv(pubEnv, hex.EncodeToString(pub))
	path := filepath.Join(t.TempDir(), "empty.audit.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := newVerifier(pubEnv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	rep := doVerify(t, b)
	if rep.Status != statusNoRows || rep.Verdict != "NO_ROWS" || rep.EntriesVerified != 0 {
		t.Fatalf("empty trail status/verdict/entries = %q/%q/%d, want no_rows/NO_ROWS/0", rep.Status, rep.Verdict, rep.EntriesVerified)
	}
}

func TestVerifyEndpointDoesNotProtectUnanchoredTail(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "unanchored.audit.jsonl")
	writeSignedTrail(t, path, priv, []audit.Event{{Agent: "coder", Tool: "Read", Decision: "allow"}})
	checkpoint, err := os.ReadFile(path + ".hwm")
	if err != nil {
		t.Fatal(err)
	}
	appendSignedTrail(t, path, priv, audit.Event{Agent: "coder", Tool: "Edit", Decision: "allow"})
	if err := os.WriteFile(path+".hwm", checkpoint, 0o600); err != nil {
		t.Fatal(err)
	}

	pubEnv := "NOCKGUARD_TEST_UNANCHORED_PUB"
	t.Setenv(pubEnv, hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	v, err := newVerifier(pubEnv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	rep := doVerify(t, b)
	if rep.Status != statusUnanchored || rep.Verdict != "UNANCHORED" || rep.ChainIntact == nil || !*rep.ChainIntact {
		t.Fatalf("unanchored trail report = %+v, want unanchored with intact entry signatures", rep)
	}
}

func TestVerifyEndpointReadFailureIncludesKeySource(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	pubEnv := "NOCKGUARD_TEST_UNAVAILABLE_PUB"
	t.Setenv(pubEnv, hex.EncodeToString(pub))
	v, err := newVerifier(pubEnv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = filepath.Join(t.TempDir(), "missing.audit.jsonl")
	b.verifier = v

	rep := doVerify(t, b)
	if rep.Status != statusUnavailable || rep.Verdict != "UNAVAILABLE" || rep.PublicKeySource != pubEnv {
		t.Fatalf("read failure report = %+v, want unavailable and source %s", rep, pubEnv)
	}
}

// TestVerifyEndpointHMAC exercises the modeHMAC branch of the verifier — the
// default: case that calls audit.Verify — which the Ed25519 tests never reach.
// The trusted HMAC key is sourced SERVER-SIDE by env-var name (--verify-key-env),
// exactly as the wall resolves it in production. A clean HMAC trail verifies
// intact; tampering the middle entry breaks the chain at entry 2.
func TestVerifyEndpointHMAC(t *testing.T) {
	key := []byte("test-hmac-audit-key-not-a-real-secret")
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	events := sampleTrailEvents()
	writeHMACTrail(t, path, key, events[:2])
	partialCheckpoint, err := os.ReadFile(path + ".hwm")
	if err != nil {
		t.Fatalf("read partial HMAC checkpoint: %v", err)
	}
	writeHMACTrail(t, path, key, events[2:])
	fullCheckpoint, err := os.ReadFile(path + ".hwm")
	if err != nil {
		t.Fatalf("read full HMAC checkpoint: %v", err)
	}
	var checkpoint struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(fullCheckpoint, &checkpoint); err != nil {
		t.Fatalf("decode full HMAC checkpoint: %v", err)
	}
	if checkpoint.Count != len(events) {
		t.Fatalf("HMAC checkpoint count = %d, want %d", checkpoint.Count, len(events))
	}

	t.Setenv("NOCKGUARD_TEST_AUDIT_HMAC", string(key))
	// pubEnv MUST be "": Ed25519 takes precedence in newVerifier, so a populated
	// pub env would silently route to modeEd25519 and this would not test HMAC.
	v, err := newVerifier("", "NOCKGUARD_TEST_AUDIT_HMAC", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	if v.mode != modeHMAC {
		t.Fatalf("verifier mode = %d, want modeHMAC (%d)", v.mode, modeHMAC)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	// Clean trail: chain intact, all three entries verified, no break.
	rep := doVerify(t, b)
	if rep.ChainIntact == nil || !*rep.ChainIntact {
		t.Fatalf("clean HMAC trail: chain_intact = %v, want true", rep.ChainIntact)
	}
	if rep.EntriesVerified != 3 {
		t.Fatalf("clean HMAC trail: entries_verified = %d, want 3", rep.EntriesVerified)
	}
	if rep.Status != statusVerified || rep.Verdict != "PROTECTED" {
		t.Fatalf("clean HMAC trail: status/verdict = %q/%q, want verified/PROTECTED", rep.Status, rep.Verdict)
	}
	if rep.BreakAt != nil {
		t.Fatalf("clean HMAC trail: break_at = %v, want nil", *rep.BreakAt)
	}

	// A valid checkpoint from before the last append must not make the whole
	// trail PROTECTED: signatures verify, but the checkpoint count covers only
	// two of the three rows.
	if err := os.WriteFile(path+".hwm", partialCheckpoint, 0o600); err != nil {
		t.Fatalf("restore partial HMAC checkpoint: %v", err)
	}
	rep = doVerify(t, b)
	if rep.Status != statusUnanchored || rep.Verdict != "UNANCHORED" || rep.ChainIntact == nil || !*rep.ChainIntact {
		t.Fatalf("partial HMAC checkpoint report = %+v, want intact but UNANCHORED", rep)
	}
	if err := os.WriteFile(path+".hwm", fullCheckpoint, 0o600); err != nil {
		t.Fatalf("restore full HMAC checkpoint: %v", err)
	}

	// Tamper the MIDDLE entry so the break lands inside the scan loop (entry 2),
	// not the post-scan .hwm path — a deterministic, mid-chain break.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"decision":"block"`, `"decision":"allow"`, 1)
	if tampered == string(data) {
		t.Fatal("tamper replacement did not change the trail")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}

	rep = doVerify(t, b)
	if rep.ChainIntact == nil || *rep.ChainIntact {
		t.Fatalf("tampered HMAC trail: chain_intact = %v, want false", rep.ChainIntact)
	}
	if rep.BreakAt == nil || *rep.BreakAt != 2 {
		t.Fatalf("tampered HMAC trail: break_at = %v, want 2", rep.BreakAt)
	}
	if rep.EntriesVerified != 1 {
		t.Fatalf("tampered HMAC trail: entries_verified = %d, want 1 (the entry before the break)", rep.EntriesVerified)
	}
	if rep.Detail == nil || *rep.Detail == "" {
		t.Fatal("tampered HMAC trail: expected a non-empty detail")
	}
}

func TestBuildViewWithNilVerifierOnGuardReadError(t *testing.T) {
	b := newBroker()
	view := b.buildView(guardRead{err: errors.New("guard trail read failed")})
	if view.rep.Status != statusUnavailable || view.rep.Verdict != "UNAVAILABLE" {
		t.Fatalf("guard read error report = %+v, want UNAVAILABLE", view.rep)
	}
	if view.rep.ChainIntact != nil {
		t.Fatalf("guard read error chain_intact = %v, want unknown", *view.rep.ChainIntact)
	}
}

func TestNewVerifierNamesMalformedPublicKeySource(t *testing.T) {
	t.Run("environment variable", func(t *testing.T) {
		const pubEnv = "NOCKGUARD_TEST_BAD_PUBLIC_KEY"
		t.Setenv(pubEnv, "not-hex")
		if _, err := newVerifier(pubEnv, "", ""); err == nil || !strings.Contains(err.Error(), pubEnv) {
			t.Fatalf("malformed env key error = %v, want source %s", err, pubEnv)
		}
	})

	t.Run("agent public-key file", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		pubEnv := policy.AgentPubKeyEnvName("coder")
		t.Setenv(pubEnv, "")
		path := policy.AgentPubPath(home, "coder")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("not-hex"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := newVerifier(pubEnv, "", "coder"); err == nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("malformed file key error = %v, want source %s", err, path)
		}
	})
}

// TestReplayHistoryEnrichesVerifyState proves per-event enrichment: replay tags
// entries before the break "ok", the broken entry "broken", and everything after
// it "unknown".
func TestReplayHistoryEnrichesVerifyState(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), `"decision":"block"`, `"decision":"allow"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NOCKGUARD_TEST_AUDIT_PUB2", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_AUDIT_PUB2", "", "")
	if err != nil {
		t.Fatal(err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	var buf bytes.Buffer
	b.replayHistory(&buf)

	states := replayedVerifyStates(t, &buf)
	want := []string{"ok", "broken", "unknown"}
	if len(states) != len(want) {
		t.Fatalf("enriched %d events, want %d (%v)", len(states), len(want), states)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("event %d verifyState = %q, want %q (all: %v)", i, states[i], want[i], states)
		}
	}
}

// TestVerifyDisabledIsUnknown proves that with no key configured the wall reports
// chain_intact:null (not false) so the tamper banner never falsely fires, and
// live events fall back to "unknown".
func TestVerifyDisabledIsUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), sampleTrailEvents())

	// Point at an env var that is not set → verifier disabled.
	v, err := newVerifier("NOCKGUARD_TEST_UNSET_ENV", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	rep := doVerify(t, b)
	if rep.ChainIntact != nil {
		t.Fatalf("disabled verifier: chain_intact = %v, want null", *rep.ChainIntact)
	}
	if rep.Status != statusUnconfigured || rep.Verdict != "UNCONFIGURED" {
		t.Fatalf("disabled verifier: status/verdict = %q/%q, want unconfigured/UNCONFIGURED", rep.Status, rep.Verdict)
	}
	if got := b.tailState(); got != "unknown" {
		t.Fatalf("tailState = %q, want unknown", got)
	}
}

func TestVerifyEndpointResolvesKeygenPublicKeyFile(t *testing.T) {
	modCache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatalf("go env GOMODCACHE: %v", err)
	}
	buildCache, err := exec.Command("go", "env", "GOCACHE").Output()
	if err != nil {
		t.Fatalf("go env GOCACHE: %v", err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GOMODCACHE", strings.TrimSpace(string(modCache)))
	t.Setenv("GOCACHE", strings.TrimSpace(string(buildCache)))
	t.Setenv(policy.AgentPubKeyEnvName("coder"), "")

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", "./cmd/nockguard", "keygen", "--agent", "coder")
	cmd.Dir = repoRoot
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nockguard keygen --agent coder: %v\n%s", err, output)
	}

	seed, err := os.ReadFile(policy.AgentSeedPath(home, "coder"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := audit.PrivateKeyFromHex(string(seed))
	if err != nil {
		t.Fatalf("load generated seed for signed fixture: %v", err)
	}
	path := filepath.Join(home, ".nockguard", "logs", "coder.audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	v, err := newVerifier(policy.AgentPubKeyEnvName("coder"), "", "coder")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	rep := doVerify(t, b)
	if rep.Status != statusVerified || rep.Verdict != "PROTECTED" {
		t.Fatalf("/verify status/verdict = %q/%q, want verified/PROTECTED", rep.Status, rep.Verdict)
	}
	if rep.PublicKeySource != policy.AgentPubPath(home, "coder") {
		t.Fatalf("/verify public_key_source = %q, want %q", rep.PublicKeySource, policy.AgentPubPath(home, "coder"))
	}
}

// TestTailTipPendingOnIntactChain proves that a LIVE tailed entry badges as
// "unknown" (pending re-verify) even when the cached snapshot reports an intact,
// server-verified chain. A live tip has not been individually verified at tail
// time, so it must not inherit "ok" from an intact snapshot — that would let a
// freshly appended, not-yet-verified (possibly tampered) entry wear the verified
// badge until the next /verify cycle. "ok" is earned only via the replay/snapshot
// path once /verify confirms the entry.
func TestTailTipPendingOnIntactChain(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeSignedTrail(t, path, priv, sampleTrailEvents())

	t.Setenv("NOCKGUARD_TEST_AUDIT_PUB", hex.EncodeToString(pub))
	v, err := newVerifier("NOCKGUARD_TEST_AUDIT_PUB", "", "")
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	b := newBroker()
	b.auditPath = path
	b.verifier = v

	// Populate the cached snapshot with an intact, server-verified chain.
	rep := doVerify(t, b)
	if rep.ChainIntact == nil || !*rep.ChainIntact {
		t.Fatalf("clean trail: chain_intact = %v, want true", rep.ChainIntact)
	}

	// Even so, the live tip is pending — never "ok".
	if got := b.tailState(); got != "unknown" {
		t.Fatalf("tailState on intact chain = %q, want unknown (live tip is pending, not server-verified)", got)
	}
}

func replayedVerifyStates(t *testing.T, buf *bytes.Buffer) []string {
	t.Helper()
	var out []string
	for _, ln := range strings.Split(buf.String(), "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "data: ") {
			continue
		}
		var ev event
		if err := json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &ev); err != nil {
			t.Fatalf("unmarshal replayed event: %v", err)
		}
		out = append(out, ev.VerifyState)
	}
	return out
}

// TestParseTimeFilter verifies that parseTimeFilter correctly parses RFC3339
// timestamps and Go duration strings, and returns nil for invalid values.
func TestParseTimeFilter(t *testing.T) {
	now := time.Now()

	// Test empty string returns nil
	if got := parseTimeFilter(""); got != nil {
		t.Fatalf("parseTimeFilter empty: got %v, want nil", got)
	}

	// Test RFC3339 parsing
	ts := now.Format(time.RFC3339)
	parsed := parseTimeFilter(ts)
	if parsed == nil {
		t.Fatalf("parseTimeFilter RFC3339: returned nil")
	}
	// Check that the parsed time is close to now (within a second)
	if diff := now.Sub(*parsed); diff < -1*time.Second || diff > 1*time.Second {
		t.Fatalf("parseTimeFilter RFC3339: got %v, want ~%v (diff=%v)", parsed, now, diff)
	}

	// Test duration parsing: "15m" should be ~15 minutes ago
	dur15m := parseTimeFilter("15m")
	if dur15m == nil {
		t.Fatalf("parseTimeFilter 15m: returned nil")
	}
	expected15m := time.Now().Add(-15 * time.Minute)
	if diff := expected15m.Sub(*dur15m); diff < -1*time.Second || diff > 1*time.Second {
		t.Fatalf("parseTimeFilter 15m: got %v, want ~%v", dur15m, expected15m)
	}

	// Test invalid string returns nil (ignored)
	if got := parseTimeFilter("invalid"); got != nil {
		t.Fatalf("parseTimeFilter invalid: got %v, want nil", got)
	}
}

// TestComputePulseWithTimeRange ensures that time bounds (since/until) filter
// events correctly in the pulse aggregate.
func TestComputePulseWithTimeRange(t *testing.T) {
	now := time.Now()
	past30min := now.Add(-30 * time.Minute)
	past2h := now.Add(-2 * time.Hour)
	future := now.Add(1 * time.Hour)

	evs := []event{
		{Ts: past2h.Format(time.RFC3339), Agent: "kit", Tool: "Read", Decision: "allow"},
		{Ts: past30min.Format(time.RFC3339), Agent: "kit", Tool: "Bash", Decision: "block", Reason: "destructive"},
		{Ts: now.Format(time.RFC3339), Agent: "ash", Tool: "WebFetch", Decision: "allow"},
		{Ts: future.Format(time.RFC3339), Agent: "ash", Tool: "Read", Decision: "allow"},
	}

	// No time filter: all 4 events
	p := computePulse(evs, "", "", "", nil, nil)
	if p.Total != 4 {
		t.Fatalf("no time filter: got %d, want 4", p.Total)
	}

	// Since 1 hour ago: should exclude the oldest (2h ago), get 3 events
	since1h := time.Now().Add(-1 * time.Hour)
	p = computePulse(evs, "", "", "", &since1h, nil)
	if p.Total != 3 {
		t.Fatalf("since 1h ago: got %d, want 3", p.Total)
	}

	// Until now: excludes future events, gets past ones
	p = computePulse(evs, "", "", "", nil, &now)
	if p.Total != 3 {
		t.Fatalf("until now: got %d, want 3", p.Total)
	}

	// Since 1h ago AND until now: excludes both the very old (2h) and future
	p = computePulse(evs, "", "", "", &since1h, &now)
	if p.Total != 2 {
		t.Fatalf("since 1h and until now: got %d, want 2", p.Total)
	}
}

// TestFilterEventsMatchesPulseWithTimeRange locks the invariant that export and
// pulse never disagree on time-filtered results.
func TestFilterEventsMatchesPulseWithTimeRange(t *testing.T) {
	now := time.Now()
	past1h := now.Add(-1 * time.Hour)

	evs := []event{
		{Ts: past1h.Format(time.RFC3339), Agent: "kit", Tool: "Read", Decision: "allow"},
		{Ts: now.Format(time.RFC3339), Agent: "ash", Tool: "Bash", Decision: "block", Reason: "x"},
	}

	// Test several filter combinations to ensure export/pulse parity
	cases := []struct {
		name                  string
		q, decision, severity string
		since, until          *time.Time
	}{
		{"no time filter", "", "", "", nil, nil},
		{"since in past", "", "", "", &past1h, nil},
		{"until now", "", "", "", nil, &now},
		{"with other filters", "ash", "block", "", nil, nil},
	}

	for _, c := range cases {
		got := len(filterEvents(evs, c.q, c.decision, c.severity, c.since, c.until))
		want := computePulse(evs, c.q, c.decision, c.severity, c.since, c.until).Total
		if got != want {
			t.Fatalf("%s: filterEvents/pulse drift: rows=%d total=%d", c.name, got, want)
		}
	}
}

// TestEmbeddedPageWiresTimeRangeFilter guards against regression in the embedded
// page: the time-range <select> must be present and wired through to applyFilters,
// and rows must carry data-ts for timestamp filtering.
func TestEmbeddedPageWiresTimeRangeFilter(t *testing.T) {
	page, err := indexFS.ReadFile("index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	html := string(page)
	for _, want := range []string{`id="f-timerange"`, `fTimerange`, `ftimeSinceMs`, `durationToSince`, `dataset.ts`} {
		if !strings.Contains(html, want) {
			t.Errorf("embedded page missing time-range filter wiring: %q", want)
		}
	}
}

// TestHandleExportWithTimeRange ensures that ?since= query params are correctly
// parsed and passed through to filterEvents, and that invalid time values are
// gracefully ignored (no 500 error).
func TestHandleExportWithTimeRange(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "audit-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	past1h := now.Add(-1 * time.Hour)
	future := now.Add(1 * time.Hour)

	rows := []event{
		{Ts: past1h.Format(time.RFC3339), Agent: "kit", Tool: "Read", Decision: "allow"},
		{Ts: now.Format(time.RFC3339), Agent: "ash", Tool: "Edit", Decision: "block"},
		{Ts: future.Format(time.RFC3339), Agent: "bob", Tool: "WebFetch", Decision: "allow"},
	}
	for _, ev := range rows {
		b, _ := json.Marshal(ev)
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	b := newBroker()
	b.auditPath = f.Name()

	// Test with a duration since parameter: "1h" should exclude the oldest event
	req := httptest.NewRequest(http.MethodGet, "/export?since=1h", nil).WithContext(t.Context())
	rec := httptest.NewRecorder()
	b.handleExport(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("export with since param: status = %d, want 200", rec.Code)
	}

	recs, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("export is not valid CSV: %v", err)
	}
	// Should have header + 2 rows (not the 1h-old event)
	if len(recs) != 3 {
		t.Fatalf("export with since=1h: got %d rows (header + data), want 3 (header + 2 data)", len(recs))
	}

	// Test with an invalid since value: should be silently ignored, return all rows
	req = httptest.NewRequest(http.MethodGet, "/export?since=not-a-time", nil).WithContext(t.Context())
	rec = httptest.NewRecorder()
	b.handleExport(rec, req)

	recs, err = csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("export with invalid since: %v", err)
	}
	// Should have all rows (invalid value ignored)
	if len(recs) != 4 {
		t.Fatalf("export with invalid since: got %d rows, want 4 (header + 3 data)", len(recs))
	}
}

// TestParseTimeFilterISOWithMillis verifies that parseTimeFilter handles
// ISO-8601 timestamps with milliseconds, which the browser's Date.toISOString() produces.
func TestParseTimeFilterISOWithMillis(t *testing.T) {
	// ISO-8601 with milliseconds and Z suffix (what JS Date.toISOString() produces)
	isoTs := "2026-09-02T12:34:56.789Z"
	parsed := parseTimeFilter(isoTs)
	if parsed == nil {
		t.Fatalf("parseTimeFilter with ISO-millis: returned nil for %q", isoTs)
	}
	// Should be parseable; the exact time doesn't matter for this test,
	// just that it's not nil
	_ = parsed
}

// TestInvalidTimestampRetainedByFilterAndPulse verifies that events with
// unparseable timestamps pass the time filter (retained by both filterEvents
// and computePulse), matching the server's silent-pass-on-parse-error policy.
func TestInvalidTimestampRetainedByFilterAndPulse(t *testing.T) {
	now := time.Now()
	thirtyMinAgo := now.Add(-30 * time.Minute)

	evs := []event{
		{Ts: "not-a-timestamp", Agent: "kit", Tool: "Read", Decision: "allow"},
		{Ts: now.Format(time.RFC3339), Agent: "ash", Tool: "Bash", Decision: "block", Reason: "x"},
	}

	// Apply a time filter: only events from the last 30 minutes
	filtered := filterEvents(evs, "", "", "", &thirtyMinAgo, nil)
	pulse := computePulse(evs, "", "", "", &thirtyMinAgo, nil)

	// Both must retain all 2 events (invalid Ts passes the filter)
	if len(filtered) != 2 {
		t.Fatalf("filterEvents with invalid Ts and active since: got %d events, want 2", len(filtered))
	}
	if pulse.Total != 2 {
		t.Fatalf("computePulse with invalid Ts and active since: got total=%d, want 2", pulse.Total)
	}

	// Verify the invalid-Ts event is actually in the returned slice
	foundInvalid := false
	for _, ev := range filtered {
		if ev.Agent == "kit" {
			foundInvalid = true
			break
		}
	}
	if !foundInvalid {
		t.Fatalf("filterEvents: invalid-Ts event (Agent=kit) not found in returned slice")
	}
}

func TestDemoStreamCoversEveryWallTile(t *testing.T) {
	got := map[string]bool{}
	for _, s := range demoRoutine {
		got[s.decision] = true
		if ev := classify(event{Decision: s.decision, Reason: s.reason}); ev.Bucket != "approved" {
			t.Errorf("demo %s bucket = %q, want approved", s.decision, ev.Bucket)
		}
	}
	for _, want := range []string{"approval-granted", "dispatch", "would-deny"} {
		if !got[want] {
			t.Errorf("demo stream never emits %s, so its tile stays empty", want)
		}
	}
}

func TestMethodRowsExcludedFromToolCounts(t *testing.T) {
	evs := []event{classify(event{Decision: "allow"}), classify(event{Decision: "method-allow"}), classify(event{Decision: "method-deny"})}
	got := computePulse(evs, "", "", "", nil, nil)
	if got.Total != 3 || got.Approved != 1 || got.Blocked != 0 || got.Other != 2 || got.High != 1 {
		t.Fatalf("method pulse = %+v", got)
	}
	if evs[1].Severity != "none" || evs[2].Severity != "high" {
		t.Fatalf("method severity = %+v", evs)
	}
}

// serveWall sends a loopback GET for path through the Wall handler and wants 200.
func serveWall(t *testing.T, b *broker, path string) *httptest.ResponseRecorder {
	t.Helper()
	return serveWallStatus(t, b, path, http.StatusOK)
}

// serveWallStatus is serveWall for a response status other than 200.
func serveWallStatus(t *testing.T, b *broker, path string, want int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "127.0.0.1:8787"
	rec := httptest.NewRecorder()
	wallHandler(b, "8787", "").ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s = %d %s, want %d", path, rec.Code, rec.Body, want)
	}
	return rec
}

// shortApprovalsDir names an approvals directory under a short /tmp
// directory (unix socket path limit), removed when the test ends.
func shortApprovalsDir(t *testing.T) (tmp, dir string) {
	t.Helper()
	tmp, err := os.MkdirTemp("/tmp", "ngw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	return tmp, filepath.Join(tmp, "approvals")
}

// localApprovals starts a local approver in a short /tmp directory (unix
// socket path limit). hold has one call held as kit/deploy_prod and returns it
// once listed; resolve denies it and waits for the Ask to return.
func localApprovals(t *testing.T) (tmp, dir string, hold func() approval.Pending, resolve func(approval.Pending)) {
	t.Helper()
	tmp, dir = shortApprovalsDir(t)
	a, err := approval.NewLocalApprover(dir, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	done := make(chan approval.Verdict, 1)
	hold = func() approval.Pending {
		t.Helper()
		go func() {
			done <- a.Ask(approval.Request{Agent: "kit", Tool: "deploy_prod", Reason: "ask rule",
				Params: []byte(`{"arguments":{"secret":"hunter2"}}`)})
		}()
		for i := 0; i < 200; i++ {
			if h, _ := approval.ListPending(dir); len(h) == 1 {
				return h[0]
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("held call never listed")
		return approval.Pending{}
	}
	resolve = func(h approval.Pending) {
		t.Helper()
		if err := approval.Decide(dir, h.ID, false); err != nil {
			t.Fatal(err)
		}
		<-done
	}
	return tmp, dir, hold, resolve
}

func TestPendingShowsCallsHeldForApproval(t *testing.T) {
	tmp, dir, hold, resolve := localApprovals(t)
	b := newBroker()
	b.auditPath = filepath.Join(tmp, "audit.jsonl")
	b.approvalsDir = dir
	b.heldTTL = 0 // every read lists afresh; TestHeldCallsShareOneListing covers the cache

	// pending returns /pending and then the /pulse pending count, which reads
	// the listing /pending just made; it waits out the refresh /pulse starts
	// before the test changes the broker.
	pending := func() ([]heldCall, int) {
		var held []heldCall
		var p pulse
		for _, c := range []struct {
			path string
			v    any
		}{{"/pending", &held}, {"/pulse", &p}} {
			rec := serveWall(t, b, c.path)
			if err := json.Unmarshal(rec.Body.Bytes(), c.v); err != nil {
				t.Fatalf("%s: %v in %s", c.path, err, rec.Body)
			}
		}
		waitHeldIdle(b)
		return held, p.Pending
	}
	wantHeld := func(label string, want int) {
		t.Helper()
		if held, n := pending(); len(held) != want || n != want {
			t.Fatalf("%s: /pending %+v, pulse pending %d, want %d", label, held, n, want)
		}
	}
	wantHeld("before any hold", 0)
	h := hold()
	held, n := pending()
	if len(held) != 1 || n != 1 || held[0].Agent != "kit" || held[0].Tool != "deploy_prod" || held[0].AgeSec < 0 {
		t.Fatalf("held call: /pending %+v, pulse pending %d", held, n)
	}
	// The Wall shows agent, tool and wait time only: no hold id, reason or arguments.
	rec := serveWall(t, b, "/pending")
	for _, leak := range []string{"ask rule", "hunter2", `"id"`, "reason"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("/pending exposes %q: %s", leak, rec.Body)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("/pending Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	resolve(h)
	wantHeld("after resolve", 0)

	// Negative controls: no approvals dir (as under --demo) and one no proxy
	// ever made read as none held while a call is held.
	h = hold()
	b.approvalsDir = ""
	wantHeld("no approvals dir", 0)
	b.approvalsDir = filepath.Join(tmp, "never-made")
	wantHeld("absent dir", 0)
	b.approvalsDir = dir
	wantHeld("real dir after controls", 1)

	// A directory that fails the approvals ownership/mode check is an error,
	// not a quiet zero, on both endpoints.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	serveWallStatus(t, b, "/pending", http.StatusServiceUnavailable)
	var p pulse
	if err := json.Unmarshal(serveWall(t, b, "/pulse").Body.Bytes(), &p); err != nil || p.Pending != 0 || p.PendingError == "" {
		t.Fatalf("unprovable dir: pulse = %+v, %v", p, err)
	}
	waitHeldIdle(b)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	resolve(h)
}

// TestHeldCallsShareOneListing: /pending and /pulse within heldTTL share one
// approvals listing, so a poll tick dials each socket once; after the TTL the
// next call lists afresh.
func TestHeldCallsShareOneListing(t *testing.T) {
	tmp, dir, hold, resolve := localApprovals(t)
	h := hold()

	b := newBroker()
	b.auditPath = filepath.Join(tmp, "audit.jsonl")
	b.approvalsDir = dir
	b.heldTTL = time.Minute
	pulsePending := func() int {
		var p pulse
		if err := json.Unmarshal(serveWall(t, b, "/pulse").Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		return p.Pending
	}
	var held []heldCall
	if err := json.Unmarshal(serveWall(t, b, "/pending").Body.Bytes(), &held); err != nil || len(held) != 1 {
		t.Fatalf("/pending = %+v, %v; want 1 held", held, err)
	}
	resolve(h)
	// The hold is gone, but /pulse inside the TTL still answers from the
	// listing /pending made: it did not dial again.
	if n := pulsePending(); n != 1 {
		t.Fatalf("/pulse within TTL = %d, want the shared listing's 1", n)
	}
	// Negative control: once the TTL has passed /pending lists afresh, and
	// /pulse inside the new TTL answers from that listing.
	b.hmu.Lock()
	b.heldAt = time.Now().Add(-2 * time.Minute)
	b.hmu.Unlock()
	if err := json.Unmarshal(serveWall(t, b, "/pending").Body.Bytes(), &held); err != nil || len(held) != 0 {
		t.Fatalf("/pending after TTL = %+v, %v; want 0 held", held, err)
	}
	if n := pulsePending(); n != 0 {
		t.Fatalf("/pulse after TTL = %d, want 0", n)
	}
}

// waitHeldIdle waits for an approvals refresh started by /pulse to finish.
func waitHeldIdle(b *broker) {
	b.hmu.Lock()
	busy := b.heldBusy
	b.hmu.Unlock()
	if busy != nil {
		<-busy
	}
}

// stalledApprovalsSocket makes an approvals directory holding one socket
// that accepts and never answers, so a listing's dial stalls; each accepted
// connection arrives on the returned channel, held open.
func stalledApprovalsSocket(t *testing.T) (tmp, dir string, accepted chan net.Conn) {
	t.Helper()
	tmp, dir = shortApprovalsDir(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "1-0123456789abcdef.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	accepted = make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	return tmp, dir, accepted
}

// servePendingAsync serves /pending under ctx off the test goroutine and
// reports the status on the returned channel instead of calling t.Fatal.
func servePendingAsync(ctx context.Context, b *broker) <-chan int {
	done := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/pending", nil).WithContext(ctx)
		req.Host = "127.0.0.1:8787"
		rec := httptest.NewRecorder()
		wallHandler(b, "8787", "").ServeHTTP(rec, req)
		done <- rec.Code
	}()
	return done
}

// TestPulseNeverWaitsOnApprovalsDial: while a listing is stuck dialing a
// socket that accepts but never answers, /pulse returns at once with the last
// result and starts no second dial; the /pending caller that started the
// listing is the one that waits.
func TestPulseNeverWaitsOnApprovalsDial(t *testing.T) {
	tmp, dir, accepted := stalledApprovalsSocket(t)

	b := newBroker()
	b.auditPath = filepath.Join(tmp, "audit.jsonl")
	b.approvalsDir = dir
	b.heldTTL = 0 // every call is past the TTL, so /pulse would dial if it could
	pendingDone := servePendingAsync(context.Background(), b)
	var stalled net.Conn
	select {
	case stalled = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("/pending never dialed the approvals socket")
	}

	start := time.Now()
	var p pulse
	if err := json.Unmarshal(serveWall(t, b, "/pulse").Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("/pulse took %v during a stalled dial", d)
	}
	if p.PendingError == "" {
		t.Fatalf("/pulse before any listing = %+v, want pendingError (unknown, not 0)", p)
	}
	// Negative control: the dial really was in progress when /pulse answered.
	select {
	case <-pendingDone:
		t.Fatal("/pending returned before the stalled dial was released; the test proves nothing")
	default:
	}
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("/pulse started a second dial during the refresh")
	case <-time.After(100 * time.Millisecond):
	}
	stalled.Close()
	select {
	case code := <-pendingDone:
		if code != http.StatusOK {
			t.Fatalf("/pending after the dial was released = %d, want 200", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("/pending never returned after the dial was released")
	}
	waitHeldIdle(b)
}

// TestPendingReturnsOnClientDisconnect: while a listing is stuck dialing, a
// /pending request whose client has gone returns at once; the refresh keeps
// running and a second /pending waiter still gets its result.
func TestPendingReturnsOnClientDisconnect(t *testing.T) {
	tmp, dir, accepted := stalledApprovalsSocket(t)

	b := newBroker()
	b.auditPath = filepath.Join(tmp, "audit.jsonl")
	b.approvalsDir = dir
	b.heldTTL = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	gone := servePendingAsync(ctx, b)
	var stalled net.Conn
	select {
	case stalled = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("/pending never dialed the approvals socket")
	}
	stays := servePendingAsync(context.Background(), b)
	// Negative control: before the cancel, the first request is waiting.
	select {
	case <-gone:
		t.Fatal("/pending returned before its client went; the test proves nothing")
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case <-gone:
	case <-time.After(time.Second):
		t.Fatal("cancelled /pending waited on the stalled refresh")
	}
	select {
	case <-stays:
		t.Fatal("the other /pending returned before the dial was released")
	default:
	}
	stalled.Close()
	select {
	case code := <-stays:
		if code != http.StatusOK {
			t.Fatalf("other /pending after the dial was released = %d, want 200", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("other /pending never got the shared refresh's result")
	}
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("the cancelled /pending left a second dial behind")
	default:
	}
	waitHeldIdle(b)
}

// TestPendingUnknownWhenApprovalsDirUnresolved: when DefaultLocalDir fails (no
// home directory), /pending and /pulse report an error instead of a quiet 0.
func TestPendingUnknownWhenApprovalsDirUnresolved(t *testing.T) {
	t.Setenv("HOME", "")
	b := newBroker()
	b.auditPath = filepath.Join(t.TempDir(), "audit.jsonl")
	b.heldTTL = 0 // the control below swaps the directory
	b.useLocalApprovals()
	if b.approvalsDirErr == nil {
		t.Fatal("DefaultLocalDir with no HOME resolved; the control proves nothing")
	}
	if rec := serveWallStatus(t, b, "/pending", http.StatusServiceUnavailable); !strings.Contains(rec.Body.String(), "approvals directory") {
		t.Fatalf("/pending body %q does not name the approvals directory", rec.Body)
	}
	var p pulse
	if err := json.Unmarshal(serveWall(t, b, "/pulse").Body.Bytes(), &p); err != nil || p.Pending != 0 || p.PendingError == "" {
		t.Fatalf("pulse = %+v, %v; want pendingError set", p, err)
	}

	// Negative control: the same broker with a resolved directory reads as zero, no error.
	waitHeldIdle(b)
	b.approvalsDir, b.approvalsDirErr = filepath.Join(t.TempDir(), "never-made"), nil
	serveWall(t, b, "/pending")
	var ok pulse
	if err := json.Unmarshal(serveWall(t, b, "/pulse").Body.Bytes(), &ok); err != nil || ok.PendingError != "" {
		t.Fatalf("resolved dir: pulse = %+v, %v", ok, err)
	}
}
