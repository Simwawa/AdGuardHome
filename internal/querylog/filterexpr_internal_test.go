package querylog

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testFilterNow is the "current" time for filter tests.  It is a Monday.
var testFilterNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// testFilterEntry is a description of a log entry for filter tests.
type testFilterEntry struct {
	time       time.Time
	rule       string
	host       string
	service    string
	clientID   string
	clientName string
	upstream   string
	proto      ClientProto
	answer     net.IP
	ip         net.IP
	rcode      int
	elapsed    time.Duration
	qtype      uint16
	reason     filtering.Reason
	cached     bool
}

// testFilterEntries are the log entries for filter tests, from the oldest to
// the newest one, as they are written to log files.
var testFilterEntries = []testFilterEntry{{
	time:       time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
	host:       "ads.example.com",
	qtype:      dns.TypeA,
	ip:         net.IP{192, 168, 1, 10},
	clientName: "Laptop",
	upstream:   "https://dns.quad9.net/dns-query",
	reason:     filtering.FilteredBlockList,
	rule:       "||ads.example.com^",
	answer:     net.IP{0, 0, 0, 0},
	elapsed:    2 * time.Millisecond,
}, {
	time:     time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC),
	host:     "www.example.com",
	qtype:    dns.TypeAAAA,
	ip:       net.IP{192, 168, 1, 10},
	upstream: "tls://1.1.1.1",
	proto:    ClientProtoDoH,
	answer:   net.ParseIP("2001:db8::1"),
	elapsed:  120 * time.Millisecond,
}, {
	time:     time.Date(2026, 12, 2, 20, 0, 0, 0, time.UTC),
	host:     "tracker.analytics.net",
	qtype:    dns.TypeA,
	ip:       net.IP{192, 168, 2, 20},
	clientID: "phone",
	reason:   filtering.FilteredBlockedService,
	service:  "analytics",
	answer:   net.IP{0, 0, 0, 0},
	elapsed:  time.Millisecond,
	cached:   true,
}, {
	time:     time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
	host:     "missing.example.org",
	qtype:    dns.TypeA,
	ip:       net.IP{10, 0, 0, 5},
	clientID: "phone",
	upstream: "tls://1.1.1.1",
	rcode:    dns.RcodeNameError,
	elapsed:  40 * time.Millisecond,
}, {
	time:    time.Date(2026, 12, 14, 11, 30, 0, 0, time.UTC),
	host:    "xn--e1afmkfd.com",
	qtype:   dns.TypeA,
	ip:      net.ParseIP("2001:db8::42"),
	answer:  net.IP{203, 0, 113, 7},
	elapsed: 5 * time.Millisecond,
}}

// testFilterClients are the clients known by name in filter tests, by IP
// address.
var testFilterClients = map[string]*Client{
	"192.168.1.10": {Name: "Laptop"},
}

// newTestFilterLogEntry converts a test entry into a log entry.
func newTestFilterLogEntry(tb testing.TB, te testFilterEntry) (e *logEntry) {
	tb.Helper()

	e = &logEntry{
		Time:        te.time,
		QHost:       te.host,
		QType:       dns.TypeToString[te.qtype],
		QClass:      "IN",
		ClientID:    te.clientID,
		ClientProto: te.proto,
		Upstream:    te.upstream,
		IP:          te.ip,
		Elapsed:     te.elapsed,
		Cached:      te.cached,
		Result: filtering.Result{
			Reason:      te.reason,
			IsFiltered:  te.reason.Matched() && te.reason != filtering.NotFilteredAllowList,
			ServiceName: te.service,
		},
	}

	if te.rule != "" {
		e.Result.Rules = []*filtering.ResultRule{{Text: te.rule, FilterListID: 1}}
	}

	msg := &dns.Msg{}
	msg.SetQuestion(dns.Fqdn(te.host), te.qtype)
	msg.Response = true
	msg.Rcode = te.rcode
	if te.answer != nil {
		hdr := dns.RR_Header{Name: dns.Fqdn(te.host), Class: dns.ClassINET, Ttl: 10}
		if te.answer.To4() != nil {
			hdr.Rrtype = dns.TypeA
			msg.Answer = []dns.RR{&dns.A{Hdr: hdr, A: te.answer}}
		} else {
			hdr.Rrtype = dns.TypeAAAA
			msg.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: te.answer}}
		}
	}

	var err error
	e.Answer, err = msg.Pack()
	require.NoError(tb, err)

	e.client = testFilterClients[te.ip.String()]

	return e
}

// testFindClient is a [quickMatchClientFunc] for filter tests.
func testFindClient(_ context.Context, _ *slog.Logger, _, ip string) (c *Client) {
	return testFilterClients[ip]
}

func TestParseFilter_match(t *testing.T) {
	t.Parallel()

	entries := make([]*logEntry, len(testFilterEntries))
	lines := make([]string, len(testFilterEntries))
	for i, te := range testFilterEntries {
		entries[i] = newTestFilterLogEntry(t, te)

		b, err := json.Marshal(entries[i])
		require.NoError(t, err)

		lines[i] = string(b)
	}

	testCases := []struct {
		name   string
		filter string
		want   []string
	}{{
		name:   "partial_domain",
		filter: "domain:example",
		want:   []string{"ads.example.com", "www.example.com", "missing.example.org"},
	}, {
		name:   "request_alias_and_exact",
		filter: `request="www.example.com"`,
		want:   []string{"www.example.com"},
	}, {
		name:   "wildcard",
		filter: "domain=*.example.com",
		want:   []string{"ads.example.com", "www.example.com"},
	}, {
		name:   "regexp",
		filter: `domain~^(ads|tracker)\.`,
		want:   []string{"ads.example.com", "tracker.analytics.net"},
	}, {
		name:   "not_regexp",
		filter: `domain!~example`,
		want:   []string{"tracker.analytics.net", "xn--e1afmkfd.com"},
	}, {
		name:   "client_and_time_range_and_domain",
		filter: "client:192.168.1.10 AND time:2026-12-01..2026-12-02 AND domain:example",
		want:   []string{"ads.example.com", "www.example.com"},
	}, {
		name:   "implicit_and",
		filter: "client:laptop type=AAAA",
		want:   []string{"www.example.com"},
	}, {
		name:   "or_and_precedence",
		filter: "domain:ads OR domain:tracker AND client_id=phone",
		want:   []string{"ads.example.com", "tracker.analytics.net"},
	}, {
		name:   "groups",
		filter: "(domain:ads OR domain:www) AND type=AAAA",
		want:   []string{"www.example.com"},
	}, {
		name:   "negation_forms",
		filter: "-client_id=phone !domain:ads NOT type=AAAA",
		want:   []string{"xn--e1afmkfd.com"},
	}, {
		name:   "not_group",
		filter: "NOT (domain:example OR domain:analytics)",
		want:   []string{"xn--e1afmkfd.com"},
	}, {
		name:   "cidr",
		filter: "ip:192.168.0.0/16",
		want:   []string{"ads.example.com", "www.example.com", "tracker.analytics.net"},
	}, {
		name:   "ipv6_term",
		filter: "2001:db8::42",
		want:   []string{"xn--e1afmkfd.com"},
	}, {
		name:   "not_cidr",
		filter: "client!=192.168.0.0/16",
		want:   []string{"missing.example.org", "xn--e1afmkfd.com"},
	}, {
		name:   "client_name",
		filter: `client_name="laptop"`,
		want:   []string{"ads.example.com", "www.example.com"},
	}, {
		name:   "idna",
		filter: "domain:пример",
		want:   []string{"xn--e1afmkfd.com"},
	}, {
		name:   "legacy_term",
		filter: "phone",
		want:   []string{"tracker.analytics.net", "missing.example.org"},
	}, {
		name:   "legacy_strict_term",
		filter: `"example.com"`,
		want:   nil,
	}, {
		name:   "upstream",
		filter: "upstream:1.1.1.1",
		want:   []string{"www.example.com", "missing.example.org"},
	}, {
		name:   "protocol",
		filter: "protocol=doh OR proto=dot",
		want:   []string{"www.example.com"},
	}, {
		name:   "plain_protocol",
		filter: "proto=plain domain:example",
		want:   []string{"ads.example.com", "missing.example.org"},
	}, {
		name:   "reason",
		filter: "reason~^Filtered",
		want:   []string{"ads.example.com", "tracker.analytics.net"},
	}, {
		name:   "status",
		filter: "status=blocked_services",
		want:   []string{"tracker.analytics.net"},
	}, {
		name:   "rule_and_service",
		filter: `rule:"ads.example" OR service=analytics`,
		want:   []string{"ads.example.com", "tracker.analytics.net"},
	}, {
		name:   "answer",
		filter: "answer:2001:db8 OR answer=203.0.113.7",
		want:   []string{"www.example.com", "xn--e1afmkfd.com"},
	}, {
		name:   "rcode",
		filter: "rcode=nxdomain",
		want:   []string{"missing.example.org"},
	}, {
		name:   "elapsed",
		filter: "elapsed>=40ms",
		want:   []string{"www.example.com", "missing.example.org"},
	}, {
		name:   "cached",
		filter: "cached=true",
		want:   []string{"tracker.analytics.net"},
	}, {
		name:   "not_cached",
		filter: "cached!=true elapsed<3ms",
		want:   []string{"ads.example.com"},
	}, {
		name:   "date_is_whole_day",
		filter: "time:2026-12-02",
		want:   []string{"tracker.analytics.net"},
	}, {
		name:   "open_range",
		filter: "time:2026-12-02..",
		want:   []string{"tracker.analytics.net", "missing.example.org", "xn--e1afmkfd.com"},
	}, {
		name:   "range_to",
		filter: "time:..2026-12-01T09:00",
		want:   []string{"ads.example.com"},
	}, {
		name:   "relative_time",
		filter: "time:-1h",
		want:   []string{"xn--e1afmkfd.com"},
	}, {
		name:   "relative_days",
		filter: "time>now-12d AND time<-1d AND domain:example",
		want:   []string{"missing.example.org"},
	}, {
		name:   "comparison_with_day",
		filter: "time<=2026-12-01",
		want:   []string{"ads.example.com", "www.example.com"},
	}, {
		name:   "greater_than_day",
		filter: "time>2026-12-02",
		want:   []string{"missing.example.org", "xn--e1afmkfd.com"},
	}, {
		name:   "rfc3339",
		filter: "time>=2026-12-01T09:30:00Z time<2026-12-02T20:00:00Z",
		want:   []string{"www.example.com"},
	}, {
		name:   "not_time",
		filter: "time!=2026-12-01 domain:example",
		want:   []string{"missing.example.org"},
	}, {
		name:   "keywords_case_insensitive",
		filter: "domain:ads or (type=aaaa and not domain:zzz)",
		want:   []string{"ads.example.com", "www.example.com"},
	}, {
		name:   "symbolic_operators",
		filter: "domain:ads || type=AAAA && client:laptop",
		want:   []string{"ads.example.com", "www.example.com"},
	}, {
		name:   "word_starting_with_keyword",
		filter: "domain:ads OR order.example",
		want:   []string{"ads.example.com"},
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			n, err := parseFilter(tc.filter, testFilterNow)
			require.NoError(t, err)

			assert.Equal(t, tc.want, matchTestEntries(t, n, entries, lines))
		})
	}
}

// matchTestEntries returns the hosts of entries that n matches.  It also checks
// that the quick match of each line of lines, which are the encoded entries,
// agrees with the full match.
func matchTestEntries(
	tb testing.TB,
	n filterNode,
	entries []*logEntry,
	lines []string,
) (hosts []string) {
	tb.Helper()

	ctx := testutil.ContextWithTimeout(tb, testTimeout)
	for i, e := range entries {
		matched := n.match(e)
		quick := n.quickMatch(ctx, testLogger, lines[i], testFindClient)
		if matched {
			hosts = append(hosts, e.QHost)

			// The quick match must never reject an entry that matches.
			assert.NotEqual(tb, triFalse, quick, "quick match of %q", e.QHost)
		} else {
			assert.NotEqual(tb, triTrue, quick, "quick match of %q", e.QHost)
		}
	}

	return hosts
}

func TestParseFilter_quickMatchRejects(t *testing.T) {
	t.Parallel()

	e := newTestFilterLogEntry(t, testFilterEntries[0])
	b, err := json.Marshal(e)
	require.NoError(t, err)

	line := string(b)
	ctx := testutil.ContextWithTimeout(t, testTimeout)

	testCases := []struct {
		filter string
		want   triBool
	}{{
		filter: "domain:www",
		want:   triFalse,
	}, {
		filter: "domain:ads client:laptop time:2026-12-01",
		want:   triTrue,
	}, {
		filter: "time:2026-12-02",
		want:   triFalse,
	}, {
		filter: "type=AAAA OR upstream:quad9",
		want:   triTrue,
	}, {
		filter: "domain:ads reason:Filtered",
		want:   triUnknown,
	}, {
		filter: "domain:www reason:Filtered",
		want:   triFalse,
	}, {
		filter: "NOT reason:Filtered",
		want:   triUnknown,
	}}

	for _, tc := range testCases {
		t.Run(tc.filter, func(t *testing.T) {
			t.Parallel()

			n, pErr := parseFilter(tc.filter, testFilterNow)
			require.NoError(t, pErr)

			assert.Equal(t, tc.want, n.quickMatch(ctx, testLogger, line, testFindClient))
		})
	}
}

func TestParseFilter_errors(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		filter  string
		wantErr string
	}{{
		name:    "unknown_field",
		filter:  "domian:ads",
		wantErr: `filter: at position 1: unknown field "domian"; known fields are: domain, `,
	}, {
		name:    "missing_value",
		filter:  "domain:",
		wantErr: "filter: at position 8: expected a value",
	}, {
		name:    "unclosed_group",
		filter:  "(domain:ads OR type=A",
		wantErr: `filter: at position 22: expected ")"`,
	}, {
		name:    "extra_paren",
		filter:  "domain:ads)",
		wantErr: `filter: at position 11: unexpected ')'`,
	}, {
		name:    "dangling_or",
		filter:  "domain:ads OR",
		wantErr: "filter: at position 14: expected a condition",
	}, {
		name:    "empty_group",
		filter:  "()",
		wantErr: `filter: at position 2: expected a condition, got ")"`,
	}, {
		name:    "unterminated_quote",
		filter:  `domain:"ads`,
		wantErr: "filter: at position 8: unterminated quoted value",
	}, {
		name:    "bad_regexp",
		filter:  `domain~"("`,
		wantErr: "filter: at position 8: domain~: bad regular expression: ",
	}, {
		name:    "bad_operator",
		filter:  "domain>ads",
		wantErr: `filter: at position 8: domain>: operator ">" is not supported`,
	}, {
		name:    "bad_time",
		filter:  "time:yesterday",
		wantErr: `filter: at position 6: time:: bad time "yesterday"`,
	}, {
		name:    "empty_time_range",
		filter:  "time:2026-12-02..2026-12-01",
		wantErr: `filter: at position 6: time:: time range "2026-12-02..2026-12-01" is empty`,
	}, {
		name:    "bad_duration",
		filter:  "elapsed>fast",
		wantErr: "filter: at position 9: elapsed>: bad duration: ",
	}, {
		name:    "bad_status",
		filter:  "status=nope",
		wantErr: `filter: at position 8: status=: unknown status "nope"`,
	}, {
		name:    "bad_bool",
		filter:  "cached=maybe",
		wantErr: `filter: at position 8: cached=: bad boolean "maybe"`,
	}, {
		name:    "bad_prefix",
		filter:  "ip:10.0.0.0/99",
		wantErr: "filter: at position 4: ip:: bad ip prefix: ",
	}, {
		name:    "too_deep",
		filter:  strings.Repeat("(", maxFilterDepth+1) + "a" + strings.Repeat(")", maxFilterDepth+1),
		wantErr: "nested deeper than 32 levels",
	}, {
		name:    "too_many_conditions",
		filter:  strings.Repeat("a ", maxFilterConds+1),
		wantErr: "more than 64 conditions",
	}, {
		name:    "too_long",
		filter:  strings.Repeat("a", maxFilterLen+1),
		wantErr: "expression is longer than 4096 bytes",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := parseFilter(tc.filter, testFilterNow)
			require.Error(t, err)

			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestFilterTimeBounds(t *testing.T) {
	t.Parallel()

	day := func(d int) (t time.Time) { return time.Date(2026, 12, d, 0, 0, 0, 0, time.UTC) }

	testCases := []struct {
		wantNotBefore time.Time
		wantBefore    time.Time
		filter        string
	}{{
		filter: "domain:ads",
	}, {
		filter:        "time:2026-12-01",
		wantNotBefore: day(1),
		wantBefore:    day(2),
	}, {
		filter:        "domain:ads time:2026-12-01.. time<2026-12-05",
		wantNotBefore: day(1),
		wantBefore:    day(5),
	}, {
		filter:        "time:2026-12-01 OR time:2026-12-03",
		wantNotBefore: day(1),
		wantBefore:    day(4),
	}, {
		filter:     "time:2026-12-01 OR time<2026-12-03",
		wantBefore: day(3),
	}, {
		filter: "time:2026-12-01 OR domain:ads",
	}, {
		filter: "NOT time:2026-12-01",
	}, {
		filter: "time!=2026-12-01",
	}}

	for _, tc := range testCases {
		t.Run(tc.filter, func(t *testing.T) {
			t.Parallel()

			n, err := parseFilter(tc.filter, testFilterNow)
			require.NoError(t, err)

			gotNotBefore, gotBefore := filterTimeBounds(n)
			assert.Equal(t, tc.wantNotBefore, gotNotBefore)
			assert.Equal(t, tc.wantBefore, gotBefore)
		})
	}
}

func TestQueryLog_Search_filterStopsAtTimeRange(t *testing.T) {
	t.Parallel()

	l, err := newQueryLog(Config{
		Logger:      testLogger,
		FindClient:  func(_ []string) (c *Client, _ error) { return nil, nil },
		BaseDir:     t.TempDir(),
		RotationIvl: timeutil.Day,
		MemSize:     100,
		Enabled:     true,
		FileEnabled: true,
	})
	require.NoError(t, err)

	b := &strings.Builder{}
	enc := json.NewEncoder(b)
	for _, te := range testFilterEntries {
		require.NoError(t, enc.Encode(newTestFilterLogEntry(t, te)))
	}

	err = os.WriteFile(l.logFile, []byte(b.String()), 0o600)
	require.NoError(t, err)

	n, err := parseFilter("time:2026-12-03.. domain:example", testFilterNow)
	require.NoError(t, err)

	params := newSearchParams()
	params.maxFileScanEntries = 0
	params.setFilter(n)

	ctx := testutil.ContextWithTimeout(t, testTimeout)
	entries, oldest, total := l.searchFiles(ctx, params, clientCache{})

	require.Len(t, entries, 1)

	assert.Equal(t, "missing.example.org", entries[0].QHost)
	assert.True(t, oldest.IsZero(), "the end of the log must be reported")

	// The newest two entries are scanned, and the search stops at the third
	// one, which is older than the time range.
	assert.Equal(t, 2, total)
}
