package querylog

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AdguardTeam/golibs/stringutil"
	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// maxFilterRegexpLen is the maximum length of a regular expression in a filter
// condition.
const maxFilterRegexpLen = 1024

// filterField is a field that a filter condition can check.
type filterField struct {
	// newCond creates a condition for the operator and the value.  quoted is
	// true if the value was given in double quotes.
	newCond func(op filterOp, val string, quoted bool, now time.Time) (n filterNode, err error)

	// name is the main name of the field.
	name string

	// aliases are the other names of the field.
	aliases []string
}

// filterFields are all the fields that filter conditions can check.
var filterFields = []*filterField{{
	name:    "domain",
	aliases: []string{"host", "request", "query", "qh"},
	newCond: newStringCond(stringFieldSpec{
		idna:  true,
		get:   func(e *logEntry) (vals []string) { return []string{e.QHost} },
		quick: quickJSONField("QH"),
	}),
}, {
	name:    "client",
	newCond: newStringCond(stringFieldSpec{cidr: true, get: clientValues, quick: quickClient}),
}, {
	name:    "ip",
	aliases: []string{"client_ip"},
	newCond: newStringCond(stringFieldSpec{
		cidr:  true,
		get:   func(e *logEntry) (vals []string) { return []string{e.IP.String()} },
		quick: quickJSONField("IP"),
	}),
}, {
	name:    "client_id",
	aliases: []string{"cid"},
	newCond: newStringCond(stringFieldSpec{
		get:   func(e *logEntry) (vals []string) { return []string{e.ClientID} },
		quick: quickJSONField("CID"),
	}),
}, {
	name:    "client_name",
	aliases: []string{"name"},
	newCond: newStringCond(stringFieldSpec{get: clientName, quick: quickClientName}),
}, {
	name:    "type",
	aliases: []string{"qtype"},
	newCond: newStringCond(stringFieldSpec{
		get:   func(e *logEntry) (vals []string) { return []string{e.QType} },
		quick: quickJSONField("QT"),
	}),
}, {
	name: "upstream",
	newCond: newStringCond(stringFieldSpec{
		get:   func(e *logEntry) (vals []string) { return []string{e.Upstream} },
		quick: quickJSONField("Upstream"),
	}),
}, {
	name:    "protocol",
	aliases: []string{"proto"},
	newCond: newStringCond(stringFieldSpec{get: protocolValue}),
}, {
	name: "reason",
	newCond: newStringCond(stringFieldSpec{
		get: func(e *logEntry) (vals []string) { return []string{e.Result.Reason.String()} },
	}),
}, {
	name:    "rule",
	newCond: newStringCond(stringFieldSpec{get: ruleTexts}),
}, {
	name:    "service",
	newCond: newStringCond(stringFieldSpec{get: serviceName}),
}, {
	name:    "answer",
	newCond: newStringCond(stringFieldSpec{get: answerValues}),
}, {
	name:    "rcode",
	aliases: []string{"response_code"},
	newCond: newStringCond(stringFieldSpec{get: rcodeValue}),
}, {
	name:    "status",
	newCond: newStatusCond,
}, {
	name:    "time",
	newCond: newTimeCond,
}, {
	name:    "elapsed",
	newCond: newElapsedCond,
}, {
	name:    "cached",
	newCond: newCachedCond,
}}

// filterFieldByName returns the field with the given name or alias.  name must
// be lowercase.
func filterFieldByName(name string) (f *filterField, ok bool) {
	for _, f = range filterFields {
		if f.name == name || slices.Contains(f.aliases, name) {
			return f, true
		}
	}

	return nil, false
}

// filterFieldNames returns the main names of all fields, for error messages.
func filterFieldNames() (names string) {
	ns := make([]string, 0, len(filterFields))
	for _, f := range filterFields {
		ns = append(ns, f.name)
	}

	return strings.Join(ns, ", ")
}

// quickValuesFunc returns the values of a field in a raw log line.  ok is false
// if the line must be decoded to get them.  logger and findClient must not be
// nil.
type quickValuesFunc = func(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (vals []string, ok bool)

// stringFieldSpec describes a field with string values.
type stringFieldSpec struct {
	// get returns the values of the field in a decoded entry.  A condition
	// with a positive operator matches if any of the values matches, and one
	// with a negative operator matches if none of them does.  It must not be
	// nil.
	get func(e *logEntry) (vals []string)

	// quick returns the values of the field in a raw log line.  If quick is
	// nil, the quick match is always [triUnknown].
	quick quickValuesFunc

	// idna, if true, means that the value can also be matched in its ASCII
	// form, for internationalized domain names.
	idna bool

	// cidr, if true, means that the value can be an IP prefix, such as
	// 192.168.1.0/24, which ":" and "=" match by containment.
	cidr bool
}

// stringMatcher matches string values of a condition.
type stringMatcher struct {
	// re is the regular expression for [opRegexp], [opNotRegexp], and for
	// [opEqual] and [opNotEqual] with wildcards.
	re *regexp.Regexp

	// val is the value of the condition.
	val string

	// asciiVal is the ASCII form of val for IDNA domain names, if it differs
	// from val.
	asciiVal string

	// prefix is the IP prefix of the condition, if the value is one.
	prefix netip.Prefix

	// op is the operator of the condition.
	op filterOp
}

// negated returns true if the operator of m is a negative one.
func (m *stringMatcher) negated() (ok bool) {
	return m.op == opNotEqual || m.op == opNotRegexp
}

// matchOne returns true if s matches the positive form of the operator.
func (m *stringMatcher) matchOne(s string) (ok bool) {
	if m.prefix.IsValid() {
		addr, err := netip.ParseAddr(s)

		return err == nil && m.prefix.Contains(addr.Unmap())
	}

	if m.re != nil {
		return m.re.MatchString(s)
	}

	switch m.op {
	case opContains:
		return stringutil.ContainsFold(s, m.val) ||
			(m.asciiVal != "" && stringutil.ContainsFold(s, m.asciiVal))
	default:
		return strings.EqualFold(s, m.val) ||
			(m.asciiVal != "" && strings.EqualFold(s, m.asciiVal))
	}
}

// matchAny returns true if vals match the condition.
func (m *stringMatcher) matchAny(vals []string) (ok bool) {
	ok = slices.ContainsFunc(vals, m.matchOne)
	if m.negated() {
		return !ok
	}

	return ok
}

// newStringCond returns a function that creates conditions for a string field.
func newStringCond(
	spec stringFieldSpec,
) (newCond func(op filterOp, val string, quoted bool, now time.Time) (n filterNode, err error)) {
	return func(op filterOp, val string, _ bool, _ time.Time) (n filterNode, err error) {
		m, err := newStringMatcher(op, val, spec)
		if err != nil {
			return nil, err
		}

		c := &condNode{
			matchFunc: func(e *logEntry) (ok bool) { return m.matchAny(spec.get(e)) },
		}

		if spec.quick != nil {
			c.quickFunc = func(
				ctx context.Context,
				logger *slog.Logger,
				line string,
				findClient quickMatchClientFunc,
			) (res triBool) {
				vals, ok := spec.quick(ctx, logger, line, findClient)
				if !ok {
					return triUnknown
				}

				return toTriBool(m.matchAny(vals))
			}
		}

		return c, nil
	}
}

// newStringMatcher validates the operator and the value of a string condition
// and returns its matcher.
func newStringMatcher(op filterOp, val string, spec stringFieldSpec) (m *stringMatcher, err error) {
	m = &stringMatcher{
		op:  op,
		val: val,
	}

	switch op {
	case opContains, opEqual, opNotEqual:
		err = m.initPlain(spec)
	case opRegexp, opNotRegexp:
		if len(val) > maxFilterRegexpLen {
			return nil, fmt.Errorf("regular expression is longer than %d bytes", maxFilterRegexpLen)
		}

		m.re, err = regexp.Compile("(?i)" + val)
		if err != nil {
			err = fmt.Errorf("bad regular expression: %w", err)
		}
	default:
		err = fmt.Errorf("operator %q is not supported; use :, =, !=, ~ or !~", op)
	}

	if err != nil {
		return nil, err
	}

	return m, nil
}

// initPlain initializes m for the ":", "=" and "!=" operators: an IP prefix,
// a value with wildcards, or a plain value.
func (m *stringMatcher) initPlain(spec stringFieldSpec) (err error) {
	switch {
	case spec.cidr && strings.Contains(m.val, "/"):
		m.prefix, err = netip.ParsePrefix(m.val)
		if err != nil {
			return fmt.Errorf("bad ip prefix: %w", err)
		}

		m.prefix = m.prefix.Masked()
	case m.op != opContains && strings.Contains(m.val, "*"):
		m.re, err = compileWildcard(m.val)
	case spec.idna:
		m.asciiVal = toASCIIDomain(m.val)
	default:
		// Go on.
	}

	return err
}

// compileWildcard compiles a value with "*" wildcards, which match any
// sequence of characters, into a case-insensitive regular expression that
// matches the whole string.
func compileWildcard(val string) (re *regexp.Regexp, err error) {
	parts := strings.Split(val, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}

	return regexp.Compile("(?i)^" + strings.Join(parts, ".*") + "$")
}

// toASCIIDomain returns the ASCII form of an IDNA domain name, or an empty
// string if it is the same as val or can't be converted.
func toASCIIDomain(val string) (asciiVal string) {
	lowered := strings.ToLower(val)
	asciiVal, err := idna.ToASCII(lowered)
	if err != nil || asciiVal == lowered {
		return ""
	}

	return asciiVal
}

// newTermCriterion returns a legacy search criterion of type [ctTerm] for a
// term without a field.  strict is true if the term must match exactly.
func newTermCriterion(val string, strict bool) (c *searchCriterion) {
	return &searchCriterion{
		criterionType: ctTerm,
		value:         val,
		asciiVal:      toASCIIDomain(val),
		strict:        strict,
	}
}

// quickJSONField returns a quick getter of the string field with the given key
// of a raw log line.
func quickJSONField(key string) (quick quickValuesFunc) {
	return func(
		_ context.Context,
		_ *slog.Logger,
		line string,
		_ quickMatchClientFunc,
	) (vals []string, ok bool) {
		val, ok := readJSONField(line, key)
		if !ok {
			return nil, false
		}

		return []string{val}, true
	}
}

// clientValues returns the IP address, the ClientID and the name of the client
// of e.
func clientValues(e *logEntry) (vals []string) {
	return append([]string{e.IP.String(), e.ClientID}, clientName(e)...)
}

// clientName returns the name of the client of e, if it's known.
func clientName(e *logEntry) (vals []string) {
	if e.client == nil {
		return []string{""}
	}

	return []string{e.client.Name}
}

// quickClient returns the IP address, the ClientID and the name of the client
// from a raw log line.
func quickClient(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (vals []string, ok bool) {
	ip, ok := readJSONField(line, "IP")
	if !ok {
		return nil, false
	}

	clientID := readJSONValue(line, `"CID":"`)

	var name string
	if c := findClient(ctx, logger, clientID, ip); c != nil {
		name = c.Name
	}

	return []string{ip, clientID, name}, true
}

// quickClientName returns the name of the client from a raw log line.
func quickClientName(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (vals []string, ok bool) {
	vals, ok = quickClient(ctx, logger, line, findClient)
	if !ok {
		return nil, false
	}

	return vals[2:], true
}

// protocolValue returns the name of the client protocol of e, where plain DNS
// is "plain".
func protocolValue(e *logEntry) (vals []string) {
	if e.ClientProto == ClientProtoPlain {
		return []string{"plain"}
	}

	return []string{string(e.ClientProto)}
}

// ruleTexts returns the texts of the rules applied to e.  It returns an empty
// string if no rules were applied.
func ruleTexts(e *logEntry) (vals []string) {
	if len(e.Result.Rules) == 0 {
		return []string{""}
	}

	vals = make([]string, 0, len(e.Result.Rules))
	for _, r := range e.Result.Rules {
		vals = append(vals, r.Text)
	}

	return vals
}

// serviceName returns the name of the blocked service of e.
func serviceName(e *logEntry) (vals []string) {
	return []string{e.Result.ServiceName}
}

// unpackAnswer unpacks the DNS response of e.  msg is nil if there is none or
// it can't be unpacked.
func unpackAnswer(e *logEntry) (msg *dns.Msg) {
	if len(e.Answer) == 0 {
		return nil
	}

	msg = &dns.Msg{}
	if msg.Unpack(e.Answer) != nil {
		return nil
	}

	return msg
}

// answerValues returns the values of the answer records of e, such as IP
// addresses and CNAMEs.  It returns an empty string if there are none.
func answerValues(e *logEntry) (vals []string) {
	answers := answerToJSON(unpackAnswer(e))
	if len(answers) == 0 {
		return []string{""}
	}

	vals = make([]string, 0, len(answers))
	for _, a := range answers {
		vals = append(vals, strings.TrimSpace(a.Value))
	}

	return vals
}

// rcodeValue returns the response code of e, such as NOERROR or NXDOMAIN, or
// an empty string if there's no response.
func rcodeValue(e *logEntry) (vals []string) {
	msg := unpackAnswer(e)
	if msg == nil {
		return []string{""}
	}

	return []string{dns.RcodeToString[msg.Rcode]}
}

// newStatusCond creates a condition on the filtering status, with the same
// values as the deprecated response_status parameter.
func newStatusCond(op filterOp, val string, _ bool, _ time.Time) (n filterNode, err error) {
	if op != opContains && op != opEqual && op != opNotEqual {
		return nil, fmt.Errorf("operator %q is not supported; use :, = or !=", op)
	}

	val = strings.ToLower(val)
	if !filteringStatusValues.Has(val) {
		return nil, fmt.Errorf("unknown status %q", val)
	}

	c := &searchCriterion{criterionType: ctFilteringStatus, value: val}
	negated := op == opNotEqual

	return &condNode{
		matchFunc: func(e *logEntry) (ok bool) {
			return c.match(e) != negated
		},
	}, nil
}

// newCachedCond creates a condition on whether the response was served from
// the cache.
func newCachedCond(op filterOp, val string, _ bool, _ time.Time) (n filterNode, err error) {
	if op != opContains && op != opEqual && op != opNotEqual {
		return nil, fmt.Errorf("operator %q is not supported; use :, = or !=", op)
	}

	var want bool
	switch strings.ToLower(val) {
	case "true", "yes", "1":
		want = true
	case "false", "no", "0":
		want = false
	default:
		return nil, fmt.Errorf("bad boolean %q; use true or false", val)
	}

	if op == opNotEqual {
		want = !want
	}

	return &condNode{
		matchFunc: func(e *logEntry) (ok bool) { return e.Cached == want },
	}, nil
}

// newElapsedCond creates a condition on the time it took to process the
// request, such as elapsed>100ms.
func newElapsedCond(op filterOp, val string, _ bool, _ time.Time) (n filterNode, err error) {
	d, err := time.ParseDuration(val)
	if err != nil {
		return nil, fmt.Errorf("bad duration: %w", err)
	}

	var cmp func(e time.Duration) (ok bool)
	switch op {
	case opEqual:
		cmp = func(e time.Duration) (ok bool) { return e == d }
	case opNotEqual:
		cmp = func(e time.Duration) (ok bool) { return e != d }
	case opLess:
		cmp = func(e time.Duration) (ok bool) { return e < d }
	case opLessOrEqual:
		cmp = func(e time.Duration) (ok bool) { return e <= d }
	case opGreater:
		cmp = func(e time.Duration) (ok bool) { return e > d }
	case opGreaterOrEqual:
		cmp = func(e time.Duration) (ok bool) { return e >= d }
	default:
		return nil, fmt.Errorf("operator %q is not supported; use =, !=, <, <=, > or >=", op)
	}

	return &condNode{
		matchFunc: func(e *logEntry) (ok bool) { return cmp(e.Elapsed) },
	}, nil
}

// timeSpan is a span of time given by a time value in a filter.  start is
// inclusive and end is exclusive.  A zero end means that the span is open.
type timeSpan struct {
	start time.Time
	end   time.Time
}

// Layouts of times without a time zone, from the most precise one, with the
// precision of each.
var localTimeLayouts = []struct {
	layout    string
	precision time.Duration
}{{
	layout:    "2006-01-02T15:04:05",
	precision: time.Second,
}, {
	layout:    "2006-01-02T15:04",
	precision: time.Minute,
}, {
	layout:    "2006-01-02T15",
	precision: time.Hour,
}, {
	layout:    "2006-01-02",
	precision: 24 * time.Hour,
}}

// parseTimeSpan parses a time value of a filter.  It is one of:
//
//   - an RFC 3339 time, such as 2026-12-01T10:00:00Z, which is an instant;
//   - a time without a time zone, such as 2026-12-01 or 2026-12-01T10:30,
//     which is in the location of now and lasts until the next day, minute
//     and so on;
//   - "now" or a time relative to now, such as -1h, -30m, -7d or now-2w,
//     which is an instant if exact is true, and otherwise lasts until now.
func parseTimeSpan(val string, now time.Time, exact bool) (s timeSpan, err error) {
	if abs, ok := parseAbsoluteTimeSpan(val, now.Location()); ok {
		return abs, nil
	}

	rel, ok := strings.CutPrefix(strings.ToLower(val), "now")
	if rel == "" && ok {
		return timeSpan{start: now, end: now.Add(time.Nanosecond)}, nil
	}

	if !strings.HasPrefix(rel, "-") {
		return timeSpan{}, fmt.Errorf(
			"bad time %q; use 2006-01-02, 2006-01-02T15:04, an RFC 3339 time or -1h",
			val,
		)
	}

	d, err := parseLongDuration(rel[1:])
	if err != nil {
		return timeSpan{}, fmt.Errorf("bad relative time %q: %w", val, err)
	}

	t := now.Add(-d)
	if exact {
		return timeSpan{start: t, end: t.Add(time.Nanosecond)}, nil
	}

	return timeSpan{start: t}, nil
}

// parseAbsoluteTimeSpan parses an RFC 3339 time or a time without a time zone,
// which is in loc.  ok is false if val is neither.
func parseAbsoluteTimeSpan(val string, loc *time.Location) (s timeSpan, ok bool) {
	if t, err := time.Parse(time.RFC3339Nano, val); err == nil {
		return timeSpan{start: t, end: t.Add(time.Nanosecond)}, true
	}

	for _, l := range localTimeLayouts {
		t, err := time.ParseInLocation(l.layout, val, loc)
		if err != nil {
			continue
		}

		if l.precision == 24*time.Hour {
			// Respect days that are not 24 hours long.
			return timeSpan{start: t, end: t.AddDate(0, 0, 1)}, true
		}

		return timeSpan{start: t, end: t.Add(l.precision)}, true
	}

	return timeSpan{}, false
}

// parseLongDuration parses a duration, which may also be a number of days,
// such as 7d, or of weeks, such as 2w.
func parseLongDuration(s string) (d time.Duration, err error) {
	for suffix, unit := range map[string]time.Duration{
		"d": 24 * time.Hour,
		"w": 7 * 24 * time.Hour,
	} {
		numStr, ok := strings.CutSuffix(s, suffix)
		if !ok {
			continue
		}

		n, pErr := strconv.ParseUint(numStr, 10, 16)
		if pErr != nil {
			return 0, fmt.Errorf("bad number of %s: %w", suffix, pErr)
		}

		return time.Duration(n) * unit, nil
	}

	d, err = time.ParseDuration(s)
	if err != nil {
		return 0, err
	}

	if d < 0 {
		return 0, fmt.Errorf("negative duration %s", d)
	}

	return d, nil
}

// newTimeCond creates a condition on the time of the request.  See
// [parseTimeSpan] for the time values.  The ":" operator also takes a range,
// such as 2026-12-01..2026-12-08, where either side may be omitted.
func newTimeCond(op filterOp, val string, _ bool, now time.Time) (n filterNode, err error) {
	notBefore, before, err := timeCondBounds(op, val, now)
	if err != nil {
		return nil, err
	}

	negated := op == opNotEqual
	inSpan := func(t time.Time) (ok bool) {
		return (notBefore.IsZero() || !t.Before(notBefore)) && (before.IsZero() || t.Before(before))
	}

	c := &condNode{
		matchFunc: func(e *logEntry) (ok bool) { return inSpan(e.Time) != negated },
		quickFunc: func(
			_ context.Context,
			_ *slog.Logger,
			line string,
			_ quickMatchClientFunc,
		) (res triBool) {
			tsStr, ok := readJSONField(line, "T")
			if !ok {
				return triUnknown
			}

			t, pErr := time.Parse(time.RFC3339Nano, tsStr)
			if pErr != nil {
				return triUnknown
			}

			return toTriBool(inSpan(t) != negated)
		},
	}

	if !negated {
		c.notBefore, c.before = notBefore, before
	}

	return c, nil
}

// timeCondBounds returns the span of time that a time condition with op
// selects: notBefore is inclusive and before is exclusive, and a zero value
// means no bound.  For [opNotEqual], the condition selects the times outside
// of the span.
func timeCondBounds(op filterOp, val string, now time.Time) (notBefore, before time.Time, err error) {
	if op == opContains {
		return parseTimeRange(val, now)
	}

	s, err := parseTimeSpan(val, now, true)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}

	switch op {
	case opEqual, opNotEqual:
		return s.start, s.end, nil
	case opLess:
		return time.Time{}, s.start, nil
	case opLessOrEqual:
		return time.Time{}, s.end, nil
	case opGreater:
		return s.end, time.Time{}, nil
	case opGreaterOrEqual:
		return s.start, time.Time{}, nil
	default:
		return time.Time{}, time.Time{}, fmt.Errorf(
			"operator %q is not supported; use :, =, !=, <, <=, > or >=",
			op,
		)
	}
}

// parseTimeRange parses the value of a time condition with the ":" operator:
// either a single time value or a range of them, such as A..B, A.. or ..B.
// The end of the range is inclusive, so 2026-12-01..2026-12-07 includes the
// whole of December 7.
func parseTimeRange(val string, now time.Time) (notBefore, before time.Time, err error) {
	from, to, isRange := strings.Cut(val, "..")
	if !isRange {
		var s timeSpan
		s, err = parseTimeSpan(val, now, false)

		return s.start, s.end, err
	} else if from == "" && to == "" {
		return time.Time{}, time.Time{}, fmt.Errorf("empty time range")
	}

	fromSpan, err := parseOptionalTimeSpan(from, now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}

	toSpan, err := parseOptionalTimeSpan(to, now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}

	notBefore, before = fromSpan.start, toSpan.end
	if !notBefore.IsZero() && !before.IsZero() && !notBefore.Before(before) {
		return time.Time{}, time.Time{}, fmt.Errorf("time range %q is empty", val)
	}

	return notBefore, before, nil
}

// parseOptionalTimeSpan is like [parseTimeSpan] with exact set to true, but it
// returns an empty span for an empty val.
func parseOptionalTimeSpan(val string, now time.Time) (s timeSpan, err error) {
	if val == "" {
		return timeSpan{}, nil
	}

	return parseTimeSpan(val, now, true)
}
