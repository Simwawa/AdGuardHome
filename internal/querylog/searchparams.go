package querylog

import (
	"context"
	"log/slog"
	"time"
)

const (
	// defaultLimit is the default pagination limit.
	defaultLimit = 500

	// defaultMaxFileScanEntries is the default maximum number of log entries to
	// scan from file.
	defaultMaxFileScanEntries = 50_000
)

// searchParams represent the search query sent by the client.
type searchParams struct {
	// olderThen represents a parameter for entries that are older than this
	// parameter value.  If not set, disregard it and return any value.
	olderThan time.Time

	// filterNotBefore is the inclusive lower time bound of filter, if any.
	// Since log files are read from the newest entry to the oldest one, the
	// search stops once it reaches older entries.
	filterNotBefore time.Time

	// filter is the parsed filter expression, if any.  It is applied together
	// with searchCriteria, so an entry must match both.
	filter filterNode

	// searchCriteria is a list of search criteria that we use to get filter
	// results.
	searchCriteria []searchCriterion

	// offset for the search.  It must not be negative.  Its sum with
	// [searchParams.limit] must be less than or equal [math.MaxInt32].
	//
	// TODO(f.setrakov): Use uint64.
	offset int

	// limit is the maximum number of records returned.  It must not be
	// negative.  Its sum with [searchParams.offset] must be less than or equal
	// [math.MaxInt32].
	//
	// TODO(f.setrakov): Use uint64.
	limit int

	// maxFileScanEntries is a maximum of log entries to scan in query log
	// files.  If not set, then no limit.
	maxFileScanEntries int
}

// newSearchParams creates an empty instance of searchParams.
func newSearchParams() (sp *searchParams) {
	return &searchParams{
		limit:              defaultLimit,
		maxFileScanEntries: defaultMaxFileScanEntries,
	}
}

// quickMatchClientFunc is a simplified client finder for quick matches.
type quickMatchClientFunc = func(
	ctx context.Context,
	logger *slog.Logger,
	clientID, ip string,
) (c *Client)

// quickMatch quickly checks if the line matches the given search parameters.
// It returns false if the line doesn't match.  This method is only here for
// optimization purposes.
func (s *searchParams) quickMatch(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (ok bool) {
	for _, c := range s.searchCriteria {
		if !c.quickMatch(ctx, logger, line, findClient) {
			return false
		}
	}

	if s.filter != nil {
		return s.filter.quickMatch(ctx, logger, line, findClient) != triFalse
	}

	return true
}

// match checks if the logEntry matches the searchParams.  entry must not be
// nil.
func (s *searchParams) match(entry *logEntry) bool {
	if !s.olderThan.IsZero() && !entry.Time.Before(s.olderThan) {
		// Ignore entries newer than what was requested
		return false
	}

	for _, c := range s.searchCriteria {
		if !c.match(entry) {
			return false
		}
	}

	return s.filter == nil || s.filter.match(entry)
}

// setFilter sets the filter expression of s and its time bounds.  n must not
// be nil.
func (s *searchParams) setFilter(n filterNode) {
	s.filter = n
	s.filterNotBefore, _ = filterTimeBounds(n)
}

// filterOrderSlack is how much older than the lower time bound of the filter an
// entry in a log file must be for the search to stop.  Entries are written
// when their responses are ready, so they are not strictly ordered by the time
// of the request.
const filterOrderSlack = time.Minute

// isPastTimeRange returns true if ts, the time of an entry in a log file in
// Unix nanoseconds, shows that no older entry can match the filter.
func (s *searchParams) isPastTimeRange(ts int64) (ok bool) {
	if s.filterNotBefore.IsZero() || ts == 0 {
		return false
	}

	return ts < s.filterNotBefore.Add(-filterOrderSlack).UnixNano()
}
