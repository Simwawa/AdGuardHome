package querylog

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Limits of a filter expression.  They protect the server from expressions
// that are too expensive to parse or to evaluate.
const (
	// maxFilterLen is the maximum length of a filter expression, in bytes.
	maxFilterLen = 4096

	// maxFilterDepth is the maximum nesting depth of groups and negations in a
	// filter expression.
	maxFilterDepth = 32

	// maxFilterConds is the maximum number of conditions in a filter
	// expression.
	maxFilterConds = 64
)

// triBool is a three-valued boolean used by the quick matching of raw log
// lines, where some fields cannot be checked without decoding the whole line.
type triBool uint8

// triBool values.
const (
	triFalse triBool = iota
	triTrue
	triUnknown
)

// toTriBool converts ok to a triBool.
func toTriBool(ok bool) (res triBool) {
	if ok {
		return triTrue
	}

	return triFalse
}

// filterNode is a node of a parsed query log filter expression.  See the
// documentation of [parseFilter] for the syntax.
type filterNode interface {
	// match returns true if the decoded log entry matches the node.  e must
	// not be nil.
	match(e *logEntry) (ok bool)

	// quickMatch checks the raw log line without decoding it.  It returns
	// [triFalse] only if the entry definitely doesn't match, and [triUnknown]
	// if the line has to be decoded to tell.  logger and findClient must not
	// be nil.
	quickMatch(
		ctx context.Context,
		logger *slog.Logger,
		line string,
		findClient quickMatchClientFunc,
	) (res triBool)
}

// andNode matches if all of its children match.
type andNode struct {
	children []filterNode
}

// type check
var _ filterNode = (*andNode)(nil)

// match implements the [filterNode] interface for *andNode.
func (n *andNode) match(e *logEntry) (ok bool) {
	for _, c := range n.children {
		if !c.match(e) {
			return false
		}
	}

	return true
}

// quickMatch implements the [filterNode] interface for *andNode.
func (n *andNode) quickMatch(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (res triBool) {
	res = triTrue
	for _, c := range n.children {
		switch c.quickMatch(ctx, logger, line, findClient) {
		case triFalse:
			return triFalse
		case triUnknown:
			res = triUnknown
		default:
			// Go on.
		}
	}

	return res
}

// orNode matches if any of its children matches.
type orNode struct {
	children []filterNode
}

// type check
var _ filterNode = (*orNode)(nil)

// match implements the [filterNode] interface for *orNode.
func (n *orNode) match(e *logEntry) (ok bool) {
	for _, c := range n.children {
		if c.match(e) {
			return true
		}
	}

	return false
}

// quickMatch implements the [filterNode] interface for *orNode.
func (n *orNode) quickMatch(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (res triBool) {
	res = triFalse
	for _, c := range n.children {
		switch c.quickMatch(ctx, logger, line, findClient) {
		case triTrue:
			return triTrue
		case triUnknown:
			res = triUnknown
		default:
			// Go on.
		}
	}

	return res
}

// notNode matches if its child doesn't match.
type notNode struct {
	child filterNode
}

// type check
var _ filterNode = (*notNode)(nil)

// match implements the [filterNode] interface for *notNode.
func (n *notNode) match(e *logEntry) (ok bool) {
	return !n.child.match(e)
}

// quickMatch implements the [filterNode] interface for *notNode.
func (n *notNode) quickMatch(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (res triBool) {
	switch res = n.child.quickMatch(ctx, logger, line, findClient); res {
	case triTrue:
		return triFalse
	case triFalse:
		return triTrue
	default:
		return triUnknown
	}
}

// condNode is a single condition of a filter expression, such as
// domain:example.  The functions are built by the parser for the field and
// operator of the condition.
type condNode struct {
	// matchFunc checks a decoded entry.  It must not be nil.
	matchFunc func(e *logEntry) (ok bool)

	// quickFunc checks a raw log line.  If it's nil, the result of the quick
	// match is always [triUnknown].
	quickFunc func(
		ctx context.Context,
		logger *slog.Logger,
		line string,
		findClient quickMatchClientFunc,
	) (res triBool)

	// notBefore is the inclusive lower time bound that the condition puts on
	// matching entries.  It is zero if there is none.
	notBefore time.Time

	// before is the exclusive upper time bound that the condition puts on
	// matching entries.  It is zero if there is none.
	before time.Time
}

// type check
var _ filterNode = (*condNode)(nil)

// match implements the [filterNode] interface for *condNode.
func (n *condNode) match(e *logEntry) (ok bool) {
	return n.matchFunc(e)
}

// quickMatch implements the [filterNode] interface for *condNode.
func (n *condNode) quickMatch(
	ctx context.Context,
	logger *slog.Logger,
	line string,
	findClient quickMatchClientFunc,
) (res triBool) {
	if n.quickFunc == nil {
		return triUnknown
	}

	return n.quickFunc(ctx, logger, line, findClient)
}

// filterTimeBounds returns the time bounds that n puts on all matching
// entries: notBefore is inclusive and before is exclusive.  A zero value means
// that there is no bound.  The bounds are conservative: an entry outside them
// never matches, but an entry inside them may still not match.
func filterTimeBounds(n filterNode) (notBefore, before time.Time) {
	switch n := n.(type) {
	case *condNode:
		return n.notBefore, n.before
	case *andNode:
		return andTimeBounds(n.children)
	case *orNode:
		return orTimeBounds(n.children)
	default:
		// Negations and unknown nodes put no bounds.
		return time.Time{}, time.Time{}
	}
}

// andTimeBounds returns the intersection of the time bounds of children.
func andTimeBounds(children []filterNode) (notBefore, before time.Time) {
	for _, c := range children {
		nb, b := filterTimeBounds(c)
		if !nb.IsZero() && (notBefore.IsZero() || nb.After(notBefore)) {
			notBefore = nb
		}

		if !b.IsZero() && (before.IsZero() || b.Before(before)) {
			before = b
		}
	}

	return notBefore, before
}

// orTimeBounds returns the union of the time bounds of children.  If any child
// is unbounded on a side, the union is unbounded on that side too.
func orTimeBounds(children []filterNode) (notBefore, before time.Time) {
	for i, c := range children {
		nb, b := filterTimeBounds(c)
		if i == 0 {
			notBefore, before = nb, b

			continue
		}

		notBefore = earliestBound(notBefore, nb)
		before = latestBound(before, b)
	}

	return notBefore, before
}

// earliestBound returns the earlier of two lower bounds, where a zero value
// means no bound.
func earliestBound(a, b time.Time) (t time.Time) {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	} else if b.Before(a) {
		return b
	}

	return a
}

// latestBound returns the later of two upper bounds, where a zero value means
// no bound.
func latestBound(a, b time.Time) (t time.Time) {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	} else if b.After(a) {
		return b
	}

	return a
}

// readJSONField is like [readJSONValue] but also reports whether the string
// field with the given key is present in the line.  It returns false if the
// value contains escape sequences, since those must be decoded properly.
func readJSONField(line, key string) (val string, ok bool) {
	prefix := `"` + key + `":"`
	i := strings.Index(line, prefix)
	if i == -1 {
		return "", false
	}

	start := i + len(prefix)
	end := strings.IndexByte(line[start:], '"')
	if end == -1 {
		return "", false
	}

	val = line[start : start+end]
	if strings.IndexByte(val, '\\') != -1 {
		return "", false
	}

	return val, true
}

// filterSyntaxError is returned by [parseFilter] for an invalid filter
// expression.
type filterSyntaxError struct {
	// msg describes the error.
	msg string

	// pos is the zero-based byte position of the error in the expression.
	pos int
}

// type check
var _ error = (*filterSyntaxError)(nil)

// Error implements the [error] interface for *filterSyntaxError.
func (e *filterSyntaxError) Error() (msg string) {
	return fmt.Sprintf("filter: at position %d: %s", e.pos+1, e.msg)
}
