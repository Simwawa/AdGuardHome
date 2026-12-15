package querylog

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// parseFilter parses a query log filter expression.  now is the time against
// which relative times, such as -1h, are resolved, and its location is used for
// times without a time zone.
//
// The grammar is:
//
//	expr      = and { or-op and } ;
//	and       = unary { [ and-op ] unary } ;
//	unary     = not-op unary | "(" expr ")" | condition | term ;
//	condition = field op value ;
//	or-op     = "OR" | "||" ;
//	and-op    = "AND" | "&&" ;
//	not-op    = "NOT" | "!" | "-" ;
//	op        = ":" | "=" | "!=" | "~" | "!~" | "<" | "<=" | ">" | ">=" ;
//
// Keywords are case-insensitive.  Conditions written one after another without
// an operator are joined with AND, and AND binds tighter than OR.  A value that
// contains spaces, double quotes or unbalanced parentheses must be put in
// double quotes, where \" and \\ are escapes.  A term without a field is the
// same as the legacy search parameter: it matches the domain, the client's IP
// address, ClientID or name, and a quoted term must match one of them exactly.
//
// See [filterFields] for the fields and the operators that each of them
// supports.
func parseFilter(s string, now time.Time) (n filterNode, err error) {
	if len(s) > maxFilterLen {
		return nil, &filterSyntaxError{
			msg: fmt.Sprintf("expression is longer than %d bytes", maxFilterLen),
		}
	}

	p := &filterParser{
		s:   s,
		now: now,
	}

	n, err = p.parseOr()
	if err != nil {
		return nil, err
	}

	p.skipSpace()
	if p.pos < len(p.s) {
		return nil, p.errorf("unexpected %q", p.s[p.pos])
	}

	return n, nil
}

// filterParser is a recursive descent parser of query log filter expressions.
type filterParser struct {
	// now is the time against which relative times are resolved.
	now time.Time

	// s is the expression being parsed.
	s string

	// pos is the current byte position in s.
	pos int

	// depth is the current nesting depth of groups and negations.
	depth int

	// conds is the number of conditions parsed so far.
	conds int
}

// errorf returns a syntax error at the current position.
func (p *filterParser) errorf(format string, args ...any) (err error) {
	return &filterSyntaxError{
		msg: fmt.Sprintf(format, args...),
		pos: p.pos,
	}
}

// skipSpace advances the position past any whitespace.
func (p *filterParser) skipSpace() {
	for p.pos < len(p.s) && isFilterSpace(p.s[p.pos]) {
		p.pos++
	}
}

// isFilterSpace returns true if b separates the tokens of a filter expression.
func isFilterSpace(b byte) (ok bool) {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// acceptKeyword consumes one of the keywords at the current position, if
// there is one, and returns true.  A word keyword must be followed by a space,
// a parenthesis or the end of the expression, so that, for example, "order"
// isn't taken for "OR".
func (p *filterParser) acceptKeyword(keywords ...string) (ok bool) {
	rest := p.s[p.pos:]
	for _, kw := range keywords {
		if hasKeyword(rest, kw) {
			p.pos += len(kw)

			return true
		}
	}

	return false
}

// hasKeyword returns true if s starts with the keyword kw, ignoring case.  A
// word keyword must be followed by a space, a parenthesis or the end of s.
func hasKeyword(s, kw string) (ok bool) {
	if len(s) < len(kw) || !strings.EqualFold(s[:len(kw)], kw) {
		return false
	}

	if !unicode.IsLetter(rune(kw[0])) || len(s) == len(kw) {
		return true
	}

	next := s[len(kw)]

	return isFilterSpace(next) || next == '(' || next == ')'
}

// parseOr parses a disjunction.
func (p *filterParser) parseOr() (n filterNode, err error) {
	first, err := p.parseAnd()
	if err != nil {
		return nil, err
	}

	children := []filterNode{first}
	for {
		p.skipSpace()
		if !p.acceptKeyword("||", "OR") {
			break
		}

		var next filterNode
		next, err = p.parseAnd()
		if err != nil {
			return nil, err
		}

		children = append(children, next)
	}

	if len(children) == 1 {
		return first, nil
	}

	return &orNode{children: children}, nil
}

// atAndEnd returns true if the current position ends a conjunction.  It
// doesn't consume anything.
func (p *filterParser) atAndEnd() (ok bool) {
	if p.pos >= len(p.s) || p.s[p.pos] == ')' {
		return true
	}

	start := p.pos
	defer func() { p.pos = start }()

	return p.acceptKeyword("||", "OR")
}

// parseAnd parses a conjunction.
func (p *filterParser) parseAnd() (n filterNode, err error) {
	first, err := p.parseUnary()
	if err != nil {
		return nil, err
	}

	children := []filterNode{first}
	for {
		p.skipSpace()
		if p.atAndEnd() {
			break
		}

		if p.acceptKeyword("&&", "AND") {
			p.skipSpace()
		}

		var next filterNode
		next, err = p.parseUnary()
		if err != nil {
			return nil, err
		}

		children = append(children, next)
	}

	if len(children) == 1 {
		return first, nil
	}

	return &andNode{children: children}, nil
}

// enter increases the nesting depth and returns an error if it is too deep.
func (p *filterParser) enter() (err error) {
	p.depth++
	if p.depth > maxFilterDepth {
		return p.errorf("expression is nested deeper than %d levels", maxFilterDepth)
	}

	return nil
}

// parseUnary parses a negation, a group, a condition or a term.
func (p *filterParser) parseUnary() (n filterNode, err error) {
	p.skipSpace()
	if p.pos >= len(p.s) {
		return nil, p.errorf("expected a condition")
	}

	if p.acceptNot() {
		if err = p.enter(); err != nil {
			return nil, err
		}

		var child filterNode
		child, err = p.parseUnary()
		if err != nil {
			return nil, err
		}

		p.depth--

		return &notNode{child: child}, nil
	}

	switch p.s[p.pos] {
	case '(':
		return p.parseGroup()
	case ')':
		return nil, p.errorf("expected a condition, got \")\"")
	default:
		return p.parseCondition()
	}
}

// acceptNot consumes a negation operator, if there is one, and returns true.
// "!" and "-" negate only when they are directly followed by the negated
// expression, so that a value such as "-1h" in "time>-1h" is never taken for
// a negation, since it doesn't start a unary expression.
func (p *filterParser) acceptNot() (ok bool) {
	b := p.s[p.pos]
	if (b == '!' || b == '-') && p.pos+1 < len(p.s) && !isFilterSpace(p.s[p.pos+1]) {
		p.pos++

		return true
	}

	if p.acceptKeyword("NOT") {
		return true
	}

	return false
}

// parseGroup parses an expression in parentheses.
func (p *filterParser) parseGroup() (n filterNode, err error) {
	p.pos++
	if err = p.enter(); err != nil {
		return nil, err
	}

	n, err = p.parseOr()
	if err != nil {
		return nil, err
	}

	p.skipSpace()
	if p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return nil, p.errorf("expected \")\"")
	}

	p.pos++
	p.depth--

	return n, nil
}

// filterOps are the operators of conditions, longer ones first, so that "<="
// is not read as "<".
var filterOps = []filterOp{
	opNotEqual,
	opNotRegexp,
	opLessOrEqual,
	opGreaterOrEqual,
	opContains,
	opEqual,
	opRegexp,
	opLess,
	opGreater,
}

// filterOp is an operator of a condition.
type filterOp string

// filterOp values.
const (
	opContains       filterOp = ":"
	opEqual          filterOp = "="
	opNotEqual       filterOp = "!="
	opRegexp         filterOp = "~"
	opNotRegexp      filterOp = "!~"
	opLess           filterOp = "<"
	opLessOrEqual    filterOp = "<="
	opGreater        filterOp = ">"
	opGreaterOrEqual filterOp = ">="
)

// parseCondition parses a condition or a term without a field.
func (p *filterParser) parseCondition() (n filterNode, err error) {
	p.conds++
	if p.conds > maxFilterConds {
		return nil, p.errorf("expression has more than %d conditions", maxFilterConds)
	}

	start := p.pos
	name := p.readFieldName()

	var op filterOp
	if name != "" {
		op = p.readOp()
	}

	if op == "" {
		p.pos = start

		return p.parseTerm()
	}

	f, ok := filterFieldByName(name)
	if !ok {
		// Let an IP address such as fe80::1 be searched as a term.
		p.pos = start
		if tok := p.peekToken(); isIPLike(tok) {
			return p.parseTerm()
		}

		return nil, p.errorf("unknown field %q; known fields are: %s", name, filterFieldNames())
	}

	valPos := p.pos
	val, quoted, err := p.readValue()
	if err != nil {
		return nil, err
	}

	n, err = f.newCond(op, val, quoted, p.now)
	if err != nil {
		return nil, &filterSyntaxError{
			msg: fmt.Sprintf("%s%s: %s", f.name, op, err),
			pos: valPos,
		}
	}

	return n, nil
}

// readFieldName reads a field name, which consists of ASCII letters and
// underscores.
func (p *filterParser) readFieldName() (name string) {
	start := p.pos
	for p.pos < len(p.s) {
		b := p.s[p.pos]
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && b != '_' {
			break
		}

		p.pos++
	}

	return strings.ToLower(p.s[start:p.pos])
}

// readOp reads an operator at the current position.  op is empty if there is
// none.
func (p *filterParser) readOp() (op filterOp) {
	rest := p.s[p.pos:]
	for _, o := range filterOps {
		if strings.HasPrefix(rest, string(o)) {
			p.pos += len(o)

			return o
		}
	}

	return ""
}

// peekToken returns the unquoted token at the current position without
// consuming it.  The token ends at a space, a double quote, or a closing
// parenthesis without a matching opening one in the token, so that a regular
// expression such as ^(ads|tracker)\. needs no quotes.
func (p *filterParser) peekToken() (tok string) {
	depth := 0
	end := p.pos
	for ; end < len(p.s); end++ {
		b := p.s[end]
		if isFilterSpace(b) || b == '"' {
			break
		} else if b == '(' {
			depth++
		} else if b == ')' {
			if depth == 0 {
				break
			}

			depth--
		}
	}

	return p.s[p.pos:end]
}

// isIPLike returns true if s is an IP address or a prefix.
func isIPLike(s string) (ok bool) {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}

	_, err := netip.ParsePrefix(s)

	return err == nil
}

// readValue reads a quoted or an unquoted value.
func (p *filterParser) readValue() (val string, quoted bool, err error) {
	if p.pos < len(p.s) && p.s[p.pos] == '"' {
		val, err = p.readQuoted()

		return val, true, err
	}

	val = p.peekToken()
	if val == "" {
		return "", false, p.errorf("expected a value")
	}

	p.pos += len(val)

	return val, false, nil
}

// readQuoted reads a value in double quotes.  The current position must be at
// the opening quote.
func (p *filterParser) readQuoted() (val string, err error) {
	start := p.pos
	p.pos++

	b := &strings.Builder{}
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch c {
		case '"':
			p.pos++

			return b.String(), nil
		case '\\':
			if p.pos+1 < len(p.s) && (p.s[p.pos+1] == '"' || p.s[p.pos+1] == '\\') {
				p.pos++
				c = p.s[p.pos]
			}
		default:
			// Go on.
		}

		b.WriteByte(c)
		p.pos++
	}

	p.pos = start

	return "", p.errorf("unterminated quoted value")
}

// parseTerm parses a value without a field, which works like the legacy
// search parameter.
func (p *filterParser) parseTerm() (n filterNode, err error) {
	valPos := p.pos
	val, quoted, err := p.readValue()
	if err != nil {
		return nil, err
	}

	if val == "" {
		return nil, &filterSyntaxError{msg: "empty term", pos: valPos}
	}

	c := newTermCriterion(val, quoted)

	return &condNode{
		matchFunc: c.match,
		quickFunc: func(
			ctx context.Context,
			logger *slog.Logger,
			line string,
			findClient quickMatchClientFunc,
		) (res triBool) {
			return toTriBool(c.quickMatch(ctx, logger, line, findClient))
		},
	}, nil
}
