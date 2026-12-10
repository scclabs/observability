/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package promqlguard enforces tenant namespace boundaries on PromQL/MetricsQL
// expressions and selectors using a pure Go stdlib lexer/rewriter.
package promqlguard

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	maxPromQLExprBytes = 64 << 10 // 64 KiB
	namespaceLabelName = "namespace"
)

// QueryError represents a client-facing validation or isolation error (400 or 403).
type QueryError struct {
	Status  int
	Message string
}

func (e *QueryError) Error() string { return e.Message }

type promTokKind uint8

const (
	tokIdent promTokKind = iota + 1
	tokNumber
	tokString
	tokLBrace
	tokRBrace
	tokLParen
	tokRParen
	tokLBracket
	tokRBracket
	tokComma
	tokColon
	tokAt
	tokOp
)

type promToken struct {
	kind  promTokKind
	start int
	end   int
}

type promEdit struct {
	pos  int
	text string
}

type parenKind uint8

const (
	parenExpr parenKind = iota
	parenLabelList
	parenWith
	parenWithArgs
)

type parenFrame struct {
	kind      parenKind
	inWithLHS bool
	fnParams  map[string]struct{}
}

type promRewriter struct {
	expr                string
	toks                []promToken
	singleNS            string
	allowedNS           map[string]struct{}
	matcherStr          string
	edits               []promEdit
	stack               []parenFrame
	withVars            map[string]struct{}
	lastClosedParenKind parenKind
}

// IsValidNamespaceName validates an RFC 1123 DNS label (Kubernetes Namespace name).
func IsValidNamespaceName(ns string) bool {
	if ns == "" || len(ns) > 63 {
		return false
	}
	for i := 0; i < len(ns); i++ {
		c := ns[i]
		isAlpha := c >= 'a' && c <= 'z'
		isNum := c >= '0' && c <= '9'
		isDash := c == '-' && i > 0 && i < len(ns)-1
		if !isAlpha && !isNum && !isDash {
			return false
		}
	}
	return true
}

// BuildNamespacesRegex returns a safe, anchored regex matching any of namespaces.
// Callers must pass a non-empty list of valid namespace names.
func BuildNamespacesRegex(namespaces []string) string {
	sorted := make([]string, 0, len(namespaces))
	seen := make(map[string]struct{}, len(namespaces))
	for _, ns := range namespaces {
		if _, dup := seen[ns]; dup {
			continue
		}
		seen[ns] = struct{}{}
		sorted = append(sorted, ns)
	}
	slices.Sort(sorted)
	escaped := make([]string, len(sorted))
	for i, ns := range sorted {
		escaped[i] = regexp.QuoteMeta(ns)
	}
	return "^(" + strings.Join(escaped, "|") + ")$"
}

// EnforceTenant validates a PromQL/MetricsQL query or match[] selector and
// unconditionally injects namespace="<ns>" into every series selector. Any explicit
// negative, wildcard, or cross-namespace matcher is rejected with 403 Forbidden.
func EnforceTenant(expr, ns string) (string, error) {
	if !IsValidNamespaceName(ns) {
		return "", &QueryError{Status: http.StatusForbidden, Message: "invalid tenant namespace"}
	}
	return enforceAllowed(expr, []string{ns})
}

// EnforceNamespaces validates a PromQL/MetricsQL query or match[] selector for a
// multi-namespace view. An empty namespace list is rejected fail-closed with 403.
// If a selector already specifies namespace="<ns>" for an allowed namespace, it is preserved;
// any negative, regex/wildcard, or disallowed namespace matcher is rejected with 403.
func EnforceNamespaces(expr string, namespaces []string) (string, error) {
	if len(namespaces) == 0 {
		return "", &QueryError{Status: http.StatusForbidden, Message: "view has no allowed namespaces"}
	}
	for _, ns := range namespaces {
		if !IsValidNamespaceName(ns) {
			return "", &QueryError{Status: http.StatusForbidden, Message: "invalid namespace in view"}
		}
	}
	return enforceAllowed(expr, namespaces)
}

var rewriterPool = sync.Pool{
	New: func() any {
		return &promRewriter{
			toks:  make([]promToken, 0, 32),
			edits: make([]promEdit, 0, 8),
			stack: make([]parenFrame, 0, 8),
		}
	},
}

func enforceAllowed(expr string, namespaces []string) (string, error) {
	if len(expr) > maxPromQLExprBytes {
		return "", &QueryError{Status: http.StatusBadRequest, Message: "query expression exceeds maximum length"}
	}
	if strings.TrimSpace(expr) == "" {
		return "", &QueryError{Status: http.StatusBadRequest, Message: "empty query expression"}
	}

	rw := rewriterPool.Get().(*promRewriter)
	defer func() {
		rw.expr = ""
		rw.matcherStr = ""
		rw.allowedNS = nil
		rw.withVars = nil
		rw.toks = rw.toks[:0]
		rw.edits = rw.edits[:0]
		rw.stack = rw.stack[:0]
		if cap(rw.toks) <= 1024 && cap(rw.edits) <= 256 && cap(rw.stack) <= 64 {
			rewriterPool.Put(rw)
		}
	}()

	toks, err := lexPromQLInto(expr, rw.toks[:0])
	if err != nil {
		return "", err
	}
	if len(toks) == 0 {
		return "", &QueryError{Status: http.StatusBadRequest, Message: "empty query expression"}
	}

	var allowed map[string]struct{}
	var matcherStr string
	if len(namespaces) == 1 {
		matcherStr = `namespace="` + namespaces[0] + `"`
	} else {
		allowed = make(map[string]struct{}, len(namespaces))
		for _, ns := range namespaces {
			allowed[ns] = struct{}{}
		}
		if len(allowed) == 1 {
			matcherStr = `namespace="` + namespaces[0] + `"`
		} else {
			matcherStr = `namespace=~"` + BuildNamespacesRegex(namespaces) + `"`
		}
	}

	rw.expr = expr
	rw.toks = toks
	rw.singleNS = ""
	if len(namespaces) == 1 {
		rw.singleNS = namespaces[0]
	}
	rw.allowedNS = allowed
	rw.matcherStr = matcherStr
	rw.lastClosedParenKind = parenExpr
	if err := rw.walk(); err != nil {
		return "", err
	}
	return rw.applyEdits(), nil
}

func (rw *promRewriter) walk() error {
	for i := 0; i < len(rw.toks); {
		tok := rw.toks[i]
		if rw.consumeWithBinding(tok) {
			i++
			continue
		}
		switch tok.kind {
		case tokLBrace:
			nextIdx, braceEdit, err := validateAndRewriteSelector(rw.expr, rw.toks, i, rw.singleNS, rw.allowedNS, rw.matcherStr)
			if err != nil {
				return err
			}
			if braceEdit.text != "" {
				rw.edits = append(rw.edits, braceEdit)
			}
			i = nextIdx
		case tokRBrace:
			return &QueryError{Status: http.StatusBadRequest, Message: "unexpected '}' in query expression"}
		case tokLBracket:
			nextIdx, err := skipBracketRange(rw.toks, i)
			if err != nil {
				return err
			}
			i = nextIdx
		case tokRBracket:
			return &QueryError{Status: http.StatusBadRequest, Message: "unexpected ']' in query expression"}
		case tokLParen:
			rw.pushParen(i)
			i++
		case tokRParen:
			if len(rw.stack) == 0 {
				return &QueryError{Status: http.StatusBadRequest, Message: "unexpected ')' in query expression"}
			}
			rw.lastClosedParenKind = rw.stack[len(rw.stack)-1].kind
			rw.stack = rw.stack[:len(rw.stack)-1]
			i++
		case tokIdent:
			if rw.isBareMetricSelector(i) {
				rw.edits = append(rw.edits, promEdit{pos: tok.end, text: "{" + rw.matcherStr + "}"})
			}
			i++
		default:
			i++
		}
	}
	if len(rw.stack) != 0 {
		return &QueryError{Status: http.StatusBadRequest, Message: "unclosed '(' in query expression"}
	}
	return nil
}

func (rw *promRewriter) consumeWithBinding(tok promToken) bool {
	if len(rw.stack) == 0 {
		return false
	}
	top := &rw.stack[len(rw.stack)-1]
	if top.kind == parenWithArgs {
		switch tok.kind {
		case tokIdent:
			parentWith := &rw.stack[len(rw.stack)-2]
			if parentWith.fnParams == nil {
				parentWith.fnParams = make(map[string]struct{}, 4)
			}
			parentWith.fnParams[rw.expr[tok.start:tok.end]] = struct{}{}
			return true
		case tokComma:
			return true
		}
		return false
	}
	if top.kind != parenWith {
		return false
	}
	if tok.kind == tokComma {
		top.inWithLHS = true
		top.fnParams = nil
		return true
	}
	if tok.kind == tokOp && top.inWithLHS && rw.expr[tok.start:tok.end] == "=" {
		top.inWithLHS = false
		return true
	}
	if !top.inWithLHS {
		return false
	}
	switch tok.kind {
	case tokIdent:
		if rw.withVars == nil {
			rw.withVars = make(map[string]struct{}, 4)
		}
		rw.withVars[rw.expr[tok.start:tok.end]] = struct{}{}
		return true
	case tokLParen:
		rw.stack = append(rw.stack, parenFrame{kind: parenWithArgs})
		return true
	}
	return false
}

func (rw *promRewriter) pushParen(idx int) {
	frame := parenFrame{kind: parenExpr}
	if idx > 0 && rw.toks[idx-1].kind == tokIdent {
		prevWord := rw.expr[rw.toks[idx-1].start:rw.toks[idx-1].end]
		switch {
		case isLabelListKeyword(prevWord):
			frame.kind = parenLabelList
		case strings.EqualFold(prevWord, "with"):
			frame.kind = parenWith
			frame.inWithLHS = true
		}
	}
	rw.stack = append(rw.stack, frame)
}

func (rw *promRewriter) isBareMetricSelector(idx int) bool {
	if len(rw.stack) > 0 && rw.stack[len(rw.stack)-1].kind == parenLabelList {
		return false
	}
	word := rw.expr[rw.toks[idx].start:rw.toks[idx].end]
	if isPromKeyword(word) {
		return false
	}
	if _, bound := rw.withVars[word]; bound {
		return false
	}
	for _, frame := range slices.Backward(rw.stack) {
		if frame.kind == parenWith {
			if _, isParam := frame.fnParams[word]; isParam {
				return false
			}
		}
	}
	if idx > 0 {
		pk := rw.toks[idx-1].kind
		if (pk == tokRParen && rw.lastClosedParenKind == parenExpr) || pk == tokRBrace || pk == tokRBracket || pk == tokAt {
			return false
		}
	}
	if idx+1 < len(rw.toks) {
		nt := rw.toks[idx+1]
		if nt.kind == tokLParen || nt.kind == tokLBrace {
			return false
		}
		if nt.kind == tokIdent {
			nw := rw.expr[nt.start:nt.end]
			if strings.EqualFold(nw, "by") || strings.EqualFold(nw, "without") {
				return false
			}
		}
	}
	return true
}

func (rw *promRewriter) applyEdits() string {
	if len(rw.edits) == 0 {
		return rw.expr
	}
	extraLen := 0
	for _, e := range rw.edits {
		extraLen += len(e.text)
	}
	var b strings.Builder
	b.Grow(len(rw.expr) + extraLen)
	cursor := 0
	for _, e := range rw.edits {
		b.WriteString(rw.expr[cursor:e.pos])
		b.WriteString(e.text)
		cursor = e.pos
	}
	b.WriteString(rw.expr[cursor:])
	return b.String()
}

func skipBracketRange(toks []promToken, idx int) (int, error) {
	depth := 1
	idx++
	for idx < len(toks) && depth > 0 {
		switch toks[idx].kind {
		case tokLBracket:
			depth++
		case tokRBracket:
			depth--
		}
		idx++
	}
	if depth != 0 {
		return 0, &QueryError{Status: http.StatusBadRequest, Message: "unclosed '[' in query expression"}
	}
	return idx, nil
}

func validateAndRewriteSelector(
	expr string, toks []promToken, lbraceIdx int, singleNS string, allowedNS map[string]struct{}, matcherStr string,
) (int, promEdit, error) {
	rbraceIdx, err := findMatchingRBrace(toks, lbraceIdx)
	if err != nil {
		return 0, promEdit{}, err
	}

	hasNS := false
	hasItems := false
	trailingComma := false
	pos := lbraceIdx + 1

	// PromQL 3.0 / MetricsQL allows leading quoted metric name: {"http.requests", k="v"} or {"http.requests"}.
	if pos < rbraceIdx && toks[pos].kind == tokString && (pos+1 == rbraceIdx || toks[pos+1].kind == tokComma) {
		hasItems = true
		pos++
		if pos < rbraceIdx && toks[pos].kind == tokComma {
			trailingComma = true
			pos++
		}
	}

	for pos < rbraceIdx {
		trailingComma = false
		nextPos, isNS, err := validateOneMatcher(expr, toks, pos, rbraceIdx, singleNS, allowedNS)
		if err != nil {
			return 0, promEdit{}, err
		}
		hasItems = true
		if isNS {
			hasNS = true
		}
		pos = nextPos
		if pos < rbraceIdx {
			if toks[pos].kind != tokComma {
				return 0, promEdit{}, &QueryError{Status: http.StatusBadRequest, Message: "expected ',' between label matchers"}
			}
			trailingComma = true
			pos++
		}
	}

	var edit promEdit
	if !hasNS {
		edit.pos = toks[rbraceIdx].start
		if hasItems && !trailingComma {
			edit.text = "," + matcherStr
		} else {
			edit.text = matcherStr
		}
	}
	return rbraceIdx + 1, edit, nil
}

func findMatchingRBrace(toks []promToken, lbraceIdx int) (int, error) {
	for j := lbraceIdx + 1; j < len(toks); j++ {
		if toks[j].kind == tokRBrace {
			return j, nil
		}
		if toks[j].kind == tokLBrace {
			return 0, &QueryError{Status: http.StatusBadRequest, Message: "nested '{' in label selector"}
		}
	}
	return 0, &QueryError{Status: http.StatusBadRequest, Message: "unclosed '{' in label selector"}
}

func validateOneMatcher(expr string, toks []promToken, pos, rbraceIdx int, singleNS string, allowedNS map[string]struct{}) (int, bool, error) {
	if toks[pos].kind == tokComma {
		return 0, false, &QueryError{Status: http.StatusBadRequest, Message: "unexpected ',' in label selector"}
	}
	labelName, err := extractMatcherLabelName(expr, toks[pos])
	if err != nil {
		return 0, false, err
	}
	pos++
	if pos >= rbraceIdx || toks[pos].kind != tokOp {
		return 0, false, &QueryError{Status: http.StatusBadRequest, Message: "expected matcher operator in selector"}
	}
	op := expr[toks[pos].start:toks[pos].end]
	if op != "=" && op != "!=" && op != "=~" && op != "!~" {
		return 0, false, &QueryError{Status: http.StatusBadRequest, Message: fmt.Sprintf("unsupported matcher operator %q", op)}
	}
	pos++
	if pos >= rbraceIdx || toks[pos].kind != tokString {
		return 0, false, &QueryError{Status: http.StatusBadRequest, Message: "expected quoted matcher value in selector"}
	}
	val, err := unquotePromString(expr[toks[pos].start:toks[pos].end])
	if err != nil {
		return 0, false, &QueryError{Status: http.StatusBadRequest, Message: "invalid matcher string literal"}
	}
	pos++

	if labelName == namespaceLabelName {
		if err := checkNamespaceMatcher(op, val, singleNS, allowedNS); err != nil {
			return 0, false, err
		}
		return pos, true, nil
	}
	return pos, false, nil
}

func extractMatcherLabelName(expr string, tok promToken) (string, error) {
	switch tok.kind {
	case tokIdent:
		return expr[tok.start:tok.end], nil
	case tokString:
		name, err := unquotePromString(expr[tok.start:tok.end])
		if err != nil {
			return "", &QueryError{Status: http.StatusBadRequest, Message: "invalid quoted label name"}
		}
		return name, nil
	default:
		return "", &QueryError{Status: http.StatusBadRequest, Message: "invalid label name in selector"}
	}
}

func checkNamespaceMatcher(op, val, singleNS string, allowedNS map[string]struct{}) error {
	isAllowed := func(v string) bool {
		if singleNS != "" {
			return v == singleNS
		}
		_, ok := allowedNS[v]
		return ok
	}
	switch op {
	case "!=", "!~":
		return &QueryError{Status: http.StatusForbidden, Message: "negative namespace matcher is forbidden"}
	case "=":
		if !isAllowed(val) {
			return &QueryError{Status: http.StatusForbidden, Message: "cross-namespace selector is forbidden"}
		}
	case "=~":
		if !isAllowed(val) {
			return &QueryError{Status: http.StatusForbidden, Message: "wildcard or cross-namespace regex matcher is forbidden"}
		}
	}
	return nil
}

var singleCharTokens = [256]promTokKind{
	'{': tokLBrace,
	'}': tokRBrace,
	'(': tokLParen,
	')': tokRParen,
	'[': tokLBracket,
	']': tokRBracket,
	',': tokComma,
	':': tokColon,
	'@': tokAt,
	'+': tokOp,
	'-': tokOp,
	'*': tokOp,
	'/': tokOp,
	'%': tokOp,
	'^': tokOp,
}

func lexPromQLInto(expr string, toks []promToken) ([]promToken, error) {
	n := len(expr)
	for i := 0; i < n; {
		c := expr[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '#' {
			for i < n && expr[i] != '\n' {
				i++
			}
			continue
		}
		if kind := singleCharTokens[c]; kind != 0 {
			toks = append(toks, promToken{kind: kind, start: i, end: i + 1})
			i++
			continue
		}
		tok, next, err := scanComplexToken(expr, i)
		if err != nil {
			return nil, err
		}
		toks = append(toks, tok)
		i = next
	}
	return toks, nil
}

func scanComplexToken(expr string, i int) (promToken, int, error) {
	c := expr[i]
	switch c {
	case '=', '!', '<', '>':
		end := i + 1
		if end < len(expr) && (expr[end] == '=' || (expr[end] == '~' && (c == '=' || c == '!'))) {
			end++
		}
		return promToken{kind: tokOp, start: i, end: end}, end, nil
	case '"', '\'':
		return scanQuotedString(expr, i, c)
	case '`':
		rel := strings.IndexByte(expr[i+1:], '`')
		if rel < 0 {
			return promToken{}, 0, &QueryError{Status: http.StatusBadRequest, Message: "unterminated raw string literal in query"}
		}
		end := i + 1 + rel + 1
		return promToken{kind: tokString, start: i, end: end}, end, nil
	}
	if isPromIdentStart(c) {
		end := i + 1
		for end < len(expr) && isPromIdentCont(expr[end]) {
			end++
		}
		return promToken{kind: tokIdent, start: i, end: end}, end, nil
	}
	if isNumberStart(expr, i) {
		end := scanNumberOrDuration(expr, i)
		return promToken{kind: tokNumber, start: i, end: end}, end, nil
	}
	return promToken{}, 0, &QueryError{Status: http.StatusBadRequest, Message: fmt.Sprintf("unexpected character %q in query", c)}
}

func scanQuotedString(expr string, start int, quote byte) (promToken, int, error) {
	i := start + 1
	for i < len(expr) {
		ch := expr[i]
		if ch == '\\' {
			i += 2
			continue
		}
		if ch == quote {
			return promToken{kind: tokString, start: start, end: i + 1}, i + 1, nil
		}
		i++
	}
	return promToken{}, 0, &QueryError{Status: http.StatusBadRequest, Message: "unterminated string literal in query"}
}

func isNumberStart(expr string, i int) bool {
	c := expr[i]
	return (c >= '0' && c <= '9') || (c == '.' && i+1 < len(expr) && expr[i+1] >= '0' && expr[i+1] <= '9')
}

func scanNumberOrDuration(expr string, i int) int {
	i++
	for i < len(expr) {
		ch := expr[i]
		isNumChar := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '.' || ch == '_'
		if !isNumChar {
			break
		}
		if (ch == 'e' || ch == 'E') && i+1 < len(expr) && (expr[i+1] == '+' || expr[i+1] == '-') {
			i += 2
			continue
		}
		i++
	}
	return i
}

func isPromIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':'
}

func isPromIdentCont(c byte) bool {
	return isPromIdentStart(c) || (c >= '0' && c <= '9')
}

func isLabelListKeyword(word string) bool {
	switch strings.ToLower(word) {
	case "by", "without", "on", "ignoring", "group_left", "group_right":
		return true
	}
	return false
}

func isPromKeyword(word string) bool {
	switch strings.ToLower(word) {
	case "and", "or", "unless", "atan2",
		"by", "without",
		"on", "ignoring", "group_left", "group_right",
		"bool", "offset", "limit",
		"default", "if", "ifnot", "keep_metric_names",
		"inf", "nan", "with":
		return true
	}
	return false
}

func unquotePromString(raw string) (string, error) {
	if len(raw) < 2 {
		return "", fmt.Errorf("invalid string %q", raw)
	}
	if raw[0] == '"' || raw[0] == '`' {
		return strconv.Unquote(raw)
	}
	if raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		inner := raw[1 : len(raw)-1]
		if !strings.ContainsRune(inner, '\\') {
			return inner, nil
		}
		var b strings.Builder
		b.Grow(len(inner) + 2)
		b.WriteByte('"')
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				if inner[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				b.WriteByte('\\')
				b.WriteByte(inner[i+1])
				i++
				continue
			}
			if inner[i] == '"' {
				b.WriteString(`\"`)
				continue
			}
			b.WriteByte(inner[i])
		}
		b.WriteByte('"')
		return strconv.Unquote(b.String())
	}
	return "", fmt.Errorf("unsupported string literal %q", raw)
}
