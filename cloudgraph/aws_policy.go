package cloudgraph

import (
	"iter"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// awsActions are the actions that the rules ask for. An action is known by its number, so
// that a statement can say with a few bits which of them it is about. The tables of rules
// fill the list when the program starts; it does not change after that.
var (
	awsActions   = []string{"*"}
	awsActionNum = map[string]int{"*": 0}
)

// awsEverything is the number of all actions together.
const awsEverything = 0

func awsAction(name string) int {
	key := strings.ToLower(name)
	n, ok := awsActionNum[key]
	if !ok {
		n = len(awsActions)
		awsActionNum[key] = n
		awsActions = append(awsActions, name)
	}
	return n
}

// awsMask is a set of actions.
type awsMask [4]uint64

func (m *awsMask) add(o awsMask) {
	for i := range m {
		m[i] |= o[i]
	}
}

func (m *awsMask) set(n int)      { m[n/64] |= 1 << (n % 64) }
func (m *awsMask) has(n int) bool { return m[n/64]&(1<<(n%64)) != 0 }

// awsRule is a statement, prepared for questions.
type awsRule struct {
	*awsStatement
	source    string // the policy, as it is shown
	policy    string // its ARN; empty for an inline policy
	number    int    // position in the policy, from 1
	variables bool
	about     awsMask
	tests     []awsTest
}

// awsTest is a condition with its operator taken apart.
type awsTest struct {
	*awsCondition
	key      string // in lower case
	base     string // the operator in lower case, without the parts below
	set      string // forallvalues, foranyvalue or empty
	not      bool
	ifExists bool
}

const (
	awsForAll = "forallvalues"
	awsForAny = "foranyvalue"
)

func newAWSTest(c *awsCondition) awsTest {
	t := awsTest{awsCondition: c, key: strings.ToLower(c.Key), base: strings.ToLower(c.Operator)}
	if set, base, ok := strings.Cut(t.base, ":"); ok {
		t.set, t.base = set, base
	}
	t.base, t.ifExists = strings.CutSuffix(t.base, "ifexists")
	if t.not = strings.Contains(t.base, "not"); t.not {
		t.base = strings.Replace(t.base, "not", "", 1)
	}
	return t
}

// compile prepares the statements of a policy. It leaves out what no rule asks for.
func (v *awsView) compile(doc *awsDocument, from awsRule) []*awsRule {
	if doc == nil {
		return nil
	}
	if doc.Unreadable {
		v.b.note(noteAWSUnreadable)
	}
	var out []*awsRule
	for i := range doc.Statements {
		r := from
		r.awsStatement, r.number, r.variables = &doc.Statements[i], i+1, doc.Variables
		if !v.b.spend(1 + len(r.Actions) + len(r.NotActions) + len(r.Resources) + len(r.NotResources) + len(r.Conditions)) {
			break
		}
		for _, pattern := range r.Actions {
			r.about.add(v.mask(pattern))
		}
		if len(r.NotActions) > 0 {
			var but awsMask
			for _, pattern := range r.NotActions {
				but.add(v.mask(pattern))
			}
			for n := range awsActions {
				if n != awsEverything && !but.has(n) {
					r.about.set(n)
				}
			}
		}
		if r.Deny {
			r.about.set(awsEverything) // it takes something away from everything
		}
		if r.about == (awsMask{}) {
			continue
		}
		for j := range r.Resources {
			r.Resources[j] = completeARN(r.Resources[j])
		}
		for j := range r.NotResources {
			r.NotResources[j] = completeARN(r.NotResources[j])
		}
		for j := range r.Conditions {
			r.tests = append(r.tests, newAWSTest(&r.Conditions[j]))
		}
		out = append(out, &r)
	}
	return out
}

// mask gives the actions that a pattern stands for.
func (v *awsView) mask(pattern string) awsMask {
	pattern = strings.ToLower(pattern)
	if pattern == "*:*" {
		pattern = "*" // the same with the service written out
	}
	m, ok := v.masks[pattern]
	if !ok {
		for n, name := range awsActions {
			if v.b.like(pattern, strings.ToLower(name)) {
				m.set(n)
			}
		}
		v.masks[pattern] = m
	}
	return m
}

// completeARN adds the fields that a short ARN in a policy leaves out.
func completeARN(s string) string {
	if n := strings.Count(s, ":"); n < 5 && strings.HasPrefix(s, "arn:") {
		return s + strings.Repeat(":*", 5-n)
	}
	return s
}

// awsAsk is one question about an identity.
type awsAsk struct {
	action   int
	resource string // an ARN, a pattern for many ARNs, or "*" for an action that has no resource
	// some says that one of the pattern is enough, because the caller chooses the name of what
	// it creates. Without it the answer is about each of them.
	some    bool
	given   bool                // a trust policy names the identity, so that only limits count
	user    bool                // with given: it is a user, whom a missing allow in the boundary does not limit
	loose   bool                // as if the conditions had the values that allow the most
	context map[string][]string // values of condition keys, in lower case; no value: the key is absent
}

// awsReason is what an answer rests on. It becomes a text only when an edge needs it.
type awsReason struct {
	rule     *awsRule
	action   int
	resource string
	cond     *awsCondition
	text     string // the whole text when there is no rule
	open     bool
}

// awsVerdict is the answer to a question.
type awsVerdict struct {
	answer   answer
	mixed    bool // it is not the same for all that the pattern stands for; the answer is unknown then
	verified bool
	by       []awsReason
	blocked  *awsReason // what takes away a right that a policy gives
	part     bool       // with some: it holds for a part of the names only
}

// and gives the answer when both are needed.
func (a awsVerdict) and(b awsVerdict) awsVerdict {
	if a.answer == no {
		return a
	}
	if b.answer == no {
		return b
	}
	return awsVerdict{
		answer: min(a.answer, b.answer), mixed: a.mixed || b.mixed, verified: a.verified && b.verified,
		by: slices.Concat(a.by, b.by), part: a.part || b.part,
	}
}

// or gives the better one of two alternatives.
func (a awsVerdict) or(b awsVerdict) awsVerdict {
	rank := func(x awsVerdict) int {
		switch {
		case x.answer == yes && x.verified:
			return 5
		case x.answer == yes:
			return 4
		case x.mixed:
			return 3
		case x.answer == unknown:
			return 2
		case x.blocked != nil:
			return 1
		}
		return 0
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// ask evaluates one question. Of the managed policies that somebody can attach, two give every
// right, so a condition has to keep out both.
func (v *awsView) ask(s *awsSubject, q awsAsk) awsVerdict {
	out := v.answer(s, q)
	if out.answer != yes && strings.HasPrefix(awsActions[q.action], "iam:Attach") {
		q.context = maps.Clone(q.context)
		if q.context == nil {
			q.context = map[string][]string{}
		}
		q.context["iam:policyarn"] = []string{"arn:" + s.partition + ":iam::aws:policy/IAMFullAccess"}
		out = out.or(v.answer(s, q))
	}
	return out
}

// answer takes evidence of the simulator first, then an allow of the identity itself, then
// everything that can take it away. No limit ever gives a right.
func (v *awsView) answer(s *awsSubject, q awsAsk) awsVerdict {
	var maybe *awsReason
	if list := s.decided[q.action]; len(list) > 0 {
		out, open, final := v.simulated(list, s, &q)
		if final {
			return v.withValues(out, s, q)
		}
		if out.verified { // the simulator has looked at the boundary and the organization
			v.denials(&out, s, &q, q.resource)
			return v.withValues(out, s, q)
		}
		maybe = open
	}
	if q.given {
		return v.limits(awsVerdict{answer: yes}, s, &q, q.resource)
	}
	var out awsVerdict
	if !q.some {
		if out = v.allowed(s.rules, s, &q, q.resource); out.answer != no {
			out = v.limits(out, s, &q, q.resource)
		}
	} else {
		// A limit may take away the names that one statement allows and leave those of another.
		for r, patterns := range allowing(s.rules, q.action) {
			one := v.allows(r, patterns, s, &q, q.resource)
			if one.answer == no {
				continue
			}
			if out = out.or(v.limits(one, s, &q, v.narrow(patterns, r, s, &q))); out.answer == yes && !out.part || !v.b.spend(1) {
				break
			}
		}
	}
	if out.answer == no && out.blocked == nil && maybe != nil {
		return v.limits(awsVerdict{answer: unknown, by: []awsReason{*maybe}}, s, &q, q.resource)
	}
	return out
}

// withValues compares an answer of the simulator with the policies. Its output does not say which
// values it was given for the conditions, and it does not tell when a policy of the organization
// wanted one. So it does not settle what depends on a value that only the request has.
func (v *awsView) withValues(out awsVerdict, s *awsSubject, q awsAsk) awsVerdict {
	if out.mixed {
		return out // the question comes again for each resource
	}
	plain := *s
	plain.decided = nil
	own := v.answer(&plain, q)
	switch own.answer {
	case no:
		if q.loose = true; out.answer != no && v.answer(&plain, q).answer != no {
			return own
		}
	case unknown:
		if open := slices.DeleteFunc(slices.Clone(own.by), func(r awsReason) bool { return r.cond == nil || awsSimulated(r.cond.Key) }); len(open) > 0 {
			return awsVerdict{answer: unknown, by: slices.Concat(out.by, open), part: out.part}
		}
	}
	return out
}

// awsSimulated tells whether the simulator fills in a condition key itself.
func awsSimulated(key string) bool {
	switch key = strings.ToLower(key); key {
	case "aws:userid", "aws:username":
		return true
	}
	return strings.HasPrefix(key, "aws:principal") && !strings.HasPrefix(key, "aws:principaltag/")
}

// allowing walks the allows for an action, each resource of a statement by itself. With
// NotResource there is only one step, without a pattern.
func allowing(rules []*awsRule, action int) iter.Seq2[*awsRule, []string] {
	return func(yield func(*awsRule, []string) bool) {
		for _, r := range rules {
			if r.Deny || !r.about.has(action) {
				continue
			}
			if len(r.NotResources) > 0 && !yield(r, nil) {
				return
			}
			for i := range r.Resources {
				if !yield(r, r.Resources[i:i+1]) {
					return
				}
			}
		}
	}
}

// narrow gives the names that a statement allows of those that the caller can choose from.
func (v *awsView) narrow(patterns []string, r *awsRule, s *awsSubject, q *awsAsk) string {
	if len(patterns) == 0 {
		return q.resource
	}
	pattern := patterns[0]
	if r.variables {
		pattern, _ = v.expand(pattern, s, q)
	}
	if v.contains(pattern, q.resource) {
		return q.resource
	}
	have, want := strings.SplitN(q.resource, ":", 6), strings.SplitN(pattern, ":", 6)
	if len(have) != 6 || len(want) != 6 {
		return pattern
	}
	for i := range have {
		if !v.contains(want[i], have[i]) {
			have[i] = want[i]
		}
	}
	return strings.Join(have, ":")
}

// limits applies everything that can take a right away.
func (v *awsView) limits(out awsVerdict, s *awsSubject, q *awsAsk, resource string) awsVerdict {
	if v.denials(&out, s, q, resource) {
		return out
	}
	if s.limit != nil && !q.user {
		if s.limit.missing {
			out = out.and(awsOpen(s.limit.name + ": the exports do not have its document"))
		} else if !v.within(&out, s.limit.rules, s, q, resource, s.limit.name) {
			return out
		}
	}
	for _, level := range s.levels {
		if level.complete && !v.within(&out, level.rules, s, q, resource, "the service control policies of "+level.name) {
			return out
		}
	}
	return out
}

// denials applies the denies of every layer. It reports true when one takes the right away.
func (v *awsView) denials(out *awsVerdict, s *awsSubject, q *awsAsk, resource string) bool {
	if v.denied(out, s.rules, s, q, resource) || s.limit != nil && v.denied(out, s.limit.rules, s, q, resource) {
		return true
	}
	return slices.ContainsFunc(s.levels, func(level awsLevel) bool { return v.denied(out, level.rules, s, q, resource) })
}

// simulated looks for an answer of the policy simulator. A decision about "*" was made
// without a resource: it says that a policy allows or denies all, but not that nothing is
// allowed, and a deny for one resource does not show in it. A deny with NotResource shows in it
// and need not be about this one.
func (v *awsView) simulated(list []awsDecision, s *awsSubject, q *awsAsk) (out awsVerdict, maybe *awsReason, final bool) {
	out = awsVerdict{answer: yes}
	single := false
	for _, d := range list {
		same, about := d.Resource == q.resource, &awsReason{text: "policy simulation: " + d.Decision + " for " + awsActions[q.action] + " on " + d.Resource}
		allowed := d.Decision == "allowed"
		if !v.b.spend(1) {
			break
		}
		if !same && d.Resource != "*" {
			single = true
			same = q.some && allowed && v.b.like(q.resource, d.Resource)
			if !same {
				continue
			}
		}
		switch {
		case len(d.Missing) > 0:
			if allowed {
				about.text += ", which depends on " + strings.Join(d.Missing[:min(3, len(d.Missing))], ", ")
				about.open = true
				maybe = about
			}
		case allowed && same:
			return awsVerdict{answer: yes, verified: true, by: []awsReason{*about}, part: d.Resource != q.resource}, nil, true
		case allowed:
			out.verified, out.by = true, []awsReason{*about}
		case d.Decision == "explicitDeny" && !same && v.denies(s, q.action):
		case d.Decision == "explicitDeny" || same && !q.given:
			return awsVerdict{blocked: about}, nil, true
		}
	}
	if single && !q.some && strings.Contains(q.resource, "*") && q.resource != "*" {
		return awsVerdict{answer: unknown, mixed: true}, nil, true
	}
	return out, maybe, false
}

// denies tells whether a deny of an action is about all but some resources.
func (v *awsView) denies(s *awsSubject, action int) bool {
	if !v.b.spend(len(s.rules) / awsScanned) {
		return false
	}
	but := func(r *awsRule) bool { return r.Deny && r.about.has(action) && len(r.NotResources) > 0 }
	return slices.ContainsFunc(s.rules, but) || s.limit != nil && slices.ContainsFunc(s.limit.rules, but) ||
		slices.ContainsFunc(s.levels, func(l awsLevel) bool { return slices.ContainsFunc(l.rules, but) })
}

// awsScanned is how many statements about other actions are passed over in one step.
const awsScanned = 8

// allowed gives the best allow of a list of statements.
func (v *awsView) allowed(rules []*awsRule, s *awsSubject, q *awsAsk, resource string) (out awsVerdict) {
	if !v.b.spend(len(rules) / awsScanned) {
		return out
	}
	for _, r := range rules {
		if r.Deny || !r.about.has(q.action) {
			continue
		}
		if out = out.or(v.allows(r, r.Resources, s, q, resource)); out.answer == yes && !out.part {
			break
		}
	}
	return out
}

// allows gives what one statement allows with these of its resources.
func (v *awsView) allows(r *awsRule, patterns []string, s *awsSubject, q *awsAsk, resource string) awsVerdict {
	some, every, at := v.covers(r, patterns, s, q, resource)
	if some == no {
		return awsVerdict{}
	}
	c, open := v.conditions(r, s, q)
	if c == no {
		return awsVerdict{}
	}
	if every != some && !q.some {
		return awsVerdict{answer: unknown, mixed: true}
	}
	whole := every
	if q.some {
		whole = some
	}
	out := awsVerdict{answer: all(whole, c), by: append([]awsReason{{rule: r, action: q.action, resource: at}}, open...), part: every == no}
	if whole == unknown {
		out.by = append(out.by, awsReason{rule: r, action: q.action, resource: at, open: true})
	}
	return out
}

// denied applies the denies of a list of statements. It reports true when one takes the right
// away for certain.
func (v *awsView) denied(out *awsVerdict, rules []*awsRule, s *awsSubject, q *awsAsk, resource string) bool {
	if !v.b.spend(len(rules) / awsScanned) {
		*out = awsVerdict{}
		return true
	}
	for _, r := range rules {
		if !r.Deny || !r.about.has(q.action) {
			continue
		}
		some, every, at := v.covers(r, r.Resources, s, q, resource)
		if some == no {
			continue
		}
		c, open := v.conditions(r, s, q)
		switch {
		case c == no || every == no && q.some: // another name is still free
			continue
		case every != some && !q.some:
			out.answer, out.mixed = min(out.answer, unknown), true
			continue
		case all(every, c) == yes:
			*out = awsVerdict{blocked: &awsReason{rule: r, action: q.action, resource: at}}
			return true
		}
		if every == unknown {
			open = append(open, awsReason{rule: r, action: q.action, resource: at, open: true})
		}
		out.answer = min(out.answer, unknown)
		out.by = slices.Concat(out.by, open)
	}
	return false
}

// within applies a limit that has to allow the action as well. It reports false when it does
// not. Its allow is no ground of an edge, only what it leaves open is.
func (v *awsView) within(out *awsVerdict, rules []*awsRule, s *awsSubject, q *awsAsk, resource, name string) bool {
	limit := v.allowed(rules, s, q, resource)
	if limit.answer == no {
		*out = awsVerdict{blocked: &awsReason{text: name + " does not allow " + awsActions[q.action]}}
		return false
	}
	out.answer = min(out.answer, limit.answer)
	out.mixed, out.part = out.mixed || limit.mixed, out.part || limit.part
	for _, reason := range limit.by {
		if reason.open {
			out.by = append(slices.Clip(out.by), reason)
		}
	}
	return true
}

// covers tells whether a statement with these resources is about at least one of those that a
// pattern stands for, and whether it is about every one. For a single ARN both are the same.
func (v *awsView) covers(r *awsRule, patterns []string, s *awsSubject, q *awsAsk, resource string) (some, every answer, at string) {
	one := func(pattern string) (some, every answer) {
		state := yes
		if r.variables {
			pattern, state = v.expand(pattern, s, q)
		}
		if state == no || !v.meets(pattern, resource, q.some) {
			return no, no
		}
		if v.contains(pattern, resource) {
			return state, state
		}
		return state, no
	}
	if len(r.NotResources) > 0 {
		some, every = yes, yes
		for _, pattern := range r.NotResources {
			a, e := one(pattern)
			every, some = min(every, a.not()), min(some, e.not())
		}
		return some, every, "all but " + r.NotResources[0]
	}
	for _, pattern := range patterns { // a statement without a resource is about none
		a, e := one(pattern)
		if e > every || every == no && a > some {
			at = pattern
		}
		if some, every = max(some, a), max(every, e); every == yes {
			break
		}
	}
	return some, every, at
}

// contains tells whether every text of the pattern q is one of the pattern p.
func (v *awsView) contains(p, q string) bool {
	if p == "*" || p == q {
		return true
	}
	if strings.Contains(p, "?") && strings.Contains(q, "*") {
		return false // "?" stands for one character and not for any text
	}
	return v.b.like(p, q)
}

// meets tells whether a text exists that fits both patterns. The resource "*" is no pattern
// here: it stands for an action without a resource, for which only "*" counts. The names in a
// resource can be chosen freely when chosen is set, but they have no colon: a new role never
// fits a pattern for users.
func (v *awsView) meets(p, resource string, chosen bool) bool {
	if p == "*" {
		return true
	}
	if resource == "*" || !strings.Contains(resource, "*") {
		return v.b.like(p, resource)
	}
	if !strings.ContainsAny(p, "*?") {
		return v.b.like(resource, p)
	}
	a, _, _ := strings.Cut(strings.ReplaceAll(p, "?", "*"), "*")
	b, _, _ := strings.Cut(resource, "*")
	if !strings.HasPrefix(a, b) && !strings.HasPrefix(b, a) {
		return false
	}
	return v.b.spend(1+len(p)*len(resource)/16) && patternsMeet(p, resource, chosen)
}

// patternsMeet compares two patterns from their ends: row[j] says whether the rest of p and
// the rest of q from j on have a text in common. With noColon a "*" in q stands for no text
// with a colon in it.
func patternsMeet(p, q string, noColon bool) bool {
	row := make([]bool, len(q)+1)
	row[len(q)] = true
	for j := len(q) - 1; j >= 0 && q[j] == '*'; j-- {
		row[j] = true
	}
	for i := len(p) - 1; i >= 0; i-- {
		next := slices.Clone(row)
		row[len(q)] = p[i] == '*' && next[len(q)]
		for j := len(q) - 1; j >= 0; j-- {
			switch {
			case p[i] == '*':
				row[j] = next[j] || row[j+1]
			case q[j] == '*':
				row[j] = row[j+1] || next[j] && !(noColon && p[i] == ':')
			default:
				row[j] = (p[i] == '?' || q[j] == '?' || p[i] == q[j]) && next[j+1]
			}
		}
	}
	return row[0]
}

// expand puts in the values of policy variables. The answer is no when one has no value,
// because the element fits nothing then, and unknown when the exports do not say it.
func (v *awsView) expand(pattern string, s *awsSubject, q *awsAsk) (string, answer) {
	if !strings.Contains(pattern, "${") {
		return pattern, yes
	}
	var out strings.Builder
	state := yes
	for {
		before, rest, ok := strings.Cut(pattern, "${")
		out.WriteString(before)
		if !ok {
			return out.String(), state
		}
		name, after, ok := strings.Cut(rest, "}")
		if !ok {
			return "", no
		}
		pattern = after
		key, standard, hasStandard := strings.Cut(name, ",")
		switch key = strings.ToLower(strings.TrimSpace(key)); key {
		case "*", "?":
			out.WriteByte('?') // the character itself, and nothing longer
			continue
		case "$":
			out.WriteByte('$')
			continue
		}
		values, known := v.value(s, q, key)
		switch {
		case key == "aws:username" && s != nil && s.kind == "group":
			return "", no // each member has only the own name, which is no way to another user
		case !known:
			state = unknown
			out.WriteByte('*')
		case len(values) == 1:
			out.WriteString(values[0])
		case hasStandard:
			out.WriteString(strings.Trim(strings.TrimSpace(standard), "'"))
		default:
			return "", no
		}
	}
}

// value gives what is known of a condition key. Known without a value means that the request
// does not have the key.
func (v *awsView) value(s *awsSubject, q *awsAsk, key string) (values []string, known bool) {
	if values, known = q.context[key]; known {
		return values, true
	}
	switch key {
	case "aws:securetransport":
		return []string{"true"}, true
	case "aws:viaawsservice", "aws:principalisawsservice":
		return []string{"false"}, true
	case "aws:resourceaccount":
		p, _ := awsParts(q.resource)
		return []string{p[4]}, isAccount(p[4])
	}
	if s == nil {
		return nil, false
	}
	action := awsActions[q.action]
	switch key {
	case "aws:principalaccount":
		return []string{s.account}, true
	case "aws:principalorgid":
		org := v.units[s.account].Org
		return []string{org}, org != ""
	case "iam:policyarn": // the caller chooses, and only the widest policy counts
		if strings.HasPrefix(action, "iam:Attach") {
			return []string{"arn:" + s.partition + awsAdminPolicy}, true
		}
		return nil, !strings.HasPrefix(action, "iam:Detach")
	case "iam:permissionsboundary":
		switch {
		case strings.HasPrefix(action, "iam:Put") && strings.HasSuffix(action, "PermissionsBoundary"):
			return []string{"arn:" + s.partition + awsAdminPolicy}, true
		case strings.HasSuffix(action, "PermissionsBoundary") && s.limit != nil:
			return []string{s.limit.arn}, true
		}
		return nil, true // none, unless the question says so
	}
	switch s.kind {
	case "user":
		switch key {
		case "aws:username":
			return []string{s.name}, true
		case "aws:userid":
			return []string{s.id}, s.id != ""
		case "aws:principaltype":
			return []string{"User"}, true
		case "aws:principalarn":
			return []string{s.arn}, true
		}
	case "role":
		switch key {
		case "aws:username":
			return nil, true
		case "aws:principaltype":
			return []string{"AssumedRole"}, true
		case "aws:principalarn":
			return []string{s.arn}, true
		}
	}
	return nil, false
}

// awsTested is the cost of a condition. One that stays open is a reason, which is copied a few
// times on its way to an edge.
const awsTested = 4

// conditions evaluates all conditions of a statement, and gives those that stay open.
func (v *awsView) conditions(r *awsRule, s *awsSubject, q *awsAsk) (out answer, open []awsReason) {
	if out = yes; q.loose && len(r.tests) > 0 {
		return answerOf(!r.Deny), nil
	}
	if !v.b.spend(awsTested * len(r.tests)) {
		return unknown, nil
	}
	for i := range r.tests {
		t := &r.tests[i]
		switch v.test(r, t, s, q) {
		case no:
			return no, nil
		case unknown:
			out = unknown
			open = append(open, awsReason{rule: r, action: q.action, cond: t.awsCondition, open: true})
		}
	}
	return out, open
}

func (v *awsView) test(r *awsRule, t *awsTest, s *awsSubject, q *awsAsk) answer {
	values, known := v.value(s, q, t.key)
	if !known || t.Hidden {
		return unknown
	}
	if t.base == "null" {
		absent := len(values) == 0
		return answerOf(slices.ContainsFunc(t.Values, func(want string) bool { return strings.EqualFold(want, "true") == absent }))
	}
	if len(values) == 0 {
		switch {
		case t.ifExists:
			return yes
		case t.set == awsForAll && t.not:
			return unknown // the documentation contradicts itself here
		case t.set == awsForAll:
			return yes
		}
		return answerOf(t.not && t.set != awsForAny)
	}
	out := no
	if t.set == awsForAll {
		out = yes
	}
	for _, value := range values {
		one := no
		for _, want := range t.Values {
			if !v.b.spend(1) {
				return unknown
			}
			state := yes
			if r.variables {
				want, state = v.expand(want, s, q)
			}
			if t.key == "iam:passedtoservice" {
				want = awsService(want) // the values that the ways ask for have no region and no country
			}
			one = max(one, min(state, v.compare(t.base, want, value, state)))
		}
		if t.not {
			one = one.not()
		}
		if t.set == awsForAll {
			out = min(out, one)
		} else {
			out = max(out, one)
		}
	}
	return out
}

// compare compares one value of a request with one of a policy. An operator that does not fit
// the value never matches, and an operator that is not known leaves it open.
func (v *awsView) compare(base, want, value string, state answer) answer {
	switch base {
	case "stringequals", "binaryequals":
		if state == unknown {
			return unknown // a part of it has no known value
		}
		return answerOf(want == value)
	case "stringequalsignorecase", "bool":
		if state == unknown {
			return unknown
		}
		return answerOf(strings.EqualFold(want, value))
	case "stringlike":
		return answerOf(v.b.like(want, value))
	case "arnequals", "arnlike":
		return answerOf(v.arnLike(want, value))
	case "ipaddress":
		return answerOf(inNetwork(want, value))
	}
	parse := func(s string) (float64, bool) {
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	}
	relation, ok := strings.CutPrefix(base, "numeric")
	if !ok {
		if relation, ok = strings.CutPrefix(base, "date"); !ok {
			return unknown
		}
		parse = awsDate
	}
	x, ok := parse(value)
	y, ok2 := parse(want)
	if !ok || !ok2 {
		return no
	}
	switch relation {
	case "equals":
		return answerOf(x == y)
	case "lessthan":
		return answerOf(x < y)
	case "lessthanequals":
		return answerOf(x <= y)
	case "greaterthan":
		return answerOf(x > y)
	case "greaterthanequals":
		return answerOf(x >= y)
	}
	return unknown
}

// arnLike compares field by field, so that a wildcard does not run over a colon.
func (v *awsView) arnLike(pattern, arn string) bool {
	p, a := strings.SplitN(pattern, ":", 6), strings.SplitN(arn, ":", 6)
	if len(p) != 6 || len(a) != 6 {
		return v.b.like(pattern, arn)
	}
	for i := range p {
		if !v.b.like(p[i], a[i]) {
			return false
		}
	}
	return true
}

func inNetwork(network, address string) bool {
	a, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	if p, err := netip.ParsePrefix(network); err == nil {
		return p.Contains(a)
	}
	n, err := netip.ParseAddr(network)
	return err == nil && n == a
}

// awsDate reads a date in ISO 8601 or in seconds since 1970.
func awsDate(s string) (float64, bool) {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z07:00", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return float64(t.Unix()), true
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

// everything tells whether statements allow every action on every resource, without a
// condition and without any deny that could apply.
func (v *awsView) everything(rules []*awsRule, s *awsSubject) awsVerdict {
	q := awsAsk{action: awsEverything, resource: "*"}
	out := v.allowed(rules, s, &q, "*")
	if out.answer != yes || !v.free(rules, s, &q) {
		return awsVerdict{}
	}
	return out
}

// free tells whether no deny of a list can apply to the identity.
func (v *awsView) free(rules []*awsRule, s *awsSubject, q *awsAsk) bool {
	return !slices.ContainsFunc(rules, func(r *awsRule) bool {
		if !r.Deny {
			return false
		}
		c, _ := v.conditions(r, s, q)
		return c != no
	})
}

// administrator tells whether an identity has every right on everything, after all limits.
func (v *awsView) administrator(s *awsSubject) awsVerdict {
	out := v.everything(s.rules, s)
	if out.answer == no || s.limit != nil && !s.limit.open(v, s) {
		return awsVerdict{}
	}
	for _, level := range s.levels {
		if !v.free(level.rules, s, &awsAsk{}) || level.complete && v.everything(level.rules, s).answer == no {
			return awsVerdict{}
		}
	}
	return out
}

// String writes a reason for the output.
func (r *awsReason) String() string {
	if r.rule == nil {
		return r.text
	}
	name := strconv.Quote(r.rule.Sid)
	if r.rule.Sid == "" {
		name = strconv.Itoa(r.rule.number)
	}
	effect := ": Allow "
	if r.rule.Deny {
		effect = ": Deny "
	}
	out := r.rule.source + ", statement " + name + effect + awsActions[r.action] + r.text
	if r.resource != "" {
		out += " on " + r.resource
	}
	switch {
	case r.cond != nil:
		out += " if " + r.cond.text()
	case r.open:
		out += ", where a policy variable has no known value"
	}
	return out
}

func (c *awsCondition) text() string {
	out := c.Operator + " " + c.Key
	if c.Hidden {
		return out
	}
	const shown = 3
	if out += " = " + strings.Join(c.Values[:min(shown, len(c.Values))], ", "); len(c.Values) > shown {
		out += " and " + strconv.Itoa(len(c.Values)-shown) + " more"
	}
	return out
}

// grounds gives the numbers of reasons in the order in which an edge has room for them: what
// decides, what is open, then the rest.
func (v *awsView) grounds(reasons ...awsReason) []int32 {
	out := make([]int32, 0, len(reasons))
	add := func(r awsReason) {
		n, ok := v.texts[r]
		if !ok {
			n = v.b.addGround(ground{text: r.String(), open: r.open})
			v.texts[r] = n
		}
		if !v.b.spend(1+len(out)/16) || !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for i, r := range reasons {
		if i == 0 || r.open {
			add(r)
		}
	}
	for _, r := range reasons {
		add(r)
	}
	return out
}
