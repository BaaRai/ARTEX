package cloudgraph

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// gcpView is what the exports say about Google Cloud, prepared for questions.
type gcpView struct {
	numbers   map[string]string // number of a project -> its ID
	uids      map[string]string // unique ID of a service account -> its address
	accounts  map[string]gcpAccount
	areas     map[string]*gcpArea
	pools     map[string]gcpPool // by resource
	shut      map[string]bool    // pools all of whose known providers are off
	entrances []gcpEntrance
	clusters  map[string]gcpCluster
	roles     map[string]*gcpRights

	grants  []gcpGrant
	at      map[[2]string][]int32 // grants by member and resource
	of      map[string][]int32    // grants by member
	on      map[string][]int32    // grants by resource
	groups  map[string][]string   // the groups that list a member
	listed  map[string]bool       // groups whose members are known
	circles map[string][]string   // see gcpCircle
	owners  map[[2]string]bool    // member and resource: has the control of it, or of all projects in it

	guards map[string][]gcpGuard // deny policies by resource
	below  map[string][]string   // resources with a deny policy under this one

	halves  map[string]*gcpHalves // see gcpPairs
	both    map[[2]string]int32   // see gcpBoth
	classes map[[2]string]int32
	runs    map[string][]string    // the virtual machines that run with an account
	nodes   map[string][]*gcpNodes // by cluster
	named   map[string]bool        // principals that only a workload or a policy of their own names
}

// gcpArea is a project, a folder or an organization.
type gcpArea struct {
	name, number, parent string
	chain                []string // itself and what is above it
	children             []string
	has                  map[string][]int32 // of a project: nodes by class
	clusters, pods       bool               // a cluster is known, and one that gives its pods an identity
}

// gcpNodes is a node pool of a cluster.
type gcpNodes struct {
	node    int32
	pods    answer // pods without the network of the host get tokens of its service account
	account int32  // -1 when it is not known
	grounds []int32
}

// gcpEntrance is a provider of a workload identity pool that is on.
type gcpEntrance struct {
	name, pool string
	gcpProvider
}

type gcpRights struct {
	holds    map[string]bool // of gcpAsked only
	attaches []int           // the positions in gcpAttaches that ask for one of them
	unknown  bool            // the exports do not have the permissions
}

// gcpLimit is what a condition means for a binding.
type gcpLimit struct {
	state  answer
	text   string // shown behind the binding
	grants bool   // it limits only which roles may be granted
}

func (l *gcpLimit) at(perm string) answer {
	if l.grants && !strings.HasSuffix(perm, ".setIamPolicy") {
		return yes
	}
	return l.state
}

// gcpGrant is one member of a binding.
type gcpGrant struct {
	member, on string
	name       string // of the role
	role       *gcpRights
	limit      *gcpLimit
}

// gcpAreaKinds are the resources that others inherit from.
var gcpAreaKinds = map[string]string{"projects": "project", "folders": "folder", "organizations": "organization"}

func gcpAreaKind(resource string) string {
	kind, id, _ := strings.Cut(resource, "/")
	if id == "" || strings.Contains(id, "/") {
		return ""
	}
	return gcpAreaKinds[kind]
}

// maxGCPLevels bounds the hierarchy; Google allows ten levels of folders.
const maxGCPLevels = 16

func (b *builder) gcp() {
	v := &gcpView{
		numbers: map[string]string{}, uids: map[string]string{}, areas: map[string]*gcpArea{}, pools: map[string]gcpPool{}, shut: map[string]bool{},
		roles: map[string]*gcpRights{}, at: map[[2]string][]int32{}, of: map[string][]int32{}, on: map[string][]int32{}, groups: map[string][]string{},
		listed: map[string]bool{}, circles: map[string][]string{}, owners: map[[2]string]bool{}, guards: map[string][]gcpGuard{}, below: map[string][]string{},
		halves: map[string]*gcpHalves{}, both: map[[2]string]int32{}, classes: map[[2]string]int32{}, runs: map[string][]string{}, nodes: map[string][]*gcpNodes{}, named: map[string]bool{}, clusters: map[string]gcpCluster{},
	}
	b.gcpView = v
	policies := load[gcpPolicy](b.Collector, kindGCPPolicy)
	workloads := load[gcpWorkload](b.Collector, kindGCPWorkload)
	denies := load[gcpDeny](b.Collector, kindGCPDeny)
	b.gcpAreas(policies, workloads, denies)
	if len(v.areas) == 0 && len(policies) == 0 {
		return
	}
	b.gcpFederation()
	b.gcpGroups()
	b.gcpGrants(policies)
	b.gcpGuards(denies)

	b.gcpRuns(workloads)
	b.gcpMembers()
	b.gcpInside()
	b.gcpOwners()
	b.gcpSingles()
	for _, x := range b.gcpPrincipals() {
		if b.find(gcpMemberID(x)) >= 0 {
			b.gcpPairs(x)
			b.gcpWidens(x)
		}
	}
	b.gcpGaps(policies)
}

// Names.

// resource gives the one name that a resource has here: without the service in front, and
// with the ID of its project instead of the number.
func (v *gcpView) resource(name string) string {
	if full, ok := strings.CutPrefix(name, "//"); ok {
		_, path, _ := strings.Cut(full, "/")
		if kind, _, _ := strings.Cut(path, "/"); gcpAreaKinds[kind] == "" {
			return name
		}
		name = path
	}
	if _, account, ok := strings.Cut(name, "serviceAccounts/"); ok {
		return "serviceAccounts/" + v.address(account)
	}
	if rest, ok := strings.CutPrefix(name, "projects/"); ok {
		project, path, deeper := strings.Cut(rest, "/")
		name = "projects/" + cmp.Or(v.numbers[project], project)
		if deeper {
			name += "/" + path
		}
	}
	return name
}

// address gives the address of a service account, which can also be named by its unique ID.
func (v *gcpView) address(account string) string {
	return cmp.Or(v.uids[account], strings.ToLower(account))
}

const (
	gcpComputeDefault = "-compute@developer.gserviceaccount.com"
	gcpAppDefault     = "@appspot.gserviceaccount.com"
	gcpPodPool        = ".svc.id.goog"
	gcpPoolPrincipal  = "://iam.googleapis.com/"
	gcpAccountSet     = "principalSet://cloudresourcemanager.googleapis.com/"
)

// gcpProjectOf gives the ID or the number of the project that the address of a service
// account names, or "".
func gcpProjectOf(address string) string {
	if number, ok := strings.CutSuffix(address, gcpComputeDefault); ok {
		return number
	}
	name, domain, _ := strings.Cut(address, "@")
	if "@"+domain == gcpAppDefault {
		return name
	}
	project, ok := strings.CutSuffix(domain, ".iam.gserviceaccount.com")
	if !ok || gcpIsAgent(address) {
		return ""
	}
	return project
}

// gcpIsAgent tells whether Google itself runs with this service account.
func gcpIsAgent(address string) bool {
	name, domain, _ := strings.Cut(address, "@")
	if !strings.HasSuffix(domain, ".gserviceaccount.com") {
		return false
	}
	number, service := strings.CutPrefix(name, "service-")
	return service && gcpIsNumber(strings.TrimPrefix(number, "org-")) || strings.HasPrefix(domain, "gcp-sa-") || domain == "storage-transfer-service.iam.gserviceaccount.com" ||
		domain == "cloudservices.gserviceaccount.com" || domain == "cloudbuild.gserviceaccount.com" || domain == "system.gserviceaccount.com"
}

// member gives the one name that a principal has here, for the syntax of allow policies and
// that of deny policies. It is empty for one that nobody can be: it is deleted, or its pool
// is off. The convenience members of Cloud Storage, such as projectOwner:P, are left out too:
// no right over a bucket gives an identity.
func (v *gcpView) member(s string) string {
	kind, name, _ := strings.Cut(strings.TrimSpace(s), ":")
	switch kind {
	case "deleted", "projectOwner", "projectEditor", "projectViewer":
		return ""
	case "user", "group", "domain":
		return kind + ":" + strings.ToLower(name)
	case "serviceAccount":
		if strings.Contains(name, gcpPodPool+"[") {
			return kind + ":" + name
		}
		return kind + ":" + v.address(name)
	case "principal", "principalSet":
	default:
		return strings.TrimSpace(s)
	}
	name = strings.TrimPrefix(name, "//")
	for prefix, plain := range map[string]string{"goog/subject/": "user:", "goog/group/": "group:"} {
		if address, ok := strings.CutPrefix(name, prefix); ok {
			return plain + strings.ToLower(address)
		}
	}
	if name == "goog/public:all" {
		return "allUsers"
	}
	if account, ok := strings.CutPrefix(name, "iam.googleapis.com/projects/-/serviceAccounts/"); ok {
		return "serviceAccount:" + v.address(account)
	}
	if set, ok := strings.CutPrefix(name, "cloudresourcemanager.googleapis.com/"); ok {
		if area, ok := strings.CutSuffix(set, "/type/ServiceAccount"); ok {
			return gcpAccountSet + v.resource(area) + "/type/ServiceAccount"
		}
	}
	pool, rest := gcpPoolOf(kind + "://" + name)
	if pool == "" {
		return kind + "://" + name
	}
	pool = v.resource(pool)
	if v.pools[pool].Disabled {
		return ""
	}
	if project := gcpPodProject(pool); project != "" {
		if subject, ok := strings.CutPrefix(rest, "subject/ns/"); ok {
			space, account, _ := strings.Cut(subject, "/sa/")
			return gcpPodMember(project, space, account)
		}
		return kind + gcpPoolPrincipal + gcpPodSet(project) + "/" + rest // its number is not always known
	}
	return kind + gcpPoolPrincipal + pool + "/" + rest
}

// gcpPodMember is a service account of Kubernetes, by the project whose clusters share it.
func gcpPodMember(project, space, account string) string {
	return "serviceAccount:" + project + gcpPodPool + "[" + space + "/" + account + "]"
}

// gcpPodSet is the pool that all clusters of a project share.
func gcpPodSet(project string) string {
	return "projects/" + project + "/locations/global/workloadIdentityPools/" + project + gcpPodPool
}

// gcpPodProject gives the project of a pool for the pods of GKE, or "".
func gcpPodProject(pool string) string {
	project, ok := strings.CutSuffix(pool[strings.LastIndex(pool, "/")+1:], gcpPodPool)
	if !ok {
		return ""
	}
	return project
}

// gcpPoolOf takes a principal of a workload or workforce identity pool apart.
func gcpPoolOf(member string) (pool, rest string) {
	_, path, _ := strings.Cut(member, gcpPoolPrincipal)
	n := 5
	if strings.HasPrefix(path, "projects/") {
		n = 7
	}
	parts := strings.SplitN(path, "/", n)
	if len(parts) < n || !strings.HasSuffix(parts[n-3], "Pools") {
		return "", ""
	}
	return strings.Join(parts[:n-1], "/"), parts[n-1]
}

// project gives the project that a resource is in, as far as the exports know it. An area is
// its own.
func (v *gcpView) project(resource string) string {
	if v.areas[resource] != nil {
		return resource
	}
	if address, ok := strings.CutPrefix(resource, "serviceAccounts/"); ok {
		resource = "projects/" + cmp.Or(v.accounts[address].Project, gcpProjectOf(address))
	}
	parts := strings.SplitN(resource, "/", 3)
	if len(parts) < 2 {
		return ""
	}
	if key := v.resource(parts[0] + "/" + parts[1]); v.areas[key] != nil {
		return key
	}
	return ""
}

// chain gives a resource and everything that it inherits from.
func (v *gcpView) chain(resource string) []string {
	if a := v.areas[resource]; a != nil {
		return a.chain
	}
	if a := v.areas[v.project(resource)]; a != nil {
		return append([]string{resource}, a.chain...)
	}
	return []string{resource}
}

// Reading of what is kept.

func (b *builder) gcpAreas(policies map[string]gcpPolicy, workloads map[string]gcpWorkload, denies map[string]gcpDeny) {
	v := b.gcpView
	resources := load[gcpResource](b.Collector, kindGCPResource)
	accounts := load[gcpAccount](b.Collector, kindGCPAccount)
	for key, r := range inOrder(resources) {
		if id, ok := strings.CutPrefix(key, "projects/"); ok && r.Number != "" && r.Number != id {
			v.numbers[r.Number] = id
		}
	}
	for address, a := range inOrder(accounts) {
		if number, ok := strings.CutSuffix(address, gcpComputeDefault); ok && a.Project != "" && a.Project != number && v.numbers[number] == "" {
			v.numbers[number] = a.Project
		}
		if a.UniqueID != "" {
			v.uids[a.UniqueID] = strings.ToLower(address)
		}
	}
	v.accounts = accounts
	area := func(name string) *gcpArea {
		parts := strings.SplitN(v.resource(name), "/", 3)
		if len(parts) < 2 || gcpAreaKinds[parts[0]] == "" || parts[1] == "" {
			return &gcpArea{}
		}
		key := parts[0] + "/" + parts[1]
		if v.areas[key] == nil {
			v.areas[key] = &gcpArea{has: map[string][]int32{}}
		}
		return v.areas[key]
	}
	for key, r := range inOrder(resources) {
		a := area(key)
		a.name, a.parent = cmp.Or(a.name, r.Name), cmp.Or(a.parent, v.resource(r.Parent))
		area(r.Parent)
	}
	for key := range policies {
		area(key)
		if address, ok := strings.CutPrefix(v.resource(key), "serviceAccounts/"); ok {
			area("projects/" + gcpProjectOf(address))
			if gcpIsNumber(address) {
				b.note(gcpNoteUID)
			}
		}
	}
	for _, d := range denies {
		area(d.Resource)
	}
	for _, a := range accounts {
		area("projects/" + a.Project)
	}
	for key := range workloads {
		area(key)
	}
	for key, c := range inOrder(load[gcpCluster](b.Collector, kindGCPCluster)) {
		v.clusters[v.resource(key)] = c
		a := area("projects/" + c.Project)
		a.clusters, a.pods = true, a.pods || c.Pool != ""
	}
	for key, p := range inOrder(load[gcpPool](b.Collector, kindGCPPool)) {
		v.pools[v.resource(key)] = p
		area(key)
	}
	for key, a := range v.areas {
		if number, ok := strings.CutPrefix(key, "projects/"); ok && gcpIsNumber(number) {
			a.number = number // no ID starts with a digit
		}
	}
	for number, id := range inOrder(v.numbers) {
		if a := v.areas["projects/"+id]; a != nil {
			a.number = number
		}
	}
	v.link()
}

// link finds what each area inherits from. A chain without an end, such as a circle, is cut.
func (v *gcpView) link() {
	up := func(key string) (chain []string, ok bool) {
		for ; v.areas[key] != nil; key = v.areas[key].parent {
			if len(chain) > maxGCPLevels {
				return chain[:1], false
			}
			chain = append(chain, key)
		}
		return chain, true
	}
	var cut []string
	for key := range v.areas {
		if _, ok := up(key); !ok {
			cut = append(cut, key)
		}
	}
	for _, key := range cut {
		v.areas[key].parent = ""
	}
	for key, a := range inOrder(v.areas) {
		a.chain, _ = up(key)
		if parent := v.areas[a.parent]; parent != nil {
			parent.children = append(parent.children, key)
		}
	}
}

func (b *builder) gcpFederation() {
	v := b.gcpView
	known, on := map[string]bool{}, map[string]bool{}
	for name, p := range inOrder(load[gcpProvider](b.Collector, kindGCPProvider)) {
		pool, id, ok := strings.Cut(name, "/providers/")
		if !ok {
			continue
		}
		pool = v.resource(pool)
		known[pool] = true
		if p.Disabled || v.pools[pool].Disabled {
			continue
		}
		on[pool] = true
		v.entrances = append(v.entrances, gcpEntrance{name: name, pool: pool, gcpProvider: p})
		if p.Condition == "" && gcpSharedIssuers[p.Issuer] {
			b.expose(gcpOpenIssuer, pool+"/providers/"+id)
		}
	}
	for pool := range known {
		v.shut[pool] = !on[pool]
	}
}

func (b *builder) gcpGroups() {
	v := b.gcpView
	for address, g := range inOrder(load[gcpGroup](b.Collector, kindGCPGroup)) {
		group := "group:" + strings.ToLower(address)
		v.listed[group] = !g.Partial
		for _, s := range g.Members {
			if m := v.member(s); m != "" && b.spend(1) && (len(v.groups[m]) == 0 || v.groups[m][len(v.groups[m])-1] != group) {
				v.groups[m] = append(v.groups[m], group)
			}
		}
	}
	// Whoever may be in a group may be in those that have it as a member.
	for m := range inOrder(v.groups) {
		if !strings.HasPrefix(m, "group:") || v.listed[m] {
			continue
		}
		for _, above := range b.gcpCircle(m) {
			if v.listed[above] {
				v.listed[above] = false
			}
		}
	}
}

// gcpRole gives the rights of a role.
func (b *builder) gcpRole(name string) *gcpRights {
	v := b.gcpView
	if r := v.roles[name]; r != nil {
		return r
	}
	r := &gcpRights{holds: map[string]bool{}}
	v.roles[name] = r
	var kept gcpRole
	b.get(kindGCPRole, name, &kept)
	rights, shipped := gcpRoles[name]
	switch {
	case kept.Disabled:
	case kept.Listed:
		for _, perm := range kept.Permissions {
			r.add(gcpPlain(perm))
		}
	case shipped:
		for _, perm := range strings.Fields(rights) {
			r.add(perm)
		}
	case strings.HasPrefix(name, "roles/"):
		r.unknown = true
		b.note(gcpNoteRoles)
	default:
		r.unknown = true
		b.expose(gcpUnknownRole, name)
	}
	return r
}

func (r *gcpRights) add(perm string) {
	if !gcpAsked[perm] || r.holds[perm] {
		return
	}
	r.holds[perm] = true
	for i, a := range gcpAttaches {
		if slices.ContainsFunc(a.perms, func(either []string) bool { return slices.Contains(either, perm) }) && !slices.Contains(r.attaches, i) {
			r.attaches = append(r.attaches, i)
		}
	}
}

var (
	gcpUntil = regexp.MustCompile(`^\s*request\.time\s*<=?\s*timestamp\(\s*["']([^"']+)["']\s*\)\s*$`)
	gcpOnly  = regexp.MustCompile(`^\s*api\.getAttribute\(\s*["']iam\.googleapis\.com/modifiedGrantsByRole["']\s*,\s*\[\s*\]\s*\)\.hasOnly\(\s*\[([^\]]*)\]\s*\)\s*$`)
)

// gcpCondition says what a condition means, for the two forms that can be decided here.
func (b *builder) gcpCondition(expression string) *gcpLimit {
	if expression == "" {
		return &gcpLimit{state: yes}
	}
	if m := gcpUntil.FindStringSubmatch(expression); m != nil {
		if end, err := time.Parse(time.RFC3339, m[1]); err == nil {
			return &gcpLimit{state: answerOf(time.Now().Before(end)), text: ", until " + m[1]}
		}
	}
	if m := gcpOnly.FindStringSubmatch(expression); m != nil {
		limit := &gcpLimit{state: no, grants: true, text: ", limited to grants of roles that reach no identity"}
		for _, name := range strings.Split(m[1], ",") {
			if name = strings.Trim(name, " \t\r\n'\""); name == "" {
				continue
			}
			if role := b.gcpRole(name); role.unknown || len(role.holds) > 0 {
				limit.state, limit.text = unknown, ", limited to grants of these roles: "+clean(m[1], 2*maxLabel)
			}
		}
		return limit
	}
	return &gcpLimit{state: unknown, text: ", only if " + clean(expression, 2*maxLabel)} // each of its members shows it
}

func (b *builder) gcpGrants(policies map[string]gcpPolicy) {
	v := b.gcpView
	limits := map[string]*gcpLimit{}
	for key, policy := range inOrder(policies) {
		on := v.resource(key)
		if strings.HasPrefix(on, "//") {
			continue // no rule asks for anything there
		}
		if address, ok := strings.CutPrefix(on, "serviceAccounts/"); ok {
			v.named["serviceAccount:"+address] = true
		}
		if policy.Partial {
			b.note(gcpNotePartial)
		}
		for _, binding := range policy.Bindings {
			name := binding.Role
			if strings.HasPrefix(name, "projects/") {
				name = v.resource(name)
			}
			limit := limits[binding.Condition]
			if limit == nil {
				limit = b.gcpCondition(binding.Condition)
				limits[binding.Condition] = limit
			}
			role := b.gcpRole(name)
			for _, s := range binding.Members {
				if !b.spend(1) {
					return
				}
				b.gcpGrant(s, gcpGrant{on: on, name: name, role: role, limit: limit})
			}
		}
	}
}

func (b *builder) gcpGrant(s string, g gcpGrant) {
	v := b.gcpView
	g.member = v.member(s)
	if strings.HasPrefix(s, "deleted:") {
		b.expose(gcpDeletedMember, g.name+" on "+g.on)
	}
	if g.member == "" {
		return
	}
	b.gcpLook(&g)
	if len(g.role.holds) == 0 && !strings.Contains(g.name, "/roles/") { // a custom role can get more
		v.named[g.member] = true
		return
	}
	if !b.spend(500) { // for the room that it needs
		return
	}
	if pool, _ := gcpPoolOf(g.member); v.shut[pool] {
		g.limit = &gcpLimit{state: min(g.limit.state, unknown), text: g.limit.text + ", if the pool has a provider that is on: all that are known are off"}
	}
	i := int32(len(v.grants))
	v.grants = append(v.grants, g)
	v.at[[2]string{g.member, g.on}] = append(v.at[[2]string{g.member, g.on}], i)
	v.of[g.member] = append(v.of[g.member], i)
	v.on[g.on] = append(v.on[g.on], i)
}

// gcpLook reports what is worth a look at a single grant.
func (b *builder) gcpLook(g *gcpGrant) {
	area := gcpAreaKind(g.on) != ""
	what := g.name + " on " + g.on + " for " + g.member
	address, account := strings.CutPrefix(g.member, "serviceAccount:")
	agent := account && gcpIsAgent(address)
	basic := g.name == "roles/owner" || g.name == "roles/editor" || g.name == "roles/admin" || g.name == "roles/writer"
	if g.limit.state == no {
		return
	}
	if strings.HasPrefix(g.member, "all") && (area || strings.HasPrefix(g.on, "serviceAccounts/")) {
		b.expose(gcpPublic, what)
	}
	if area && !agent && g.name != "roles/owner" && g.name != "roles/admin" && (g.role.holds[gcpActAs] || g.role.holds[gcpToken] || g.role.holds[gcpNewKey] || g.role.holds[gcpShare]) {
		b.expose(gcpWide, what)
	}
	if basic && (strings.HasSuffix(address, gcpComputeDefault) || strings.HasSuffix(address, gcpAppDefault)) {
		b.expose(gcpStrongDefault, what)
	}
	if !agent && strings.HasPrefix(g.name, "roles/") && strings.HasSuffix(g.name, "erviceAgent") {
		b.expose(gcpAgentRole, what)
	}
}

// Who a member is.

// sets gives what a member belongs to directly.
func (v *gcpView) sets(m string) []string {
	out := slices.Clone(v.groups[m])
	kind, name, _ := strings.Cut(m, ":")
	switch kind {
	case "user":
		if _, domain, ok := strings.Cut(name, "@"); ok {
			out = append(out, "domain:"+domain)
		}
		return append(out, "allAuthenticatedUsers", "allUsers")
	case "group", "domain":
		return append(out, "allAuthenticatedUsers", "allUsers")
	case "serviceAccount":
		project, subject, pod := strings.Cut(name, gcpPodPool+"[")
		if !pod {
			for _, area := range v.chain(v.project("serviceAccounts/" + name)) {
				out = append(out, gcpAccountSet+area+"/type/ServiceAccount")
			}
			return append(out, "allAuthenticatedUsers", "allUsers")
		}
		space, _, _ := strings.Cut(subject, "/")
		set := "principalSet" + gcpPoolPrincipal + gcpPodSet(project)
		return append(out, set+"/namespace/"+space, set+"/*", "allUsers")
	case "principal", "principalSet":
		if pool, rest := gcpPoolOf(m); pool != "" && rest != "*" {
			out = append(out, "principalSet"+gcpPoolPrincipal+pool+"/*")
		}
		return append(out, "allUsers")
	case "allAuthenticatedUsers":
		return append(out, "allUsers")
	}
	return out
}

// maxGCPSets is how many groups and sets one member may be in. Google allows 2,000 groups.
const maxGCPSets = 4096

// gcpCircle gives a member and everything that it belongs to, itself first. What any of them has,
// the member has.
func (b *builder) gcpCircle(m string) []string {
	v := b.gcpView
	if have, ok := v.circles[m]; ok {
		return have
	}
	out, seen := []string{m}, map[string]bool{m: true}
	for i := 0; i < len(out); i++ {
		for _, set := range v.sets(out[i]) {
			if !b.spend(2) {
				break
			}
			if seen[set] || !b.spend(64) {
				continue
			}
			if len(out) >= maxGCPSets {
				b.cut[fullWork] = true
				break
			}
			seen[set] = true
			out = append(out, set)
		}
	}
	v.circles[m] = out
	return out
}

// gcpMany tells whether a member stands for many principals that nobody listed.
func gcpMany(m string) bool {
	return strings.HasPrefix(m, "all") || strings.HasPrefix(m, "domain:") || strings.HasPrefix(m, "principalSet:")
}

// gcpAnyone tells whether a member is everybody.
func gcpAnyone(m string) bool { return m == "allUsers" || m == "allAuthenticatedUsers" }

// Deny policies.

// gcpGuard is a deny policy, with the rules that touch a permission of gcpAsked.
type gcpGuard struct {
	name  string
	rules []gcpGuardRule
}

type gcpGuardRule struct {
	who, except gcpCrowd
	perms       map[string]bool
	tagged      bool // it has a condition, which only tags of resources can decide
}

// gcpCrowd is a list of principals.
type gcpCrowd struct {
	names  map[string]bool
	partly map[string]bool // groups and sets that have one of the names in them
	vague  bool            // it has a group or a set whose members are not known
}

func (b *builder) gcpCrowd(list []string) gcpCrowd {
	v := b.gcpView
	c := gcpCrowd{names: map[string]bool{}, partly: map[string]bool{}}
	for _, s := range list {
		m := v.member(s)
		if m == "" {
			continue
		}
		c.names[m] = true
		pool, _ := gcpPoolOf(m)
		c.vague = c.vague || strings.HasPrefix(m, "group:") && !v.listed[m] || strings.HasPrefix(m, "principalSet:") && pool == "" && !strings.Contains(m, "/type/Service")
		for _, set := range b.gcpCircle(m)[1:] {
			if !b.spend(1) {
				break
			}
			c.partly[set] = c.partly[set] || !gcpAnyone(set)
		}
	}
	return c
}

func (c *gcpCrowd) has(circle []string) answer {
	for _, m := range circle {
		if c.names[m] {
			return yes
		}
	}
	if c.partly[circle[0]] || c.vague && !gcpAnyone(circle[0]) {
		return unknown
	}
	return no
}

func (b *builder) gcpGuards(denies map[string]gcpDeny) {
	v := b.gcpView
	if len(denies) == 0 {
		b.note(gcpNoteNoDeny)
	}
	for name, d := range inOrder(denies) {
		if d.Unread {
			b.note(gcpNoteUnread)
			continue
		}
		guard, on := gcpGuard{name: name[strings.LastIndex(name, "/")+1:]}, v.resource(d.Resource)
		for _, r := range d.Rules {
			rule := gcpGuardRule{perms: map[string]bool{}, tagged: r.Condition != ""}
			for perm := range gcpAsked {
				if b.gcpNames(r.Permissions, perm) && !b.gcpNames(r.ExceptPermissions, perm) {
					rule.perms[perm] = true
				}
			}
			if len(rule.perms) > 0 {
				rule.who, rule.except = b.gcpCrowd(r.Principals), b.gcpCrowd(r.ExceptPrincipals)
				guard.rules = append(guard.rules, rule)
			}
		}
		if len(guard.rules) == 0 {
			continue
		}
		if v.guards[on] == nil {
			for _, above := range v.chain(on)[1:] {
				v.below[above] = append(v.below[above], on)
			}
		}
		v.guards[on] = append(v.guards[on], guard)
	}
}

// gcpNames tells whether a list of a deny policy has a permission, also with a wildcard.
func (b *builder) gcpNames(list []string, perm string) bool {
	return slices.ContainsFunc(list, func(pattern string) bool { return b.like(gcpPlain(pattern), perm) })
}

// gcpDeniedAt says whether a deny policy of exactly this resource takes the permission away,
// and which one.
func (b *builder) gcpDeniedAt(m, on, perm string) (answer, int32) {
	state, by := no, int32(0)
	for _, guard := range b.gcpView.guards[on] {
		for i := range guard.rules {
			rule := &guard.rules[i]
			if !rule.perms[perm] || !b.spend(4) {
				continue
			}
			circle := b.gcpCircle(m)
			hit := all(rule.who.has(circle), rule.except.has(circle).not())
			if hit == no {
				continue
			}
			what := "deny policy " + guard.name + " on " + on
			switch {
			case hit == unknown:
				what += " may apply: check who is in the groups and sets that it names"
			case rule.tagged:
				what += " applies unless its condition on tags is false for the resource"
			case b.gcpAllowed(m, on, gcpDenyUpdate).state == yes || b.gcpAllowed(m, on, gcpDenyDelete).state == yes:
				what += " applies, but the same principal may change it: check that this right is meant"
			default:
				return yes, b.ground(what)
			}
			state, by = unknown, b.open(what)
		}
	}
	return state, by
}

func (b *builder) gcpDenied(m, on, perm string) (answer, int32) {
	state, by := no, int32(0)
	if len(b.gcpView.guards) == 0 {
		return state, by
	}
	for _, r := range b.gcpView.chain(on) {
		if s, guard := b.gcpDeniedAt(m, r, perm); s > state {
			state, by = s, guard
		}
	}
	return state, by
}

// Questions.

// gcpRight is the answer to a question for permissions, with what it rests on.
type gcpRight struct {
	state  answer
	perms  []string
	grants []*gcpGrant // one for each of perms
	guard  int32       // the deny policy that takes it away, or that may
}

func (r gcpRight) and(s gcpRight) gcpRight {
	guard := r.guard
	if guard == 0 || s.guard != 0 && s.state < r.state {
		guard = s.guard
	}
	if r.state == no && r.guard == 0 || s.state == no && s.guard == 0 {
		guard = 0 // one is missing anyway
	}
	return gcpRight{all(r.state, s.state), slices.Concat(r.perms, s.perms), slices.Concat(r.grants, s.grants), guard}
}

// gcpAllowed answers for the allow policies alone: that of the resource and all above it.
func (b *builder) gcpAllowed(m, on, perm string) gcpRight {
	v := b.gcpView
	best := gcpRight{}
	for _, id := range b.gcpCircle(m) {
		if !b.spend(1) || len(v.of[id]) == 0 {
			continue
		}
		for _, r := range v.chain(on) {
			if !b.spend(4) {
				return gcpRight{}
			}
			for _, i := range v.at[[2]string{id, r}] {
				g := &v.grants[i]
				if b.spend(1) && g.role.holds[perm] && g.limit.at(perm) > best.state {
					best = gcpRight{state: g.limit.at(perm), perms: []string{perm}, grants: []*gcpGrant{g}}
				}
			}
			if best.state == yes {
				return best
			}
		}
	}
	return best
}

// gcpHolds answers whether a member has a permission on a resource. A denied one is no, with
// the deny policy as guard.
func (b *builder) gcpHolds(m, on, perm string) gcpRight {
	r := b.gcpAllowed(m, on, perm)
	if r.state != no {
		denied, guard := b.gcpDenied(m, on, perm)
		r.state, r.guard = all(r.state, denied.not()), guard
	}
	return r
}

// gcpHoldsAll answers for one permission of each element together.
func (b *builder) gcpHoldsAll(m, on string, perms [][]string) gcpRight {
	out := gcpRight{state: yes}
	for _, either := range perms {
		best := gcpRight{}
		for _, perm := range either {
			if r := b.gcpHolds(m, on, perm); r.state > best.state || best.guard == 0 && r.guard != 0 && best.state == no {
				best = r
			}
		}
		out = out.and(best)
	}
	return out
}

// gcpGround gives the ground of an edge from x that rests on a grant.
func (b *builder) gcpGround(x string, g *gcpGrant, perm string) int32 {
	text := "policy of " + g.on + ": " + g.name
	if g.member != x {
		text += " for " + g.member
	}
	text += g.limit.text
	if g.limit.at(perm) == unknown {
		return b.open(text)
	}
	return b.ground(text)
}

func (b *builder) gcpGroundsOf(x string, r gcpRight) []int32 {
	out := []int32{r.guard}
	for i, g := range r.grants {
		out = append(out, b.gcpGround(x, g, r.perms[i]))
	}
	return out
}

// gcpTwice tells whether the grants belong to another member that has the whole right by
// itself, so that the way through that member says the same.
func (b *builder) gcpTwice(x string, grants []*gcpGrant) bool {
	has := func(m string) bool {
		return slices.ContainsFunc(grants, func(g *gcpGrant) bool { return g.member == m })
	}
	if has(x) {
		return false
	}
	return slices.ContainsFunc(grants, func(one *gcpGrant) bool {
		circle := b.gcpCircle(one.member)
		return !slices.ContainsFunc(grants, func(g *gcpGrant) bool { return !slices.Contains(circle, g.member) })
	})
}

// gcpOwned tells whether a member has the control of a resource already, see gcpOwners.
func (b *builder) gcpOwned(m, on string) bool {
	v := b.gcpView
	if len(v.owners) == 0 {
		return false
	}
	for _, id := range b.gcpCircle(m) {
		if !b.spend(1) {
			break
		}
		for _, r := range v.chain(on) {
			if v.owners[[2]string{id, r}] {
				return true
			}
		}
	}
	return false
}

// Nodes.

// gcpMember gives the node of a principal, made when it is new.
func (b *builder) gcpMember(m string) int32 {
	id := gcpMemberID(m)
	if i := b.find(id); i >= 0 || m == "" {
		return i
	}
	v := b.gcpView
	kind, name, _ := strings.Cut(m, ":")
	n := node{id: id, provider: GCP, kind: kind, name: name, start: startPerson}
	project, class := "", ""
	pool, rest := gcpPoolOf(m)
	switch {
	case gcpAnyone(m):
		n.kind, n.name, n.start = "everyone", m, startPublic
	case kind == "user" || kind == "group" || kind == "domain":
	case strings.HasPrefix(m, gcpAccountSet):
		n.kind, n.start = "set of service accounts", startRobot
	case kind == "serviceAccount" && strings.Contains(name, gcpPodPool+"["):
		id, _, _ := strings.Cut(name, gcpPodPool+"[")
		n.kind, n.start, project, class = "kubernetes service account", startWorkload, v.resource("projects/"+id), gcpPods
	case kind == "serviceAccount":
		n.kind, n.start, project, class = "service account", startRobot, v.project("serviceAccounts/"+name), gcpAccounts
		switch {
		case gcpIsAgent(name):
			n.kind, n.start, class = "service agent", startNone, ""
		case v.accounts[name].Disabled:
			n.start, class = startNone, gcpDisabled
		case project == "":
			n.start = startOutside
		}
	case strings.HasPrefix(pool, "projects/") && gcpPodProject(pool) != "":
		n.kind, n.name, n.start, project, class = "set of kubernetes service accounts", gcpPodProject(pool)+gcpPodPool+"/"+rest, startWorkload, v.project(pool), gcpPods
	case strings.HasPrefix(pool, "projects/"):
		n.kind, n.start, project, class = "external identity", startOutside, v.project(pool), gcpIdentities
		if rest == "*" && slices.ContainsFunc(v.entrances, func(e gcpEntrance) bool { return e.pool == pool && e.Condition == "" && gcpSharedIssuers[e.Issuer] }) {
			n.start = startPublic // every tenant of the issuer
		}
	case pool == "":
		n.kind, n.name, n.start = "principal", m, startOutside
	}
	n.place = strings.TrimPrefix(project, "projects/")
	i := b.node(n)
	if a := v.areas[project]; a != nil && class != "" && i >= 0 && !(class == gcpPods && a.clusters && !a.pods) {
		a.has[class] = append(a.has[class], i)
	}
	return i
}

// gcpPrincipals gives every member that an export names.
func (b *builder) gcpPrincipals() []string {
	v := b.gcpView
	out := maps.Clone(v.named)
	for m := range v.of {
		out[m] = true
	}
	for m := range v.groups {
		out[m] = true
	}
	for group := range v.listed {
		out[group] = true
	}
	for address := range v.accounts {
		out["serviceAccount:"+strings.ToLower(address)] = true
	}
	return slices.Sorted(maps.Keys(out))
}

// gcpMembers makes the nodes of all areas and principals and says who belongs to what.
func (b *builder) gcpMembers() {
	v := b.gcpView
	for key, a := range inOrder(v.areas) {
		name := key
		if a.name != "" {
			name += " (" + a.name + ")"
		}
		_, id, _ := strings.Cut(key, "/")
		b.target(b.node(node{id: gcpControlID(key), provider: GCP, kind: gcpAreaKind(key), name: name, place: id}))
	}
	members := b.gcpPrincipals()
	for _, m := range members {
		b.gcpMember(m)
	}
	for _, m := range members {
		if strings.HasPrefix(m, "group:") && !v.listed[m] {
			b.note(gcpNoteGroups)
		}
		for _, set := range v.sets(m) {
			if to := b.find(gcpMemberID(set)); to >= 0 && !gcpAnyone(set) && b.spend(1) {
				b.edge(b.gcpMember(m), to, gcpBelongs, false, b.ground("belongs to "+set))
			}
		}
	}
}

const gcpAllScopes = "https://www.googleapis.com/auth/cloud-platform"

// gcpRuns makes the nodes of all workloads, with the service accounts that they run with.
func (b *builder) gcpRuns(workloads map[string]gcpWorkload) {
	v := b.gcpView
	for name, w := range inOrder(workloads) {
		key := v.resource(name)
		project := v.project(key)
		n := node{id: "gcp:" + key, provider: GCP, kind: w.Kind, name: w.Name, place: strings.TrimPrefix(project, "projects/"), start: startWorkload}
		if w.State == "terminated" || w.State == "stopped" || w.State == "suspended" {
			n.start = startNone
		}
		i := b.node(n)
		machine := w.Kind == "compute instance" || w.Kind == "node pool"
		pool := &gcpNodes{node: i, account: -1}
		if w.Cluster != "" {
			cluster := v.resource(w.Cluster)
			pool.pods = v.exposes(cluster, w.Metadata)
			v.nodes[cluster] = append(v.nodes[cluster], pool)
		}
		address, a := v.address(w.Account), v.areas[project]
		if a == nil || i < 0 {
			continue
		}
		if address == gcpDefaultAccount {
			address = ""
			if a.number != "" {
				address = a.number + gcpComputeDefault
			} else {
				b.note(gcpNoteDefault)
			}
		}
		if address == "" {
			continue
		}
		v.named["serviceAccount:"+address] = true
		a.has[gcpWorkloads] = append(a.has[gcpWorkloads], i)
		if machine {
			a.has[gcpInstances] = append(a.has[gcpInstances], i)
			v.runs[address] = append(v.runs[address], key)
		}
		if v.accounts[address].Disabled {
			continue
		}
		grounds := []int32{b.ground(w.Kind + " " + key + " runs with " + address)}
		if machine && !slices.Contains(w.Scopes, gcpAllScopes) {
			grounds = append(grounds, b.open("its access scopes do not include cloud-platform: check which services its tokens reach"))
		}
		if w.Assumed {
			grounds = append(grounds, b.open("the export names no service account for it: check whether it runs with the default one"))
		}
		pool.account, pool.grounds = b.gcpMember("serviceAccount:"+address), grounds
		b.edge(i, pool.account, gcpRunsWith, false, grounds...)
	}
}

// exposes tells whether the nodes of a cluster with this metadata setting give the tokens
// of their service account to every pod.
func (v *gcpView) exposes(cluster, metadata string) answer {
	c, known := v.clusters[cluster]
	switch {
	case metadata == "gce_metadata" || known && c.Pool == "":
		return yes
	case metadata == "gke_metadata":
		return no
	}
	return unknown
}

// gcpClass gives the node for all resources of a class under a resource, made when it is
// asked for. It is -1 when there are none.
func (b *builder) gcpClass(class, on string) int32 {
	v := b.gcpView
	a := v.areas[on]
	if a == nil {
		return b.gcpSingle(class, on)
	}
	kind := gcpAreaKind(on)
	if class == kind+"s" { // an area itself
		return b.find(gcpControlID(on))
	}
	key := [2]string{class, on}
	if i, ok := v.classes[key]; ok {
		return i
	}
	below := slices.Clone(a.has[class])
	for _, child := range a.children {
		if i := b.gcpClass(class, child); i >= 0 {
			below = append(below, i)
		}
	}
	v.classes[key] = -1
	if name := gcpClassNames[class]; name != "" && len(below) > 0 {
		i := b.node(node{id: "gcp:" + class + ":" + on, provider: GCP, kind: "group of resources", name: name + on, place: strings.TrimPrefix(on, "projects/")})
		for _, to := range below {
			b.edge(i, to, gcpStands, false)
		}
		v.classes[key] = i
	}
	return v.classes[key]
}

// gcpSingle is gcpClass for a resource that is no area.
func (b *builder) gcpSingle(class, on string) int32 {
	v := b.gcpView
	if address, ok := strings.CutPrefix(on, "serviceAccounts/"); ok {
		if v.accounts[address].Disabled == (class == gcpDisabled) && (class == gcpAccounts || class == gcpDisabled) {
			return b.find(gcpMemberID("serviceAccount:" + address))
		}
		return -1
	}
	if class == gcpInstances {
		return b.find("gcp:" + on)
	}
	return -1
}

// Edges.

// gcpInside gives the control of an area to what is in it.
func (b *builder) gcpInside() {
	v := b.gcpView
	for key, a := range inOrder(v.areas) {
		control := b.find(gcpControlID(key))
		for _, child := range a.children {
			b.edge(control, b.find(gcpControlID(child)), gcpWithin, false, b.ground(child+" is in "+key))
		}
		if gcpAreaKind(key) != "project" {
			continue
		}
		if a.number != "" {
			a.gcpHelpers(b)
		}
		for _, class := range []string{gcpAccounts, gcpWorkloads, gcpIdentities, gcpPods} {
			b.edge(control, b.gcpClass(class, key), gcpWithin, false)
		}
		b.edge(control, b.gcpClass(gcpDisabled, key), gcpReenable, false)
		for i := range gcpRules {
			if rule := &gcpRules[i]; (rule.to == gcpBuilders || rule.to == gcpAgents) && rule.instead == nil {
				b.edge(control, b.gcpClass(rule.to, key), rule.kind, false, b.open(rule.open))
			}
		}
	}
	for key, c := range inOrder(v.clusters) {
		if c.ABAC {
			b.expose(gcpLegacyABAC, key)
		}
	}
}

// gcpHelpers finds the accounts with which services of Google work in a project. They matter
// only when a policy names them.
func (a *gcpArea) gcpHelpers(b *builder) {
	for class, addresses := range map[string][]string{
		gcpBuilders: {a.number + "@cloudbuild.gserviceaccount.com", a.number + gcpComputeDefault},
		gcpAgents:   {a.number + "@cloudservices.gserviceaccount.com"},
	} {
		for _, address := range addresses {
			if i := b.find(gcpMemberID("serviceAccount:" + address)); i >= 0 && !b.gcpView.accounts[address].Disabled {
				a.has[class] = append(a.has[class], i)
			}
		}
	}
}

// gcpOwners finds who has a basic role with the control of an area, so that all other ways into
// it say nothing more, and marks the administrators.
func (b *builder) gcpOwners() {
	v := b.gcpView
	for i := range v.grants {
		g := &v.grants[i]
		kind := gcpAreaKind(g.on)
		full := g.name == "roles/owner" || g.name == "roles/admin" || g.name == "roles/resourcemanager.organizationAdmin" && kind == "organization"
		if !full && !slices.Contains(gcpEditors, g.name) || kind == "" || g.limit.state != yes {
			continue
		}
		perm := gcpActAs // the one that makes the edge of an editor
		if full {
			perm = gcpSetProject
		}
		if denied, _ := b.gcpDenied(g.member, g.on, perm); denied != no {
			continue
		}
		if len(v.below[g.on]) == 0 {
			v.owners[[2]string{g.member, g.on}] = true
		}
		if full && !gcpMany(g.member) {
			b.target(b.find(gcpMemberID(g.member)))
		}
	}
}

// gcpSpread makes the edge to a class under a resource. Where a deny policy further down makes
// a difference, it goes down to the parts for which one answer holds.
func (b *builder) gcpSpread(x, on, class string, perms []string, k *kind, grounds []int32) {
	v := b.gcpView
	to := b.gcpClass(class, on)
	if to < 0 {
		return
	}
	from := b.find(gcpMemberID(x))
	state, guard := no, int32(0)
	for _, perm := range perms {
		if s, by := b.gcpDenied(x, on, perm); s > state {
			state, guard = s, by
		}
	}
	if state == yes {
		b.block(from, to, k, guard)
		return
	}
	if to != b.find(gcpControlID(on)) && slices.ContainsFunc(v.below[on], func(r string) bool {
		return slices.ContainsFunc(perms, func(perm string) bool { s, _ := b.gcpDeniedAt(x, r, perm); return s != no })
	}) {
		for _, child := range v.areas[on].children {
			b.gcpSpread(x, child, class, perms, k, grounds)
		}
		return
	}
	b.edge(from, to, k, false, append([]int32{guard}, grounds...)...)
}

// gcpSingles makes the edges of the permissions that are enough by themselves.
func (b *builder) gcpSingles() {
	v := b.gcpView
	minters := v.minters()
	numberless := false
	for key, a := range v.areas {
		numberless = numberless || gcpAreaKind(key) == "project" && a.number == ""
	}
	for i := range v.grants {
		g := &v.grants[i]
		if len(g.role.holds) == 0 || !b.spend(len(gcpRules)) {
			continue
		}
		owned := b.gcpOwned(g.member, g.on)
		for j := range gcpRules {
			rule := &gcpRules[j]
			has := func(perm string) bool { return g.role.holds[perm] }
			change := rule.to == gcpProjects || rule.to == gcpFolders || rule.to == gcpOrganizations
			if !has(rule.perm) || owned && !change || rule.only != nil && !slices.Contains(rule.only, g.name) ||
				rule.with != nil && !slices.ContainsFunc(rule.with, has) || len(v.guards) == 0 && slices.ContainsFunc(rule.instead, has) {
				continue
			}
			if numberless && (rule.to == gcpBuilders || rule.to == gcpAgents) {
				b.note(gcpNoteNumber)
			}
			ground := b.gcpGround(g.member, g, rule.perm)
			if g.limit.at(rule.perm) == no {
				if g.limit.grants {
					b.block(b.find(gcpMemberID(g.member)), b.gcpClass(rule.to, g.on), rule.kind, ground)
				}
				continue
			}
			b.gcpSpread(g.member, g.on, rule.to, []string{rule.perm}, rule.kind, []int32{b.open(rule.open), ground})
		}
		if g.role.holds[gcpDelegation] && !g.role.holds[gcpToken] && g.limit.at(gcpDelegation) != no && !owned {
			b.gcpDelegates(g, minters)
		}
	}
}

var gcpDelegated = gcpKind(gcpDelegation, 1, "Get tokens of another service account through this one, which may get them itself.", "", "Remove it and grant the right on the last service account directly.")

// gcpDelegates follows a right that gives nothing over the service account itself, only over
// those whose tokens that account can get.
func (b *builder) gcpDelegates(g *gcpGrant, minters []int32) {
	v := b.gcpView
	for _, j := range minters {
		h := &v.grants[j]
		through := "serviceAccounts/" + strings.TrimPrefix(h.member, "serviceAccount:")
		if !b.spend(8) || !slices.Contains(v.chain(through), g.on) || h.limit.at(gcpToken) == no {
			continue
		}
		denied, guard := b.gcpDenied(g.member, through, gcpDelegation)
		over, by := b.gcpDenied(h.member, h.on, gcpToken)
		if denied != yes && over != yes {
			b.edge(b.find(gcpMemberID(g.member)), b.gcpClass(gcpAccounts, h.on), gcpDelegated, false, guard, by, b.gcpGround(g.member, g, gcpDelegation), b.gcpGround(g.member, h, gcpToken))
		}
	}
}

// minters gives the grants with which a service account gets tokens of others.
func (v *gcpView) minters() []int32 {
	var out []int32
	for i := range v.grants {
		if g := &v.grants[i]; g.role.holds[gcpToken] && strings.HasPrefix(g.member, "serviceAccount:") && !strings.Contains(g.member, "[") {
			out = append(out, int32(i))
		}
	}
	return out
}

// gcpPlaces are the resources on which one member has a right, with an index of what is under
// each area.
type gcpPlaces struct {
	list  []string
	at    map[string]bool
	under map[string][]string
}

func (p *gcpPlaces) add(v *gcpView, on string) {
	if p.at[on] {
		return
	}
	if p.at == nil {
		p.at, p.under = map[string]bool{}, map[string][]string{}
	}
	p.at[on] = true
	p.list = append(p.list, on)
	for _, area := range v.chain(v.project(on)) {
		p.under[area] = append(p.under[area], on)
	}
}

// near gives the places that share a project with a resource: those above it, and those under
// its area.
func (p *gcpPlaces) near(v *gcpView, on string) []string {
	home := v.project(on)
	var out []string
	for _, r := range v.chain(on) {
		if p.at[r] && r != home {
			out = append(out, r)
		}
	}
	return append(out, p.under[home]...)
}

// maxGCPSingle is how many single services of one project, or machines with one account, are
// looked at for one right. The others lead to the same accounts.
const maxGCPSingle = 8

// gcpHalves are the two halves of the rights in gcpAttaches that one member has.
type gcpHalves struct {
	acts    gcpPlaces
	deploys map[int]*gcpPlaces     // by the position in gcpAttaches: where it has one of the permissions
	single  map[string]map[int]int // how many of these are single services, by project
}

func (b *builder) gcpHalvesOf(m string) *gcpHalves {
	v := b.gcpView
	if h := v.halves[m]; h != nil {
		return h
	}
	h := &gcpHalves{deploys: map[int]*gcpPlaces{}, single: map[string]map[int]int{}}
	v.halves[m] = h
	for _, i := range v.of[m] {
		g := &v.grants[i]
		if !b.spend(1 + len(g.role.attaches)) {
			break
		}
		if g.role.holds[gcpActAs] {
			h.acts.add(v, g.on)
		}
		for _, i := range g.role.attaches {
			spots, rule := h.deploys[i], &gcpAttaches[i]
			if spots == nil {
				spots = &gcpPlaces{}
				h.deploys[i] = spots
			}
			if project := v.project(g.on); v.areas[g.on] == nil && rule.to == gcpAccounts {
				if h.single[project] == nil {
					h.single[project] = map[int]int{}
				}
				if h.single[project][i] == maxGCPSingle || b.gcpHoldsAll(m, g.on, rule.perms).state == no {
					continue
				}
				h.single[project][i]++
			}
			spots.add(v, g.on)
		}
	}
	return h
}

// gcpPairs makes the edges of iam.serviceAccounts.actAs, which gives an identity only together
// with a right to attach it to something. The halves may come from x itself and a group, or
// from two groups. What one group has alone is an edge of the group.
func (b *builder) gcpPairs(x string) {
	circle := b.gcpCircle(x)
	var acting, deploying []string
	for _, id := range circle {
		h := b.gcpHalvesOf(id)
		if len(h.acts.list) > 0 {
			acting = append(acting, id)
		}
		if len(h.deploys) > 0 {
			deploying = append(deploying, id)
		}
	}
	for _, a := range acting {
		for _, d := range deploying {
			if !b.spend(8) || b.cut[fullEdges] {
				return
			}
			if a == x || d == x {
				b.gcpPair(x, &b.gcpHalvesOf(a).acts, b.gcpHalvesOf(d).deploys, a == d)
			} else if a != d {
				b.edge(b.find(gcpMemberID(x)), b.gcpBoth(a, d), gcpBelongs, false, b.ground("belongs to "+a), b.ground("belongs to "+d))
			}
		}
	}
}

// gcpBoth gives the node for whoever is in two groups that are strong only together, so that
// the members do not each repeat the edges. It is -1 when nothing comes of it.
func (b *builder) gcpBoth(a, d string) int32 {
	v := b.gcpView
	key := [2]string{a, d}
	if i, ok := v.both[key]; ok {
		return i
	}
	v.both[key] = -1
	if !b.spend(64) || slices.Contains(b.gcpCircle(a), d) || slices.Contains(b.gcpCircle(d), a) {
		return -1 // the smaller one has both rights
	}
	m := a + " and " + d
	v.circles[m] = slices.Concat([]string{m}, b.gcpCircle(a), b.gcpCircle(d))
	for _, guards := range v.guards {
		for _, guard := range guards {
			if !b.spend(4 * len(guard.rules)) {
				return -1
			}
			for i := range guard.rules {
				for _, crowd := range []*gcpCrowd{&guard.rules[i].who, &guard.rules[i].except} {
					if crowd.partly[a] && crowd.partly[d] {
						crowd.partly[m] = true
					}
				}
			}
		}
	}
	i := b.node(node{id: gcpMemberID(m), provider: GCP, kind: "members of both", name: m})
	before := len(b.edges) + len(b.blocks)
	b.gcpPair(m, &b.gcpHalvesOf(a).acts, b.gcpHalvesOf(d).deploys, false)
	if len(b.edges)+len(b.blocks) > before {
		v.both[key] = i
	}
	return v.both[key]
}

func (b *builder) gcpPair(x string, acts *gcpPlaces, deploys map[int]*gcpPlaces, same bool) {
	v := b.gcpView
	done := map[string]bool{} // the right to deploy is where the accounts are
	owned := map[string]bool{}
	for i := range gcpAttaches {
		rule, spots := &gcpAttaches[i], deploys[i]
		if spots == nil {
			continue
		}
		seen, sure := map[[2]string]bool{}, map[string]bool{}
		try := func(act, spot string) {
			target, where := v.gcpMeet(act, spot)
			if _, known := owned[target]; !known {
				owned[target] = b.gcpOwned(x, target)
			}
			if key := [2]string{target, where}; !owned[target] && !sure[target] && !seen[key] {
				seen[key] = true
				state := b.gcpAttach(x, act, target, where, rule)
				sure[target] = state == yes
				done[act] = done[act] || target == act && state != no
			}
		}
		if rule.to == gcpInstances {
			for _, act := range acts.list {
				b.gcpLogins(x, act, rule, spots, try)
			}
			continue
		}
		// The shorter list leads: a group can have rights in thousands of projects.
		if len(acts.list) <= len(spots.list) {
			for _, act := range acts.list {
				for _, spot := range spots.near(v, act) {
					if !b.spend(1) {
						return
					}
					try(act, spot)
				}
			}
		} else {
			for _, spot := range spots.list {
				for _, act := range acts.near(v, spot) {
					if !b.spend(1) {
						return
					}
					try(act, spot)
				}
			}
		}
	}
	if same {
		b.gcpAcross(x, acts, deploys, done)
	}
}

// gcpMeet says what a pair of rights reaches: the account, or the lower of two areas. where is
// the resource on which the right to deploy counts.
func (v *gcpView) gcpMeet(act, spot string) (target, where string) {
	home := v.project(act)
	if v.areas[spot] == nil { // a single service or machine
		home, where = v.project(spot), spot
	} else if slices.Contains(v.chain(spot), home) {
		home, where = spot, spot
	} else {
		where = home
	}
	if v.areas[act] == nil {
		return act, where
	}
	return home, where
}

// gcpLogins finds the machines on which the rights meet. For a single account these are the
// machines that run with it, wherever they are.
func (b *builder) gcpLogins(x, act string, rule *gcpAttach, spots *gcpPlaces, try func(act, spot string)) {
	v := b.gcpView
	if address, ok := strings.CutPrefix(act, "serviceAccounts/"); ok {
		found := 0
		for _, machine := range v.runs[address] {
			if found == maxGCPSingle || !b.spend(1) {
				break
			}
			if slices.ContainsFunc(v.chain(machine), func(r string) bool { return spots.at[r] }) && b.gcpAttach(x, act, machine, machine, rule) != no {
				found++
			}
		}
		return
	}
	for _, spot := range spots.near(v, act) {
		if v.areas[spot] == nil {
			b.gcpAttach(x, spot, spot, spot, rule)
		} else {
			try(act, spot)
		}
	}
}

// gcpAttach makes the edge of one rule: with actAs on act, the rights to deploy on where, to
// target. It tells how sure these rights are.
func (b *builder) gcpAttach(x, act, target, where string, rule *gcpAttach) answer {
	if !b.spend(64) || b.gcpOwned(x, target) {
		return yes
	}
	r := b.gcpHolds(x, act, gcpActAs).and(b.gcpHoldsAll(x, where, rule.perms))
	if r.state == no {
		if r.guard != 0 {
			b.block(b.find(gcpMemberID(x)), b.gcpClass(rule.to, target), rule.kind, r.guard)
		}
		return no
	}
	b.gcpSpread(x, target, rule.to, r.perms, rule.kind, append([]int32{b.open(rule.open)}, b.gcpGroundsOf(x, r)...))
	return r.state
}

const gcpElsewhere = "the right to deploy is in another project: check whether the organization policy iam.disableCrossProjectServiceAccountUsage is off for the project of the account"

// gcpAcross makes one open edge for each place where x can use accounts but not deploy.
func (b *builder) gcpAcross(x string, acts *gcpPlaces, deploys map[int]*gcpPlaces, done map[string]bool) {
	var rule *gcpAttach
	var held gcpRight
	for i := range gcpAttaches {
		if spots := deploys[i]; spots != nil && gcpAttaches[i].to == gcpAccounts && held.state == no {
			for _, spot := range spots.list {
				if r := b.gcpHoldsAll(x, spot, gcpAttaches[i].perms); r.state != no {
					rule, held = &gcpAttaches[i], r
					break
				}
			}
		}
	}
	if rule == nil {
		return
	}
	for _, on := range acts.list {
		if done[on] || b.gcpOwned(x, on) {
			continue
		}
		if r := b.gcpHolds(x, on, gcpActAs); r.state != no {
			b.gcpSpread(x, on, gcpAccounts, []string{gcpActAs}, rule.kind, append([]int32{b.open(gcpElsewhere)}, b.gcpGroundsOf(x, r.and(held))...))
		}
	}
}

// gcpWidens makes the edges of a principal that can change a custom role that it has.
func (b *builder) gcpWidens(x string) {
	v := b.gcpView
	for _, id := range b.gcpCircle(x) {
		for _, i := range v.of[id] {
			g := &v.grants[i]
			owner, _, custom := strings.Cut(g.name, "/roles/")
			if !custom || g.limit.state == no || !b.spend(1) || b.gcpOwned(x, g.on) {
				continue
			}
			r := b.gcpHolds(x, owner, gcpRoleUpdate)
			if r.state == no && r.guard == 0 || b.gcpTwice(x, append([]*gcpGrant{g}, r.grants...)) {
				continue
			}
			from, to := b.find(gcpMemberID(x)), b.find(gcpControlID(g.on))
			if to < 0 {
				to = b.gcpClass(gcpAccounts, g.on)
			}
			if r.state == no {
				b.block(from, to, gcpWidened, r.guard)
				continue
			}
			b.edge(from, to, gcpWidened, false, append(b.gcpGroundsOf(x, r), b.gcpGround(x, g, gcpSetProject))...)
		}
	}
}

// gcpGaps says what the exports do not have.
func (b *builder) gcpGaps(policies map[string]gcpPolicy) {
	v := b.gcpView
	b.note(gcpNoteOrg)
	have, listed := map[string]bool{}, map[string]bool{}
	for key := range policies {
		have[v.resource(key)] = true
	}
	for address := range v.accounts {
		listed[v.project("serviceAccounts/"+address)] = true
	}
	for key, a := range v.areas {
		if gcpAreaKind(key) != "project" {
			continue
		}
		top := a.chain[len(a.chain)-1]
		if gcpAreaKind(top) != "organization" || slices.ContainsFunc(a.chain, func(r string) bool { return !have[r] }) {
			b.note(gcpNoteAbove)
		}
		if !listed[key] {
			b.note(gcpNoteAccounts)
		}
	}
}
