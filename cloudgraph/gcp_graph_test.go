package cloudgraph

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	gcpTestProject = "projects/demo-app"
	gcpTestDeploy  = "deploy@demo-app.iam.gserviceaccount.com"
	gcpTestPool    = "iam.googleapis.com/projects/111122223333/locations/global/workloadIdentityPools/ci-pool"
	gcpTestPods    = "iam.googleapis.com/projects/111122223333/locations/global/workloadIdentityPools/demo-app.svc.id.goog"
	gcpTestTime    = `request.time < timestamp("2099-01-01T00:00:00Z")`
	gcpTestPast    = `request.time < timestamp("2020-01-01T00:00:00Z")`
	gcpTestTag     = "resource.matchTag('123456789012/env', 'prod')"
	gcpTestLimited = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/viewer'])"
)

// gcpAccess is an allow policy in short: ROLE, MEMBER and perhaps a condition in each row.
func gcpAccess(rows ...[]string) gcpPolicy {
	var p gcpPolicy
	for _, row := range rows {
		p.Bindings = append(p.Bindings, gcpBinding{Role: row[0], Members: []string{row[1]}, Condition: strings.Join(row[2:], "")})
	}
	return p
}

// gcpWorld has the project demo-app in folder 1 of organization 9, next to the project side,
// with three service accounts in demo-app, one of which is disabled.
func gcpWorld(t testing.TB) *Collector {
	t.Helper()
	c := NewCollector(Limits{})
	for key, r := range map[string]gcpResource{
		gcpTestProject: {Number: "111122223333", Parent: "folders/1"}, "projects/side": {Number: "444455556666", Parent: "folders/1"},
		"folders/1": {Name: "Platform", Parent: "organizations/9"}, "organizations/9": {},
	} {
		c.put(kindGCPResource, key, r)
	}
	for name, a := range map[string]gcpAccount{
		gcpTestDeploy:                          {Project: "demo-app", UniqueID: "100000000000000000001"},
		"app@demo-app.iam.gserviceaccount.com": {Project: "demo-app"},
		"old@demo-app.iam.gserviceaccount.com": {Project: "demo-app", Disabled: true},
		"ops@side.iam.gserviceaccount.com":     {Project: "side"},
	} {
		c.put(kindGCPAccount, name, a)
	}
	return c
}

// gcpWith adds allow policies to the world, by resource.
func gcpWith(t testing.TB, policies map[string]gcpPolicy) *Collector {
	c := gcpWorld(t)
	for on, p := range policies {
		c.put(kindGCPPolicy, on, p)
	}
	return c
}

func gcpBuilder(c *Collector) *builder {
	b := newBuilder(context.Background(), c)
	b.gcp()
	return b
}

const (
	gcpTestAna   = "user:ana@corp.example"
	gcpTestRobot = "serviceAccount:" + gcpTestDeploy
	gcpTestSA    = "serviceAccounts/" + gcpTestDeploy
)

func gcpTestDeny(who, not, perms, except string) gcpDeny {
	return gcpDeny{Resource: gcpTestProject, Rules: []gcpDenyRule{{
		Principals: strings.Fields(who), ExceptPrincipals: strings.Fields(not), Permissions: strings.Fields(perms), ExceptPermissions: strings.Fields(except),
	}}}
}

func TestGCPQuestions(t *testing.T) {
	const (
		denyToken = "iam.googleapis.com/serviceAccounts.getAccessToken"
		denyAna   = "principal://goog/subject/Ana@corp.example"
		creator   = "roles/iam.serviceAccountTokenCreator"
	)
	at := func(on string, rows ...[]string) map[string]gcpPolicy {
		return map[string]gcpPolicy{on: gcpAccess(rows...)}
	}
	ana := at(gcpTestProject, []string{creator, gcpTestAna})
	custom := func(role gcpRole) func(*Collector) {
		return func(c *Collector) { c.put(kindGCPRole, gcpTestProject+"/roles/releaser", role) }
	}
	deny := func(d gcpDeny) func(*Collector) {
		return func(c *Collector) { c.put(kindGCPDeny, "policies/x/denypolicies/guard", d) }
	}
	group := func(members ...string) func(*Collector) {
		return func(c *Collector) { c.put(kindGCPGroup, "dev@corp.example", gcpGroup{Members: members}) }
	}
	both := func(fs ...func(*Collector)) func(*Collector) {
		return func(c *Collector) {
			for _, f := range fs {
				f(c)
			}
		}
	}
	releaser := at(gcpTestProject, []string{gcpTestProject + "/roles/releaser", gcpTestAna})
	for _, tt := range []struct {
		name     string
		policies map[string]gcpPolicy
		more     func(*Collector)
		member   string
		perm     string
		on       string
		want     answer
	}{
		// Inheritance.
		{"on the account itself", at(gcpTestSA, []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"from the project", ana, nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"from the folder", at("folders/1", []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"from the organization", at("organizations/9", []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"not from another project", at("projects/side", []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, no},
		{"not from another account", at("serviceAccounts/app@demo-app.iam.gserviceaccount.com", []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, no},
		{"not up to the project", at(gcpTestSA, []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestProject, no},
		{"another principal", ana, nil, "user:bob@corp.example", gcpToken, gcpTestSA, no},
		{"another permission", ana, nil, gcpTestAna, gcpActAs, gcpTestSA, no},
		// Names.
		{"policy under the number", at("projects/111122223333", []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"question with the number", ana, nil, gcpTestAna, gcpToken, "projects/111122223333", yes},
		{"full name of the project", at("//cloudresourcemanager.googleapis.com/projects/demo-app", []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"full name of the account with its unique ID", at("//iam.googleapis.com/projects/demo-app/serviceAccounts/100000000000000000001", []string{creator, gcpTestAna}),
			nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"case of an address", at(gcpTestProject, []string{creator, "user:Ana@Corp.example"}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"account by its unique ID", at("projects/side", []string{creator, "serviceAccount:100000000000000000001"}), nil, gcpTestRobot, gcpToken, "projects/side", yes},
		// Roles.
		{"owner has no tokens", at(gcpTestProject, []string{"roles/owner", gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, no},
		{"owner has actAs", at(gcpTestProject, []string{"roles/owner", gcpTestAna}), nil, gcpTestAna, gcpActAs, gcpTestSA, yes},
		{"new basic role", at(gcpTestProject, []string{"roles/writer", gcpTestAna}), nil, gcpTestAna, gcpNewKey, gcpTestSA, yes},
		{"custom role", releaser, custom(gcpRole{Listed: true, Permissions: []string{gcpActAs}}), gcpTestAna, gcpActAs, gcpTestSA, yes},
		{"custom role with another permission", releaser, custom(gcpRole{Listed: true, Permissions: []string{gcpActAs}}), gcpTestAna, gcpToken, gcpTestSA, no},
		{"custom role with the service in front", releaser, custom(gcpRole{Listed: true, Permissions: []string{"iam.googleapis.com/workloadIdentityPoolProviders.create"}}),
			gcpTestAna, "iam.workloadIdentityPoolProviders.create", gcpTestProject, yes},
		{"custom role that is deleted", releaser, custom(gcpRole{Listed: true, Disabled: true, Permissions: []string{gcpActAs}}), gcpTestAna, gcpActAs, gcpTestSA, no},
		{"custom role without its permissions", releaser, custom(gcpRole{}), gcpTestAna, gcpActAs, gcpTestSA, no},
		{"custom role of another project", at(gcpTestProject, []string{"projects/side/roles/releaser", gcpTestAna}), custom(gcpRole{Listed: true, Permissions: []string{gcpActAs}}),
			gcpTestAna, gcpActAs, gcpTestSA, no},
		{"an export of a predefined role wins", ana, func(c *Collector) {
			c.put(kindGCPRole, creator, gcpRole{Listed: true, Permissions: []string{gcpActAs}})
		}, gcpTestAna, gcpToken, gcpTestSA, no},
		// Conditions.
		{"still valid", at(gcpTestProject, []string{creator, gcpTestAna, gcpTestTime}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"expired", at(gcpTestProject, []string{creator, gcpTestAna, gcpTestPast}), nil, gcpTestAna, gcpToken, gcpTestSA, no},
		{"time and more", at(gcpTestProject, []string{creator, gcpTestAna, gcpTestPast + " || true"}), nil, gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"time that cannot be read", at(gcpTestProject, []string{creator, gcpTestAna, `request.time < timestamp("soon")`}), nil, gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"name of the resource", at(gcpTestProject, []string{creator, gcpTestAna, "resource.name.startsWith('x')"}), nil, gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"condition that was lost", at(gcpTestProject, []string{creator, gcpTestAna, gcpLostCondition}), nil, gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"without the condition elsewhere", at(gcpTestProject, []string{creator, gcpTestAna, gcpTestTag}, []string{creator, gcpTestAna}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"grants of harmless roles only", at(gcpTestProject, []string{"roles/resourcemanager.projectIamAdmin", gcpTestAna, gcpTestLimited}), nil, gcpTestAna, gcpSetProject, gcpTestProject, no},
		{"grants of a strong role", at(gcpTestProject, []string{"roles/resourcemanager.projectIamAdmin", gcpTestAna, strings.Replace(gcpTestLimited, "viewer", "editor", 1)}),
			nil, gcpTestAna, gcpSetProject, gcpTestProject, unknown},
		{"grants of a role that is not known", at(gcpTestProject, []string{"roles/resourcemanager.projectIamAdmin", gcpTestAna, strings.Replace(gcpTestLimited, "viewer", "new.role", 1)}),
			nil, gcpTestAna, gcpSetProject, gcpTestProject, unknown},
		{"a limit of grants does not limit the rest", at(gcpTestProject, []string{"roles/iam.serviceAccountAdmin", gcpTestAna, gcpTestLimited}), nil, gcpTestAna, gcpEnable, gcpTestSA, yes},
		// Principals.
		{"deleted", at(gcpTestProject, []string{creator, "deleted:user:ana@corp.example?uid=123"}), nil, gcpTestAna, gcpToken, gcpTestSA, no},
		{"everyone", at(gcpTestSA, []string{creator, "allUsers"}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"everyone with an account", at(gcpTestSA, []string{creator, "allAuthenticatedUsers"}), nil, "serviceAccount:ops@side.iam.gserviceaccount.com", gcpToken, gcpTestSA, yes},
		{"an external identity has no account", at(gcpTestSA, []string{creator, "allAuthenticatedUsers"}), nil, "principal://" + gcpTestPool + "/subject/repo:a", gcpToken, gcpTestSA, no},
		{"domain", at(gcpTestSA, []string{creator, "domain:corp.example"}), nil, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"another domain", at(gcpTestSA, []string{creator, "domain:example"}), nil, gcpTestAna, gcpToken, gcpTestSA, no},
		{"known member of a group", at(gcpTestSA, []string{creator, "group:dev@corp.example"}), group(gcpTestAna), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"not listed in the group", at(gcpTestSA, []string{creator, "group:dev@corp.example"}), group("user:bob@corp.example"), gcpTestAna, gcpToken, gcpTestSA, no},
		{"group in a group, in a circle", at(gcpTestSA, []string{creator, "group:all@corp.example"}), both(group(gcpTestAna, "group:all@corp.example"), func(c *Collector) {
			c.put(kindGCPGroup, "all@corp.example", gcpGroup{Members: []string{"group:dev@corp.example"}})
		}), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"all accounts of the folder", at("projects/side", []string{creator, "principalSet://cloudresourcemanager.googleapis.com/folders/1/type/ServiceAccount"}), nil, gcpTestRobot, gcpToken, "projects/side", yes},
		{"all accounts of the project by number", at("projects/side", []string{creator, "principalSet://cloudresourcemanager.googleapis.com/projects/111122223333/type/ServiceAccount"}),
			nil, gcpTestRobot, gcpToken, "projects/side", yes},
		{"all accounts of another project", at("projects/side", []string{creator, "principalSet://cloudresourcemanager.googleapis.com/projects/444455556666/type/ServiceAccount"}),
			nil, gcpTestRobot, gcpToken, "projects/side", no},
		{"one subject of a pool", at(gcpTestSA, []string{creator, "principalSet://" + gcpTestPool + "/*"}), nil, "principal://" + gcpTestPool + "/subject/repo:a", gcpToken, gcpTestSA, yes},
		{"another subject of a pool", at(gcpTestSA, []string{creator, "principal://" + gcpTestPool + "/subject/repo:b"}), nil, "principal://" + gcpTestPool + "/subject/repo:a", gcpToken, gcpTestSA, no},
		{"subject of a pool that is off", at(gcpTestSA, []string{creator, "principal://" + gcpTestPool + "/subject/repo:a"}), func(c *Collector) {
			c.put(kindGCPPool, strings.TrimPrefix(gcpTestPool, "iam.googleapis.com/"), gcpPool{Disabled: true})
		}, "principal://" + gcpTestPool + "/subject/repo:a", gcpToken, gcpTestSA, no},
		{"pool whose only provider is off", at(gcpTestSA, []string{creator, "principalSet://" + gcpTestPool + "/*"}), func(c *Collector) {
			c.put(kindGCPProvider, strings.TrimPrefix(gcpTestPool, "iam.googleapis.com/")+"/providers/ci", gcpProvider{Disabled: true})
		}, "principalSet://" + gcpTestPool + "/*", gcpToken, gcpTestSA, unknown},
		{"pod in both forms", at(gcpTestSA, []string{creator, "serviceAccount:demo-app.svc.id.goog[web/front]"}), nil, "principal://" + gcpTestPods + "/subject/ns/web/sa/front", gcpToken, gcpTestSA, yes},
		{"pods of the namespace", at(gcpTestSA, []string{creator, "principalSet://" + gcpTestPods + "/namespace/web"}), nil, "serviceAccount:demo-app.svc.id.goog[web/front]", gcpToken, gcpTestSA, yes},
		{"pods of another namespace", at(gcpTestSA, []string{creator, "principalSet://" + gcpTestPods + "/namespace/web2"}), nil, "serviceAccount:demo-app.svc.id.goog[web/front]", gcpToken, gcpTestSA, no},
		{"set with a cluster in its name", at(gcpTestSA, []string{creator, "principalSet://" + gcpTestPods + "/kubernetes.cluster/https://container.googleapis.com/v1/projects/demo-app/locations/l/clusters/c"}), nil,
			"principalSet://" + gcpTestPods + "/kubernetes.cluster/https://container.googleapis.com/v1/projects/demo-app/locations/l/clusters/c", gcpToken, gcpTestSA, yes},
		{"workforce", at(gcpTestSA, []string{creator, "principalSet://iam.googleapis.com/locations/global/workforcePools/corp/*"}), nil,
			"principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/ana", gcpToken, gcpTestSA, yes},
		{"unknown kind of principal", at(gcpTestSA, []string{creator, "robot:x"}), nil, "robot:x", gcpToken, gcpTestSA, yes},
		{"owners of a project on a bucket", at(gcpTestSA, []string{creator, "projectOwner:demo-app"}), nil, "projectOwner:demo-app", gcpToken, gcpTestSA, no},
		// Deny policies.
		{"denied", ana, deny(gcpTestDeny(denyAna, "", denyToken, "")), gcpTestAna, gcpToken, gcpTestSA, no},
		{"denied from above", ana, func(c *Collector) {
			d := gcpTestDeny(denyAna, "", denyToken, "")
			d.Resource = "organizations/9"
			deny(d)(c)
		}, gcpTestAna, gcpToken, gcpTestSA, no},
		{"denied by number", ana, func(c *Collector) {
			d := gcpTestDeny(denyAna, "", denyToken, "")
			d.Resource = "projects/111122223333"
			deny(d)(c)
		}, gcpTestAna, gcpToken, gcpTestSA, no},
		{"denied elsewhere", ana, func(c *Collector) {
			d := gcpTestDeny(denyAna, "", denyToken, "")
			d.Resource = "projects/side"
			deny(d)(c)
		}, gcpTestAna, gcpToken, gcpTestSA, yes},
		{"another permission denied", ana, deny(gcpTestDeny(denyAna, "", "iam.googleapis.com/serviceAccounts.actAs", "")), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"another principal denied", ana, deny(gcpTestDeny("principal://goog/subject/bob@corp.example", "", denyToken, "")), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"all verbs denied", ana, deny(gcpTestDeny(denyAna, "", "iam.googleapis.com/serviceAccounts.*", "")), gcpTestAna, gcpToken, gcpTestSA, no},
		{"all of the service denied", ana, deny(gcpTestDeny(denyAna, "", "iam.googleapis.com/*.*", "")), gcpTestAna, gcpToken, gcpTestSA, no},
		{"one verb denied", ana, deny(gcpTestDeny(denyAna, "", "iam.googleapis.com/*.getAccessToken", "")), gcpTestAna, gcpToken, gcpTestSA, no},
		{"permission excepted", ana, deny(gcpTestDeny(denyAna, "", "iam.googleapis.com/*.*", denyToken)), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"service with another name", at(gcpTestProject, []string{"roles/owner", gcpTestAna}), deny(gcpTestDeny(denyAna, "", "cloudresourcemanager.googleapis.com/projects.setIamPolicy", "")),
			gcpTestAna, gcpSetProject, gcpTestProject, no},
		{"everyone denied", ana, deny(gcpTestDeny("principalSet://goog/public:all", "", denyToken, "")), gcpTestAna, gcpToken, gcpTestSA, no},
		{"everyone but one", ana, deny(gcpTestDeny("principalSet://goog/public:all", denyAna, denyToken, "")), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"service account denied", at("projects/demo-app", []string{creator, gcpTestRobot}), deny(gcpTestDeny("principal://iam.googleapis.com/projects/-/serviceAccounts/"+gcpTestDeploy, "", denyToken, "")),
			gcpTestRobot, gcpToken, gcpTestSA, no},
		{"group denied, member known", ana, both(deny(gcpTestDeny("principalSet://goog/group/dev@corp.example", "", denyToken, "")), group(gcpTestAna)), gcpTestAna, gcpToken, gcpTestSA, no},
		{"group denied, not a member", ana, both(deny(gcpTestDeny("principalSet://goog/group/dev@corp.example", "", denyToken, "")), group("user:bob@corp.example")), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"group denied, members not known", ana, deny(gcpTestDeny("principalSet://goog/group/dev@corp.example", "", denyToken, "")), gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"group denied, some members known", ana, both(deny(gcpTestDeny("principalSet://goog/group/dev@corp.example", "", denyToken, "")), func(c *Collector) {
			c.put(kindGCPGroup, "dev@corp.example", gcpGroup{Members: []string{"user:bob@corp.example"}, Partial: true})
		}), gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"group denied, with a group in it that is not known", ana, both(deny(gcpTestDeny("principalSet://goog/group/dev@corp.example", "", denyToken, "")), group("group:core@corp.example")),
			gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"group denied, with a group in it that is known", ana, both(deny(gcpTestDeny("principalSet://goog/group/dev@corp.example", "", denyToken, "")), group("group:core@corp.example"), func(c *Collector) {
			c.put(kindGCPGroup, "core@corp.example", gcpGroup{Members: []string{"user:bob@corp.example"}})
		}), gcpTestAna, gcpToken, gcpTestSA, yes},
		{"group excepted, members not known", ana, deny(gcpTestDeny("principalSet://goog/public:all", "principalSet://goog/group/dev@corp.example", denyToken, "")), gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"one member of the group denied", at(gcpTestSA, []string{creator, "group:dev@corp.example"}), both(deny(gcpTestDeny(denyAna, "", denyToken, "")), group(gcpTestAna)),
			"group:dev@corp.example", gcpToken, gcpTestSA, unknown},
		{"one of everyone denied", at(gcpTestSA, []string{creator, "allUsers"}), deny(gcpTestDeny(denyAna, "", denyToken, "")), "allUsers", gcpToken, gcpTestSA, yes},
		{"customer denied", ana, deny(gcpTestDeny("principalSet://goog/cloudIdentityCustomerId/C01", "", denyToken, "")), gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"denied with a tag", ana, func(c *Collector) {
			d := gcpTestDeny(denyAna, "", denyToken, "")
			d.Rules[0].Condition = gcpTestTag
			deny(d)(c)
		}, gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"denied, but may change the policy", at(gcpTestProject, []string{creator, gcpTestAna}, []string{"roles/iam.denyAdmin", gcpTestAna}), deny(gcpTestDeny(denyAna, "", denyToken, "")),
			gcpTestAna, gcpToken, gcpTestSA, unknown},
		{"denied, but may change the policy with a custom role", at(gcpTestProject, []string{creator, gcpTestAna}, []string{gcpTestProject + "/roles/releaser", gcpTestAna}),
			both(deny(gcpTestDeny(denyAna, "", denyToken, "")), custom(gcpRole{Listed: true, Permissions: []string{gcpDenyUpdate}})), gcpTestAna, gcpToken, gcpTestSA, unknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := gcpWith(t, tt.policies)
			if tt.more != nil {
				tt.more(c)
			}
			b := gcpBuilder(c)
			v := b.gcpView
			// member is empty for a principal that nobody can be, and holds nothing then.
			got := b.gcpHolds(v.member(tt.member), v.resource(tt.on), tt.perm)
			if got.state != tt.want {
				t.Errorf("answer %d, want %d", got.state, tt.want)
			}
		})
	}
}

const (
	gcpTestControl = "gcp:control:" + gcpTestProject
	gcpTestAll     = "gcp:accounts:" + gcpTestProject
	gcpTestRobotID = "gcp:" + gcpTestRobot
	gcpTestAnaID   = "gcp:" + gcpTestAna
)

// The first example of the specification, with an account that deploys and one that may only
// grant a harmless role.
func TestGCPDeploy(t *testing.T) {
	c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess(
		[]string{"roles/iam.serviceAccountUser", gcpTestAna}, []string{"roles/run.developer", gcpTestAna}, []string{"roles/run.developer", "group:ops@corp.example"},
		[]string{"roles/iam.serviceAccountUser", "user:only@corp.example"},
		[]string{"roles/owner", gcpTestRobot}, []string{"roles/viewer", "deleted:user:old@corp.example?uid=1"},
		[]string{"roles/resourcemanager.projectIamAdmin", "user:lead@corp.example", gcpTestLimited},
	)})
	g := graphOf(t, c)
	const run = gcpActAs + " + run.services.create"
	if got := related(g, gcpTestAnaID, run, gcpTestAll); got != "static_snapshot" {
		t.Errorf("deployment: %q", got)
	}
	if !reaches(g, gcpTestAnaID, gcpTestControl) {
		t.Error("no way over the service account to the project")
	}
	if !g.nodes[g.index[gcpTestRobotID]].target || g.nodes[g.index[gcpTestAnaID]].target {
		t.Error("the owner is a target, and nobody else")
	}
	for _, half := range []string{"gcp:group:ops@corp.example", "gcp:user:only@corp.example"} {
		if n := g.index[half]; g.out[n] != g.out[n+1] {
			t.Errorf("%s has only half of what it needs and still a way", half)
		}
	}
	if reaches(g, "gcp:user:lead@corp.example", gcpTestControl) || !strings.Contains(blockedBy(g, "gcp:user:lead@corp.example", gcpSetProject, gcpTestControl), "limited to grants") {
		t.Error("a grant that is limited to harmless roles gives the project, or is not explained")
	}
	if _, ok := g.index["gcp:user:old@corp.example"]; ok {
		t.Error("a deleted principal has a node")
	}
}

// Every permission that is enough by itself, on one account and on the project.
func TestGCPSingleRights(t *testing.T) {
	side := "serviceAccounts/ops@side.iam.gserviceaccount.com"
	for _, tt := range []struct {
		perms, kind, on, to, want string
	}{
		{gcpToken, gcpToken, gcpTestSA, gcpTestRobotID, "static_snapshot"},
		{gcpToken, gcpToken, gcpTestProject, gcpTestAll, "static_snapshot"},
		{gcpToken, gcpToken, "folders/1", "gcp:accounts:folders/1", "static_snapshot"},
		{gcpSignJwt, gcpSignJwt, gcpTestSA, gcpTestRobotID, "static_snapshot"},
		{gcpSignBlob, gcpSignBlob, gcpTestSA, gcpTestRobotID, "static_snapshot"},
		{gcpToken + " " + gcpSignBlob, gcpSignBlob, gcpTestSA, gcpTestRobotID, ""},
		{gcpNewKey, gcpNewKey, gcpTestSA, gcpTestRobotID, "static_snapshot"},
		{gcpShare, gcpShare, gcpTestSA, gcpTestRobotID, "static_snapshot"},
		{"iam.serviceAccountApiKeyBindings.create", "iam.serviceAccountApiKeyBindings.create", gcpTestSA, gcpTestRobotID, "conditional"},
		{"iam.serviceAccounts.getOpenIdToken", "iam.serviceAccounts.getOpenIdToken", gcpTestSA, gcpTestRobotID, ""},
		{gcpToken, gcpToken, "serviceAccounts/old@demo-app.iam.gserviceaccount.com", "gcp:serviceAccount:old@demo-app.iam.gserviceaccount.com", ""},
		{gcpEnable, gcpEnable, gcpTestProject, "gcp:disabled:" + gcpTestProject, ""},
		{gcpEnable + " " + gcpNewKey, gcpEnable, gcpTestProject, "gcp:disabled:" + gcpTestProject, "static_snapshot"},
		{gcpSetProject, gcpSetProject, gcpTestProject, gcpTestControl, "static_snapshot"},
		{gcpSetProject, gcpSetProject, "folders/1", "gcp:projects:folders/1", "static_snapshot"},
		{gcpSetProject, gcpSetProject, "folders/1", "gcp:control:folders/1", ""},
		{gcpSetFolder, gcpSetFolder, "folders/1", "gcp:control:folders/1", "static_snapshot"},
		{gcpSetFolder, gcpSetFolder, "organizations/9", "gcp:folders:organizations/9", "static_snapshot"},
		{gcpSetFolder, gcpSetFolder, gcpTestProject, gcpTestControl, ""},
		{gcpSetOrg, gcpSetOrg, "organizations/9", "gcp:control:organizations/9", "static_snapshot"},
		{gcpSetOrg, gcpSetOrg, "folders/1", "gcp:control:folders/1", ""},
		{"compute.instances.setMetadata", "compute.instances.setMetadata", gcpTestProject, "gcp:instances:" + gcpTestProject, "conditional"},
		{"compute.instances.setMetadata", "compute.instances.setMetadata", "projects/demo-app/zones/z/instances/vm", "gcp:projects/demo-app/zones/z/instances/vm", "conditional"},
		{"compute.instances.setMetadata " + gcpActAs, "compute.instances.setMetadata", gcpTestProject, "gcp:instances:" + gcpTestProject, "static_snapshot"},
		{"compute.projects.setCommonInstanceMetadata", "compute.projects.setCommonInstanceMetadata", gcpTestProject, "gcp:instances:" + gcpTestProject, "conditional"},
		{"compute.instances.osLogin", "compute.instances.osLogin", gcpTestProject, "gcp:instances:" + gcpTestProject, ""},
		{"compute.instances.osLogin " + gcpActAs, "compute.instances.osLogin", gcpTestProject, "gcp:instances:" + gcpTestProject, "conditional"},
		{"iam.googleapis.com/workloadIdentityPoolProviders.update", "iam.googleapis.com/workloadIdentityPoolProviders.update", gcpTestProject, "gcp:identities:" + gcpTestProject, "static_snapshot"},
		{"container.pods.create", "container.pods.create", gcpTestProject, "gcp:pods:" + gcpTestProject, "static_snapshot"},
		{"container.cronJobs.create", "container.cronJobs.create", gcpTestProject, "gcp:pods:" + gcpTestProject, "static_snapshot"},
		{"container.jobs.update", "container.jobs.update", gcpTestProject, "gcp:pods:" + gcpTestProject, "conditional"},
		{"container.jobs.create container.jobs.update", "container.jobs.update", gcpTestProject, "gcp:pods:" + gcpTestProject, ""},
		{"container.pods.create container.jobs.create", "container.jobs.create", gcpTestProject, "gcp:pods:" + gcpTestProject, ""},
		{"container.serviceAccounts.createToken", "container.serviceAccounts.createToken", gcpTestProject, "gcp:pods:" + gcpTestProject, "static_snapshot"},
		{"container.clusterRoleBindings.create", "container.clusterRoleBindings.create", gcpTestProject, "gcp:pods:" + gcpTestProject, ""},
		{"container.clusterRoleBindings.create container.clusterRoles.bind", "container.clusterRoleBindings.create", gcpTestProject, "gcp:pods:" + gcpTestProject, "static_snapshot"},
		{"container.pods.exec", "container.pods.exec", gcpTestProject, "gcp:pods:" + gcpTestProject, "conditional"},
		{"cloudbuild.builds.create", "cloudbuild.builds.create", gcpTestProject, "gcp:builders:" + gcpTestProject, "conditional"},
		{"deploymentmanager.deployments.update", "deploymentmanager.deployments.update", gcpTestProject, "gcp:agents:" + gcpTestProject, "conditional"},
		{gcpActAs + " workflows.workflows.update", gcpActAs + " + workflows.workflows.create", gcpTestProject, gcpTestAll, ""},
		{gcpActAs + " workflows.workflows.update workflows.executions.create", gcpActAs + " + workflows.workflows.create", gcpTestProject, gcpTestAll, "static_snapshot"},
		{"iam.roles.create", "iam.roles.create", gcpTestProject, gcpTestControl, ""},
		{gcpActAs, "roles/editor", gcpTestProject, gcpTestControl, ""},
	} {
		c := gcpWith(t, map[string]gcpPolicy{
			tt.on: gcpAccess([]string{"organizations/9/roles/test", gcpTestAna}),
			side: gcpAccess([]string{"roles/iam.workloadIdentityUser", "serviceAccount:demo-app.svc.id.goog[web/front]"},
				[]string{"roles/iam.workloadIdentityUser", "principal://" + gcpTestPool + "/subject/repo:a"}),
			"projects/side": gcpAccess([]string{"roles/editor", "serviceAccount:111122223333@cloudservices.gserviceaccount.com"},
				[]string{"roles/viewer", "serviceAccount:111122223333@cloudbuild.gserviceaccount.com"}),
		})
		c.put(kindGCPRole, "organizations/9/roles/test", gcpRole{Listed: true, Permissions: strings.Fields(tt.perms)})
		c.put(kindGCPWorkload, "projects/demo-app/zones/z/instances/vm", gcpWorkload{Kind: "compute instance", Name: "vm", Account: gcpTestDeploy, Scopes: []string{gcpAllScopes}})
		g := graphOf(t, c)
		if got := related(g, gcpTestAnaID, tt.kind, tt.to); got != tt.want {
			t.Errorf("%s on %s: %q to %s, want %q", tt.perms, tt.on, got, tt.to, tt.want)
		}
	}
}

// Predefined roles that give a way by themselves, or next to Service Account User.
func TestGCPPredefinedWays(t *testing.T) {
	const user = "roles/iam.serviceAccountUser"
	with := func(name string) string { return gcpActAs + " + " + name }
	for _, tt := range []struct{ role, also, kind, to, want string }{
		{"roles/iam.dataScientist", "", with("run.services.create"), gcpTestAll, "static_snapshot"},
		{"roles/iam.dataScientist", "", with("run.jobs.create"), gcpTestAll, "static_snapshot"},
		{"roles/iam.dataScientist", "", with("cloudfunctions.functions.create"), gcpTestAll, "static_snapshot"},
		{"roles/iam.dataScientist", "", with("aiplatform.customJobs.create"), gcpTestAll, "static_snapshot"},
		{"roles/notebooks.runner", user, with("notebooks.instances.create"), gcpTestAll, "static_snapshot"},
		{"roles/workflows.editor", user, with("workflows.workflows.create"), gcpTestAll, "static_snapshot"},
		{"roles/workflows.invoker", user, with("workflows.workflows.create"), gcpTestAll, ""},
		{"roles/batch.jobsEditor", user, with("batch.jobs.create"), gcpTestAll, "conditional"},
		{"roles/appengine.deployer", user, with("appengine.versions.create"), gcpTestAll, "conditional"},
		{"roles/iam.devOps", "", with("cloudbuild.builds.create"), gcpTestAll, "static_snapshot"},
		{"roles/dataproc.hubAgent", "", with("dataproc.clusters.create"), gcpTestAll, "static_snapshot"},
		{"roles/backupdr.computeEngineOperator", "", with("compute.instances.create"), gcpTestAll, "static_snapshot"},
		{"roles/compute.instanceAdmin.v1", user, with("compute.instanceTemplates.create"), gcpTestAll, "static_snapshot"},
		{"roles/iam.networkAdmin", user, with("compute.instances.create"), gcpTestAll, "static_snapshot"},
		{"roles/run.editor", user, with("run.services.create"), gcpTestAll, "static_snapshot"},
		{"roles/run.editor", "", with("run.services.create"), gcpTestAll, ""},
		{"roles/run.viewer", user, with("run.services.create"), gcpTestAll, ""},
		{"roles/cloudfunctions.editor", user, with("cloudfunctions.functions.create"), gcpTestAll, "static_snapshot"},
		{"roles/firebase.admin", user, with("cloudfunctions.functions.create"), gcpTestAll, "static_snapshot"},
		{"roles/dataproc.editor", user, with("dataproc.clusters.create"), gcpTestAll, "static_snapshot"},
		{"roles/cloudscheduler.admin", user, with("cloudscheduler.jobs.create"), gcpTestAll, "static_snapshot"},
		{"roles/cloudbuild.admin", "", "cloudbuild.builds.create", "gcp:builders:" + gcpTestProject, "conditional"},
		{"roles/iam.infrastructureAdmin", "", "compute.instances.setMetadata", "gcp:instances:" + gcpTestProject, "conditional"},
		{"roles/iam.mlEngineer", "", "container.pods.create", "gcp:pods:" + gcpTestProject, "static_snapshot"},
		{"roles/iam.serviceAccountApiKeyBindingAdmin", "", "iam.serviceAccountApiKeyBindings.create", gcpTestAll, "conditional"},
	} {
		rows := [][]string{{tt.role, gcpTestAna}}
		if tt.also != "" {
			rows = append(rows, []string{tt.also, gcpTestAna})
		}
		c := gcpWith(t, map[string]gcpPolicy{
			gcpTestProject:  gcpAccess(rows...),
			gcpTestSA:       gcpAccess([]string{"roles/iam.workloadIdentityUser", "serviceAccount:demo-app.svc.id.goog[web/front]"}),
			"projects/side": gcpAccess([]string{"roles/viewer", "serviceAccount:111122223333@cloudbuild.gserviceaccount.com"}),
		})
		c.put(kindGCPWorkload, "projects/demo-app/zones/z/instances/vm", gcpWorkload{Kind: "compute instance", Name: "vm", Account: gcpTestDeploy, Scopes: []string{gcpAllScopes}})
		if got := related(graphOf(t, c), gcpTestAnaID, tt.kind, tt.to); got != tt.want {
			t.Errorf("%s with %q: %s to %s is %q, want %q", tt.role, tt.also, tt.kind, tt.to, got, tt.want)
		}
	}
}

// Each deploy right gives an edge with actAs and none alone, wherever the two are granted.
func TestGCPAttaches(t *testing.T) {
	graph := func(perms []string, act, deploy string) *Graph {
		c := gcpWorld(t)
		c.put(kindGCPRole, "organizations/9/roles/deploy", gcpRole{Listed: true, Permissions: perms})
		rows := map[string][][]string{}
		if act != "" {
			rows[act] = append(rows[act], []string{"roles/iam.serviceAccountUser", gcpTestAna})
		}
		rows[deploy] = append(rows[deploy], []string{"organizations/9/roles/deploy", gcpTestAna})
		for on, r := range rows {
			c.put(kindGCPPolicy, on, gcpAccess(r...))
		}
		return graphOf(t, c)
	}
	for _, a := range gcpAttaches {
		if a.to != gcpAccounts {
			continue
		}
		var perms []string
		for _, either := range a.perms {
			perms = append(perms, either[len(either)-1])
		}
		name := a.kind.name
		if got := related(graph(perms, gcpTestProject, gcpTestProject), gcpTestAnaID, name, gcpTestAll); got != map[bool]string{true: "static_snapshot", false: "conditional"}[a.open == ""] {
			t.Errorf("%s: %q", name, got)
		}
		if g := graph(perms, "", gcpTestProject); strings.Contains(strings.Join(edgeList(g), "\n"), gcpActAs) {
			t.Errorf("%s: an edge without actAs", name)
		}
		if len(perms) > 1 {
			if got := related(graph(perms[:1], gcpTestProject, gcpTestProject), gcpTestAnaID, name, gcpTestAll); got != "" {
				t.Errorf("%s: an edge with only %s", name, perms[0])
			}
		}
	}
	const name = gcpActAs + " + run.services.create"
	run := []string{"run.services.update"}
	side := "gcp:serviceAccount:ops@side.iam.gserviceaccount.com"
	for _, tt := range []struct{ act, deploy, to, want string }{
		{gcpTestSA, gcpTestProject, gcpTestRobotID, "static_snapshot"},
		{gcpTestSA, "organizations/9", gcpTestRobotID, "static_snapshot"},
		{gcpTestSA, "projects/demo-app/locations/l/services/s", gcpTestRobotID, "static_snapshot"},
		{gcpTestProject, "projects/demo-app/locations/l/services/s", gcpTestAll, "static_snapshot"},
		{"folders/1", gcpTestProject, gcpTestAll, "static_snapshot"},
		{"folders/1", gcpTestProject, "gcp:accounts:folders/1", "conditional"},
		{"folders/1", "folders/1", "gcp:accounts:folders/1", "static_snapshot"},
		{"folders/1", "organizations/9", "gcp:accounts:folders/1", "static_snapshot"},
		{gcpTestProject, "folders/1", gcpTestAll, "static_snapshot"},
		{gcpTestSA, "projects/side", gcpTestRobotID, "conditional"},
		{gcpTestProject, "projects/side", gcpTestAll, "conditional"},
		{"serviceAccounts/ops@side.iam.gserviceaccount.com", "projects/side", side, "static_snapshot"},
		{"serviceAccounts/old@demo-app.iam.gserviceaccount.com", gcpTestProject, "gcp:serviceAccount:old@demo-app.iam.gserviceaccount.com", ""},
	} {
		if got := related(graph(run, tt.act, tt.deploy), gcpTestAnaID, name, tt.to); got != tt.want {
			t.Errorf("actAs on %s, deploy on %s: %q to %s, want %q", tt.act, tt.deploy, got, tt.to, tt.want)
		}
	}
	if g := graph(run, gcpTestSA, gcpTestProject); related(g, gcpTestAnaID, name, gcpTestAll) != "" {
		t.Error("the right to use one account gives all of the project")
	}
	// Where the accounts can be used in their own project, the way over another says nothing more.
	c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.serviceAccountUser", gcpTestAna}, []string{"roles/run.developer", gcpTestAna}),
		"projects/side": gcpAccess([]string{"roles/cloudfunctions.developer", gcpTestAna})})
	if g := graphOf(t, c); related(g, gcpTestAnaID, gcpActAs+" + cloudfunctions.functions.create", gcpTestAll) != "" {
		t.Error("an open edge next to a certain one")
	}
}

// Two groups that are only strong together give the edge to their common member. One that has
// both gives it by itself.
func TestGCPPairAcrossGroups(t *testing.T) {
	const name = gcpActAs + " + cloudfunctions.functions.create"
	build := func(second string) *Graph {
		c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.serviceAccountUser", "group:a@corp.example"}, []string{"roles/cloudfunctions.developer", second})})
		c.put(kindGCPGroup, "a@corp.example", gcpGroup{Members: []string{gcpTestAna, "user:bob@corp.example"}})
		c.put(kindGCPGroup, "b@corp.example", gcpGroup{Members: []string{gcpTestAna}})
		return graphOf(t, c)
	}
	g := build("group:b@corp.example")
	const both = "gcp:group:a@corp.example and group:b@corp.example"
	if related(g, both, name, gcpTestAll) != "static_snapshot" || related(g, gcpTestAnaID, "member", both) == "" || reaches(g, "gcp:user:bob@corp.example", both) || related(g, "gcp:user:bob@corp.example", name, gcpTestAll) != "" || related(g, "gcp:group:a@corp.example", name, gcpTestAll) != "" {
		t.Errorf("only the member of both groups has both rights: %q", edgeList(g))
	}
	g = build("group:a@corp.example")
	if related(g, "gcp:group:a@corp.example", name, gcpTestAll) == "" || related(g, gcpTestAnaID, name, gcpTestAll) != "" {
		t.Error("a group with both rights gives the edge, and its members do not repeat it")
	}
	if related(g, gcpTestAnaID, "member", "gcp:group:a@corp.example") != "static_snapshot" {
		t.Error("the member does not reach its group")
	}
	// A deny policy for one who is in both makes the edge open, one for another does not.
	for who, want := range map[string]string{gcpTestAna: "conditional", "user:bob@corp.example": "static_snapshot"} {
		c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.serviceAccountUser", "group:a@corp.example"}, []string{"roles/cloudfunctions.developer", "group:b@corp.example"})})
		c.put(kindGCPGroup, "a@corp.example", gcpGroup{Members: []string{gcpTestAna, "user:bob@corp.example"}})
		c.put(kindGCPGroup, "b@corp.example", gcpGroup{Members: []string{gcpTestAna}})
		c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principal://goog/subject/"+strings.TrimPrefix(who, "user:"), "", "iam.googleapis.com/serviceAccounts.actAs", ""))
		if got := related(graphOf(t, c), both, name, gcpTestAll); got != want {
			t.Errorf("%s is denied: %q, want %q", who, got, want)
		}
	}

	// A group in the other group has both, and that is enough.
	c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.serviceAccountUser", "group:a@corp.example"}, []string{"roles/cloudfunctions.developer", "group:b@corp.example"})})
	c.put(kindGCPGroup, "a@corp.example", gcpGroup{Members: []string{gcpTestAna}})
	c.put(kindGCPGroup, "b@corp.example", gcpGroup{Members: []string{"group:a@corp.example"}})
	g = graphOf(t, c)
	if related(g, "gcp:group:a@corp.example", name, gcpTestAll) == "" || related(g, gcpTestAnaID, name, gcpTestAll) != "" || related(g, "gcp:group:b@corp.example", name, gcpTestAll) != "" || reaches(g, gcpTestAnaID, both) {
		t.Errorf("a group in a group: %q", edgeList(g))
	}
	c.put(kindGCPPolicy, gcpTestProject, gcpAccess([]string{"roles/iam.serviceAccountUser", "group:b@corp.example"}, []string{"roles/cloudfunctions.developer", "group:a@corp.example"}))
	g = graphOf(t, c)
	if related(g, "gcp:group:a@corp.example", name, gcpTestAll) == "" || related(g, gcpTestAnaID, name, gcpTestAll) != "" {
		t.Errorf("a group in a group, the other way round: %q", edgeList(g))
	}
}

func TestGCPWorkloads(t *testing.T) {
	c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/editor", "serviceAccount:111122223333-compute@developer.gserviceaccount.com"},
		[]string{"roles/compute.osLogin", gcpTestAna}), gcpTestSA: gcpAccess([]string{"roles/iam.serviceAccountUser", gcpTestAna})})
	put := func(name string, w gcpWorkload) string {
		key := "projects/111122223333/" + name
		w.Name = name
		c.put(kindGCPWorkload, key, w)
		return "gcp:projects/demo-app/" + name
	}
	all, few := []string{gcpAllScopes}, []string{"https://www.googleapis.com/auth/logging.write"}
	const compute = "gcp:serviceAccount:111122223333-compute@developer.gserviceaccount.com"
	for _, tt := range []struct{ from, to, want string }{
		{put("zones/z/instances/full", gcpWorkload{Kind: "compute instance", Account: gcpTestDeploy, Scopes: all}), gcpTestRobotID, "static_snapshot"},
		{put("zones/z/instances/few", gcpWorkload{Kind: "compute instance", Account: gcpTestDeploy, Scopes: few}), gcpTestRobotID, "conditional"},
		{put("zones/z/instances/other", gcpWorkload{Kind: "compute instance", Account: "app@demo-app.iam.gserviceaccount.com", Scopes: all, State: "terminated"}),
			"gcp:serviceAccount:app@demo-app.iam.gserviceaccount.com", "static_snapshot"},
		{put("zones/z/instances/off", gcpWorkload{Kind: "compute instance", Account: "old@demo-app.iam.gserviceaccount.com", Scopes: all}), "gcp:serviceAccount:old@demo-app.iam.gserviceaccount.com", ""},
		{put("zones/z/instances/none", gcpWorkload{Kind: "compute instance"}), compute, ""},
		{put("locations/l/functions/f", gcpWorkload{Kind: "function", Account: gcpTestDeploy}), gcpTestRobotID, "static_snapshot"},
		{put("locations/l/services/s", gcpWorkload{Kind: "run service", Account: "default"}), compute, "static_snapshot"},
		{put("locations/l/clusters/k/nodePools/p", gcpWorkload{Kind: "node pool", Account: "default", Scopes: all, Cluster: "projects/demo-app/locations/l/clusters/k"}), compute, "static_snapshot"},
	} {
		if got := related(graphOf(t, c), tt.from, "attached service account", tt.to); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.from, got, tt.want)
		}
	}
	g := graphOf(t, c)
	if g.nodes[g.index["gcp:projects/demo-app/zones/z/instances/other"]].start != startNone || g.nodes[g.index["gcp:projects/demo-app/zones/z/instances/full"]].start != startWorkload {
		t.Error("a way starts at a machine that runs, and not at one that is off")
	}
	// Login needs the right to use the account of the machine.
	if related(g, gcpTestAnaID, "compute.instances.osLogin", "gcp:projects/demo-app/zones/z/instances/full") != "conditional" ||
		related(g, gcpTestAnaID, "compute.instances.osLogin", "gcp:projects/demo-app/zones/z/instances/other") != "" {
		t.Errorf("login: %q", edgeList(g))
	}
	// Some machines are enough to show the way to an account that many run with.
	for i := range 2 * maxGCPSingle {
		put(fmt.Sprintf("zones/z/instances/many%d", i), gcpWorkload{Kind: "compute instance", Account: gcpTestDeploy, Scopes: all})
	}
	if n := strings.Count(strings.Join(edgeList(graphOf(t, c)), "\n"), gcpTestAnaID+" [compute.instances.osLogin]"); n != maxGCPSingle {
		t.Errorf("%d edges for machines with one account", n)
	}
	if !reaches(g, compute, gcpTestControl) || len(gcpExposed(g, gcpStrongDefault)) != 1 {
		t.Error("the default account with the Editor role is not found")
	}
}

func gcpExposed(g *Graph, e *exposure) []string {
	for _, x := range g.exposed {
		if x.exposure == e {
			return x.names
		}
	}
	return nil
}

// Which pods get the tokens of their node, for the other parts.
func TestGCPNodePools(t *testing.T) {
	const cluster = "projects/demo-app/locations/l/clusters/k"
	for _, tt := range []struct {
		pool, mode string
		want       answer
	}{
		{"demo-app.svc.id.goog", "gce_metadata", yes}, {"demo-app.svc.id.goog", "gke_metadata", no}, {"demo-app.svc.id.goog", "", unknown}, {"", "", yes},
	} {
		c := gcpWorld(t)
		c.put(kindGCPCluster, cluster, gcpCluster{Name: "k", Project: "demo-app", Pool: tt.pool})
		c.put(kindGCPWorkload, cluster+"/nodePools/p", gcpWorkload{Kind: "node pool", Name: "k/p", Account: "default", Assumed: true, Cluster: cluster, Metadata: tt.mode})
		b := gcpBuilder(c)
		if got := b.gcpView.nodes[cluster]; len(got) != 1 || got[0].pods != tt.want || b.nodes[got[0].node].id != "gcp:"+cluster+"/nodePools/p" {
			t.Errorf("pool %q, mode %q: %+v, want %d", tt.pool, tt.mode, got, tt.want)
		}
	}
}

// Control goes down from the organization to the accounts, also to those that are disabled.
func TestGCPControl(t *testing.T) {
	c := gcpWith(t, map[string]gcpPolicy{
		"organizations/9": gcpAccess([]string{"roles/resourcemanager.organizationAdmin", gcpTestAna}),
		gcpTestProject:    gcpAccess([]string{"roles/owner", "user:bob@corp.example"}, []string{"roles/owner", "allAuthenticatedUsers"}),
		"projects/side":   gcpAccess([]string{"roles/editor", gcpTestRobot}, []string{"roles/editor", "serviceAccount:old@demo-app.iam.gserviceaccount.com"}),
		"serviceAccounts/ops@side.iam.gserviceaccount.com": gcpAccess([]string{"roles/iam.serviceAccountUser", gcpTestRobot}),
	})
	c.put(kindGCPWorkload, "projects/side/zones/z/instances/vm", gcpWorkload{Kind: "compute instance", Name: "vm", Account: "ops@side.iam.gserviceaccount.com"})
	g := graphOf(t, c)
	const side = "gcp:control:projects/side"
	if !reaches(g, "gcp:control:organizations/9", "gcp:serviceAccount:ops@side.iam.gserviceaccount.com") || reaches(g, gcpTestControl, "gcp:control:folders/1") {
		t.Error("control goes down and not up")
	}
	if !reaches(g, "gcp:user:bob@corp.example", side) || related(g, gcpTestControl, gcpEnable, "gcp:disabled:"+gcpTestProject) == "" {
		t.Error("the owner of a project reaches what its accounts can do elsewhere")
	}
	target := func(id string) bool { return g.nodes[g.index[id]].target }
	if !target(gcpTestControl) || !target(gcpTestAnaID) || !target("gcp:user:bob@corp.example") || target("gcp:allAuthenticatedUsers") || target(gcpTestRobotID) {
		t.Error("control and single owners are targets, everyone together and an editor are not")
	}
	if related(g, "gcp:allAuthenticatedUsers", gcpSetProject, gcpTestControl) == "" || len(gcpExposed(g, gcpPublic)) != 1 {
		t.Error("the project is open to everyone and that is not shown")
	}
	for _, e := range edgeList(g) {
		if strings.HasPrefix(e, "gcp:user:bob@corp.example [iam.") {
			t.Errorf("an owner needs no such edge: %s", e)
		}
	}
	for _, e := range edgeList(g) {
		if strings.HasPrefix(e, gcpTestRobotID+" [") && !strings.HasPrefix(e, gcpTestRobotID+" [roles/editor] "+side) {
			t.Errorf("an editor needs no such edge: %s", e)
		}
	}
	if related(g, "gcp:serviceAccount:ops@side.iam.gserviceaccount.com", "roles/editor", side) != "" || related(g, gcpTestRobotID, "roles/editor", side) != "static_snapshot" {
		t.Error("the Editor role gives the project to those who have it")
	}
}

// A deny policy below the grant takes away only its own part, and says so.
func TestGCPDenyBelow(t *testing.T) {
	c := gcpWith(t, map[string]gcpPolicy{"organizations/9": gcpAccess([]string{"roles/iam.serviceAccountTokenCreator", gcpTestAna}, []string{"roles/iam.serviceAccountTokenCreator", "user:bob@corp.example"},
		[]string{"roles/resourcemanager.organizationAdmin", "user:bob@corp.example"})})
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principal://goog/subject/ana@corp.example", "", "iam.googleapis.com/serviceAccounts.*", ""))
	g := graphOf(t, c)
	if reaches(g, gcpTestAnaID, gcpTestAll) || related(g, gcpTestAnaID, gcpToken, "gcp:accounts:projects/side") != "static_snapshot" {
		t.Errorf("a deny on one project: %q", edgeList(g))
	}
	if got := blockedBy(g, gcpTestAnaID, gcpToken, gcpTestAll); got != "deny policy guard on projects/demo-app" {
		t.Errorf("the reason is %q", got)
	}
	if related(g, "gcp:user:bob@corp.example", gcpSetOrg, "gcp:control:organizations/9") == "" {
		t.Error("the deny touches another principal")
	}

	// One that depends on a tag leaves the edge, and says what to check.
	d := gcpTestDeny("principalSet://goog/public:all", "", "iam.googleapis.com/serviceAccounts.*", "")
	d.Rules[0].Condition = gcpTestTag
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", d)
	g = graphOf(t, c)
	if want := gcpTestAnaID + " [" + gcpToken + "] " + gcpTestAll + " (conditional): deny policy guard on projects/demo-app applies unless its condition on tags is false for the resource; " +
		"policy of organizations/9: roles/iam.serviceAccountTokenCreator"; !slices.Contains(edgeList(g), want) || related(g, gcpTestAnaID, gcpToken, "gcp:accounts:projects/side") != "static_snapshot" {
		t.Errorf("a deny that depends on a tag: %q", edgeList(g))
	}

	// What the denied permission would have made needless still counts.
	c = gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.serviceAccountTokenCreator", gcpTestAna})})
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principalSet://goog/public:all", "", "iam.googleapis.com/serviceAccounts.getAccessToken", ""))
	if g := graphOf(t, c); related(g, gcpTestAnaID, gcpToken, gcpTestAll) != "" || related(g, gcpTestAnaID, gcpSignJwt, gcpTestAll) == "" {
		t.Error("signing is left when tokens are denied")
	}

	// Pairs: a deny of either half takes the edge away.
	for _, perm := range []string{"iam.googleapis.com/serviceAccounts.actAs", "run.googleapis.com/services.*"} {
		c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.serviceAccountUser", gcpTestAna}, []string{"roles/run.developer", gcpTestAna})})
		c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principalSet://goog/public:all", "", perm, ""))
		g, name := graphOf(t, c), gcpActAs+" + run.services.create"
		if related(g, gcpTestAnaID, name, gcpTestAll) != "" || blockedBy(g, gcpTestAnaID, name, gcpTestAll) == "" {
			t.Errorf("%s denied: %q", perm, edgeList(g))
		}
	}

	// An owner without the right to change the policy is no administrator.
	c = gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/owner", gcpTestAna})})
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principalSet://goog/public:all", "", "cloudresourcemanager.googleapis.com/projects.setIamPolicy", ""))
	g = graphOf(t, c)
	if g.nodes[g.index[gcpTestAnaID]].target || related(g, gcpTestAnaID, gcpSetProject, gcpTestControl) != "" || related(g, gcpTestAnaID, gcpNewKey, gcpTestAll) == "" {
		t.Error("what is left of an owner is not right")
	}
	// So it is with an editor who may not use the service accounts, here or in a project below.
	for _, on := range []string{gcpTestProject, "folders/1"} {
		c = gcpWith(t, map[string]gcpPolicy{on: gcpAccess([]string{"roles/editor", gcpTestAna})})
		c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principalSet://goog/public:all", "", "iam.googleapis.com/serviceAccounts.actAs", ""))
		g = graphOf(t, c)
		if related(g, gcpTestAnaID, "roles/editor", gcpTestControl) != "" || blockedBy(g, gcpTestAnaID, "roles/editor", gcpTestControl) == "" || related(g, gcpTestAnaID, gcpNewKey, "gcp:accounts:"+on) != "static_snapshot" {
			t.Errorf("what is left of an editor on %s is not right: %q", on, edgeList(g))
		}
	}
	// A deny policy is no reason when a right was missing before: here the use of the account has expired.
	c = gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.serviceAccountUser", gcpTestAna, gcpTestPast}, []string{"roles/run.developer", gcpTestAna})})
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principalSet://goog/public:all", "", "run.googleapis.com/services.*", ""))
	if g = graphOf(t, c); len(g.blocked) != 0 {
		t.Errorf("a deny policy stops what was not there: %q", g.grounds[g.blocked[0].by].text)
	}
}

func TestGCPCustomRole(t *testing.T) {
	const role = gcpTestProject + "/roles/releaser"
	build := func(update, bound string, more ...[]string) *Graph {
		c := gcpWith(t, map[string]gcpPolicy{
			gcpTestProject:  gcpAccess(append(more, []string{"roles/iam.roleAdmin", update})...),
			"projects/side": gcpAccess([]string{role, bound}),
		})
		c.put(kindGCPRole, role, gcpRole{Listed: true})
		return graphOf(t, c)
	}
	c0 := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.roleAdmin", gcpTestAna}), gcpTestSA: gcpAccess([]string{role, gcpTestAna})})
	if g := graphOf(t, c0); related(g, gcpTestAnaID, gcpRoleUpdate, gcpTestRobotID) != "static_snapshot" || reaches(g, gcpTestAnaID, gcpTestControl) {
		t.Errorf("a role on one account gives that account: %q", edgeList(g))
	}
	const side = "gcp:control:projects/side"
	if got := related(build(gcpTestAna, gcpTestAna), gcpTestAnaID, gcpRoleUpdate, side); got != "static_snapshot" {
		t.Errorf("the role that it has: %q", got)
	}
	if reaches(build(gcpTestAna, "user:bob@corp.example"), gcpTestAnaID, side) || reaches(build("user:bob@corp.example", gcpTestAna), gcpTestAnaID, side) {
		t.Error("one half gives nothing")
	}

	c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.roleAdmin", gcpTestAna}), "projects/side": gcpAccess([]string{role, gcpTestAna, gcpTestPast})})
	if g := graphOf(t, c); reaches(g, gcpTestAnaID, side) {
		t.Error("a grant that has expired gives nothing")
	}

	c = gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/iam.roleAdmin", "group:dev@corp.example"}), "projects/side": gcpAccess([]string{role, "group:dev@corp.example"})})
	c.put(kindGCPGroup, "dev@corp.example", gcpGroup{Members: []string{gcpTestAna}})
	if g := graphOf(t, c); related(g, "gcp:group:dev@corp.example", gcpRoleUpdate, side) == "" || related(g, gcpTestAnaID, gcpRoleUpdate, side) != "" {
		t.Error("the group has both halves, and its member does not repeat it")
	}
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principalSet://goog/public:all", "", "iam.googleapis.com/roles.update", ""))
	if g := graphOf(t, c); related(g, "gcp:group:dev@corp.example", gcpRoleUpdate, side) != "" || blockedBy(g, "gcp:group:dev@corp.example", gcpRoleUpdate, side) == "" {
		t.Error("a denied change of the role still gives an edge, or is not explained")
	}
}

func TestGCPDelegation(t *testing.T) {
	const app = "serviceAccounts/app@demo-app.iam.gserviceaccount.com"
	c := gcpWith(t, map[string]gcpPolicy{
		gcpTestSA:       gcpAccess([]string{"organizations/9/roles/chain", gcpTestAna}),
		app:             gcpAccess([]string{"roles/iam.serviceAccountTokenCreator", gcpTestRobot}),
		"projects/side": gcpAccess([]string{"roles/iam.serviceAccountTokenCreator", "serviceAccount:app@demo-app.iam.gserviceaccount.com"}),
	})
	c.put(kindGCPRole, "organizations/9/roles/chain", gcpRole{Listed: true, Permissions: []string{gcpDelegation}})
	g := graphOf(t, c)
	if related(g, gcpTestAnaID, gcpDelegation, "gcp:serviceAccount:app@demo-app.iam.gserviceaccount.com") != "static_snapshot" {
		t.Error("the account behind the delegation is not reached")
	}
	if reaches(g, gcpTestAnaID, gcpTestRobotID) || related(g, gcpTestAnaID, gcpDelegation, "gcp:accounts:projects/side") != "" {
		t.Error("a delegation gives the account that it goes through, or one that this account has nothing to do with")
	}
	c.put(kindGCPPolicy, gcpTestSA, gcpAccess([]string{"roles/iam.serviceAccountTokenCreator", gcpTestAna}))
	if g := graphOf(t, c); related(g, gcpTestAnaID, gcpDelegation, "gcp:serviceAccount:app@demo-app.iam.gserviceaccount.com") != "" {
		t.Error("who gets the tokens of the first account needs no delegation")
	}
	c.put(kindGCPPolicy, gcpTestSA, gcpAccess([]string{"organizations/9/roles/chain", gcpTestAna}))
	const denied = "iam.googleapis.com/serviceAccounts."
	for _, d := range []gcpDeny{
		gcpTestDeny("principal://goog/subject/ana@corp.example", "", denied+"implicitDelegation", ""),
		gcpTestDeny("principal://iam.googleapis.com/projects/-/serviceAccounts/"+gcpTestDeploy, "", denied+"getAccessToken", ""),
	} {
		c.put(kindGCPDeny, "policies/x/denypolicies/guard", d)
		if g := graphOf(t, c); reaches(g, gcpTestAnaID, "gcp:serviceAccount:app@demo-app.iam.gserviceaccount.com") {
			t.Errorf("a delegation in spite of %q", d.Rules[0].Permissions)
		}
	}
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpDeny{Resource: gcpTestProject})
	c.put(kindGCPPolicy, app, gcpAccess([]string{"roles/iam.serviceAccountTokenCreator", gcpTestRobot, gcpTestPast}))
	if g := graphOf(t, c); reaches(g, gcpTestAnaID, "gcp:serviceAccount:app@demo-app.iam.gserviceaccount.com") {
		t.Error("a delegation over a grant that has expired")
	}
}

func TestGCPFederation(t *testing.T) {
	pool := strings.TrimPrefix(gcpTestPool, "iam.googleapis.com/")
	set, one := "principalSet://"+gcpTestPool+"/*", "principal://"+gcpTestPool+"/subject/system:serviceaccount:web:front"
	build := func(p gcpProvider) *Graph {
		c := gcpWith(t, map[string]gcpPolicy{gcpTestSA: gcpAccess([]string{"roles/iam.workloadIdentityUser", set}, []string{"roles/iam.workloadIdentityUser", one})})
		c.put(kindGCPPool, pool, gcpPool{})
		c.put(kindGCPProvider, pool+"/providers/ci", p)
		return graphOf(t, c)
	}
	// The pool has one name here, with the ID of its project.
	id := func(m string) string { return "gcp:" + strings.Replace(m, "111122223333", "demo-app", 1) }
	shared := gcpProvider{Issuer: "token.actions.githubusercontent.com"}
	g := build(shared)
	if g.nodes[g.index[id(set)]].start != startPublic || g.nodes[g.index[id(one)]].start != startOutside || len(gcpExposed(g, gcpOpenIssuer)) != 1 {
		t.Error("everyone with a token of the shared issuer comes in")
	}
	if related(g, id(set), gcpToken, gcpTestRobotID) != "static_snapshot" || related(g, id(one), "member", id(set)) == "" {
		t.Errorf("the pool does not reach the account: %q", edgeList(g))
	}
	shared.Condition = "assertion.repository_owner == 'corp'"
	if g = build(shared); g.nodes[g.index[id(set)]].start != startOutside || gcpExposed(g, gcpOpenIssuer) != nil {
		t.Error("the condition keeps others out")
	}
}

// The pods of a project have identities only when a cluster has a pool for them.
func TestGCPPodIdentities(t *testing.T) {
	for _, tt := range []struct {
		pool string
		want string
	}{{"demo-app.svc.id.goog", "static_snapshot"}, {"", ""}} {
		c := gcpWith(t, map[string]gcpPolicy{
			gcpTestProject:  gcpAccess([]string{"roles/container.developer", gcpTestAna}),
			"projects/side": gcpAccess([]string{"roles/owner", "serviceAccount:demo-app.svc.id.goog[web/front]"}),
		})
		c.put(kindGCPCluster, "projects/demo-app/locations/l/clusters/k", gcpCluster{Name: "k", Project: "demo-app", Pool: tt.pool, ABAC: true})
		g := graphOf(t, c)
		if got := related(g, gcpTestAnaID, "container.pods.create", "gcp:pods:"+gcpTestProject); got != tt.want {
			t.Errorf("pool %q: %q", tt.pool, got)
		}
		if len(gcpExposed(g, gcpLegacyABAC)) != 1 {
			t.Error("legacy authorization is not shown")
		}
	}
}

func TestGCPNodes(t *testing.T) {
	c := gcpWith(t, map[string]gcpPolicy{gcpTestProject: gcpAccess(
		[]string{"roles/iam.serviceAccountTokenCreator", "serviceAccount:service-111122223333@gcp-sa-example.iam.gserviceaccount.com"},
		[]string{"roles/cloudbuild.serviceAgent", gcpTestAna}, []string{"roles/viewer", "serviceAccount:x@partner.iam.gserviceaccount.com"},
		[]string{"roles/cloudbuild.serviceAgent", "serviceAccount:111122223333@cloudbuild.gserviceaccount.com"}, []string{"roles/owner", "allUsers", gcpTestPast},
		[]string{"roles/viewer", "domain:corp.example"}, []string{"roles/viewer", "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/ana"},
		[]string{"roles/viewer", "principalSet://cloudresourcemanager.googleapis.com/projects/111122223333/type/ServiceAccount"},
		[]string{"roles/viewer", "robot:x"}, []string{"roles/viewer", "principalSet://" + gcpTestPods + "/namespace/web"}, []string{gcpTestProject + "/roles/lost", gcpTestAna},
		[]string{"roles/other.thing", gcpTestAna}, []string{"roles/viewer", "deleted:group:g@corp.example?uid=1"}, []string{"roles/viewer", ""},
	)})
	g := graphOf(t, c)
	for id, want := range map[string]start{
		"serviceAccount:service-111122223333@gcp-sa-example.iam.gserviceaccount.com": startNone, "serviceAccount:x@partner.iam.gserviceaccount.com": startOutside,
		"domain:corp.example": startPerson, gcpTestRobot: startRobot, "serviceAccount:old@demo-app.iam.gserviceaccount.com": startNone, "robot:x": startOutside,
		"principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/ana":                                               startPerson,
		"principalSet://cloudresourcemanager.googleapis.com/projects/demo-app/type/ServiceAccount":                                      startRobot,
		"principalSet://iam.googleapis.com/projects/demo-app/locations/global/workloadIdentityPools/demo-app.svc.id.goog/namespace/web": startWorkload,
	} {
		if i, ok := g.index["gcp:"+id]; !ok || g.nodes[i].start != want {
			t.Errorf("%s: there %v, start %d, want %d", id, ok, g.nodes[i].start, want)
		}
	}
	if related(g, gcpTestAnaID, "member", "gcp:domain:corp.example") == "" ||
		related(g, gcpTestRobotID, "member", "gcp:principalSet://cloudresourcemanager.googleapis.com/projects/demo-app/type/ServiceAccount") == "" {
		t.Error("members do not reach their domain or set")
	}
	if got := gcpExposed(g, gcpUnknownRole); !slices.Equal(got, []string{gcpTestProject + "/roles/lost"}) {
		t.Errorf("unknown roles: %q", got)
	}
	if len(gcpExposed(g, gcpAgentRole)) != 1 || len(gcpExposed(g, gcpDeletedMember)) != 1 || gcpExposed(g, gcpPublic) != nil || len(gcpExposed(g, gcpWide)) != 1 {
		t.Errorf("exposures: %+v", g.exposed)
	}
	for _, note := range []string{gcpNoteOrg, gcpNoteNoDeny, gcpNoteRoles, gcpNoteAbove} {
		if !slices.Contains(g.notes, note) {
			t.Errorf("the note %q is missing in %q", note, g.notes)
		}
	}
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpDeny{Resource: gcpTestProject, Unread: true})
	c.put(kindGCPPolicy, "projects/new", gcpPolicy{Partial: true, Bindings: []gcpBinding{{Role: "roles/viewer", Members: []string{"group:g@corp.example"}}}})
	c.put(kindGCPWorkload, "projects/new/locations/l/services/s", gcpWorkload{Kind: "run service", Name: "s", Account: "default"})
	g = graphOf(t, c)
	// A list has the role and not what it holds. It is no custom role.
	c.put(kindGCPRole, "roles/other.thing", gcpRole{})
	if got := gcpExposed(graphOf(t, c), gcpUnknownRole); len(got) != 1 {
		t.Errorf("unknown roles: %q", got)
	}
	for _, note := range []string{gcpNoteUnread, gcpNoteGroups, gcpNotePartial, gcpNoteAccounts, gcpNoteDefault} {
		if !slices.Contains(g.notes, note) {
			t.Errorf("the note %q is missing in %q", note, g.notes)
		}
	}
}

// The complete lists of holders in the data of the specification.
func TestGCPRoleData(t *testing.T) {
	for perm, want := range map[string]string{
		gcpToken:      "iam.serviceAccountTokenCreator iam.workloadIdentityUser cloudbuild.serviceAgent",
		gcpSignBlob:   "iam.serviceAccountTokenCreator",
		gcpSignJwt:    "iam.serviceAccountTokenCreator",
		gcpDelegation: "iam.serviceAccountTokenCreator",
		gcpActAs:      "owner editor admin writer iam.serviceAccountUser iam.admin iam.editor iam.devOps iam.dataScientist iam.databasesAdmin backupdr.computeEngineOperator dataproc.hubAgent",
		gcpShare:      "owner admin iam.admin iam.devOps iam.securityAdmin iam.serviceAccountAdmin earthengine.appsPublisher",
		gcpNewKey:     "owner editor admin writer iam.admin iam.editor iam.serviceAccountKeyAdmin assuredoss.admin securitycenter.admin",
		gcpRoleUpdate: "owner admin iam.admin iam.roleAdmin iam.organizationRoleAdmin",
		gcpSetProject: "owner admin iam.securityAdmin resourcemanager.projectIamAdmin resourcemanager.folderAdmin resourcemanager.organizationAdmin",
		gcpSetFolder:  "admin iam.securityAdmin resourcemanager.folderAdmin resourcemanager.folderIamAdmin resourcemanager.organizationAdmin",
		gcpSetOrg:     "admin iam.securityAdmin resourcemanager.organizationAdmin",
		"compute.instances.setServiceAccount": "owner editor admin writer compute.admin compute.editor compute.instanceAdmin compute.instanceAdmin.v1 iam.infrastructureAdmin iam.networkAdmin " +
			"iam.siteReliabilityEngineer backupdr.computeEngineOperator cloudmigration.inframanager notebooks.legacyAdmin",
	} {
		var got []string
		for name, rights := range gcpRoles {
			if slices.Contains(strings.Fields(rights), perm) {
				got = append(got, strings.TrimPrefix(name, "roles/"))
			}
		}
		slices.Sort(got)
		if list := slices.Sorted(slices.Values(strings.Fields(want))); !slices.Equal(got, list) {
			t.Errorf("%s: %q, want %q", perm, got, list)
		}
	}
	for _, rule := range gcpRules {
		for _, perm := range slices.Concat([]string{rule.perm}, rule.with, rule.instead) {
			if !gcpAsked[perm] {
				t.Errorf("no role has %s, so exports of it are not kept", perm)
			}
		}
	}
	for _, a := range gcpAttaches {
		for _, perm := range slices.Concat(a.perms...) {
			if !gcpAsked[perm] {
				t.Errorf("no role has %s, so exports of it are not kept", perm)
			}
		}
	}
	names := map[string]*kind{}
	check := func(k *kind) {
		if old := names[k.name]; old != nil && old != k {
			t.Errorf("two kinds have the name %s", k.name)
		}
		names[k.name] = k
		if k.name == "" || k.allows == "" || k.fix == "" || k.weight > 5 {
			t.Errorf("a text is missing: %+v", k)
		}
	}
	for _, rule := range gcpRules {
		check(rule.kind)
	}
	for _, a := range gcpAttaches {
		check(a.kind)
	}
	for _, k := range []*kind{gcpWithin, gcpStands, gcpBelongs, gcpRunsWith, gcpReenable, gcpWidened, gcpDelegated} {
		check(k)
	}
}

// Damaged or hostile data must neither turn in circles nor take long.
func TestGCPHostile(t *testing.T) {
	c := gcpWith(t, map[string]gcpPolicy{"folders/2": gcpAccess([]string{"roles/owner", gcpTestAna})})
	c.put(kindGCPResource, "folders/2", gcpResource{Parent: "folders/3"})
	c.put(kindGCPResource, "folders/3", gcpResource{Parent: "folders/2"})
	c.put(kindGCPResource, "projects/loop", gcpResource{Parent: "folders/3"})
	c.put(kindGCPResource, "projects/self", gcpResource{Parent: "projects/self"})
	for i := range 1000 {
		c.put(kindGCPResource, fmt.Sprintf("folders/1%05d", i), gcpResource{Parent: fmt.Sprintf("folders/1%05d", i+1)})
		c.put(kindGCPGroup, fmt.Sprintf("g%d@corp.example", i), gcpGroup{Members: []string{fmt.Sprintf("group:g%d@corp.example", i+1), fmt.Sprintf("group:g%d@corp.example", i/2)}})
	}
	for _, key := range []string{"", "projects/", "x", "//", "//a", "serviceAccounts/", "projects/p/serviceAccounts/", "principal", strings.Repeat("/", 50)} {
		c.put(kindGCPPolicy, key, gcpAccess([]string{"", ":"}, []string{"/roles/", "principal://"}, []string{"projects/", "principalSet://iam.googleapis.com/projects/1/a/b/c/d"},
			[]string{"roles/owner", "serviceAccount:.svc.id.goog["}, []string{"roles/owner", "user:"}, []string{"roles/owner", "principalSet://cloudresourcemanager.googleapis.com//type/ServiceAccount"}))
		c.put(kindGCPDeny, key, gcpDeny{Resource: key, Rules: []gcpDenyRule{{Principals: []string{":", "principalSet://goog/public:all"}, Permissions: []string{"/", "*", "a/*"}}}})
		c.put(kindGCPWorkload, key, gcpWorkload{Account: key, Cluster: key})
		c.put(kindGCPProvider, key+"/providers/", gcpProvider{})
	}
	// One who has the two halves of a right on many single resources.
	for i := range 1000 {
		address := fmt.Sprintf("s%d@demo-app.iam.gserviceaccount.com", i)
		c.put(kindGCPPolicy, "serviceAccounts/"+address, gcpAccess([]string{"roles/iam.serviceAccountUser", gcpTestAna}))
		c.put(kindGCPPolicy, fmt.Sprintf("projects/demo-app/locations/l/services/s%d", i), gcpAccess([]string{"roles/run.developer", gcpTestAna, gcpTestTag}))
	}
	begin := time.Now()
	graphOf(t, c)
	if took := time.Since(begin); took > 60*time.Second {
		t.Errorf("it took %v", took)
	}
	for key, a := range gcpBuilder(c).gcpView.areas {
		if len(a.chain) == 0 || len(a.chain) > maxGCPLevels+1 {
			t.Fatalf("%s has %d levels", key, len(a.chain))
		}
	}
}

// gcpLarge has many projects with bindings of all sorts, and many accounts and machines in one.
func gcpLarge(t testing.TB, projects, bindings, accounts int) *Collector {
	c := NewCollector(Limits{})
	c.put(kindGCPResource, "organizations/9", gcpResource{})
	roles := []string{"roles/viewer", "roles/editor", "roles/iam.serviceAccountUser", "roles/run.developer", "roles/compute.admin", "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountAdmin"}
	for i := range projects {
		id := fmt.Sprintf("p%d", i)
		c.put(kindGCPResource, "projects/"+id, gcpResource{Number: fmt.Sprint(1000000 + i), Parent: fmt.Sprintf("folders/%d", i%50)})
		c.put(kindGCPResource, fmt.Sprintf("folders/%d", i%50), gcpResource{Parent: "organizations/9"})
		var p gcpPolicy
		for j := range bindings {
			p.Bindings = append(p.Bindings, gcpBinding{Role: roles[(i+j)%len(roles)], Members: []string{
				fmt.Sprintf("user:u%d@corp.example", (i*7+j)%5000), fmt.Sprintf("serviceAccount:a%d@p%d.iam.gserviceaccount.com", j, (i+j)%projects), fmt.Sprintf("group:g%d@corp.example", j%200),
			}})
		}
		c.put(kindGCPPolicy, "projects/"+id, p)
	}
	for i := range 200 {
		var members []string
		for j := range 50 {
			members = append(members, fmt.Sprintf("user:u%d@corp.example", (i*50+j)%5000))
		}
		c.put(kindGCPGroup, fmt.Sprintf("g%d@corp.example", i), gcpGroup{Members: members})
	}
	for i := range accounts {
		address := fmt.Sprintf("s%d@p0.iam.gserviceaccount.com", i)
		c.put(kindGCPAccount, address, gcpAccount{Project: "p0"})
		c.put(kindGCPPolicy, "serviceAccounts/"+address, gcpAccess([]string{"roles/iam.serviceAccountUser", fmt.Sprintf("user:u%d@corp.example", i%10)}))
		c.put(kindGCPWorkload, fmt.Sprintf("projects/p0/zones/z/instances/vm%d", i), gcpWorkload{Kind: "compute instance", Name: fmt.Sprint("vm", i), Account: address})
	}
	d := gcpTestDeny("principalSet://goog/public:all", "principalSet://goog/group/g1@corp.example", "iam.googleapis.com/serviceAccountKeys.*", "")
	d.Resource = "projects/p1"
	c.put(kindGCPDeny, "policies/x/denypolicies/guard", d)
	if len(c.full) > 0 {
		t.Fatalf("too much for one collector: %v", c.full)
	}
	return c
}

func TestGCPSize(t *testing.T) {
	c := gcpLarge(t, 200, 20, 500)
	begin := time.Now()
	g := graphOf(t, c)
	if took := time.Since(begin); took > 60*time.Second || len(g.full) > 0 {
		t.Errorf("it took %v, cut %q", took, g.full)
	}
}

func BenchmarkGCPGraph(b *testing.B) {
	c := gcpLarge(b, 1000, 50, 5000)
	for b.Loop() {
		g, err := c.Graph(context.Background())
		if err != nil || len(g.full) > 0 {
			b.Fatal(err, g.full)
		}
		b.ReportMetric(float64(len(g.edges)), "edges")
	}
}

// The number of a project is also known from the address of its default account.
func TestGCPNumberOfProject(t *testing.T) {
	c := NewCollector(Limits{})
	c.put(kindGCPAccount, "111122223333-compute@developer.gserviceaccount.com", gcpAccount{Project: "demo-app"})
	c.put(kindGCPPolicy, "projects/111122223333", gcpAccess([]string{"roles/iam.serviceAccountTokenCreator", gcpTestAna}))
	c.put(kindGCPWorkload, "projects/demo-app/locations/l/services/s", gcpWorkload{Kind: "run service", Name: "s", Account: "default"})
	g := graphOf(t, c)
	const compute = "gcp:serviceAccount:111122223333-compute@developer.gserviceaccount.com"
	if !reaches(g, gcpTestAnaID, compute) || related(g, "gcp:projects/demo-app/locations/l/services/s", "attached service account", compute) == "" {
		t.Errorf("the project has two names: %q", edgeList(g))
	}

	// Who has the control of a project has that of the accounts with which Google works in it.
	c.put(kindGCPPolicy, "folders/7", gcpAccess([]string{"roles/editor", "serviceAccount:111122223333@cloudservices.gserviceaccount.com"}))
	if g = graphOf(t, c); related(g, gcpTestControl, "deploymentmanager.deployments.create", "gcp:agents:"+gcpTestProject) != "conditional" {
		t.Errorf("control does not reach the agent: %q", edgeList(g))
	}

	// One of which only the number is known.
	c.put(kindGCPPolicy, "projects/444455556666", gcpAccess([]string{"roles/deploymentmanager.editor", gcpTestAna}, []string{"roles/editor", "serviceAccount:444455556666@cloudservices.gserviceaccount.com"}))
	if g = graphOf(t, c); !reaches(g, gcpTestAnaID, "gcp:control:projects/444455556666") {
		t.Errorf("the agent of the project is not found: %q", edgeList(g))
	}
}

// Service agents of an organization, and what only another export can tell.
func TestGCPNamesInExports(t *testing.T) {
	agents := []string{"service-org-9@security-center-api.iam.gserviceaccount.com", "project-111122223333@storage-transfer-service.iam.gserviceaccount.com",
		"service-111122223333@compute-system.iam.gserviceaccount.com", "service-folder-1@gcp-sa-logging.iam.gserviceaccount.com"}
	c := gcpWorld(t)
	p := gcpAccess()
	for _, a := range agents {
		p.Bindings = append(p.Bindings, gcpBinding{Role: "roles/securitycenter.serviceAgent", Members: []string{"serviceAccount:" + a}})
	}
	c.put(kindGCPPolicy, "organizations/9", p)
	g := graphOf(t, c)
	for _, a := range agents {
		if n := g.nodes[g.index["gcp:serviceAccount:"+a]]; n.kind != "service agent" || n.start != startNone {
			t.Errorf("%s is a %s with the start %d", a, n.kind, n.start)
		}
	}
	for _, x := range g.exposed {
		if x.title == gcpAgentRole.title {
			t.Errorf("exposed: %q", x.names)
		}
	}
	for _, a := range []string{"service-org-x@demo-app.iam.gserviceaccount.com", "organizer-9@demo-app.iam.gserviceaccount.com"} {
		if gcpIsAgent(a) {
			t.Errorf("%s counts as an agent", a)
		}
	}

	for _, tt := range []struct {
		on, role, number string
		uid, want        string
	}{
		{on: gcpTestProject, role: "roles/cloudbuild.builds.editor", want: gcpNoteNumber},
		{on: gcpTestProject, role: "roles/cloudbuild.builds.editor", number: "111122223333"},
		{on: gcpTestProject, role: "roles/viewer"},
		{on: "serviceAccounts/100000000000000000001", role: "roles/iam.serviceAccountTokenCreator", want: gcpNoteUID},
		{on: "serviceAccounts/100000000000000000001", role: "roles/iam.serviceAccountTokenCreator", uid: "100000000000000000001"},
	} {
		c := NewCollector(Limits{})
		c.put(kindGCPResource, gcpTestProject, gcpResource{Number: tt.number})
		c.put(kindGCPAccount, gcpTestDeploy, gcpAccount{Project: "demo-app", UniqueID: tt.uid})
		c.put(kindGCPPolicy, tt.on, gcpAccess([]string{tt.role, gcpTestAna}))
		g := graphOf(t, c)
		for _, note := range []string{gcpNoteNumber, gcpNoteUID} {
			if slices.Contains(g.notes, note) != (note == tt.want) {
				t.Errorf("%+v: notes %q", tt, g.notes)
			}
		}
		if tt.uid != "" && !reaches(g, gcpTestAnaID, gcpTestRobotID) {
			t.Errorf("the policy by unique ID is not linked: %q", edgeList(g))
		}
	}
}
