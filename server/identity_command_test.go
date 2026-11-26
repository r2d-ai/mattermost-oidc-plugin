package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/stretchr/testify/require"
)

func TestIdentityCommandAuthority(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	for _, u := range []*model.User{nil, {Id: model.NewId(), Roles: "system_user"}, {Id: model.NewId(), Roles: "system_admin", DeleteAt: 1}, {Id: model.NewId(), Roles: "system_admin", IsBot: true}, {Id: model.NewId(), Roles: "system_admin"}} {
		id := ""
		if u != nil {
			id = u.Id
			a.users[id] = u
		}
		r, e := p.ExecuteCommand(nil, &model.CommandArgs{UserId: id, Command: "/oidc-identity status"})
		require.Nil(t, e)
		require.Equal(t, model.CommandResponseTypeEphemeral, r.ResponseType)
		if u == nil || u.DeleteAt != 0 || u.IsBot || !u.IsSystemAdmin() {
			require.Contains(t, r.Text, "authority_denied")
		} else {
			require.Contains(t, r.Text, "active")
		}
	}
}
func TestIdentityCommandStrictGrammar(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	u := &model.User{Id: model.NewId(), Roles: "system_admin"}
	a.users[u.Id] = u
	for _, cmd := range []string{"/oidc-identity status extra", "/oidc-identity freeze extra", "/oidc-identity apply /tmp/map", "/oidc-identity status --actor admin", "/other status"} {
		r, e := p.ExecuteCommand(nil, &model.CommandArgs{UserId: u.Id, Command: cmd})
		require.Nil(t, e)
		require.Contains(t, r.Text, "invalid_command")
	}
}
func TestIdentityCommandPlan(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	g, _, _ := p.readIdentityGate()
	g.Status, g.Epoch = "frozen", 2
	a.kv[identityGateKey], _ = json.Marshal(g)
	id := model.NewId()
	a.kv[KVOIDCUserPrefix+"plan-sub"] = []byte(id)
	a.users[id] = &model.User{Id: id, AuthService: AuthService, AuthData: model.NewPointer("plan-sub"), Roles: "system_user"}
	admin := &model.User{Id: model.NewId(), Roles: "system_admin"}
	a.users[admin.Id] = admin
	session := &model.Session{Id: model.NewId(), UserId: admin.Id, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
	p.SetAPI(&lifecycleSessionAPI{a, session})

	dir := t.TempDir()
	old := approvalProposalPath
	approvalProposalPath = filepath.Join(dir, "map.json")
	defer func() { approvalProposalPath = old }()

	pc := &plugin.Context{SessionId: session.Id}
	r, e := p.ExecuteCommand(pc, &model.CommandArgs{UserId: admin.Id, Command: "/oidc-identity plan"})
	require.Nil(t, e)
	require.Contains(t, r.Text, "outcome=ok")
	require.Contains(t, r.Text, "rows=1")
	require.NotContains(t, r.Text, "plan-sub")
	require.NotContains(t, r.Text, id)
	_, err := os.Stat(approvalProposalPath)
	require.NoError(t, err)
}

type planLogCapture struct {
	*lifecycleSessionAPI
	lines []string
}

func (a *planLogCapture) LogInfo(msg string, kv ...any)  { a.lines = append(a.lines, msg) }
func (a *planLogCapture) LogWarn(msg string, kv ...any)  { a.lines = append(a.lines, msg) }
func (a *planLogCapture) LogError(msg string, kv ...any) { a.lines = append(a.lines, msg) }

func TestIdentityCommandPlanDoesNotLeakIdentity(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	g, _, _ := p.readIdentityGate()
	g.Status, g.Epoch = "frozen", 2
	a.kv[identityGateKey], _ = json.Marshal(g)
	id := model.NewId()
	a.kv[KVOIDCUserPrefix+"secret-subject"] = []byte(id)
	a.users[id] = &model.User{Id: id, AuthService: AuthService, AuthData: model.NewPointer("secret-subject")}
	admin := &model.User{Id: model.NewId(), Roles: "system_admin"}
	a.users[admin.Id] = admin
	session := &model.Session{Id: model.NewId(), UserId: admin.Id, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
	capture := &planLogCapture{lifecycleSessionAPI: &lifecycleSessionAPI{a, session}}
	p.SetAPI(capture)

	dir := t.TempDir()
	old := approvalProposalPath
	approvalProposalPath = filepath.Join(dir, "map.json")
	defer func() { approvalProposalPath = old }()

	r, e := p.ExecuteCommand(&plugin.Context{SessionId: session.Id}, &model.CommandArgs{UserId: admin.Id, Command: "/oidc-identity plan"})
	require.Nil(t, e)
	require.Contains(t, r.Text, "outcome=ok")
	require.NotContains(t, r.Text, "secret-subject")
	require.NotContains(t, r.Text, id)
	for _, line := range capture.lines {
		require.NotContains(t, line, "secret-subject")
		require.NotContains(t, line, id)
	}
}

func TestIdentityCommandPlanRejectsOversizedProposal(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	g, _, _ := p.readIdentityGate()
	g.Status, g.Epoch = "frozen", 2
	a.kv[identityGateKey], _ = json.Marshal(g)
	for i := 0; i < 3200; i++ {
		id := model.NewId()
		subject := "sub-" + id
		a.kv[KVOIDCUserPrefix+subject] = []byte(id)
		a.users[id] = &model.User{Id: id, AuthService: AuthService, AuthData: model.NewPointer(subject)}
	}
	admin := &model.User{Id: model.NewId(), Roles: "system_admin"}
	a.users[admin.Id] = admin
	session := &model.Session{Id: model.NewId(), UserId: admin.Id, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
	p.SetAPI(&lifecycleSessionAPI{a, session})

	dir := t.TempDir()
	old := approvalProposalPath
	approvalProposalPath = filepath.Join(dir, "map.json")
	defer func() { approvalProposalPath = old }()

	r, e := p.ExecuteCommand(&plugin.Context{SessionId: session.Id}, &model.CommandArgs{UserId: admin.Id, Command: "/oidc-identity plan"})
	require.Nil(t, e)
	require.Contains(t, r.Text, "identity_unavailable")
	_, err := os.Stat(approvalProposalPath)
	require.True(t, os.IsNotExist(err))
}

func TestIdentityCommandPlanAuthorityAndGate(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	nonAdmin := &model.User{Id: model.NewId(), Roles: "system_user"}
	a.users[nonAdmin.Id] = nonAdmin
	r, e := p.ExecuteCommand(nil, &model.CommandArgs{UserId: nonAdmin.Id, Command: "/oidc-identity plan"})
	require.Nil(t, e)
	require.Contains(t, r.Text, "authority_denied")

	admin := &model.User{Id: model.NewId(), Roles: "system_admin"}
	a.users[admin.Id] = admin
	session := &model.Session{Id: model.NewId(), UserId: admin.Id, ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
	p.SetAPI(&lifecycleSessionAPI{a, session})
	pc := &plugin.Context{SessionId: session.Id}
	dir := t.TempDir()
	old := approvalProposalPath
	approvalProposalPath = filepath.Join(dir, "map.json")
	defer func() { approvalProposalPath = old }()

	r, e = p.ExecuteCommand(pc, &model.CommandArgs{UserId: admin.Id, Command: "/oidc-identity plan"})
	require.Nil(t, e)
	require.Contains(t, r.Text, "identity_gate_closed")
	_, err := os.Stat(approvalProposalPath)
	require.True(t, os.IsNotExist(err))

	r, e = p.ExecuteCommand(pc, &model.CommandArgs{UserId: admin.Id, Command: "/oidc-identity plan extra"})
	require.Nil(t, e)
	require.Contains(t, r.Text, "invalid_command")
}

func TestApprovedMapFileBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "map.json")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0444))
	b, e := readRegularApprovalFile(path)
	require.NoError(t, e)
	require.Equal(t, "{}", string(b))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(path, link))
	_, e = readRegularApprovalFile(link)
	require.Error(t, e)
	_, e = readRegularApprovalFile(dir)
	require.Error(t, e)
	large := filepath.Join(dir, "large")
	require.NoError(t, os.WriteFile(large, make([]byte, maxApprovalBytes+1), 0444))
	_, e = readRegularApprovalFile(large)
	require.Error(t, e)
	writable := filepath.Join(dir, "writable")
	require.NoError(t, os.WriteFile(writable, []byte("{}"), 0600))
	_, e = readRegularApprovalFile(writable)
	require.Error(t, e)
}
func TestIdentityCommandReportsApprovedRowCount(t *testing.T) {
	p, a, m := legacyMap(t)
	b, h := mapBytes(t, m)
	reads := 0
	p.readApprovalFile = func() ([]byte, error) { reads++; return b, nil }
	actor := &model.User{Id: model.NewId(), Roles: "system_admin"}
	a.users[actor.Id] = actor
	reply, e := p.ExecuteCommand(nil, &model.CommandArgs{UserId: actor.Id, Command: "/oidc-identity apply " + h})
	require.Nil(t, e)
	require.Contains(t, reply.Text, "rows=1")
	require.Equal(t, 1, reads)
}

func TestIdentityCommandOutcomeDoesNotExposeUnknownErrors(t *testing.T) {
	require.Equal(t, "identity_unavailable", identityCommandOutcome(errors.New("secret detail")))
	require.Equal(t, "identity_conflict", identityCommandOutcome(ErrIdentityConflict))
}
