package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/stretchr/testify/require"
)

func TestBuildIdentityProposalRowsAndSkips(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	goodID, badID := model.NewId(), model.NewId()
	a.kv[KVOIDCUserPrefix+"sub-good"] = []byte(goodID)
	a.kv[KVOIDCUserPrefix+"sub-bad"] = []byte(badID)
	a.users[goodID] = &model.User{Id: goodID, AuthService: AuthService, AuthData: model.NewPointer("sub-good"), Roles: "system_user"}
	a.users[badID] = &model.User{Id: badID, AuthService: "ldap", AuthData: model.NewPointer("sub-bad"), Roles: "system_user"}

	m, skipped, err := buildIdentityProposal(p, 2, "https://a.example", "client")
	require.NoError(t, err)
	require.Equal(t, 1, skipped)
	require.Len(t, m.Rows, 1)
	require.Equal(t, "import_legacy", m.Rows[0].Action)
	require.Equal(t, "sub-good", m.Rows[0].Subject)
	require.Equal(t, goodID, m.Rows[0].MattermostUserID)
	require.Equal(t, goodID, m.Rows[0].ExpectedLegacyMapping)
	require.Equal(t, uint64(0), m.Rows[0].ExpectedBindingRevision)
	require.Equal(t, digestJSON([]string{goodID}), m.Maintenance.ScopeSHA256)
	require.False(t, m.Maintenance.AllNodesQuiesced)
	require.False(t, m.Maintenance.AffectedSessionsRevoked)
	require.Contains(t, m.Rows[0].ProvenanceRef, "REVIEW_REQUIRED")
}

func TestBuildIdentityProposalRejectsRegistryAndPaging(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	a.kv[identityPairPrefix+"existing"] = []byte{1}
	_, _, err := buildIdentityProposal(p, 2, "https://a.example", "client")
	require.ErrorIs(t, err, ErrIdentityConflict)

	delete(a.kv, identityPairPrefix+"existing")
	for i := 0; i < 205; i++ {
		id := model.NewId()
		a.kv[KVOIDCUserPrefix+"sub-"+id] = []byte(id)
		a.users[id] = &model.User{Id: id, AuthService: AuthService, AuthData: model.NewPointer("sub-" + id), Roles: "system_user"}
	}
	m, _, err := buildIdentityProposal(p, 2, "https://a.example", "client")
	require.NoError(t, err)
	require.Len(t, m.Rows, 205)
}

func TestBuildIdentityProposalSkipsIneligibleLegacy(t *testing.T) {
	badID := model.NewId()
	cases := []struct {
		name  string
		id    string
		value []byte
		user  *model.User
	}{
		{"invalid_uuid", "not-an-id", []byte("not-an-id"), nil},
		{"deleted", badID, []byte(badID), &model.User{Id: badID, AuthService: AuthService, AuthData: model.NewPointer("sub"), DeleteAt: 1}},
		{"bot", badID, []byte(badID), &model.User{Id: badID, AuthService: AuthService, AuthData: model.NewPointer("sub"), IsBot: true}},
		{"wrong_auth_data", badID, []byte(badID), &model.User{Id: badID, AuthService: AuthService, AuthData: model.NewPointer("other-sub")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, a, _ := fixtureIdentity(t)
			a.kv[KVOIDCUserPrefix+"sub"] = tc.value
			if tc.user != nil {
				a.users[tc.id] = tc.user
			}
			m, skipped, err := buildIdentityProposal(p, 2, "https://a.example", "client")
			require.NoError(t, err)
			require.Equal(t, 1, skipped)
			require.Empty(t, m.Rows)
		})
	}
}

func TestBuildIdentityProposalRejectsBothRegistryPrefixes(t *testing.T) {
	for _, prefix := range []string{identityPairPrefix, identityUserPrefix} {
		t.Run(prefix, func(t *testing.T) {
			p, a, _ := fixtureIdentity(t)
			a.kv[prefix+"existing"] = []byte{1}
			_, _, err := buildIdentityProposal(p, 2, "https://a.example", "client")
			require.ErrorIs(t, err, ErrIdentityConflict)
		})
	}
}

func TestBuildIdentityProposalFailsOnUserReadError(t *testing.T) {
	p, a, _ := fixtureIdentity(t)
	id := model.NewId()
	a.kv[KVOIDCUserPrefix+"sub-err"] = []byte(id)
	a.users[id] = &model.User{Id: id, AuthService: AuthService, AuthData: model.NewPointer("sub-err")}
	a.failUserID = id
	_, _, err := buildIdentityProposal(p, 2, "https://a.example", "client")
	require.ErrorIs(t, err, ErrIdentityUnavailable)
}

func TestWriteApprovalProposalExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "map.json")
	first := []byte(`{"schema_version":1}`)
	require.NoError(t, writeApprovalProposal(path, first))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, first, got)

	require.ErrorIs(t, writeApprovalProposal(path, []byte("other")), ErrIdentityUnavailable)
	got, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, first, got)

	linkPath := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(path, linkPath))
	require.ErrorIs(t, writeApprovalProposal(linkPath, first), ErrIdentityUnavailable)
}
