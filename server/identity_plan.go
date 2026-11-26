package main

import (
	"net/http"
	"sort"
	"strings"

	"github.com/mattermost/mattermost/server/public/model"
)

const identityProposalPageSize = 200

// buildIdentityProposal proposes reviewed imports for legacy subjects whose
// native auth still matches. It never writes registry or gate state.
func buildIdentityProposal(p *Plugin, epoch uint64, issuer, clientID string) (approvalMap, int, error) {
	for page := 0; ; page++ {
		keys, appErr := p.API.KVList(page, identityProposalPageSize)
		if appErr != nil {
			return approvalMap{}, 0, ErrIdentityUnavailable
		}
		for _, key := range keys {
			if strings.HasPrefix(key, identityPairPrefix) || strings.HasPrefix(key, identityUserPrefix) {
				return approvalMap{}, 0, ErrIdentityConflict
			}
		}
		if len(keys) < identityProposalPageSize {
			break
		}
	}

	rows := []approvalRow{}
	ids := []string{}
	skipped := 0
	for page := 0; ; page++ {
		keys, appErr := p.API.KVList(page, identityProposalPageSize)
		if appErr != nil {
			return approvalMap{}, 0, ErrIdentityUnavailable
		}
		for _, key := range keys {
			if !strings.HasPrefix(key, KVOIDCUserPrefix) {
				continue
			}
			subject := strings.TrimPrefix(key, KVOIDCUserPrefix)
			value, appErr := p.API.KVGet(key)
			if appErr != nil {
				return approvalMap{}, 0, ErrIdentityUnavailable
			}
			id := string(value)
			if !model.IsValidId(id) {
				skipped++
				continue
			}
			user, appErr := p.API.GetUser(id)
			if appErr != nil && appErr.StatusCode != http.StatusNotFound {
				return approvalMap{}, 0, ErrIdentityUnavailable
			}
			if appErr != nil || user == nil || user.DeleteAt != 0 || user.IsBot ||
				user.AuthService != AuthService || user.AuthData == nil || *user.AuthData != subject {
				skipped++
				continue
			}
			if len(rows) >= maxApprovalRows {
				return approvalMap{}, 0, ErrIdentityConflict
			}
			rows = append(rows, approvalRow{
				Action:                "import_legacy",
				Approved:              true,
				Issuer:                issuer,
				Subject:               subject,
				MattermostUserID:      id,
				ExpectedAuthService:   AuthService,
				ExpectedAuthData:      subject,
				ExpectedLegacyMapping: id,
				ProvenanceRef:         "REVIEW_REQUIRED:replace-with-real-provenance-ref",
			})
			ids = append(ids, id)
		}
		if len(keys) < identityProposalPageSize {
			break
		}
	}
	sort.Strings(ids)

	return approvalMap{
		SchemaVersion:     1,
		Approved:          true,
		ExpectedGateEpoch: epoch,
		Issuer:            issuer,
		ClientID:          clientID,
		Rows:              rows,
		Maintenance: maintenanceReceipt{
			ScopeSHA256:             digestJSON(ids),
			AllNodesQuiesced:        false,
			AffectedSessionsRevoked: false,
			EvidenceRef:             "REVIEW_REQUIRED:replace-with-maintenance-evidence-ref",
		},
	}, skipped, nil
}
