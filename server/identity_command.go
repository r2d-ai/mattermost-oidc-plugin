package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"io"
	"os"
	"strings"
	"syscall"
)

const identityApprovalPath = "/run/secrets/mm-oidc-identity-map.json"

// Production always writes to the compile-time path; this variable permits filesystem tests.
var approvalProposalPath = identityApprovalPath

func readFixedApprovalFile() ([]byte, error) { return readRegularApprovalFile(identityApprovalPath) }

// Production always passes the compile-time path; this helper permits filesystem tests.
func readRegularApprovalFile(path string) ([]byte, error) {
	before, e := os.Lstat(path)
	if e != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0222 != 0 || before.Size() > maxApprovalBytes {
		return nil, ErrIdentityUnavailable
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, ErrIdentityUnavailable
	}
	f := os.NewFile(uintptr(fd), "identity-approval")
	defer func() { _ = f.Close() }()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, ErrIdentityUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(f, maxApprovalBytes+1))
	if e != nil || len(b) > maxApprovalBytes {
		return nil, ErrIdentityUnavailable
	}
	after, e := os.Lstat(path)
	if e != nil || !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) {
		return nil, ErrIdentityUnavailable
	}
	return b, nil
}
// currentAdminSession requires a live ordinary administrator session belonging to the actor.
func (p *Plugin) currentAdminSession(pc *plugin.Context, actor *model.User) error {
	if pc == nil || !model.IsValidId(pc.SessionId) {
		return ErrIdentityUnavailable
	}
	session, ae := p.API.GetSession(pc.SessionId)
	if ae != nil || session == nil || session.Id != pc.SessionId || session.UserId != actor.Id || session.IsExpired() || session.IsIntegration() || session.Local {
		return ErrIdentityUnavailable
	}
	return nil
}

func (p *Plugin) registerIdentityCommand() error {
	return p.API.RegisterCommand(&model.Command{Trigger: "oidc-identity", DisplayName: "OIDC identity maintenance", AutoComplete: true, AutoCompleteDesc: "System administrators: status, approve-legacy <historical-issuer>, plan, freeze, validate <sha256>, apply <sha256>, activate <sha256>", AutoCompleteHint: "status | approve-legacy <historical-issuer> | plan | freeze | validate <sha256> | apply <sha256> | activate <sha256>"})
}
func (p *Plugin) ExecuteCommand(pc *plugin.Context, args *model.CommandArgs) (*model.CommandResponse, *model.AppError) {
	reply := func(text string) (*model.CommandResponse, *model.AppError) {
		return &model.CommandResponse{ResponseType: model.CommandResponseTypeEphemeral, Text: text}, nil
	}
	if args == nil || !model.IsValidId(args.UserId) {
		return reply("authority_denied")
	}
	actor, ae := p.API.GetUser(args.UserId)
	if ae != nil || actor == nil || actor.DeleteAt != 0 || actor.IsBot || !actor.IsSystemAdmin() {
		return reply("authority_denied")
	}
	parts := strings.Fields(args.Command)
	if len(parts) < 2 || parts[0] != "/oidc-identity" {
		return reply("invalid_command")
	}
	sub := parts[1]
	if sub == "approve-legacy" {
		if len(parts) != 3 {
			return reply("invalid_command")
		}
		if p.currentAdminSession(pc, actor) != nil {
			return reply("authority_denied")
		}
		if e := p.approveLegacyUpgrade(actor.Id, parts[2]); e != nil {
			return reply("outcome=" + identityCommandOutcome(e) + " conflicts=1")
		}
		g, _, e := p.readIdentityGate()
		if e != nil {
			return reply("outcome=" + identityCommandOutcome(e) + " conflicts=1")
		}
		p.API.LogInfo("OIDC legacy upgrade approved", "actor_id", actor.Id, "epoch", g.Epoch)
		return reply(fmt.Sprintf("outcome=ok gate=%s epoch=%d legacy_upgrade=approved", g.Status, g.Epoch))
	}
	if sub == "plan" {
		if len(parts) != 2 {
			return reply("invalid_command")
		}
		if p.currentAdminSession(pc, actor) != nil {
			return reply("authority_denied")
		}
		g, _, e := p.readIdentityGate()
		if e != nil {
			return reply("outcome=" + identityCommandOutcome(e) + " conflicts=1")
		}
		if g.Status != "frozen" {
			return reply("outcome=" + identityCommandOutcome(ErrIdentityGateClosed) + " conflicts=1")
		}
		cfg := p.getConfiguration()
		m, skipped, e := buildIdentityProposal(p, g.Epoch, configuredIssuer(cfg), cfg.ClientID)
		if e != nil {
			return reply("outcome=" + identityCommandOutcome(e) + " conflicts=1")
		}
		b, e := json.MarshalIndent(m, "", "  ")
		if e != nil || len(b) == 0 || len(b) > maxApprovalBytes {
			return reply("outcome=" + identityCommandOutcome(ErrIdentityUnavailable) + " conflicts=1")
		}
		if e = writeApprovalProposal(approvalProposalPath, b); e != nil {
			return reply("outcome=" + identityCommandOutcome(e) + " conflicts=1")
		}
		sum := sha256.Sum256(b)
		return reply(fmt.Sprintf("outcome=ok rows=%d skipped=%d sha256=%s", len(m.Rows), skipped, hex.EncodeToString(sum[:])))
	}
	if (sub == "status" || sub == "freeze") && len(parts) != 2 {
		return reply("invalid_command")
	}
	if sub == "validate" || sub == "apply" || sub == "activate" {
		if len(parts) != 3 || !validApprovalHash(parts[2]) {
			return reply("invalid_command")
		}
	} else if sub != "status" && sub != "freeze" {
		return reply("invalid_command")
	}
	var e error
	count := 0
	digest := ""
	if sub == "freeze" {
		_, e = p.freezeIdentityGate()
	}
	if len(parts) == 3 {
		digest = parts[2]
		var m approvalMap
		m, e = p.loadApprovalMap(digest)
		if e == nil {
			count = len(m.Rows)
			switch sub {
			case "validate":
				e = p.validateApprovalMap(m, digest, false)
			case "apply":
				e = p.applyParsedApprovalMap(m, digest)
			case "activate":
				e = p.activateParsedApprovalMap(m, digest)
			}
		}
	}
	g, _, gateErr := p.readIdentityGate()
	if e == nil {
		e = gateErr
	}
	code := "ok"
	if e != nil {
		code = identityCommandOutcome(e)
	}
	if sub == "freeze" || sub == "apply" || sub == "activate" {
		p.API.LogInfo("OIDC identity maintenance", "actor_id", actor.Id, "approval_digest", digest, "count", count, "epoch", g.Epoch, "outcome", code)
	}
	if e != nil {
		return reply("outcome=" + code + " conflicts=1")
	}
	return reply(fmt.Sprintf("outcome=ok gate=%s epoch=%d approval_digest=%s rows=%d conflicts=0", g.Status, g.Epoch, g.ApprovedMapSHA256, count))
}

// Never expose raw storage/parser errors in the administrator response or log.
func identityCommandOutcome(err error) string {
	for _, known := range []error{ErrIdentityUnproven, ErrIdentityConflict, ErrIdentityGateClosed, ErrIdentityUnavailable} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return ErrIdentityUnavailable.Error()
}
