package control

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ackwrap/acktier/internal/owner"
	"github.com/ackwrap/acktier/internal/server/store"
	"github.com/ackwrap/acktier/pkg/types"
)

var (
	errInvalidMemberName = errors.New("invalid member DNS name")
	errMemberNameExists  = errors.New("another member already uses that DNS name")
)

// RenameManagedMember updates a signed member's DNS name in the active
// managed policy, signs a new owner authorization snapshot, and broadcasts
// the updated topology to all connected nodes immediately.
func (rt *tenantRuntime) RenameManagedMember(nodeKey types.PublicKey, newName, actor string) (uint64, error) {
	cleanName := strings.ToLower(strings.TrimSpace(newName))
	if !owner.ValidMemberName(cleanName) {
		return 0, errInvalidMemberName
	}

	rt.managedMu.Lock()
	defer rt.managedMu.Unlock()
	if rt.managed == nil || rt.OwnerMode() != "managed" {
		return 0, ErrManagedOwnerDisabled
	}

	_, active, _ := rt.store.OwnerTopology()
	policy, err := rt.managedActivePolicy(active)
	if err != nil {
		return 0, err
	}

	idx := -1
	for i, m := range policy.Members {
		if m.NodeKey == nodeKey {
			idx = i
		} else if strings.EqualFold(m.Name, cleanName) {
			return 0, errMemberNameExists
		}
	}
	if idx < 0 {
		return 0, store.ErrNotFound
	}
	if policy.Members[idx].Name == cleanName {
		return active.Checkpoint.Version, nil
	}

	members := slices.Clone(policy.Members)
	oldName := members[idx].Name
	members[idx].Name = cleanName
	policy.Members = members

	now := time.Now().UTC()
	env, err := rt.signManagedPolicyLocked(policy, now)
	if err != nil {
		return 0, err
	}
	verified, removed, err := rt.store.PublishManagedPolicy(
		env,
		policy,
		active.Checkpoint,
		now,
		store.AuditEntry{
			Actor:  actor,
			Action: "member.rename",
			Target: nodeKey.String(),
			Result: "success",
			Detail: oldName + " -> " + cleanName,
		},
	)
	if err != nil {
		return 0, err
	}
	rt.notifyOwnerPublication(removed)
	return verified.Checkpoint.Version, nil
}

func (a *webAdmin) managedRenameNode(w http.ResponseWriter, r *http.Request, s webSession) {
	rt := a.server.runtimeFromRequest(r)
	nk, err := types.ParsePublicKey(r.PathValue("key"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_key", "节点公钥无效。")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := readStrict(w, r, 4<<10, &req); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "无法读取请求。")
		return
	}
	clean := strings.ToLower(strings.TrimSpace(req.Name))
	version, err := rt.RenameManagedMember(nk, clean, actor(s))
	if err != nil {
		switch {
		case errors.Is(err, ErrManagedOwnerDisabled):
			apiError(w, http.StatusForbidden, "managed_mode_required", "只有中心托管模式可直接重命名并签发策略。")
		case errors.Is(err, errInvalidMemberName):
			apiError(w, http.StatusBadRequest, "bad_name", "节点名仅支持小写字母、数字和连字符，且首尾不能为连字符。")
		case errors.Is(err, errMemberNameExists):
			apiError(w, http.StatusConflict, "duplicate_name", "已有其他成员使用该节点名称。")
		case errors.Is(err, store.ErrNotFound):
			apiError(w, http.StatusNotFound, "not_found", "当前已签发成员列表中找不到该节点。")
		case errors.Is(err, errManagedPolicySource):
			apiError(w, http.StatusConflict, "policy_source_required", "找不到当前策略原文，请先在策略页发布一次后再试。")
		case errors.Is(err, store.ErrOwnerChanged):
			apiError(w, http.StatusConflict, "owner_changed", "策略已被并发更新，请刷新后重试。")
		default:
			apiError(w, http.StatusInternalServerError, "rename_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"version":     version,
		"versionText": strconv.FormatUint(version, 10),
		"name":        clean,
	})
}
