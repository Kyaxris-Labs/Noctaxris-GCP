package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-GCP/internal/kernel/authz"
)

// ReplaceIAMBindingAllowlist limits new members on one resource.
// Members already present on the policy can still be written.
// An empty member list still restricts the resource.
func (s *Store) ReplaceIAMBindingAllowlist(resource string, members []string) error {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return fmt.Errorf("binding allowlist: resource is required")
	}
	seen := make(map[string]struct{}, len(members))
	clean := make([]string, 0, len(members))
	for _, member := range members {
		member = strings.TrimSpace(member)
		if member == "" {
			return fmt.Errorf("binding allowlist: member is empty")
		}
		if _, ok := seen[member]; ok {
			continue
		}
		seen[member] = struct{}{}
		clean = append(clean, member)
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO iam_binding_allowlists (resource_name, members_json) VALUES (?,?)
ON CONFLICT(resource_name) DO UPDATE SET members_json = excluded.members_json`, resource, string(raw))
	if err != nil {
		return fmt.Errorf("binding allowlist: %w", err)
	}
	return nil
}

// ClearIAMBindingAllowlist removes the new-member restriction for resource.
func (s *Store) ClearIAMBindingAllowlist(resource string) error {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return fmt.Errorf("binding allowlist: resource is required")
	}
	_, err := s.db.Exec(`DELETE FROM iam_binding_allowlists WHERE resource_name = ?`, resource)
	return err
}

// RejectNewIAMMembers reports whether next adds a member that the allowlist does
// not name. Root and resources with no allowlist are not rejected. Members that
// are already on the stored policy may be written again.
func (s *Store) RejectNewIAMMembers(resource string, isRoot bool, next authz.Policy) (bool, error) {
	if isRoot {
		return false, nil
	}
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return false, nil
	}
	var raw string
	err := s.db.QueryRow(`SELECT members_json FROM iam_binding_allowlists WHERE resource_name = ?`, resource).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var allowed []string
	if err := json.Unmarshal([]byte(raw), &allowed); err != nil {
		return false, fmt.Errorf("binding allowlist: %w", err)
	}
	allow := make(map[string]struct{}, len(allowed))
	for _, member := range allowed {
		member = strings.TrimSpace(member)
		if member != "" {
			allow[member] = struct{}{}
		}
	}
	prevByRole := map[string]map[string]struct{}{}
	prevRaw, ok, err := s.GetIAMPolicyJSON(resource)
	if err != nil {
		return false, err
	}
	if ok {
		var pol authz.Policy
		if err := json.Unmarshal(prevRaw, &pol); err != nil {
			return false, fmt.Errorf("binding allowlist: previous policy: %w", err)
		}
		prevByRole = policyMembersByRole(pol)
	}
	for _, binding := range next.Bindings {
		role := strings.TrimSpace(binding.Role)
		prev := prevByRole[role]
		for _, member := range binding.Members {
			member = strings.TrimSpace(member)
			if member == "" {
				continue
			}
			if prev != nil {
				if _, exists := prev[member]; exists {
					continue
				}
			}
			if _, permitted := allow[member]; permitted {
				continue
			}
			return true, nil
		}
	}
	return false, nil
}

func policyMembersByRole(pol authz.Policy) map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{})
	for _, binding := range pol.Bindings {
		role := strings.TrimSpace(binding.Role)
		if role == "" {
			continue
		}
		if out[role] == nil {
			out[role] = make(map[string]struct{})
		}
		for _, member := range binding.Members {
			member = strings.TrimSpace(member)
			if member != "" {
				out[role][member] = struct{}{}
			}
		}
	}
	return out
}
