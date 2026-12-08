package collector

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// AccessSummary is who holds a role: in one project, or across the
// readable projects, each person counted once.
type AccessSummary struct {
	MembersPresent         *bool    `json:"members_present,omitempty"`
	MemberCount            *int     `json:"member_count,omitempty"`
	ExternalMembersPresent *bool    `json:"external_members_present,omitempty"`
	ExternalMemberCount    *int     `json:"external_member_count,omitempty"`
	AdminsPresent          *bool    `json:"admins_present,omitempty"`
	AdminCount             *int     `json:"admin_count,omitempty"`
	AdminSharePct          pct      `json:"admin_share_pct,omitzero"`
	Members                []Member `json:"members,omitzero"`
}

// Member is one person who holds a role. Rows are written at the internal
// level only, since they name people by email address.
type Member struct {
	Principal string `json:"principal"`
	External  *bool  `json:"external,omitempty"`
	Admin     *bool  `json:"admin,omitempty"`
}

// external judges whether a person comes from outside the organization:
// their email domain is not the organization's primary domain.
func external(person, domain string, domainErr error) judgment {
	if domainErr != nil {
		return judgment{err: domainErr}
	}
	_, personDomain, ok := strings.Cut(person, "@")
	if !ok {
		return judgment{err: componentsdk.CodeError(componentsdk.CodeNotRead, errors.New("a member's principal is not an email address"))}
	}
	return known(personDomain != domain)
}

// accessSummary writes who holds a role, from a, at base: /access for the
// totals, or a project's access. domain is the organization's primary
// domain, or domainErr says why it is not known.
func accessSummary(level componentsdk.Level, gaps gapLog, base string, a *access, domain string, domainErr error) *AccessSummary {
	audit, internal := level.AtLeast(componentsdk.LevelAudit), level.AtLeast(componentsdk.LevelInternal)
	at := func(field string) string { return base + "/" + field }
	out := &AccessSummary{}
	people := slices.Sorted(maps.Keys(a.members))

	if a.membersErr != nil {
		for _, field := range []string{"members_present", "external_members_present", "admin_share_pct"} {
			gaps.notCollected(a.membersErr, at(field), groupAdvice(a.membersErr)...)
		}
		if audit {
			for _, field := range []string{"member_count", "external_member_count"} {
				gaps.notCollected(a.membersErr, at(field), groupAdvice(a.membersErr)...)
			}
		}
		if internal {
			gaps.notCollected(a.membersErr, at("members"), groupAdvice(a.membersErr)...)
		}
	} else {
		out.MembersPresent = new(len(people) > 0)
		if audit {
			out.MemberCount = new(len(people))
		}
		var ext tally
		for _, p := range people {
			ext.add(external(p, domain, domainErr))
		}
		if ext.unknown > 0 {
			gaps.notCollected(ext.err(), at("external_members_present"))
			if audit {
				gaps.notCollected(ext.err(), at("external_member_count"))
			}
		} else {
			out.ExternalMembersPresent = new(ext.matched > 0)
			if audit {
				out.ExternalMemberCount = new(ext.matched)
			}
		}
	}

	if a.adminsErr != nil {
		for _, field := range []string{"admins_present", "admin_share_pct"} {
			gaps.notCollected(a.adminsErr, at(field), groupAdvice(a.adminsErr)...)
		}
		if audit {
			gaps.notCollected(a.adminsErr, at("admin_count"), groupAdvice(a.adminsErr)...)
		}
	} else {
		out.AdminsPresent = new(len(a.admins) > 0)
		if audit {
			out.AdminCount = new(len(a.admins))
		}
		if a.membersErr == nil {
			out.AdminSharePct = percentUp(len(a.admins), len(people))
		}
	}

	if internal && a.membersErr == nil {
		out.Members = make([]Member, len(people))
		for j, p := range people {
			row := Member{Principal: p}
			ext := external(p, domain, domainErr)
			row.External = ext.value
			if ext.value == nil {
				gaps.notCollected(ext.err, at(fmt.Sprintf("members/%d/external", j)))
			}
			if a.adminsErr == nil {
				row.Admin = new(a.admins[p])
			} else {
				gaps.notCollected(a.adminsErr, at(fmt.Sprintf("members/%d/admin", j)))
			}
			out.Members[j] = row
		}
	}
	return out
}
