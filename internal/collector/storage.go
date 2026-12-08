package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-google-cloud/internal/googlecloud"
)

// bucketAnswer is a bucket as the bucket list returns it with
// projection=full. The list holds ipFilter's mode but not its sources,
// which only the bucket's own read holds.
type bucketAnswer struct {
	Name             string `json:"name"`
	Location         string `json:"location"`
	IAMConfiguration *struct {
		PublicAccessPrevention   string `json:"publicAccessPrevention"`
		UniformBucketLevelAccess *struct {
			Enabled *bool `json:"enabled"`
		} `json:"uniformBucketLevelAccess"`
	} `json:"iamConfiguration"`
	Encryption *struct {
		DefaultKMSKeyName string `json:"defaultKmsKeyName"`
	} `json:"encryption"`
	IPFilter        *ipFilter `json:"ipFilter"`
	RetentionPolicy *struct {
		RetentionPeriod string `json:"retentionPeriod"`
		IsLocked        *bool  `json:"isLocked"`
	} `json:"retentionPolicy"`

	// retentionDays and retentionLocked are the retention policy as the
	// collector reads it, or retentionErr why it could not, tied to the
	// call. A bucket with no policy keeps objects 0 days, unlocked.
	retentionDays   int
	retentionLocked bool
	retentionErr    error
}

// readRetention reads the bucket's retention policy. Google writes its
// period as a string of seconds. No recording shows how it writes an
// unlocked policy, so one with no isLocked is left unread.
func (b *bucketAnswer) readRetention(tie func(error) error) {
	p := b.RetentionPolicy
	if p == nil {
		return
	}
	seconds, err := strconv.ParseInt(p.RetentionPeriod, 10, 64)
	switch {
	case err != nil || seconds < 0:
		b.retentionErr = tie(errors.New("holds a bucket whose retentionPeriod is not a number of seconds"))
	case p.IsLocked == nil:
		b.retentionErr = tie(googlecloud.Unreadable{Problem: "holds a bucket whose retention policy doesn't say whether it is locked"})
	default:
		b.retentionDays, b.retentionLocked = int(seconds/86400), *p.IsLocked
	}
}

type ipFilter struct {
	Mode                string `json:"mode"`
	PublicNetworkSource *struct {
		AllowedIPCIDRRanges []string `json:"allowedIpCidrRanges"`
	} `json:"publicNetworkSource"`
	VPCNetworkSources []json.RawMessage `json:"vpcNetworkSources"`
}

// check says what a bucket lacks that Google always sends: its name, its
// public access prevention, whether it has uniform bucket-level access, a
// key for an encryption block, and a mode for an IP filter.
func (b *bucketAnswer) check() error {
	switch {
	case b.Name == "":
		return errors.New("holds a bucket with no name")
	case b.IAMConfiguration == nil || b.IAMConfiguration.PublicAccessPrevention == "":
		return errors.New("holds a bucket with no publicAccessPrevention")
	case b.IAMConfiguration.UniformBucketLevelAccess == nil || b.IAMConfiguration.UniformBucketLevelAccess.Enabled == nil:
		return errors.New("holds a bucket with no uniformBucketLevelAccess")
	case b.Encryption != nil && b.Encryption.DefaultKMSKeyName == "":
		return errors.New("holds a bucket whose encryption names no key")
	case b.IPFilter != nil && b.IPFilter.Mode == "":
		return errors.New("holds a bucket whose ipFilter has no mode")
	}
	return nil
}

// bucketReadAnswer is one bucket's own read, for its IP filter's sources.
// restricted is whether the filter lets in only listed sources.
type bucketReadAnswer struct {
	bucketAnswer
	restricted bool
}

func (b *bucketReadAnswer) Validate() error {
	if err := b.check(); err != nil {
		return err
	}
	if b.IPFilter == nil {
		return errors.New("has no ipFilter, which the bucket list says is on")
	}
	restricted, err := filterRestricts(b.IPFilter)
	b.restricted = restricted
	return err
}

// filterRestricts reports whether an enabled IP filter lets in only listed
// public ranges and VPC networks. A range of prefix length 0, such as
// 0.0.0.0/0, lets in every address. Google's documentation does not say
// what a filter that lists no source at all does, so that is taken both
// ways.
func filterRestricts(f *ipFilter) (bool, error) {
	var ranges []string
	if f.PublicNetworkSource != nil {
		ranges = f.PublicNetworkSource.AllowedIPCIDRRanges
	}
	if len(ranges) == 0 && len(f.VPCNetworkSources) == 0 {
		return false, googlecloud.Unreadable{Problem: "has IP filtering on with no source listed"}
	}
	for _, r := range ranges {
		prefix, err := netip.ParsePrefix(r)
		if err != nil {
			return false, googlecloud.Unreadable{Problem: fmt.Sprintf("has an IP filter range %q that is not a CIDR range", r)}
		}
		if prefix.Bits() == 0 {
			return false, nil
		}
	}
	return true, nil
}

// effectivePolicyAnswer is a project's effective storage.publicAccessPrevention
// policy. enforced is set when every rule says the same.
type effectivePolicyAnswer struct {
	Spec *struct {
		Rules []struct {
			Enforce   *bool           `json:"enforce"`
			Condition json.RawMessage `json:"condition"`
		} `json:"rules"`
	} `json:"spec"`
	enforced bool
}

func (a *effectivePolicyAnswer) Validate() error {
	if a.Spec == nil || len(a.Spec.Rules) == 0 {
		return errors.New("has no rules")
	}
	for i, r := range a.Spec.Rules {
		if r.Enforce == nil {
			return errors.New("has a rule with no enforce value")
		}
		if i > 0 && *r.Enforce != *a.Spec.Rules[0].Enforce {
			return googlecloud.Unreadable{Problem: "enforces public access prevention under some conditions only"}
		}
	}
	a.enforced = *a.Spec.Rules[0].Enforce
	return nil
}

// judgment is a true-or-false finding about one bucket, or the error that
// kept the collector from making it.
type judgment struct {
	value *bool
	err   error
}

func known(v bool) judgment { return judgment{value: &v} }

// storageRead is what reading one project's storage found.
type storageRead struct {
	listErr error
	buckets []bucketRead
	// policy is whether the project's effective policy enforces public
	// access prevention.
	policy judgment
	// perimeter is whether an enforced perimeter restricts Cloud Storage
	// in the project, and perimeterRows the perimeter configurations that
	// list it.
	perimeter     judgment
	perimeterRows []Perimeter
}

type bucketRead struct {
	answer     bucketAnswer
	blocked    judgment
	restricted judgment
	grant      judgment
}

// readStorage reads the project's perimeters, its effective public access
// prevention policy and its buckets, and judges each bucket.
func readStorage(ctx context.Context, client *googlecloud.Client, perims *perimeters, search *assets, project projectRead) storageRead {
	var out storageRead
	out.perimeterRows, out.perimeter = readProjectPerimeters(ctx, perims, project)

	var policy effectivePolicyAnswer
	if err := client.Get(ctx, googlecloud.OpGetEffectivePolicy, googlecloud.EffectivePolicyURL(project.id, "storage.publicAccessPrevention"), &policy); err != nil {
		out.policy = judgment{err: err}
	} else {
		out.policy = known(policy.enforced)
	}

	var answers []bucketAnswer
	out.listErr = client.ListTying(ctx, googlecloud.OpListBuckets, googlecloud.BucketsURL(project.id), "items", func(raw json.RawMessage, tie func(error) error) error {
		var b bucketAnswer
		if err := json.Unmarshal(raw, &b); err != nil {
			return errors.New("holds a bucket that is not an object")
		}
		if err := b.check(); err != nil {
			return err
		}
		b.readRetention(tie)
		answers = append(answers, b)
		return nil
	}, nil)
	if out.listErr != nil {
		return out
	}
	resources, searchErr := search.of(ctx, project.id)
	out.buckets = make([]bucketRead, len(answers))
	for j, b := range answers {
		out.buckets[j] = bucketRead{
			answer:     b,
			blocked:    blocked(b, out.policy),
			restricted: restricted(ctx, client, b, out.perimeter),
			grant:      publicGrant(resources, searchErr, b.Name),
		}
	}
	return out
}

func readProjectPerimeters(ctx context.Context, perims *perimeters, project projectRead) ([]Perimeter, judgment) {
	if project.ancestryErr != nil {
		return nil, judgment{err: project.ancestryErr}
	}
	org := organizationOf(project)
	if org == "" {
		return []Perimeter{}, known(false)
	}
	all, err := perims.of(ctx, org)
	if err != nil {
		return nil, judgment{err: err}
	}
	rows, restricts, err := projectPerimeters(all, project.number)
	return rows, judgment{value: restricts, err: err}
}

// blocked judges whether the bucket refuses anonymous access: its public
// access prevention is enforced, or it inherits a policy that enforces it.
// A setting other than enforced, inherited or unspecified is taken both
// ways.
func blocked(b bucketAnswer, policy judgment) judgment {
	setting := b.IAMConfiguration.PublicAccessPrevention
	switch {
	case setting == "enforced":
		return known(true)
	case policy.value == nil:
		return policy
	case *policy.value:
		return known(true)
	case setting == "inherited" || setting == "unspecified":
		return known(false)
	}
	return judgment{err: componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("a bucket's publicAccessPrevention is %q", setting))}
}

// restricted judges whether the bucket refuses traffic from the public
// internet: an enforced perimeter restricts Cloud Storage in the project, or
// its IP filter lets in only listed sources.
func restricted(ctx context.Context, client *googlecloud.Client, b bucketAnswer, perimeter judgment) judgment {
	filter := filterJudgment(ctx, client, b)
	switch {
	case perimeter.value != nil && *perimeter.value:
		return known(true)
	case filter.value != nil && *filter.value:
		return known(true)
	case perimeter.value == nil:
		return perimeter
	}
	return filter
}

func filterJudgment(ctx context.Context, client *googlecloud.Client, b bucketAnswer) judgment {
	if b.IPFilter == nil || b.IPFilter.Mode == "Disabled" {
		return known(false)
	}
	if b.IPFilter.Mode != "Enabled" {
		return judgment{err: componentsdk.CodeError(componentsdk.CodeNotRead, fmt.Errorf("a bucket's IP filter mode is %q", b.IPFilter.Mode))}
	}
	var read bucketReadAnswer
	if err := client.Get(ctx, googlecloud.OpGetBucket, googlecloud.BucketURL(b.Name), &read); err != nil {
		return judgment{err: err}
	}
	return known(read.restricted)
}

// publicGrant judges whether the bucket's IAM policy grants a role to
// everyone on the internet, or to everyone signed in to a Google account.
// It reads the policy from Cloud Asset Inventory, since a bucket's IP filter
// refuses a direct read of its policy from outside its ranges even to a
// caller that holds storage.buckets.exemptFromIpFilter. A bucket Asset
// Inventory holds no policy for, such as one made minutes before the run,
// is taken both ways.
func publicGrant(resources map[string][]assetBinding, searchErr error, bucket string) judgment {
	if searchErr != nil {
		return judgment{err: searchErr}
	}
	bindings, ok := resources["//storage.googleapis.com/"+bucket]
	if !ok {
		return judgment{err: componentsdk.CodeError(componentsdk.CodeNotRead, errors.New("the asset search holds no IAM policy for a bucket in the bucket list"))}
	}
	for _, b := range bindings {
		if slices.Contains(b.Members, "allUsers") || slices.Contains(b.Members, "allAuthenticatedUsers") {
			return known(true)
		}
	}
	return known(false)
}

// tally counts the buckets a judgment holds for, and those it could not be
// made for, by the code of the error that stopped each.
type tally struct {
	matched, unknown int
	errs             []error
}

func (t *tally) add(j judgment) {
	switch {
	case j.value == nil:
		t.unknown++
		t.errs = append(t.errs, j.err)
	case *j.value:
		t.matched++
	}
}

// err is the first error of the code that stopped the most judgments, so
// a gap names what kept most of them from being made.
func (t tally) err() error {
	counts := map[componentsdk.Code]int{}
	var most error
	for _, err := range t.errs {
		code := componentsdk.Classify(err)
		counts[code]++
		if most == nil || counts[code] > counts[componentsdk.Classify(most)] {
			most = err
		}
	}
	return most
}

// write returns the count and percentage, or records both as partial when
// an item could not be judged. The count is written from the audit level.
func (t tally) write(gaps gapLog, audit bool, total int, countAt, pctAt string) (*int, pct) {
	gaps.rec.Helper()
	if t.unknown > 0 {
		if audit {
			gaps.partial(t.unknown, t.err(), countAt)
		}
		gaps.partial(t.unknown, t.err(), pctAt)
		return nil, pct{}
	}
	var count *int
	if audit {
		count = new(t.matched)
	}
	return count, percent(t.matched, total)
}

// percent is matched as a share of total, rounded down, and null when
// total is zero.
func percent(matched, total int) pct {
	if total == 0 {
		return pct{Read: true}
	}
	return pct{Read: true, Value: new(100 * matched / total)}
}

// projectStorage writes the project's storage block, bucket rows and
// perimeter rows from what readStorage found. i is the project's place in
// project_ids.
func projectStorage(level componentsdk.Level, gaps gapLog, i int, s storageRead) (*ProjectStorage, []Bucket, []Perimeter) {
	audit := level.AtLeast(componentsdk.LevelAudit)
	at := func(field string) string { return rowPointer("/projects", i, "storage/"+field) }
	out := &ProjectStorage{}

	out.PolicyEnforcesPublicAccessPrevention = s.policy.value
	if s.policy.value == nil {
		gaps.notCollected(s.policy.err, at("policy_enforces_public_access_prevention"))
	}
	out.PerimeterRestrictsStorage = s.perimeter.value
	if s.perimeter.value == nil {
		gaps.notCollected(s.perimeter.err, at("perimeter_restricts_storage"))
	}
	var perimeterRows []Perimeter
	if audit {
		perimeterRows = s.perimeterRows
		if s.perimeterRows == nil {
			gaps.notCollected(s.perimeter.err, rowPointer("/projects", i, "perimeters"))
		}
		for k, row := range s.perimeterRows {
			if row.RestrictsStorage == nil {
				gaps.notCollected(s.perimeter.err, rowPointer("/projects", i, fmt.Sprintf("perimeters/%d/restricts_storage", k)))
			}
		}
	}

	if s.listErr != nil {
		for _, field := range []string{"buckets_present", "public_access_blocked_pct", "network_restricted_pct", "uniform_access_pct", "customer_managed_key_pct", "public_grant_present"} {
			gaps.notCollected(s.listErr, at(field))
		}
		if audit {
			for _, field := range []string{"bucket_count", "public_access_blocked_bucket_count", "network_restricted_bucket_count", "uniform_access_bucket_count", "customer_managed_key_bucket_count"} {
				gaps.notCollected(s.listErr, at(field))
			}
			gaps.notCollected(s.listErr, rowPointer("/projects", i, "buckets"))
		}
		return out, nil, perimeterRows
	}

	total := len(s.buckets)
	out.BucketsPresent = new(total > 0)
	if audit {
		out.BucketCount = new(total)
	}
	var blockedT, restrictedT, uniformT, keyT, grantT tally
	rows := make([]Bucket, total)
	for j, b := range s.buckets {
		uniform := *b.answer.IAMConfiguration.UniformBucketLevelAccess.Enabled
		cmek := b.answer.Encryption != nil
		blockedT.add(b.blocked)
		restrictedT.add(b.restricted)
		uniformT.add(known(uniform))
		keyT.add(known(cmek))
		grantT.add(b.grant)
		if !audit {
			continue
		}
		mode := "none"
		if b.answer.IPFilter != nil {
			mode = b.answer.IPFilter.Mode
		}
		rows[j] = Bucket{
			Name:                   b.answer.Name,
			Location:               b.answer.Location,
			PublicAccessPrevention: b.answer.IAMConfiguration.PublicAccessPrevention,
			PublicAccessBlocked:    b.blocked.value,
			IPFilter:               mode,
			NetworkRestricted:      b.restricted.value,
			UniformAccess:          uniform,
			CustomerManagedKey:     cmek,
			PublicGrant:            b.grant.value,
		}
		row := func(field string) string { return rowPointer("/projects", i, fmt.Sprintf("buckets/%d/%s", j, field)) }
		for _, f := range []struct {
			field string
			j     judgment
		}{{"public_access_blocked", b.blocked}, {"network_restricted", b.restricted}, {"public_grant", b.grant}} {
			if f.j.value == nil {
				gaps.notCollected(f.j.err, row(f.field))
			}
		}
	}
	out.PublicAccessBlockedBucketCount, out.PublicAccessBlockedPct = blockedT.write(gaps, audit, total, at("public_access_blocked_bucket_count"), at("public_access_blocked_pct"))
	out.NetworkRestrictedBucketCount, out.NetworkRestrictedPct = restrictedT.write(gaps, audit, total, at("network_restricted_bucket_count"), at("network_restricted_pct"))
	out.UniformAccessBucketCount, out.UniformAccessPct = uniformT.write(gaps, audit, total, at("uniform_access_bucket_count"), at("uniform_access_pct"))
	out.CustomerManagedKeyBucketCount, out.CustomerManagedKeyPct = keyT.write(gaps, audit, total, at("customer_managed_key_bucket_count"), at("customer_managed_key_pct"))

	switch {
	case grantT.matched > 0:
		out.PublicGrantPresent = new(true)
	case grantT.unknown > 0:
		gaps.notCollected(grantT.err(), at("public_grant_present"))
	default:
		out.PublicGrantPresent = new(false)
	}
	if !audit {
		rows = nil
	}
	return out, rows, perimeterRows
}
