package engine

import (
	"github.com/pomerium/pomerium/pkg/policy/criteria"
)

// A Decision is the result of the policy of a route. Access requires Allow and
// not Deny.
type Decision struct {
	Allow, Deny Result
	Policies    []PolicyResult // for each source
}

// A Result is the merged result of the allow rules or the deny rules. The value
// of Deny is also true if a deny rule could not be checked.
type Result struct {
	Value   bool
	Reasons criteria.Reasons
	// DeviceType is the kind of device that a PPL device criterion asks for.
	DeviceType string
	// Errors say which facts were not known and which expressions failed.
	Errors []string
}

// A PolicyResult says whether one of the policies of a route grants or refuses.
type PolicyResult struct{ Allow, Deny bool }

// An Answer is what a client gets for a decision.
type Answer string

// The answers, in the order they are considered. Only Grant gives access.
const (
	AnswerCertificate Answer = "refuse the client certificate"
	AnswerSignIn      Answer = "sign in"
	AnswerDevice      Answer = "register the device"
	AnswerGrant       Answer = "grant"
	AnswerApproval    Answer = "ask for approval" // SSH only; HTTP refuses
	AnswerDenied      Answer = "refuse"           // a deny rule refused, or could not be checked
	AnswerNotAllowed  Answer = "do not allow"     // no deny rule refused, and no allow rule matched
)

// Answer returns what the client gets.
func (d *Decision) Answer() Answer {
	needs := func(r criteria.Reason) bool { return d.Allow.Reasons.Has(r) || d.Deny.Reasons.Has(r) }
	only := func(r Result) bool {
		return len(r.Reasons) == 1 && r.Reasons.Has(criteria.ReasonSSHAccessRequestRequired)
	}
	switch {
	case d.Deny.Reasons.Has(criteria.ReasonClientCertificateRequired), d.Deny.Reasons.Has(criteria.ReasonInvalidClientCertificate):
		// signing in would not help
		return AnswerCertificate
	case needs(criteria.ReasonUserUnauthenticated):
		return AnswerSignIn
	case needs(criteria.ReasonDeviceUnauthenticated):
		return AnswerDevice
	case d.Allow.Value && !d.Deny.Value:
		return AnswerGrant
	case (d.Allow.Value || only(d.Allow)) && (!d.Deny.Value || only(d.Deny)):
		return AnswerApproval
	case d.Deny.Value:
		return AnswerDenied
	}
	return AnswerNotAllowed
}

// Allowed reports whether the decision grants access.
func (d *Decision) Allowed() bool { return d.Answer() == AnswerGrant }

// certificateProblem returns why the client certificate is not acceptable, or an
// empty reason if it is.
func (f *Facts) certificateProblem() criteria.Reason {
	switch {
	case f.req.ValidClientCertificate:
		return ""
	case !f.req.HTTP.ClientCertificate.Presented:
		return criteria.ReasonClientCertificateRequired
	default:
		return criteria.ReasonInvalidClientCertificate
	}
}
