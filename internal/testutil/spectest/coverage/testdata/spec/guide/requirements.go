package guide

import "github.com/pomerium/pomerium/internal/testutil/spectest"

const (
	// ServersFollow: Servers MUST follow RFC 1.
	ServersFollow spectest.Requirement = "guide.ServersFollow https://example.com/guide#servers"

	// ErrorsFollow: Their errors MUST follow section 1.1.
	ErrorsFollow spectest.Requirement = "guide.ErrorsFollow https://example.com/guide#servers"
)

const (
	// ClientsGetAnswer: Clients MUST get an answer.
	ClientsGetAnswer spectest.Requirement = "guide.ClientsGetAnswer https://example.com/guide#clients"

	// ClientsPatient: Clients SHOULD be patient.
	ClientsPatient spectest.Requirement = "guide.ClientsPatient https://example.com/guide#clients"
)

var Document = spectest.Document{
	Title:        "Guide",
	File:         "guide/guide.mdx",
	Requirements: []spectest.Requirement{ServersFollow, ErrorsFollow, ClientsGetAnswer, ClientsPatient},
}
