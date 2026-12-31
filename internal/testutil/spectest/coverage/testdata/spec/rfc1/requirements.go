package rfc1

import "github.com/pomerium/pomerium/internal/testutil/spectest"

const (
	// ServerAnswer: The server MUST answer every request, even one that it refuses.
	ServerAnswer spectest.Requirement = "rfc1.ServerAnswer https://example.com/rfc1#section-1"

	// ServerNot: The server MUST NOT:
	//   - guess,
	//   - wait longer than a minute.
	ServerNot spectest.Requirement = "rfc1.ServerNot https://example.com/rfc1#section-1"
)

const (
	// ErrorCode: An error MUST have a code.
	ErrorCode spectest.Requirement = "rfc1.ErrorCode https://example.com/rfc1#section-1.1"

	// ErrorMessage: It SHOULD have a message.
	ErrorMessage spectest.Requirement = "rfc1.ErrorMessage https://example.com/rfc1#section-1.1"
)

var Document = spectest.Document{
	Title:        "RFC 1: Answers",
	File:         "rfc1/rfc1.txt",
	Requirements: []spectest.Requirement{ServerAnswer, ServerNot, ErrorCode, ErrorMessage},
}
