package main

import "path/filepath"

// A document has a package of its own, with its text.
type document struct {
	pkg, title string
	// page is where people read the document, and source where its text was
	// downloaded from.
	page, source string
	markdown     bool
	// also quotes what the document requires without a MUST or a SHOULD.
	also []string
}

func (d document) file() string {
	if d.markdown {
		return d.pkg + ".mdx"
	}
	return d.pkg + ".txt"
}

func (d document) output(dir string) string { return filepath.Join(dir, d.pkg, "requirements.go") }

var documents = []document{
	{
		pkg: "mcpauth", title: "Model Context Protocol: Authorization, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/basic/authorization/index.mdx",
		markdown: true,
		also: []string{
			"400 | Bad Request | Malformed authorization request",
			"Retry the original request with the new authorization no more than a few times.",
		},
	},
	{
		pkg: "mcpdiscovery", title: "Model Context Protocol: Authorization Server Discovery, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/basic/authorization/authorization-server-discovery.mdx",
		markdown: true,
	},
	{
		pkg: "mcpregistration", title: "Model Context Protocol: Client Registration, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/basic/authorization/client-registration.mdx",
		markdown: true,
		also: []string{
			"Authorization servers advertise that they support clients using Client ID Metadata Documents by including the following property in their OAuth Authorization Server metadata:",
		},
	},
	{
		pkg: "mcpauthsec", title: "Model Context Protocol: Authorization Security Considerations, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/basic/authorization/security-considerations.mdx",
		markdown: true,
		also: []string{
			"The access token used at the upstream API is a separate token, issued by the upstream authorization server.",
		},
	},
	{
		pkg: "mcpsec", title: "Model Context Protocol: Security Best Practices, 2026-07-28",
		page:     "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/docs/2026-07-28/tutorials/security/security_best_practices.mdx",
		markdown: true,
		also: []string{
			"Implement a progressive, least-privilege scope model:",
			"Emit precise scope challenges; avoid returning the full catalog",
			"Log elevation events (scope requested, granted subset) with correlation IDs",
			"Begin with only baseline scopes (or those specified by initial WWW-Authenticate)",
			"Cache recent failures to avoid repeated elevation loops for denied scopes",
		},
	},
	{
		pkg: "mcpbase", title: "Model Context Protocol: Base Protocol, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/basic",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/basic/index.mdx",
		markdown: true,
	},
	{
		pkg: "mcptransport", title: "Model Context Protocol: Transports, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/basic/transports",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/basic/transports/index.mdx",
		markdown: true,
	},
	{
		pkg: "mcphttp", title: "Model Context Protocol: Streamable HTTP, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/basic/transports/streamable-http.mdx",
		markdown: true,
	},
	{
		pkg: "mcptools", title: "Model Context Protocol: Tools, 2026-07-28",
		page:     "https://modelcontextprotocol.io/specification/2026-07-28/server/tools",
		source:   "https://raw.githubusercontent.com/modelcontextprotocol/modelcontextprotocol/b01915d4bbce59b39f65a36a89282f40e72921a4/docs/specification/2026-07-28/server/tools.mdx",
		markdown: true,
	},
	{
		pkg: "oauth21", title: "The OAuth 2.1 Authorization Framework, draft-13",
		page:   "https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13",
		source: "https://www.ietf.org/archive/id/draft-ietf-oauth-v2-1-13.txt",
		also: []string{
			"Unlike access tokens, refresh tokens are intended for use only with authorization servers and are never sent to resource servers.",
			"Unless otherwise noted, all the protocol parameter names and values are case sensitive.",
			"The authorization server redirects the user agent to one of the client's redirection endpoints previously established with the authorization server during the client registration process.",
			"If only a single redirect URI has been registered to a client, the redirect_uri request parameter is optional.",
			"the client identifier is encoded using the application/x-www-form-urlencoded encoding algorithm per Appendix B, and the encoded value is used as the username; the client secret is encoded using the same algorithm and used as the password.",
			"Authorization servers that wish to support browser-based applications (applications running exclusively in client-side JavaScript without access to a supporting backend server) will need to ensure the token endpoint supports the necessary CORS [WHATWG.CORS] headers to allow the responses to be visible to the application.",
			"using the application/json media type as defined by [RFC8259], with the following parameters and an HTTP 200 (OK) status code",
			"Value is case insensitive.",
			"The authorization server responds with an HTTP 400 (Bad Request) status code (unless specified otherwise)",
			`"invalid_request": The request is missing a required parameter, includes an unsupported parameter value (other than grant type), repeats a parameter, includes multiple credentials, utilizes more than one mechanism for authenticating the client, contains a code_verifier although no code_challenge was sent in the authorization request, or is otherwise malformed.`,
			`"invalid_grant": The provided authorization grant (e.g., authorization code, resource owner credentials) or refresh token is invalid, expired, revoked, does not match the redirect URI used in the authorization request, or was issued to another client.`,
			`"unauthorized_client": The authenticated client is not authorized to use this authorization grant type.`,
			"The parameters are included in the content of the HTTP response using the application/json media type",
			`"invalid_client": Client authentication failed (e.g., unknown client, no client authentication included, or unsupported authentication method).`,
			`"unsupported_grant_type": The authorization grant type is not supported by the authorization server.`,
			`"code_challenge_method": OPTIONAL, defaults to plain if not present in the request.`,
			`The code_verifier is a unique high-entropy cryptographically random string generated for each authorization request, using the unreserved characters [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~", with a minimum length of 43 characters and a maximum length of 128 characters.`,
			"The authorization server validates the request to ensure that all required parameters are present and valid.",
			"If the request is valid, the authorization server authenticates the resource owner and obtains an authorization decision (by asking the resource owner or by establishing approval via other means).",
			"The authorization code is bound to the client identifier, code challenge and redirect URI.",
			`"invalid_request": The request is missing a required parameter, includes an invalid parameter value, includes a parameter more than once, or is otherwise malformed.`,
			`"unauthorized_client": The client is not authorized to request an authorization code using this method.`,
			`"access_denied": The resource owner or authorization server denied the request.`,
			`"unsupported_response_type": The authorization server does not support obtaining an authorization code using this method.`,
			`"server_error": The authorization server encountered an unexpected condition that prevented it from fulfilling the request.`,
			`"temporarily_unavailable": The authorization server is currently unable to handle the request due to a temporary overloading or maintenance of the server.`,
			"If the resource owner denies the access request or if the request fails for reasons other than a missing or invalid redirect URI, the authorization server informs the client by adding the following parameters to the query component of the redirect URI",
			"the authorization server issues a new refresh token with every access token refresh response. The previous refresh token is invalidated but information about the relationship is retained by the authorization server.",
			"The authorization server cannot determine which party submitted the invalid refresh token, but it will revoke the active refresh token as well as the access authorization grant associated with it.",
			"the string bearer is case-insensitive.",
			"When a request fails, the resource server responds using the appropriate HTTP status code (typically, 400, 401, 403, or 405) and includes one of the following error codes in the response:",
			`"invalid_request": The request is missing a required parameter, includes an unsupported parameter or parameter value, repeats the same parameter, uses more than one method for including an access token, or is otherwise malformed.`,
			`"invalid_token": The access token provided is expired, revoked, malformed, or invalid for other reasons.`,
			"To be effective, CSP must be used on the authorization endpoint and, if applicable, other endpoints used to authenticate the user and authorize the client (e.g., the device authorization endpoint, login pages, error pages, etc.).",
			"code = 1*VSCHAR",
			"access-token = 1*VSCHAR",
			"refresh-token = 1*VSCHAR",
			"code-verifier = 43*128unreserved",
			"code-challenge = 43*128unreserved",
			"the names and values resulting from reversing the name/value encoding consequently need to be treated as octet sequences, to be decoded using the UTF-8 character encoding scheme.",
		},
	},
	{
		pkg: "cimd", title: "OAuth Client ID Metadata Document, draft-03",
		page:   "https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03",
		source: "https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.txt",
	},
	{
		pkg: "rfc7591", title: "RFC 7591: OAuth 2.0 Dynamic Client Registration Protocol",
		page:   "https://datatracker.ietf.org/doc/html/rfc7591",
		source: "https://www.rfc-editor.org/rfc/rfc7591.txt",
		also: []string{
			"The server responds with an HTTP 201 Created status code",
			"The value of one or more redirection URIs is invalid.",
		},
	},
	{
		pkg: "rfc8414", title: "RFC 8414: OAuth 2.0 Authorization Server Metadata",
		page:   "https://datatracker.ietf.org/doc/html/rfc8414",
		source: "https://www.rfc-editor.org/rfc/rfc8414.txt",
	},
}
