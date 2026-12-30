package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRequirementsAreGenerated(t *testing.T) {
	t.Parallel()

	for _, d := range documents {
		t.Run(d.pkg, func(t *testing.T) {
			t.Parallel()
			want, err := generate("..", d)
			require.NoError(t, err)
			got, err := os.ReadFile(d.output(".."))
			require.NoError(t, err)
			assert.True(t, string(want) == string(got), "%s is out of date: run make mcp-spec-generate", d.output(""))
		})
	}
}

const rfc = `Abstract

   The key words "MUST" and 'SHOULD' are defined elsewhere.

3.  Endpoints

3.2.  Token Endpoint

   "code":  REQUIRED.  The code received
      from the server.  MAY be long.

   A client MAY ask (e.g., Bob).  Unless it is a client-
   side cache, it MUST wait and SHOULD be



Author                       Standards Track                    [Page 7]
` + "\f" + `
RFC 1          Title      June 2018


   patient.  It rotates keys.

   The authorization server MUST:

   *  authenticate the client,

   *  answer.

   Resource servers:

   *  SHOULD log.

Appendix A.  Notes
`

func TestRepeatedHeadings(t *testing.T) {
	t.Parallel()

	var anchors []string
	for _, s := range split("## One\n### Risks\n## Two\n### Risks\n### `More` Risks\n### Risks\n### `_meta`\n### `$ref` & SSE+\n", true) {
		anchors = append(anchors, s.anchor)
	}
	assert.Equal(t, []string{"front", "one", "risks", "two", "risks-2", "more-risks", "risks-3", "_meta", "$ref-&-sse+"}, anchors)
}

func TestExtract(t *testing.T) {
	t.Parallel()

	type found struct{ section, parent, lead, text string }
	extracted := func(d document, text string) (all []found) {
		t.Helper()
		statements, err := extract(d, text)
		require.NoError(t, err)
		for _, s := range statements {
			all = append(all, found{s.section.id, s.section.parent, s.lead, s.text})
		}
		return all
	}

	assert.Equal(t, []found{
		{"3.2", "Endpoints", "", `"code": REQUIRED. The code received from the server.`},
		{"3.2", "Endpoints", "", "Unless it is a client-side cache, it MUST wait and SHOULD be patient."},
		{"3.2", "Endpoints", "", "It rotates keys."},
		{"3.2", "Endpoints", "The authorization server MUST:", "authenticate the client,"},
		{"3.2", "Endpoints", "The authorization server MUST:", "answer."},
		{"3.2", "Endpoints", "Resource servers:", "SHOULD log."},
	}, extracted(document{also: []string{"It rotates keys."}}, rfc))

	assert.Equal(t, []found{
		{"Token Use", "Access", "", "Clients MUST follow RFC 1 and client rules."},
	}, extracted(document{markdown: true},
		"## Access\n\n### Token `Use`\n\nClients **MUST** follow\n[RFC 1](https://a) and _client_ rules.\n\n```\nit works\n```\n"))

	assert.Equal(t, []found{
		{"Tools", "", "", "Clients MUST follow the rules and see Tags."},
		{"Tools", "", "", "If the header is absent, clients MUST wait. They MUST NOT retry."},
		{"Tools", "", "", "If the header is wrong, clients MUST stop. They MUST NOT retry."},
	}, extracted(document{markdown: true},
		"## Tools\n\n<Note>\nClients **MUST** follow [the rules][rules] and see [Tags](/tags).\n</Note>\n\n[rules]: /rules#must\n\n"+
			"If the header is absent, clients **MUST** wait. They **MUST NOT** retry.\n\nIf the header is wrong, clients **MUST** stop. They **MUST NOT** retry.\n"))

	assert.Equal(t, []found{
		{"front", "", "", "issuer REQUIRED. A URL with no query."},
		{"front", "", "", "It MUST be short."},
	}, extracted(document{}, "   issuer\n      REQUIRED.  A URL with\n      no query.  It MUST be short.\n"))

	statements, err := extract(document{}, "   logo_uri\n      A URL.  It MUST be valid.\n")
	require.NoError(t, err)
	require.Len(t, statements, 1)
	assert.Equal(t, "logo_uri", statements[0].field)
}

func TestExtractItems(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		d    document
		text string
		want []string
	}{
		"bullets":     {document{}, "   It MUST be one of:\n\n   o  a site\n      (e.g., a.b)\n   o  an app:\n\n      *  a URL\n\n   Not this.\n", []string{"a site (e.g., a.b)", "an app:", "a URL"}},
		"definitions": {document{}, "   It MUST use these parameters:\n\n   \"a\":  One.\n\n   \"b\":  Two.\n\n   Not this.\n", []string{`"a": One.`, `"b": Two.`}},
		"table":       {document{markdown: true}, "It **MUST** return codes:\n\n| Code | Use |\n| ---- | --- |\n| 401  | bad |\n\nNot this.\n", []string{"Code | Use", "401 | bad"}},
		"in an item":  {document{markdown: true}, "1. It **MUST** be one of:\n   - this\n\n   Not this.\n", []string{"this"}},
		"code":        {document{markdown: true}, "1. It **MUST** use the header:\n\n```\nA: b\n```\n\nNot this.\n", []string{"A: b"}},
	} {
		statements, err := extract(tc.d, tc.text)
		require.NoError(t, err, name)
		require.Len(t, statements, 1, name)
		assert.Equal(t, tc.want, statements[0].items, name)
	}
}

func TestExtractRejects(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		d    document
		text string
		want string
	}{
		"text that is gone":      {document{also: []string{"It MUST NOT."}}, rfc, "does not say: It MUST NOT."},
		"text with a keyword":    {document{also: []string{"it MUST wait"}}, rfc, "is extracted without also"},
		"keyword in an example":  {document{markdown: true}, "```\nIt MUST.\n```\n", "has 1 keywords, but 0"},
		"list that is not there": {document{}, "   The server MUST:\n\n1.  Next\n", "introduces no list"},
		"colon before no list":   {document{}, "   It MUST be one of:\n\n   Next.\n", "introduces no list"},
	} {
		_, err := extract(tc.d, tc.text)
		assert.ErrorContains(t, err, tc.want, name)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()

	one := section{id: "3.2.1", title: "Error Response", parent: "Token Endpoint"}
	other := section{id: "4.1.1", title: "Error Response", parent: "Authorization Response"}
	around := section{id: "4.1", title: "Authorization Response", parent: "Code Grant"}
	third := section{id: "5", title: "Codes"}
	statements := []statement{
		{section: one, text: "The redirect URI MUST NOT include a fragment component."},
		{section: one, text: "If the client's token is bad (e.g., old), the authorization server MUST respond with an HTTP 401 (Unauthorized) status code."},
		{section: one, lead: "The authorization server MUST:", text: "authenticate the client"},
		{section: one, text: "The authorization server issues a new refresh token with every access token response."},
		{section: one, text: `"access_denied": The resource owner denied the request.`},
		{section: one, text: "Clients MUST ignore unknown parameters in the token response."},
		{section: one, text: "Clients MUST ignore unknown parameters in the authorization response."},
		{section: one, text: "The use of localhost is NOT RECOMMENDED."},
		{section: one, text: `"error": REQUIRED.`},
		{section: other, text: `"error": REQUIRED.`},
		{section: third, text: `"error": REQUIRED.`},
		{section: one, text: `"state": REQUIRED.`},
		{section: around, text: `"state": REQUIRED.`},
		{section: other, text: `"state": REQUIRED.`},
		{section: third, field: "logo_uri", text: "It MUST point to a page."},
		{section: third, field: "tos_uri", text: "It MUST point to a page."},
		{section: third, text: "If the code is old, the client MUST stop."},
		{section: third, text: "If the code is unknown, the client MUST stop."},
	}
	got, err := names(statements)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"RedirectURINotFragmentComponent",
		"ASRespondHTTP401StatusCode",
		"ASAuthenticateClient",
		"ASIssuesNewRefreshTokenEveryAccess",
		"AccessDenied",
		"ClientsIgnoreUnknownTokenResponse",
		"ClientsIgnoreUnknownAuthorization",
		"LocalhostNotRecommended",
		"ErrorInTokenEndpoint",
		"ErrorInAuthorizationResponse",
		"ErrorInCodes",
		"StateInTokenEndpoint",
		"StateInCodeGrant",
		"StateInErrorResponseAuthorizationResponse",
		"PointPageInLogoURI",
		"PointPageInTosURI",
		"CodeOldClientMustStop",
		"CodeUnknownClientMustStop",
	}, got)

	_, err = names([]statement{statements[0], statements[0]})
	assert.ErrorContains(t, err, "section 3.2.1 says this twice")
}
