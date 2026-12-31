package criteria_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

type (
	A = []any
	M = map[string]any
)

var testingNow = time.Date(2021, 5, 11, 13, 43, 0, 0, time.Local)

type (
	Input struct {
		HTTP                     InputHTTP    `json:"http"`
		SSH                      InputSSH     `json:"ssh"`
		Session                  InputSession `json:"session"`
		MCP                      InputMCP     `json:"mcp"`
		IsValidClientCertificate bool         `json:"is_valid_client_certificate"`
	}
	InputHTTP struct {
		Method            string                `json:"method"`
		Path              string                `json:"path"`
		Headers           map[string][]string   `json:"headers"`
		ClientCertificate ClientCertificateInfo `json:"client_certificate"`
		IP                string                `json:"ip"`
	}
	InputSSH struct {
		Username              string `json:"username"`
		PublicKey             []byte `json:"publickey"`
		AccessRequestApproved bool   `json:"access_request_approved"`
	}
	InputSession struct {
		ID string `json:"id"`
	}
	InputMCP struct {
		Method   string            `json:"method,omitempty"`
		ToolCall *InputMCPToolCall `json:"tool_call,omitempty"`
	}

	InputMCPToolCall struct {
		Name string `json:"name"`
	}

	ClientCertificateInfo struct {
		Presented bool   `json:"presented"`
		Leaf      string `json:"leaf"`
	}
)

func makeRecord(object interface {
	proto.Message
	GetId() string
},
) *databroker.Record {
	a := protoutil.NewAny(object)
	return &databroker.Record{
		Type:       a.GetTypeUrl(),
		Id:         object.GetId(),
		Data:       a,
		ModifiedAt: timestamppb.Now(),
	}
}

func makeStructRecord(recordType, recordID string, object any) *databroker.Record {
	s := protoutil.ToStruct(object).GetStructValue()
	return &databroker.Record{
		Type:       recordType,
		Id:         recordID,
		Data:       protoutil.NewAny(s),
		ModifiedAt: timestamppb.Now(),
	}
}

// evaluate returns the result as the generated Rego did: whether any rule
// matched, why, and additional data if there are rules.
func evaluate(t *testing.T,
	rawPolicy string,
	dataBrokerRecords []*databroker.Record,
	input Input,
) (M, error) {
	t.Helper()
	source, err := parser.ParseYAML(strings.NewReader(rawPolicy))
	if err != nil {
		return nil, err
	}
	compiler, err := engine.NewCompiler()
	if err != nil {
		return nil, err
	}
	policy, err := compiler.Compile(engine.Source{Name: "test", Policy: source})
	if err != nil {
		return nil, err
	}

	headers := map[string]string{}
	for k, v := range input.HTTP.Headers {
		headers[k] = strings.Join(v, ",")
	}
	req := &engine.Request{
		Now:       testingNow,
		SessionID: input.Session.ID,
		HTTP: engine.HTTP{
			Method: input.HTTP.Method, Path: input.HTTP.Path, IP: input.HTTP.IP, Headers: headers,
			ClientCertificate: engine.ClientCertificate{Presented: input.HTTP.ClientCertificate.Presented, Leaf: input.HTTP.ClientCertificate.Leaf},
		},
		SSH:                    engine.SSH(input.SSH),
		MCP:                    engine.MCP{Method: input.MCP.Method},
		ValidClientCertificate: input.IsValidClientCertificate,
	}
	if call := input.MCP.ToolCall; call != nil {
		req.MCP.ToolCall, req.MCP.Tool = true, call.Name
	}
	d := policy.Evaluate(engine.NewFacts(t.Context(), req, func(_ context.Context, recordType, id string) (proto.Message, error) {
		for _, record := range dataBrokerRecords {
			if record.GetType() == recordType && record.GetId() == id {
				return record.GetData().UnmarshalNew()
			}
		}
		return nil, engine.ErrNotFound
	}))

	result := func(action parser.Action, r engine.Result) A {
		reasons := A{}
		for _, reason := range r.Reasons.Strings() {
			reasons = append(reasons, reason)
		}
		if !slices.ContainsFunc(source.Rules, func(rule parser.Rule) bool { return rule.Action == action }) {
			return A{r.Value, reasons}
		}
		data := M{}
		if r.DeviceType != "" {
			data["device_type"] = r.DeviceType
		}
		return A{r.Value, reasons, data}
	}
	return M{"allow": result(parser.ActionAllow, d.Allow), "deny": result(parser.ActionDeny, d.Deny)}, nil
}
