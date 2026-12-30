package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/datasource/pkg/directory"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/policy/engine"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
)

// A sampleRequest is a request written with the names that policies use.
type sampleRequest struct {
	User *struct {
		ID     string `json:"id"`
		Email  string `json:"email"`
		Groups []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"groups"`
		Claims map[string]any `json:"claims"`
	} `json:"user"`
	Device *struct {
		Approved bool `json:"approved"`
	} `json:"device"`
	HTTP struct {
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
	} `json:"http"`
	Source struct {
		IP string `json:"ip"`
	} `json:"source"`
	// Cert is a client certificate that the CA of the route issued.
	Cert *struct {
		PEM string `json:"pem"`
	} `json:"cert"`
	SSH struct {
		Username       string `json:"username"`
		PublicKey      string `json:"public_key"` // authorized_keys format
		AccessApproved bool   `json:"access_approved"`
	} `json:"ssh"`
	MCP struct {
		Method    string         `json:"method"`
		Tool      string         `json:"tool"`
		Arguments map[string]any `json:"arguments"`
	} `json:"mcp"`
	Data map[string]map[string]any `json:"data"`
	Now  time.Time                 `json:"now"`
}

func explainPolicy(ctx context.Context, w io.Writer, options *config.Options, from string, sample io.Reader) error {
	var s sampleRequest
	dec := json.NewDecoder(sample)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return fmt.Errorf("sample request: %w", err)
	}
	s.HTTP.Path = cmp.Or(s.HTTP.Path, "/")
	compiler, err := config.NewPolicyCompiler(options.DataSources)
	if err != nil {
		return err
	}
	for route := range options.GetAllPolicies() {
		if route.From != from || !route.MatchesPath(s.HTTP.Path) {
			continue
		}
		ca, err := options.DownstreamMTLS.GetCA()
		if err != nil {
			return err
		}
		facts, err := s.facts(ctx, from, options.DataSources, len(ca) > 0 || route.TLSDownstreamClientCA != "")
		if err != nil {
			return fmt.Errorf("sample request: %w", err)
		}
		policy, err := route.Compile(compiler, options.AddDefaultClientCertificateRule())
		if err != nil {
			return err
		}
		_, err = io.WriteString(w, engine.Explain(policy.Route, facts).String())
		return err
	}
	return fmt.Errorf("no route from %s for the path %q", from, s.HTTP.Path)
}

// facts stores the sample as records, so that a policy resolves them the way it
// does for a real request. A route without a client CA accepts any certificate
// and verifies none.
func (s *sampleRequest) facts(ctx context.Context, from string, sources []config.DataSource, clientCA bool) (*engine.Facts, error) {
	u, err := url.Parse(from)
	if err != nil {
		return nil, err
	}
	req := &engine.Request{
		Now: s.Now,
		HTTP: engine.HTTP{
			Method: s.HTTP.Method, Host: u.Host, Hostname: u.Hostname(), Path: s.HTTP.Path, RawPath: s.HTTP.Path,
			URL: from + s.HTTP.Path, Headers: map[string]string{}, IP: s.Source.IP,
		},
		SSH: engine.SSH{Username: s.SSH.Username, AccessRequestApproved: s.SSH.AccessApproved},
		MCP: engine.MCP{Method: s.MCP.Method, ToolCall: s.MCP.Tool != "", Tool: s.MCP.Tool, Arguments: s.MCP.Arguments},
	}
	if req.Now.IsZero() {
		req.Now = time.Now()
	}
	for name, value := range s.HTTP.Headers {
		req.HTTP.Headers[httputil.CanonicalHeaderKey(name)] = value
	}
	req.ValidClientCertificate = s.Cert != nil || !clientCA
	if s.Cert != nil {
		if _, err := cryptutil.ParsePEMCertificate([]byte(s.Cert.PEM)); err != nil {
			return nil, fmt.Errorf("cert.pem: %w", err)
		}
		req.VerifiedClientCertificate = clientCA
		req.HTTP.ClientCertificate = engine.ClientCertificate{Presented: true, Leaf: s.Cert.PEM}
	}
	if s.SSH.PublicKey != "" {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.SSH.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("ssh.public_key: %w", err)
		}
		req.SSH.PublicKey = key.Marshal()
	}
	records := map[string]proto.Message{}
	joined := map[[2]string]*structpb.Struct{} // by record type and ID
	add := func(msg proto.Message) { records[protoutil.GetTypeURL(msg)] = msg }
	if s.User != nil {
		if s.User.ID == "" {
			return nil, errors.New("user.id is required")
		}
		req.SessionID = "sample"
		who := &session.Session{Id: req.SessionID, UserId: s.User.ID}
		if s.Device != nil {
			who.DeviceCredentials = []*session.Session_DeviceCredential{{
				TypeId: webauthnutil.DefaultDeviceType, Credential: &session.Session_DeviceCredential_Id{Id: "sample"},
			}}
			enrollment := &device.Enrollment{Id: "sample"}
			if s.Device.Approved {
				enrollment.ApprovedBy = "sample"
			}
			add(&device.Credential{Id: "sample", EnrollmentId: enrollment.Id})
			add(enrollment)
		}
		add(who)
		add(&user.User{Id: s.User.ID, Email: s.User.Email, Claims: identity.Claims(s.User.Claims).Flatten().ToPB()})
		if s.User.Groups != nil {
			groups := make([]any, len(s.User.Groups))
			for i, g := range s.User.Groups {
				groups[i] = g.ID
				joined[[2]string{directory.GroupRecordType, g.ID}], err = structpb.NewStruct(map[string]any{"id": g.ID, "name": g.Name})
				if err != nil {
					return nil, err
				}
			}
			records[directory.UserRecordType], err = structpb.NewStruct(map[string]any{"group_ids": groups})
			if err != nil {
				return nil, err
			}
		}
	} else if s.Device != nil {
		return nil, errors.New("device needs a user")
	}
	facts := engine.NewFacts(ctx, req, func(_ context.Context, typ, id string) (proto.Message, error) {
		if msg := joined[[2]string{typ, id}]; msg != nil {
			return msg, nil
		}
		if msg := records[typ]; msg != nil {
			return msg, nil
		}
		return nil, engine.ErrNotFound
	})
	for _, name := range slices.Sorted(maps.Keys(s.Data)) {
		fields := s.Data[name]
		i := slices.IndexFunc(sources, func(src config.DataSource) bool { return src.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("data.%s is not a data source", name)
		}
		if fields == nil {
			continue // no record
		}
		if sources[i].Connector != "" {
			facts.SetData(name, fields) // a connector finds its own record
			continue
		}
		record, err := structpb.NewStruct(fields)
		if err != nil {
			return nil, fmt.Errorf("data.%s: %w", name, err)
		}
		id, ok := facts.ForeignKey(sources[i].ForeignKey)
		if !ok {
			continue // a real request without this field finds no record either
		}
		key := [2]string{sources[i].RecordType, id}
		if other := joined[key]; other != nil && !proto.Equal(other, record) {
			return nil, fmt.Errorf("data.%s: another data source has a different record with the same ID", name)
		}
		joined[key] = record
	}
	return facts, nil
}
