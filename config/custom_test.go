package config

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"gopkg.in/yaml.v3"

	"github.com/pomerium/pomerium/internal/hashutil"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/nullable"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

func TestJWTClaimHeaders_UnmarshalJSON(t *testing.T) {
	t.Run("object", func(t *testing.T) {
		var hdrs JWTClaimHeaders
		err := json.Unmarshal([]byte(`{"x":"y"}`), &hdrs)
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{"x": "y"}, hdrs)
	})
	t.Run("array", func(t *testing.T) {
		var hdrs JWTClaimHeaders
		err := json.Unmarshal([]byte(`["x", "y"]`), &hdrs)
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{"x-pomerium-claim-x": "x", "x-pomerium-claim-y": "y"}, hdrs)
	})
	t.Run("string", func(t *testing.T) {
		var hdrs JWTClaimHeaders
		err := json.Unmarshal([]byte(`"x, y"`), &hdrs)
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{"x-pomerium-claim-x": "x", "x-pomerium-claim-y": "y"}, hdrs)
	})
}

func TestJWTClaimHeaders_UnmarshalYAML(t *testing.T) {
	t.Run("object", func(t *testing.T) {
		var hdrs JWTClaimHeaders
		err := yaml.Unmarshal([]byte(`
x: "y"
`), &hdrs)
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{"x": "y"}, hdrs)
	})
	t.Run("array", func(t *testing.T) {
		var hdrs JWTClaimHeaders
		err := yaml.Unmarshal([]byte(`
- x
- "y"
`), &hdrs)
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{"x-pomerium-claim-x": "x", "x-pomerium-claim-y": "y"}, hdrs)
	})
	t.Run("string", func(t *testing.T) {
		var hdrs JWTClaimHeaders
		err := yaml.Unmarshal([]byte(`"x, y"`), &hdrs)
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{"x-pomerium-claim-x": "x", "x-pomerium-claim-y": "y"}, hdrs)
	})
}

func TestDecodeJWTClaimHeadersHookFunc(t *testing.T) {
	var withClaims struct {
		Claims JWTClaimHeaders `mapstructure:"claims"`
	}
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook: decodeJWTClaimHeadersHookFunc(),
		Result:     &withClaims,
	})
	require.NoError(t, err)

	t.Run("object", func(t *testing.T) {
		err := decoder.Decode(struct {
			Claims map[string]string `mapstructure:"claims"`
		}{
			Claims: map[string]string{"a": "b", "c": "d"},
		})
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{
			"a": "b",
			"c": "d",
		}, withClaims.Claims)
	})

	withClaims.Claims = nil

	t.Run("array", func(t *testing.T) {
		err := decoder.Decode(struct {
			Claims []string `mapstructure:"claims"`
		}{
			Claims: []string{"a", "b", "c"},
		})
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{
			"x-pomerium-claim-a": "a",
			"x-pomerium-claim-b": "b",
			"x-pomerium-claim-c": "c",
		}, withClaims.Claims)
	})

	t.Run("string", func(t *testing.T) {
		err := decoder.Decode(struct {
			Claims any `mapstructure:"claims"`
		}{
			Claims: "a,b,c",
		})
		assert.NoError(t, err)
		assert.Equal(t, JWTClaimHeaders{
			"x-pomerium-claim-a": "a",
			"x-pomerium-claim-b": "b",
			"x-pomerium-claim-c": "c",
		}, withClaims.Claims)
	})

	t.Run("array of objects", func(t *testing.T) {
		err := decoder.Decode(struct {
			Claims any `mapstructure:"claims"`
		}{
			Claims: []map[string]string{{"a": "a"}, {"b": "b"}, {"c": "c"}},
		})
		assert.ErrorContains(t, err, "'claims' syntax error: found nested object in array of values")
	})

	t.Run("invalid header name", func(t *testing.T) {
		err := decoder.Decode(struct {
			Claims any `mapstructure:"claims"`
		}{
			Claims: map[string]string{"a": "a", "b:not:ok": "b", "c": "c"},
		})
		assert.ErrorContains(t, err, `'claims' has invalid header name "b:not:ok"`)
	})
}

func TestStringSlice_UnmarshalJSON(t *testing.T) {
	t.Run("string", func(t *testing.T) {
		var slc StringSlice
		json.Unmarshal([]byte(`"hello world"`), &slc)
		assert.Equal(t, NewStringSlice("hello world"), slc)
	})
	t.Run("array", func(t *testing.T) {
		var slc StringSlice
		json.Unmarshal([]byte(`["a","b","c"]`), &slc)
		assert.Equal(t, NewStringSlice("a", "b", "c"), slc)
	})
}

func TestStringSlice_UnmarshalYAML(t *testing.T) {
	t.Parallel()

	t.Run("string", func(t *testing.T) {
		var slc StringSlice
		yaml.Unmarshal([]byte(`hello world`), &slc)
		assert.Equal(t, NewStringSlice("hello world"), slc)
	})
	t.Run("array", func(t *testing.T) {
		var slc StringSlice
		yaml.Unmarshal([]byte(`
- a
- b
- c
`), &slc)
		assert.Equal(t, NewStringSlice("a", "b", "c"), slc)
	})
}

func TestSerializable(t *testing.T) {
	data, err := base64.StdEncoding.DecodeString("aGVhbHRoX2NoZWNrOgogIHRpbWVvdXQ6IDVzCiAgaW50ZXJ2YWw6IDYwcwogIGhlYWx0aHlUaHJlc2hvbGQ6IDEKICB1bmhlYWx0aHlUaHJlc2hvbGQ6IDIKICBodHRwX2hlYWx0aF9jaGVjazogCiAgICBob3N0OiAiaHR0cDovL2xvY2FsaG9zdDo4MDgwIgogICAgcGF0aDogIi8iCg==")
	require.NoError(t, err, "decode")

	var mi map[any]any

	err = yaml.Unmarshal(data, &mi)
	require.NoError(t, err, "unmarshal")

	ms, err := serializable(mi)
	require.NoError(t, err, "serializable")

	_, err = json.Marshal(ms)
	require.NoError(t, err, "json marshal")
}

func TestDecodePPLPolicyHookFunc(t *testing.T) {
	var withPolicy struct {
		Policy *PPLPolicy `mapstructure:"policy"`
	}
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook: decodePPLPolicyHookFunc(),
		Result:     &withPolicy,
	})
	require.NoError(t, err)

	err = decoder.Decode(map[string]any{
		"policy": map[string]any{
			"allow": map[string]any{
				"or": []map[string]any{
					{"email": map[string]any{
						"is": "user1@example.com",
					}},
				},
			},
		},
	})
	assert.NoError(t, err)
	assert.Equal(t, &PPLPolicy{
		Source: `{"allow":{"or":[{"email":{"is":"user1@example.com"}}]}}`,
		Policy: &parser.Policy{
			Rules: []parser.Rule{{
				Action: parser.ActionAllow,
				Or: []parser.Criterion{{
					Name: "email", Data: parser.Object{
						"is": parser.String("user1@example.com"),
					},
				}},
			}},
		},
	}, withPolicy.Policy)
}

func TestDecodeProtoHookFunc(t *testing.T) {
	t.Parallel()

	var obj struct {
		HealthChecks          []*configpb.HealthCheck       `mapstructure:"health_checks"`
		HealthyPanicThreshold null.Int32                    `mapstructure:"healthy_panic_threshold"`
		LoadBalancingPolicy   *configpb.LoadBalancingPolicy `mapstructure:"load_balancing_policy"`
		OutlierDetection      *configpb.OutlierDetection    `mapstructure:"outlier_detection"`
	}
	cfg := &mapstructure.DecoderConfig{
		Result: &obj,
	}
	ViperPolicyHooks(cfg)
	decoder, err := mapstructure.NewDecoder(cfg)
	require.NoError(t, err)

	err = decoder.Decode(map[string]any{
		"health_checks": []map[string]any{
			{"timeout": "3s"},
			{"interval": "333s"},
		},
		"healthy_panic_threshold": 13,
		"load_balancing_policy":   "MAGLEV",
		"outlier_detection": map[string]any{
			"consecutive_5xx": 27,
		},
	})
	assert.NoError(t, err)
	assert.Empty(t, cmp.Diff([]*configpb.HealthCheck{
		{Timeout: durationpb.New(time.Second * 3)},
		{Interval: durationpb.New(time.Second * 333)},
	}, obj.HealthChecks, protocmp.Transform()))
	assert.Equal(t, null.Int32From(13), obj.HealthyPanicThreshold)
	assert.Empty(t, cmp.Diff(configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_MAGLEV.Enum(), obj.LoadBalancingPolicy, protocmp.Transform()))
	assert.Empty(t, cmp.Diff(&configpb.OutlierDetection{
		Consecutive_5Xx: wrapperspb.UInt32(27),
	}, obj.OutlierDetection, protocmp.Transform()))
}

func TestDecodeEnumHookFunc(t *testing.T) {
	t.Parallel()

	decode := func(dst any, src map[string]any) {
		cfg := &mapstructure.DecoderConfig{
			Result: dst,
		}
		ViperPolicyHooks(cfg)
		decoder, err := mapstructure.NewDecoder(cfg)
		require.NoError(t, err)
		require.NoError(t, decoder.Decode(src))
	}

	t.Run("BearerTokenFormat", func(t *testing.T) {
		t.Parallel()

		var obj struct {
			BearerTokenFormat configpb.BearerTokenFormat `mapstructure:"bearer_token_format"`
		}
		for _, tc := range []struct {
			input  string
			expect configpb.BearerTokenFormat
		}{
			{"", configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_UNKNOWN},
			{"unknown", configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_UNKNOWN},
			{"default", configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_DEFAULT},
			{"idp_access_token", configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_IDP_ACCESS_TOKEN},
			{"idp_identity_token", configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_IDP_IDENTITY_TOKEN},
			{"jwt", configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_JWT},
		} {
			decode(&obj, map[string]any{
				"bearer_token_format": tc.input,
			})
			assert.Equal(t, tc.expect, obj.BearerTokenFormat)
		}
	})
	t.Run("CodecType", func(t *testing.T) {
		t.Parallel()

		var obj struct {
			CodecType configpb.CodecType `mapstructure:"codec_type"`
		}
		for _, tc := range []struct {
			input  string
			expect configpb.CodecType
		}{
			{"", configpb.CodecType_CODEC_TYPE_AUTO},
			{"auto", configpb.CodecType_CODEC_TYPE_AUTO},
			{"http1", configpb.CodecType_CODEC_TYPE_HTTP1},
			{"http2", configpb.CodecType_CODEC_TYPE_HTTP2},
			{"http3", configpb.CodecType_CODEC_TYPE_HTTP3},
		} {
			decode(&obj, map[string]any{
				"codec_type": tc.input,
			})
			assert.Equal(t, tc.expect, obj.CodecType)
		}
	})
	t.Run("IssuerFormat", func(t *testing.T) {
		t.Parallel()

		var obj struct {
			IssuerFormat configpb.IssuerFormat `mapstructure:"issuer_format"`
		}
		for _, tc := range []struct {
			input  string
			expect configpb.IssuerFormat
		}{
			{"hostOnly", configpb.IssuerFormat_IssuerHostOnly},
			{"uri", configpb.IssuerFormat_IssuerURI},
			{"", configpb.IssuerFormat_IssuerHostOnly},
		} {
			decode(&obj, map[string]any{
				"issuer_format": tc.input,
			})
			assert.Equal(t, tc.expect, obj.IssuerFormat)
		}
	})
	t.Run("OAuth2AuthStyle", func(t *testing.T) {
		t.Parallel()

		var obj struct {
			AuthStyle configpb.OAuth2AuthStyle `mapstructure:"auth_style"`
		}

		decode(&obj, map[string]any{
			"auth_style": "params",
		})
		assert.Equal(t, configpb.OAuth2AuthStyle_OAUTH2_AUTH_STYLE_IN_PARAMS, obj.AuthStyle)

		decode(&obj, map[string]any{
			"auth_style": "header",
		})
		assert.Equal(t, configpb.OAuth2AuthStyle_OAUTH2_AUTH_STYLE_IN_HEADER, obj.AuthStyle)

		decode(&obj, map[string]any{
			"auth_style": "",
		})
		assert.Equal(t, configpb.OAuth2AuthStyle_OAUTH2_AUTH_STYLE_UNSPECIFIED, obj.AuthStyle)
	})
	t.Run("LoadBalancingPolicy", func(t *testing.T) {
		t.Parallel()

		var obj struct {
			LoadBalancingPolicy nullable.Value[configpb.LoadBalancingPolicy] `mapstructure:"load_balancing_policy"`
		}

		decode(&obj, map[string]any{
			"load_balancing_policy": "LOAD_BALANCING_POLICY_MAGLEV",
		})
		assert.Equal(t, configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_MAGLEV, obj.LoadBalancingPolicy.Value)

		decode(&obj, map[string]any{
			"load_balancing_policy": "maGLev",
		})
		assert.Equal(t, configpb.LoadBalancingPolicy_LOAD_BALANCING_POLICY_MAGLEV, obj.LoadBalancingPolicy.Value)
	})
	t.Run("SANMatcher_SANType", func(t *testing.T) {
		t.Parallel()

		var obj struct {
			Type configpb.SANMatcher_SANType `mapstructure:"type"`
		}
		for _, tc := range []struct {
			input  string
			expect configpb.SANMatcher_SANType
		}{
			{"", configpb.SANMatcher_SAN_TYPE_UNSPECIFIED},
			{"unspecified", configpb.SANMatcher_SAN_TYPE_UNSPECIFIED},
			{"dns", configpb.SANMatcher_DNS},
			{"EMAIL", configpb.SANMatcher_EMAIL},
			{"ip_address", configpb.SANMatcher_IP_ADDRESS},
			{"uri", configpb.SANMatcher_URI},
			{"user_principal_name", configpb.SANMatcher_USER_PRINCIPAL_NAME},
		} {
			decode(&obj, map[string]any{
				"type": tc.input,
			})
			assert.Equal(t, tc.expect, obj.Type)
		}
	})
}

func TestDecodeBase64BytesHookFunc(t *testing.T) {
	t.Parallel()

	decode := func(dst any, src map[string]any) {
		cfg := &mapstructure.DecoderConfig{
			Result: dst,
		}
		ViperPolicyHooks(cfg)
		decoder, err := mapstructure.NewDecoder(cfg)
		require.NoError(t, err)
		require.NoError(t, decoder.Decode(src))
	}

	var obj struct {
		Data []byte `mapstructure:"data"`
	}
	decode(&obj, map[string]any{
		"data": base64.StdEncoding.EncodeToString([]byte("TEST")),
	})
	assert.Equal(t, []byte("TEST"), obj.Data)
}

func TestJWTGroupsFilter(t *testing.T) {
	t.Parallel()

	for _, groups := range [][]string{nil, {}} {
		f := NewJWTGroupsFilter(groups)
		assert.False(t, f.Enabled())
		assert.True(t, f.IsAllowed("a"))
		assert.Nil(t, f.ToSlice())
		assert.True(t, f.Equal(JWTGroupsFilter{}))
		assert.False(t, f.Equal(NewJWTGroupsFilter([]string{""})))
	}

	f := NewJWTGroupsFilter([]string{"b", "a", "b"})
	assert.True(t, f.Enabled())
	assert.True(t, f.IsAllowed("a"))
	assert.False(t, f.IsAllowed("c"))
	assert.False(t, f.IsAllowed(""))
	assert.Equal(t, []string{"a", "b"}, f.ToSlice())
	assert.True(t, f.Equal(NewJWTGroupsFilter([]string{"a", "b"})))
	assert.False(t, f.Equal(NewJWTGroupsFilter([]string{"a", "c"})))
	assert.False(t, f.Equal(NewJWTGroupsFilter([]string{"a"})))
	assert.False(t, f.Equal(JWTGroupsFilter{}))
	assert.Empty(t, cmp.Diff(f, NewJWTGroupsFilter([]string{"a", "b"})))

	same := f
	assert.True(t, f == same)
	assert.False(t, f == NewJWTGroupsFilter([]string{"a", "b"}))
	assert.True(t, NewJWTGroupsFilter(nil) == JWTGroupsFilter{})
}

func TestJWTGroupsFilterHash(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		groups             []string
		want, wantAsStruct uint64
	}{
		{nil, 0, 0x20df2ad4b9af9b1c},
		{[]string{""}, 0x854121d5f7000a9d, 0x4f3da25e1754e11d},
		{[]string{"a"}, 0xc9eee2631b99a3e5, 0x3002e90fea8fc351},
		{[]string{"b", "a", "b"}, 0x6bc873a4a93ee34f, 0x30a0c7898b33e181},
	} {
		f := NewJWTGroupsFilter(tc.groups)

		h, err := f.Hash()
		assert.NoError(t, err)
		assert.Equal(t, tc.want, h, "%q", tc.groups)

		h, err = hashutil.Hash(struct{ Filter JWTGroupsFilter }{f})
		assert.NoError(t, err)
		assert.Equal(t, tc.wantAsStruct, h, "%q", tc.groups)
	}
}
