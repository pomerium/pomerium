package ssh_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	envoy_config_endpoint_v3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	extensions_ssh "github.com/pomerium/envoy-custom/api/extensions/filters/network/ssh"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/telemetry"
	"github.com/pomerium/pomerium/internal/testutil"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/ssh"
	"github.com/pomerium/pomerium/pkg/ssh/api"
	mock_ssh "github.com/pomerium/pomerium/pkg/ssh/mock"
	"github.com/pomerium/pomerium/pkg/ssh/tui/style"
)

func TestStreamManagerConfigChange(t *testing.T) {
	ctrl := gomock.NewController(t)
	auth := mock_ssh.NewMockAuthInterface(ctrl)
	srv := databroker.NewBackendServer(noop.NewTracerProvider())
	t.Cleanup(srv.Stop)

	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		databrokerpb.RegisterDataBrokerServiceServer(s, srv)
	})
	t.Cleanup(func() { cc.Close() })
	databrokerClient := databrokerpb.NewDataBrokerServiceClient(cc)
	auth.EXPECT().GetDataBrokerServiceClient().Return(databrokerClient).AnyTimes()

	cfg := config.New(config.NewDefaultOptions())
	cfg.Options.Policies = []config.Policy{
		{From: "ssh://host1", To: mustParseWeightedURLs(t, "ssh://dest1:22")},
	}
	m := ssh.NewStreamManager(
		t.Context(),
		auth,
		ssh.NewInMemoryPolicyIndexer(staticFakePolicyEvaluator(evalResultAlwaysAllow, databrokerClient)),
		ssh.NewDefaultCLIController(cfg, style.NewTheme(style.Ansi16Colors)),
		cfg,
	)

	updated := config.New(config.NewDefaultOptions())
	updated.Options.Policies = []config.Policy{
		{From: "ssh://host2", To: mustParseWeightedURLs(t, "ssh://dest2:22")},
	}
	m.OnConfigChange(updated)

	// a stream created after the change must see the new routes
	sh := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1234})
	t.Cleanup(sh.Close)
	var routes []string
	for route := range sh.AllSSHRoutes() {
		routes = append(routes, route.From)
	}
	assert.Equal(t, []string{"ssh://host2"}, routes)
}

func TestStreamManager(t *testing.T) {
	ctrl := gomock.NewController(t)
	auth := mock_ssh.NewMockAuthInterface(ctrl)
	srv := databroker.NewBackendServer(telemetry.NewNoopProvider())
	t.Cleanup(srv.Stop)

	cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
		databrokerpb.RegisterDataBrokerServiceServer(s, srv)
	})
	t.Cleanup(func() { cc.Close() })
	databrokerClient := databrokerpb.NewDataBrokerServiceClient(cc)
	auth.EXPECT().GetDataBrokerServiceClient().Return(databrokerClient).AnyTimes()

	cfg := config.New(config.NewDefaultOptions())
	cfg.Options.Policies = []config.Policy{
		{From: "ssh://host1", To: mustParseWeightedURLs(t, "ssh://dest1:22")},
		{From: "ssh://host2", To: mustParseWeightedURLs(t, "ssh://dest2:22")},
	}
	m := ssh.NewStreamManager(
		t.Context(),
		telemetry.NewNoopProvider(),
		auth,
		ssh.NewInMemoryPolicyIndexer(staticFakePolicyEvaluator(evalResultAlwaysAllow, databrokerClient)),
		ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), auth),
		ssh.NewDefaultCLIController(cfg, style.NewTheme(style.Ansi16Colors)),
		cfg,
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(t.Context())
	}()
	t.Cleanup(func() { <-done })
	require.NoError(t, m.UnexportedWaitForInitialSync(t.Context()))

	t.Run("LookupStream", func(t *testing.T) {
		assert.Nil(t, m.LookupStream(1234))
		sh := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1234})
		done := make(chan error)
		ctx, ca := context.WithCancel(t.Context())
		go func() {
			done <- sh.Run(ctx)
		}()
		assert.Equal(t, sh, m.LookupStream(1234))
		sh.Close()
		assert.Nil(t, m.LookupStream(1234))
		ca()
		err := <-done
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("TerminateStreamOnSessionDelete", func(t *testing.T) {
		sh := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1234})
		done := make(chan error)
		go func() {
			done <- sh.Run(t.Context())
		}()

		m.OnStreamAuthenticated(t.Context(), 1234, ssh.AuthRequest{SessionID: "test-id-1", SessionBindingID: "binding-1"})
		databrokerClient.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{
				{
					Type: "type.googleapis.com/session.Session",
					Id:   "test-id-1",
					Data: marshalAny(&session.Session{}),
				},
				{
					Type:      "type.googleapis.com/session.Session",
					Id:        "test-id-1",
					Data:      marshalAny(&session.Session{}),
					DeletedAt: timestamppb.Now(),
				},
			},
		})

		select {
		case err := <-done:
			assert.ErrorIs(t, err, status.Errorf(codes.PermissionDenied, "no longer authorized"))
		case <-time.After(1 * time.Second):
			t.Fail()
		}
	})

	t.Run("TerminateMultipleStreamsForSession", func(t *testing.T) {
		sh1 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
		done1 := make(chan error)
		go func() {
			done1 <- sh1.Run(t.Context())
		}()
		sh2 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 2})
		done2 := make(chan error)
		go func() {
			done2 <- sh2.Run(t.Context())
		}()
		m.OnStreamAuthenticated(t.Context(), 1, ssh.AuthRequest{SessionID: "test-id-1", SessionBindingID: "binding-1"})
		m.OnStreamAuthenticated(t.Context(), 2, ssh.AuthRequest{SessionID: "test-id-1", SessionBindingID: "binding-1"})
		databrokerClient.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{
				{
					Type: "type.googleapis.com/session.Session",
					Id:   "test-id-1",
					Data: marshalAny(&session.Session{}),
				},
				{
					Type:      "type.googleapis.com/session.Session",
					Id:        "test-id-1",
					Data:      marshalAny(&session.Session{}),
					DeletedAt: timestamppb.Now(),
				},
			},
		})
		select {
		case err := <-done1:
			assert.ErrorIs(t, err, status.Errorf(codes.PermissionDenied, "no longer authorized"))
		case <-time.After(1 * time.Second):
			t.Fail()
		}
		select {
		case err := <-done2:
			assert.ErrorIs(t, err, status.Errorf(codes.PermissionDenied, "no longer authorized"))
		case <-time.After(1 * time.Second):
			t.Fail()
		}
	})

	t.Run("TerminateStreamBeforeRun", func(t *testing.T) {
		sh1 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
		testErr := errors.New("test error")
		sh1.Terminate(testErr)
		ctx, ca := context.WithTimeout(t.Context(), 10*time.Millisecond)
		err := sh1.Run(ctx)
		ca()
		assert.ErrorIs(t, err, testErr)
	})

	t.Run("TerminateStreamTwice", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sh1 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
			done1 := make(chan error)
			go func() {
				done1 <- sh1.Run(t.Context())
			}()
			synctest.Wait()
			err1 := errors.New("test error 1")
			err2 := errors.New("test error 1")
			sh1.Terminate(err1)
			sh1.Terminate(err2)
			actual := <-done1
			assert.ErrorIs(t, actual, err1)
		})
	})

	t.Run("TerminateStreamWithNilError", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			sh1 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
			done1 := make(chan error)
			go func() {
				done1 <- sh1.Run(t.Context())
			}()
			synctest.Wait()
			sh1.Terminate(nil)
			actual := <-done1
			assert.ErrorIs(t, actual, context.Canceled)
		})
	})

	t.Run("TerminateStreamWithNilErrorBeforeRun", func(t *testing.T) {
		sh1 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
		sh1.Terminate(nil)
		ctx, ca := context.WithTimeout(t.Context(), 10*time.Millisecond)
		err := sh1.Run(ctx)
		ca()
		assert.Equal(t, status.Code(err), codes.Canceled)
	})

	t.Run("TerminateStreamDuringPublicKeyAuthHandler", func(t *testing.T) {
		sh := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
		done := make(chan error)
		go func() {
			done <- sh.Run(t.Context())
		}()

		key := newSSHKey(t)
		sshKey, _ := gossh.NewPublicKey(key.Public())

		wait := make(chan chan error, 1)
		auth.EXPECT().
			HandlePublicKeyMethodRequest(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(ctx context.Context, _ ssh.StreamInfo, _ ssh.StreamAuthInfo, _ api.UserRequest, _ *extensions_ssh.PublicKeyMethodRequest) (ssh.AuthMethodResponse, error) {
				// whichever context is passed to this function should be canceled when
				// the stream is terminated
				errC := make(chan error)
				wait <- errC
				<-ctx.Done()
				err := context.Cause(ctx)
				errC <- err
				return ssh.AuthMethodResponse{}, err
			})

		sh.ReadC() <- &extensions_ssh.ClientMessage{
			Message: &extensions_ssh.ClientMessage_AuthRequest{
				AuthRequest: &extensions_ssh.AuthenticationRequest{
					Protocol:   "ssh",
					Service:    "ssh-connection",
					Username:   "user",
					AuthMethod: "publickey",
					MethodRequest: marshalAny(&extensions_ssh.PublicKeyMethodRequest{
						PublicKey:                  key,
						PublicKeyAlg:               "ssh-ed25519",
						PublicKeyFingerprintSha256: RawFingerprintSHA256(sshKey),
					}),
				},
			},
		}

		errC := <-wait
		testErr := errors.New("test error")
		sh.Terminate(testErr)
		select {
		case actualErr := <-errC:
			assert.ErrorIs(t, actualErr, testErr)
		case <-time.After(1 * time.Second):
			t.Error("timed out waiting for error")
		}
		err := <-done
		assert.ErrorIs(t, err, testErr)
	})

	t.Run("TerminateStreamDuringKbdIntAuthHandler", func(t *testing.T) {
		sh := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
		done := make(chan error)
		go func() {
			done <- sh.Run(t.Context())
		}()

		key := newSSHKey(t)
		sshKey, _ := gossh.NewPublicKey(key.Public())

		wait := make(chan chan error, 1)
		auth.EXPECT().
			HandlePublicKeyMethodRequest(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, _ ssh.StreamInfo, _ ssh.StreamAuthInfo, _ api.UserRequest, _ *extensions_ssh.PublicKeyMethodRequest) (ssh.AuthMethodResponse, error) {
				return ssh.AuthMethodResponse{
					AllowMethod:            true,
					NextRequiredAuthMethod: "keyboard-interactive",
					ContextUpdates: &extensions_ssh.AuthContext{
						PublicKey:                  sshKey.Marshal(),
						PublicKeyAlg:               sshKey.Type(),
						PublicKeyFingerprintSha256: RawFingerprintSHA256(sshKey),
					},
				}, nil
			})
		auth.EXPECT().
			HandleKeyboardInteractiveMethodRequest(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
			DoAndReturn(func(ctx context.Context, _ ssh.StreamInfo, _ ssh.StreamAuthInfo, _ api.UserRequest, _ *extensions_ssh.KeyboardInteractiveMethodRequest, _ ssh.KeyboardInteractiveQuerier) (ssh.AuthMethodResponse, error) {
				errC := make(chan error)
				wait <- errC
				<-ctx.Done()
				err := context.Cause(ctx)
				errC <- err
				return ssh.AuthMethodResponse{}, err
			})

		sh.ReadC() <- &extensions_ssh.ClientMessage{
			Message: &extensions_ssh.ClientMessage_AuthRequest{
				AuthRequest: &extensions_ssh.AuthenticationRequest{
					Protocol:   "ssh",
					Service:    "ssh-connection",
					Username:   "user",
					AuthMethod: "publickey",
					MethodRequest: marshalAny(&extensions_ssh.PublicKeyMethodRequest{
						PublicKey:                  key,
						PublicKeyAlg:               "ssh-ed25519",
						PublicKeyFingerprintSha256: RawFingerprintSHA256(sshKey),
					}),
				},
			},
		}
		_ = <-sh.WriteC()
		sh.ReadC() <- &extensions_ssh.ClientMessage{
			Message: &extensions_ssh.ClientMessage_AuthRequest{
				AuthRequest: &extensions_ssh.AuthenticationRequest{
					Protocol:      "ssh",
					Service:       "ssh-connection",
					Username:      "user",
					AuthMethod:    "keyboard-interactive",
					MethodRequest: marshalAny(&extensions_ssh.KeyboardInteractiveMethodRequest{}),
				},
			},
		}

		errC := <-wait
		testErr := errors.New("test error")
		sh.Terminate(testErr)
		select {
		case actualErr := <-errC:
			assert.ErrorIs(t, actualErr, testErr)
		case <-time.After(1 * time.Second):
			t.Error("timed out waiting for error")
		}
		err := <-done
		assert.ErrorIs(t, err, testErr)
	})

	t.Run("ClearRecords", func(t *testing.T) {
		sh1 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1})
		done1 := make(chan error)
		go func() {
			done1 <- sh1.Run(t.Context())
		}()
		sh2 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 2})
		done2 := make(chan error)
		go func() {
			done2 <- sh2.Run(t.Context())
		}()
		m.OnStreamAuthenticated(t.Context(), 1, ssh.AuthRequest{SessionID: "test-id-1", SessionBindingID: "binding-1"})
		m.OnStreamAuthenticated(t.Context(), 2, ssh.AuthRequest{SessionID: "test-id-2", SessionBindingID: "binding-2"})
		databrokerClient.Clear(t.Context(), &emptypb.Empty{})
		select {
		case err := <-done1:
			assert.ErrorIs(t, err, status.Errorf(codes.PermissionDenied, "no longer authorized"))
		case <-time.After(1 * time.Second):
			t.Fail()
		}
		select {
		case err := <-done2:
			assert.ErrorIs(t, err, status.Errorf(codes.PermissionDenied, "no longer authorized"))
		case <-time.After(1 * time.Second):
			t.Fail()
		}
	})
}

func TestReverseTunnelEDS(t *testing.T) {
	ctrl := gomock.NewController(t, gomock.WithOverridableExpectations())
	auth := mock_ssh.NewMockAuthInterface(ctrl)

	cfg := config.New(config.NewDefaultOptions())
	cfg.Options.SSHAddr = "localhost:2200"
	cfg.Options.Policies = []config.Policy{
		{From: "ssh://host1", To: mustParseWeightedURLs(t, "ssh://dest1:22"), UpstreamTunnel: &config.UpstreamTunnel{}, AllowAnyAuthenticatedUser: true},
		{From: "ssh://host2", To: mustParseWeightedURLs(t, "ssh://dest2:22"), UpstreamTunnel: &config.UpstreamTunnel{}, AllowAnyAuthenticatedUser: true},
	}
	require.NoError(t, cfg.Options.Validate())

	route1ClusterID := envoyconfig.GetClusterID(&cfg.Options.Policies[0])
	route2ClusterID := envoyconfig.GetClusterID(&cfg.Options.Policies[1])

	expectedMd1 := &extensions_ssh.EndpointMetadata{
		ServerPort: &extensions_ssh.ServerPort{
			Value:     22,
			IsDynamic: false,
		},
		PomeriumRouteInfo: &extensions_ssh.EndpointMetadata_RouteInfo{
			From:     "ssh://host1",
			Hostname: "host1",
			Port:     22,
		},
		MatchedPermission: &extensions_ssh.PortForwardPermission{
			RequestedHost: "host1",
			RequestedPort: 22,
		},
	}
	expectedMd2 := &extensions_ssh.EndpointMetadata{
		ServerPort: &extensions_ssh.ServerPort{
			Value:     22,
			IsDynamic: false,
		},
		PomeriumRouteInfo: &extensions_ssh.EndpointMetadata_RouteInfo{
			From:     "ssh://host2",
			Hostname: "host2",
			Port:     22,
		},
		MatchedPermission: &extensions_ssh.PortForwardPermission{
			RequestedHost: "host2",
			RequestedPort: 22,
		},
	}

	key := newSSHKey(t)
	sshKey, _ := gossh.NewPublicKey(key.Public())
	publicKeyAuthRequest := &extensions_ssh.ClientMessage{
		Message: &extensions_ssh.ClientMessage_AuthRequest{
			AuthRequest: &extensions_ssh.AuthenticationRequest{
				Protocol:   "ssh",
				Service:    "ssh-connection",
				Username:   "user",
				AuthMethod: "publickey",
				MethodRequest: marshalAny(&extensions_ssh.PublicKeyMethodRequest{
					PublicKey:                  key,
					PublicKeyAlg:               "ssh-ed25519",
					PublicKeyFingerprintSha256: RawFingerprintSHA256(sshKey),
				}),
			},
		},
	}
	kbdIntAuthRequest := &extensions_ssh.ClientMessage{
		Message: &extensions_ssh.ClientMessage_AuthRequest{
			AuthRequest: &extensions_ssh.AuthenticationRequest{
				Protocol:      "ssh",
				Service:       "ssh-connection",
				Username:      "user",
				AuthMethod:    "keyboard-interactive",
				MethodRequest: marshalAny(&extensions_ssh.KeyboardInteractiveMethodRequest{}),
			},
		},
	}
	auth.EXPECT().
		HandlePublicKeyMethodRequest(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(context.Context, ssh.StreamInfo, ssh.StreamAuthInfo, api.UserRequest, *extensions_ssh.PublicKeyMethodRequest) (ssh.AuthMethodResponse, error) {
			return ssh.AuthMethodResponse{
				AllowMethod:            true,
				NextRequiredAuthMethod: "keyboard-interactive",
				ContextUpdates: &extensions_ssh.AuthContext{
					PublicKey:                  sshKey.Marshal(),
					PublicKeyAlg:               sshKey.Type(),
					PublicKeyFingerprintSha256: RawFingerprintSHA256(sshKey),
				},
			}, nil
		}).
		AnyTimes()
	nextSession := &atomic.Int32{}
	auth.EXPECT().
		HandleKeyboardInteractiveMethodRequest(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(context.Context, ssh.StreamInfo, ssh.StreamAuthInfo, api.UserRequest, *extensions_ssh.KeyboardInteractiveMethodRequest, ssh.KeyboardInteractiveQuerier) (ssh.AuthMethodResponse, error) {
			n := nextSession.Add(1)
			return ssh.AuthMethodResponse{
				AllowMethod:              true,
				NoFurtherMethodsRequired: true,
				ContextUpdates: &extensions_ssh.AuthContext{
					SessionId:        fmt.Sprintf("tunnel-session-%d", n),
					UserId:           fmt.Sprintf("tunnel-user-%d", n),
					SessionBindingId: fmt.Sprintf("tunnel-session-binding-%d", n),
				},
			}, nil
		}).
		AnyTimes()
	auth.EXPECT().
		EvaluateDelayed(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).
		DoAndReturn(func(context.Context, ssh.StreamInfo, ssh.StreamAuthInfo, api.UserRequest) error {
			return nil
		}).
		AnyTimes()
	forwardRequest1 := &extensions_ssh.ClientMessage{
		Message: &extensions_ssh.ClientMessage_GlobalRequest{
			GlobalRequest: &extensions_ssh.GlobalRequest{
				WantReply: false,
				Request: &extensions_ssh.GlobalRequest_TcpipForwardRequest{
					TcpipForwardRequest: &extensions_ssh.TcpipForwardRequest{
						RemoteAddress: "host1",
						RemotePort:    22,
					},
				},
			},
		},
	}

	forwardRequest2 := &extensions_ssh.ClientMessage{
		Message: &extensions_ssh.ClientMessage_GlobalRequest{
			GlobalRequest: &extensions_ssh.GlobalRequest{
				WantReply: false,
				Request: &extensions_ssh.GlobalRequest_TcpipForwardRequest{
					TcpipForwardRequest: &extensions_ssh.TcpipForwardRequest{
						RemoteAddress: "host2",
						RemotePort:    22,
					},
				},
			},
		},
	}

	cancelRequest1 := &extensions_ssh.ClientMessage{
		Message: &extensions_ssh.ClientMessage_GlobalRequest{
			GlobalRequest: &extensions_ssh.GlobalRequest{
				WantReply: false,
				Request: &extensions_ssh.GlobalRequest_CancelTcpipForwardRequest{
					CancelTcpipForwardRequest: &extensions_ssh.CancelTcpipForwardRequest{
						RemoteAddress: "host1",
						RemotePort:    22,
					},
				},
			},
		},
	}

	cancelRequest2 := &extensions_ssh.ClientMessage{
		Message: &extensions_ssh.ClientMessage_GlobalRequest{
			GlobalRequest: &extensions_ssh.GlobalRequest{
				WantReply: false,
				Request: &extensions_ssh.GlobalRequest_CancelTcpipForwardRequest{
					CancelTcpipForwardRequest: &extensions_ssh.CancelTcpipForwardRequest{
						RemoteAddress: "host2",
						RemotePort:    22,
					},
				},
			},
		},
	}

	t.Run("Single Endpoint", func(t *testing.T) {
		srv := databroker.NewBackendServer(telemetry.NewNoopProvider())
		t.Cleanup(srv.Stop)
		cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, srv)
		})
		t.Cleanup(func() { cc.Close() })
		databrokerClient := databrokerpb.NewDataBrokerServiceClient(cc)
		auth.EXPECT().GetDataBrokerServiceClient().Return(databrokerClient).AnyTimes()

		indexer := ssh.NewInMemoryPolicyIndexer(staticFakePolicyEvaluator(evalResultAlwaysAllow, databrokerClient))
		accessRequestMgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), auth)
		m := ssh.NewStreamManager(
			t.Context(),
			telemetry.NewNoopProvider(),
			auth,
			indexer,
			accessRequestMgr,
			ssh.NewDefaultCLIController(cfg, style.NewTheme(style.Ansi16Colors)),
			cfg,
		)

		go indexer.Run(t.Context())
		go accessRequestMgr.Run(t.Context())
		t.Cleanup(indexer.Shutdown)

		done := make(chan struct{})
		go func() {
			defer close(done)
			m.Run(t.Context())
		}()
		t.Cleanup(func() { <-done })

		require.NoError(t, m.UnexportedWaitForInitialSync(t.Context()))

		ctx, ca := context.WithCancelCause(t.Context())
		t.Cleanup(func() {
			ca(errors.New("test cleanup"))
		})
		errTestDone := errors.New("test done")
		sh := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1234})
		done2 := make(chan error)
		t.Cleanup(func() { <-done2 })
		go func() {
			err := sh.Run(ctx)
			assert.ErrorIs(t, err, errTestDone)
			close(done2)
		}()

		sh.ReadC() <- publicKeyAuthRequest
		resp := (<-sh.WriteC()).GetAuthResponse()
		require.True(t, resp.GetDeny().GetPartial())
		require.Equal(t, []string{"keyboard-interactive"}, resp.GetDeny().GetMethods())
		sh.ReadC() <- kbdIntAuthRequest
		resp = (<-sh.WriteC()).GetAuthResponse()
		require.NotNil(t, resp.GetAllow())
		assert.NotEmpty(t, resp.GetAllow().AuthContext.SessionId)
		assert.NotEmpty(t, resp.GetAllow().AuthContext.SessionBindingId)
		assert.NotEmpty(t, resp.GetAllow().AuthContext.UserId)

		m.OnStreamAuthenticated(ctx, 1234, ssh.AuthRequest{
			SessionID:        resp.GetAllow().AuthContext.SessionId,
			SessionBindingID: resp.GetAllow().AuthContext.SessionBindingId,
		})
		databrokerClient.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{
				{
					Type: "type.googleapis.com/session.Session",
					Id:   resp.GetAllow().AuthContext.SessionId,
					Data: marshalAny(&session.Session{
						Id: resp.GetAllow().AuthContext.SessionId,
					}),
				},
				{
					Type: "type.googleapis.com/session.SessionBinding",
					Id:   resp.GetAllow().AuthContext.SessionBindingId,
					Data: marshalAny(&session.SessionBinding{
						Protocol:  "ssh",
						SessionId: resp.GetAllow().AuthContext.SessionId,
						UserId:    resp.GetAllow().AuthContext.UserId,
					}),
				},
			},
		})

		retryForwardReq, stopRetry := context.WithCancel(t.Context())
		go func() {
			// If the request succeeds, no reply will be sent. If the request fails,
			// we have to retry since the auth state updates asynchronously.
			// On success, this will block until the context is canceled after the
			// require block below (or the test fails)
			for t.Context().Err() == nil {
				sh.ReadC() <- forwardRequest1
				select {
				case <-retryForwardReq.Done():
					return
				case reply := <-sh.WriteC():
					require.NotNil(t, reply.GetGlobalRequestResponse())
					require.False(t, reply.GetGlobalRequestResponse().GetSuccess())
					time.Sleep(10 * time.Millisecond)
				}
			}
		}()

		require.Eventually(t, func() bool {
			res := m.UnexportedEdsCache().GetResources()
			return len(res) == 1 &&
				len(res[route1ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment).Endpoints[0].LbEndpoints) == 1
		}, eventuallyTimeout, eventuallyPollInterval)
		stopRetry()

		{
			load1 := m.UnexportedEdsCache().GetResources()[route1ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment)
			assert.Equal(t, route1ClusterID, load1.ClusterName)
			assert.Len(t, load1.Endpoints, 1)
			assert.Len(t, load1.Endpoints[0].LbEndpoints, 1)
			assert.Equal(t, "ssh:1234", load1.Endpoints[0].LbEndpoints[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress())

			actualMd, err := load1.Endpoints[0].LbEndpoints[0].GetMetadata().GetTypedFilterMetadata()["com.pomerium.ssh.endpoint"].UnmarshalNew()
			require.NoError(t, err)
			testutil.AssertProtoEqual(t, expectedMd1, actualMd)
		}

		sh.ReadC() <- forwardRequest2

		require.Eventually(t, func() bool {
			res := m.UnexportedEdsCache().GetResources()
			return len(res) == 2 &&
				len(res[route1ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment).Endpoints[0].LbEndpoints) == 1 &&
				len(res[route2ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment).Endpoints[0].LbEndpoints) == 1
		}, eventuallyTimeout, eventuallyPollInterval)

		{
			load1 := m.UnexportedEdsCache().GetResources()[route1ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment)
			assert.Equal(t, route1ClusterID, load1.ClusterName)
			assert.Len(t, load1.Endpoints, 1)
			assert.Len(t, load1.Endpoints[0].LbEndpoints, 1)
			assert.Equal(t, "ssh:1234", load1.Endpoints[0].LbEndpoints[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			actualMd1, err := load1.Endpoints[0].LbEndpoints[0].GetMetadata().GetTypedFilterMetadata()["com.pomerium.ssh.endpoint"].UnmarshalNew()
			require.NoError(t, err)
			testutil.AssertProtoEqual(t, expectedMd1, actualMd1)

			load2 := m.UnexportedEdsCache().GetResources()[route2ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment)
			assert.Equal(t, route2ClusterID, load2.ClusterName)
			assert.Len(t, load2.Endpoints, 1)
			assert.Len(t, load2.Endpoints[0].LbEndpoints, 1)
			assert.Equal(t, "ssh:1234", load2.Endpoints[0].LbEndpoints[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			actualMd2, err := load2.Endpoints[0].LbEndpoints[0].GetMetadata().GetTypedFilterMetadata()["com.pomerium.ssh.endpoint"].UnmarshalNew()
			require.NoError(t, err)
			testutil.AssertProtoEqual(t, expectedMd2, actualMd2)
		}

		sh.ReadC() <- cancelRequest1

		require.Eventually(t, func() bool {
			res := m.UnexportedEdsCache().GetResources()
			return len(res) == 1 &&
				len(res[route2ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment).Endpoints[0].LbEndpoints) == 1
		}, eventuallyTimeout, eventuallyPollInterval)

		{
			load2 := m.UnexportedEdsCache().GetResources()[route2ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment)
			assert.Equal(t, route2ClusterID, load2.ClusterName)
			assert.Len(t, load2.Endpoints, 1)
			assert.Len(t, load2.Endpoints[0].LbEndpoints, 1)
			assert.Equal(t, "ssh:1234", load2.Endpoints[0].LbEndpoints[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			actualMd2, err := load2.Endpoints[0].LbEndpoints[0].GetMetadata().GetTypedFilterMetadata()["com.pomerium.ssh.endpoint"].UnmarshalNew()
			require.NoError(t, err)
			testutil.AssertProtoEqual(t, expectedMd2, actualMd2)
		}

		sh.ReadC() <- cancelRequest2

		require.Eventually(t, func() bool {
			res := m.UnexportedEdsCache().GetResources()
			return len(res) == 0
		}, eventuallyTimeout, eventuallyPollInterval)

		sh.Close()
		ca(errTestDone)
	})

	t.Run("Multi Endpoint", func(t *testing.T) {
		srv := databroker.NewBackendServer(telemetry.NewNoopProvider())
		t.Cleanup(srv.Stop)
		cc := testutil.NewGRPCServer(t, func(s *grpc.Server) {
			databrokerpb.RegisterDataBrokerServiceServer(s, srv)
		})
		t.Cleanup(func() { cc.Close() })
		databrokerClient := databrokerpb.NewDataBrokerServiceClient(cc)
		auth.EXPECT().GetDataBrokerServiceClient().Return(databrokerClient).AnyTimes()

		indexer := ssh.NewInMemoryPolicyIndexer(staticFakePolicyEvaluator(evalResultAlwaysAllow, databrokerClient))
		accessRequestMgr := ssh.NewStreamAccessRequestManager(telemetry.NewNoopProvider(), auth)
		m := ssh.NewStreamManager(
			t.Context(),
			telemetry.NewNoopProvider(),
			auth,
			indexer,
			accessRequestMgr,
			ssh.NewDefaultCLIController(cfg, style.NewTheme(style.Ansi16Colors)),
			cfg,
		)

		go indexer.Run(t.Context())
		go accessRequestMgr.Run(t.Context())
		t.Cleanup(indexer.Shutdown)

		done := make(chan struct{})
		go func() {
			defer close(done)
			m.Run(t.Context())
		}()
		t.Cleanup(func() { <-done })

		require.NoError(t, m.UnexportedWaitForInitialSync(t.Context()))

		ctx, ca := context.WithCancelCause(t.Context())
		t.Cleanup(func() {
			ca(errors.New("test cleanup"))
		})
		sh1 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 1234})
		sh2 := m.NewStreamHandler(&extensions_ssh.DownstreamConnectEvent{StreamId: 2345})
		done1, done2 := make(chan struct{}), make(chan struct{})
		errTestDone := errors.New("test done")
		go func() {
			err := sh1.Run(ctx)
			assert.ErrorIs(t, err, errTestDone)
			close(done1)
		}()
		go func() {
			err := sh2.Run(ctx)
			assert.ErrorIs(t, err, errTestDone)
			close(done2)
		}()
		t.Cleanup(func() {
			<-done1
			<-done2
		})

		var resp1, resp2 *extensions_ssh.AuthenticationResponse
		{
			sh1.ReadC() <- publicKeyAuthRequest
			deny := (<-sh1.WriteC()).GetAuthResponse()
			require.True(t, deny.GetDeny().GetPartial())
			require.Equal(t, []string{"keyboard-interactive"}, deny.GetDeny().GetMethods())
			sh1.ReadC() <- kbdIntAuthRequest
			resp1 = (<-sh1.WriteC()).GetAuthResponse()
			require.NotNil(t, resp1.GetAllow())
		}
		{
			sh2.ReadC() <- publicKeyAuthRequest
			deny := (<-sh2.WriteC()).GetAuthResponse()
			require.True(t, deny.GetDeny().GetPartial())
			require.Equal(t, []string{"keyboard-interactive"}, deny.GetDeny().GetMethods())
			sh2.ReadC() <- kbdIntAuthRequest
			resp2 = (<-sh2.WriteC()).GetAuthResponse()
			require.NotNil(t, resp2.GetAllow())
		}
		// mock sanity check
		require.NotEqual(t, resp1.GetAllow().AuthContext.SessionId, resp2.GetAllow().AuthContext.SessionId)
		require.NotEqual(t, resp1.GetAllow().AuthContext.SessionBindingId, resp2.GetAllow().AuthContext.SessionBindingId)
		require.NotEqual(t, resp1.GetAllow().AuthContext.UserId, resp2.GetAllow().AuthContext.UserId)

		require.NoError(t, m.OnStreamAuthenticated(ctx, 1234, ssh.AuthRequest{
			SessionID:        resp1.GetAllow().AuthContext.SessionId,
			SessionBindingID: resp1.GetAllow().AuthContext.SessionBindingId,
		}))
		require.NoError(t, m.OnStreamAuthenticated(ctx, 2345, ssh.AuthRequest{
			SessionID:        resp2.GetAllow().AuthContext.SessionId,
			SessionBindingID: resp2.GetAllow().AuthContext.SessionBindingId,
		}))
		databrokerClient.Put(t.Context(), &databrokerpb.PutRequest{
			Records: []*databrokerpb.Record{
				{
					Type: "type.googleapis.com/session.Session",
					Id:   resp1.GetAllow().AuthContext.SessionId,
					Data: marshalAny(&session.Session{
						Id: resp1.GetAllow().AuthContext.SessionId,
					}),
				},
				{
					Type: "type.googleapis.com/session.SessionBinding",
					Id:   resp1.GetAllow().AuthContext.SessionBindingId,
					Data: marshalAny(&session.SessionBinding{
						Protocol:  "ssh",
						SessionId: resp1.GetAllow().AuthContext.SessionId,
						UserId:    resp1.GetAllow().AuthContext.UserId,
					}),
				},
				{
					Type: "type.googleapis.com/session.Session",
					Id:   resp2.GetAllow().AuthContext.SessionId,
					Data: marshalAny(&session.Session{
						Id: resp2.GetAllow().AuthContext.SessionId,
					}),
				},
				{
					Type: "type.googleapis.com/session.SessionBinding",
					Id:   resp2.GetAllow().AuthContext.SessionBindingId,
					Data: marshalAny(&session.SessionBinding{
						Protocol:  "ssh",
						SessionId: resp2.GetAllow().AuthContext.SessionId,
						UserId:    resp2.GetAllow().AuthContext.UserId,
					}),
				},
			},
		})

		retryForwardReq, stopRetry := context.WithCancel(t.Context())
		go func() {
			for t.Context().Err() == nil {
				sh1.ReadC() <- forwardRequest1
				select {
				case <-retryForwardReq.Done():
					return
				case reply := <-sh1.WriteC():
					require.NotNil(t, reply.GetGlobalRequestResponse())
					require.False(t, reply.GetGlobalRequestResponse().GetSuccess())
					time.Sleep(10 * time.Millisecond)
				}
			}
		}()
		go func() {
			for t.Context().Err() == nil {
				sh2.ReadC() <- forwardRequest1 // intentional
				select {
				case <-retryForwardReq.Done():
					return
				case reply := <-sh2.WriteC():
					require.NotNil(t, reply.GetGlobalRequestResponse())
					require.False(t, reply.GetGlobalRequestResponse().GetSuccess())
					time.Sleep(10 * time.Millisecond)
				}
			}
		}()

		check := func() {
			t.Helper()

			require.Eventually(t, func() bool {
				res := m.UnexportedEdsCache().GetResources()
				return len(res) == 1 && len(res[route1ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment).Endpoints[0].LbEndpoints) == 2
			}, eventuallyTimeout, eventuallyPollInterval)

			load1 := m.UnexportedEdsCache().GetResources()[route1ClusterID].(*envoy_config_endpoint_v3.ClusterLoadAssignment)
			assert.Equal(t, route1ClusterID, load1.ClusterName)
			require.Len(t, load1.Endpoints, 1)
			require.Len(t, load1.Endpoints[0].LbEndpoints, 2)
			//          locality ^^^^^^^^^    ^^^^^^^^^^^ endpoints

			assert.Equal(t, "ssh:1234", load1.Endpoints[0].LbEndpoints[0].GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			actualMd1, err := load1.Endpoints[0].LbEndpoints[0].GetMetadata().GetTypedFilterMetadata()["com.pomerium.ssh.endpoint"].UnmarshalNew()
			require.NoError(t, err)
			testutil.AssertProtoEqual(t, expectedMd1, actualMd1)

			assert.Equal(t, "ssh:2345", load1.Endpoints[0].LbEndpoints[1].GetEndpoint().GetAddress().GetSocketAddress().GetAddress())
			actualMd1, err = load1.Endpoints[0].LbEndpoints[1].GetMetadata().GetTypedFilterMetadata()["com.pomerium.ssh.endpoint"].UnmarshalNew()
			require.NoError(t, err)
			testutil.AssertProtoEqual(t, expectedMd1, actualMd1)
		}
		check()
		stopRetry()

		cfg2 := cfg.Clone()
		cfg2.Options.Policies = nil
		m.OnConfigChange(cfg2)

		require.Eventually(t, func() bool {
			res := m.UnexportedEdsCache().GetResources()
			return len(res) == 0
		}, eventuallyTimeout, eventuallyPollInterval)

		m.OnConfigChange(cfg)
		check()
		check()

		sh1.Close()
		sh2.Close()
		ca(errTestDone)
		<-done1
		<-done2

		require.Eventually(t, func() bool {
			res := m.UnexportedEdsCache().GetResources()
			return len(res) == 0
		}, eventuallyTimeout, eventuallyPollInterval)
	})
}
