// SPDX-License-Identifier: AGPL-3.0-only

package mitmtest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/daeuniverse/dae/component/mitm"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/internal/benchfixture"
	"github.com/daeuniverse/dae/internal/mitmtest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	pb "google.golang.org/grpc/interop/grpc_testing"
	"google.golang.org/grpc/metadata"
)

type rpcServer struct {
	pb.UnimplementedTestServiceServer
	messages []*pb.StreamingOutputCallResponse
}

func (s *rpcServer) StreamingOutputCall(_ *pb.StreamingOutputCallRequest, stream grpc.ServerStreamingServer[pb.StreamingOutputCallResponse]) error {
	for _, msg := range s.messages {
		if err := stream.Send(msg); err != nil {
			return err
		}
	}
	stream.SetTrailer(metadata.Pairs("bench-end", "complete"))
	return nil
}

type markRPC struct{}

func (markRPC) Wrap(_ plugin.Flow, next plugin.Handler) plugin.Handler {
	return func(e *plugin.Exchange) (*plugin.Response, error) {
		e.Request.Head.Header.Set("X-Bench-Inspected", "yes")
		return next(e)
	}
}

func BenchmarkMITMGRPCStream(b *testing.B) {
	const name, count, size = "example.com", 32, 1024
	service := &rpcServer{}
	for i := range count {
		service.messages = append(service.messages, &pb.StreamingOutputCallResponse{
			Payload: &pb.Payload{Body: bytes.Repeat([]byte{byte(i)}, size)},
		})
	}
	server := grpc.NewServer()
	pb.RegisterTestServiceServer(server, service)
	b.Cleanup(server.Stop)
	f := mitmtest.NewHTTP(b, 2, name, benchfixture.OriginIP(b), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Bench-Inspected") != "yes" {
			http.Error(w, "missing MITM plugin marker", http.StatusBadRequest)
			return
		}
		server.ServeHTTP(w, r)
	}))
	host, err := mitm.New(mitm.Options{Authority: f.Authority, UpstreamTLSConfig: &tls.Config{RootCAs: f.Roots}},
		mitm.Instance{Plugin: markRPC{}, Plan: plugin.Plan{HTTP: []plugin.HTTPScope{{Scope: plugin.Scope{{Host: name}}, PreserveRoute: true}}}})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = host.Close() })
	dial := f.Client(b, host, benchfixture.ConfiguredOutbound(b)).Transport.(*http.Transport).DialContext
	conn, err := grpc.NewClient("passthrough:///"+name+":443",
		grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(f.Roots, name)),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) { return dial(ctx, "tcp", addr) }))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = conn.Close() })
	client := pb.NewTestServiceClient(conn)
	mitmtest.RunParallel(b, min(4, runtime.GOMAXPROCS(0)), count*size, func(_ int) error {
		ctx, cancel := context.WithTimeout(b.Context(), 5*time.Second)
		defer cancel()
		stream, err := client.StreamingOutputCall(ctx, &pb.StreamingOutputCallRequest{})
		if err != nil {
			return err
		}
		for i, want := range service.messages {
			got, err := stream.Recv()
			if err != nil {
				return err
			}
			if !bytes.Equal(got.GetPayload().GetBody(), want.Payload.Body) {
				return fmt.Errorf("incorrect RPC message %d", i)
			}
		}
		if _, err := stream.Recv(); err != io.EOF {
			return fmt.Errorf("unexpected end of RPC: %v", err)
		}
		if trailer := stream.Trailer().Get("bench-end"); len(trailer) != 1 || trailer[0] != "complete" {
			return errors.New("missing RPC completion trailer")
		}
		return nil
	})
}
