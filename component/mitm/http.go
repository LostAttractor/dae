// SPDX-License-Identifier: AGPL-3.0-only

package mitm

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/dae/common/keylog"
	"github.com/daeuniverse/dae/common/resource"
	"github.com/daeuniverse/dae/component/plugin"
	"github.com/daeuniverse/dae/pkg/outbound/pool"
	logrus "github.com/sirupsen/logrus"
)

var serial atomic.Uint64

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type responseBufferPool struct{}

func (responseBufferPool) Get() []byte    { return pool.GetBuffer(32 << 10) }
func (responseBufferPool) Put(buf []byte) { pool.PutBuffer(buf) }

// Handler has a connection-local transport pool: different original flows,
// destinations, outbound policies and TLS identities cannot share its sockets.
func (h *Host) Handler(scheme, host string, port uint16, plan UpstreamPlanner) (http.Handler, func()) {
	return h.HandlerForFlow(scheme, plugin.Flow{Host: host, Port: port}, plan)
}

func (h *Host) HandlerForFlow(scheme string, flow plugin.Flow, plan UpstreamPlanner) (http.Handler, func()) {
	return h.handlerForFlowWithMeta(scheme, flow, plan, keylog.ConnMeta{
		Host: flow.Host,
		Peer: flow.Destination.String(),
	})
}

func (h *Host) handlerForFlowWithMeta(scheme string, flow plugin.Flow, plan UpstreamPlanner, meta keylog.ConnMeta) (http.Handler, func()) {
	transport := h.connectionTransportWithKeyLog(scheme, flow, plan, false, meta)
	client, closeClient := h.RoutedHTTPClient(plan)
	return h.handlerForFlow(scheme, flow, transport, client), func() {
		transport.close()
		closeClient()
	}
}

// The intercepted protocol and auxiliary plugin requests can use different
// transports. Forwarding binds unchanged URL targets to the original ingress;
// auxiliary requests are independently routed using their own URLs.
func (h *Host) handlerForFlow(scheme string, flow plugin.Flow, transport http.RoundTripper, client *http.Client) http.Handler {
	host := flow.Host
	originalAuthority := (httpAuthority{host: host, port: flow.Port}).String()
	director := func(out *http.Request) {
		out.URL.Scheme, out.URL.Host = scheme, out.Host
		out.RequestURI = ""
	}
	var forwards sync.Map // *plugin.Request -> func() (*http.Request, error)
	chainFor := h.chainsForFlow(flow, func(incoming plugin.Flow) plugin.Handler {
		return func(e *plugin.Exchange) (*plugin.Response, error) {
			fn, ok := forwards.LoadAndDelete(e.Request)
			if !ok {
				return nil, errors.New("mitm: request ownership already transferred")
			}
			wire, err := fn.(func() (*http.Request, error))()
			if err != nil {
				return nil, err
			}
			bindUpstreamRequest(wire, scheme, incoming, originalAuthority)
			response, err := h.roundTrip(transport, wire)
			if err != nil {
				if response != nil && response.Body != nil {
					_ = response.Body.Close()
				}
				return nil, err
			}
			return e.NewResponse(response), nil
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		defer func() { h.httpStages.request.Observe(time.Since(started).Seconds()) }()
		// Keep the server's request: HTTP/3 replaces its Trailer map at EOF,
		// so even a WithContext copy cannot observe the final trailers.
		source := r
		ctx, cancel := context.WithCancel(r.Context())
		stop := context.AfterFunc(h.forceContext, cancel)
		defer func() { stop(); cancel() }()
		connection, _ := plugin.IDs(ctx)
		r = r.WithContext(plugin.WithIDs(ctx, connection, strconv.FormatUint(serial.Add(1), 10)))
		requestFlow, reason := admitRequestAuthority(r, scheme, flow)
		observation := h.observeRequest(w, r, scheme, flow, requestFlow, reason == "" && r.Method != http.MethodConnect)
		if observation != nil {
			r = observation.attachContext(r)
			w = observation.writer
			defer func() {
				failure := recover()
				observation.finish(r, failure)
				if failure != nil {
					panic(failure)
				}
			}()
		}
		controller := http.NewResponseController(w)
		var upload *http1RequestBody
		defer func() {
			// An unstarted Expect: 100-continue body can defer its actual
			// drain until net/http finishes the handler. Keep it interrupted.
			if upload == nil || upload.eof.Load() {
				_ = controller.SetReadDeadline(time.Time{})
			}
		}()
		setReadDeadline := controller.SetReadDeadline
		if r.ProtoMajor == 1 {
			_ = controller.EnableFullDuplex()
			if r.Body != nil && r.Body != http.NoBody {
				body := &http1RequestBody{ReadCloser: r.Body, deadline: controller.SetReadDeadline, done: make(chan struct{})}
				upload = body
				r.Body = body
				r = r.WithContext(context.WithValue(r.Context(), http1RequestBodyKey{}, body))
				source.Body = body
				setReadDeadline = body.setReadDeadline
				stopBody := context.AfterFunc(ctx, func() { _ = body.Close() })
				defer func() {
					stopBody()
					_ = body.Close()
				}()
			}
		}
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			http.Error(w, "MITM is draining", http.StatusServiceUnavailable)
			return
		}
		h.requests.Add(1)
		h.mu.Unlock()
		defer h.requests.Done()
		if r.Method == http.MethodConnect {
			http.Error(w, "CONNECT is not supported on the transparent listener", 405)
			return
		}
		if reason != "" {
			if observation != nil {
				observation.authorityRejected(reason)
			}
			http.Error(w, "Request target differs from intercepted connection", 421)
			return
		}
		chain := chainFor(requestFlow)
		if observation != nil && requestFlow.Host != flow.Host {
			observation.markCoalesced(requestFlow.Host)
			if observation.logEnabled {
				observation.logger.WithFields(logrus.Fields{"event": "mitm_authority_coalesced", "plugin_scope": chain.scoped}).Trace("MITM accepted alternate request authority")
			}
		}
		var managedReq *plugin.Request
		defer func() {
			if managedReq != nil {
				_ = managedReq.Body().Close()
			}
		}()
		delivery := plugin.DeliveryDefault
		proxy := &httputil.ReverseProxy{}
		*proxy = httputil.ReverseProxy{
			Director:   director,
			BufferPool: responseBufferPool{},
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				forwardRequestTrailers(req, source)
				if observation != nil {
					observation.observeRequestBody(req)
				}
				request, forward := plugin.NewHostRequest(req, plugin.RequestOptions{
					Budget:          h.options.bodyMemory(),
					SetReadDeadline: setReadDeadline,
					OnSnapshot:      h.httpStages.snapshot,
				})
				managedReq = request
				head := request.Head
				exchange := &plugin.Exchange{Request: request, Client: client}
				forwards.Store(request, forward)
				defer forwards.Delete(request)
				response, err := chain.handle(exchange)
				response, err = bindPluginResponse(response, head, err)
				h.httpStages.responseReady.Observe(time.Since(started).Seconds())
				if observation != nil {
					observation.event("mitm_response_ready")
				}
				_ = setReadDeadline(time.Time{})
				if err != nil {
					if response != nil {
						_ = response.Close()
					}
					return nil, err
				}
				if response == nil {
					return nil, errors.New("mitm: handler returned no response")
				}
				wire, mode, err := plugin.TakeHTTPResponse(response)
				if err != nil {
					_ = response.Close()
					return nil, err
				}
				delivery = mode
				return wire, nil
			}),
			ModifyResponse: func(response *http.Response) error {
				if response.StatusCode == http.StatusSwitchingProtocols {
					if tunnel, ok := response.Body.(io.ReadWriteCloser); ok {
						if observation != nil && observation.observer != nil && strings.EqualFold(response.Header.Get("Upgrade"), "websocket") {
							tunnel = observation.attachWSTap(tunnel)
						}
						response.Body = &upgradeTunnel{tunnel, ctx, make(chan struct{})}
					}
				}
				if delivery == plugin.DeliveryStreaming {
					proxy.FlushInterval = -1
				}
				// A missing upstream type must remain missing. Set the writer's
				// sentinel: ReverseProxy does not copy nil-valued header entries.
				if len(response.Header["Content-Type"]) == 0 {
					w.Header()["Content-Type"] = nil
				}
				if observation != nil {
					observation.observeResponse(response)
				}
				if len(response.Trailer) > 0 {
					response.Header.Del("Content-Length")
					response.ContentLength = -1
				}
				if requestFlow.Host == flow.Host || chain.scoped {
					filterAltSvc(response.Header, scheme, requestFlow, chain.scoped)
				}
				if upload != nil && response.StatusCode >= 200 {
					upload.responseStarted.Store(true)
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if observation != nil {
					observation.processingError = err
				}
				if errors.Is(err, plugin.ErrAbort) {
					panic(http.ErrAbortHandler)
				}
				if _, rejected := errors.AsType[*requestNotProcessedError](err); rejected {
					resetUnprocessedRequest(w)
					panic(http.ErrAbortHandler)
				}
				if closeFailedHTTP3Connection(r, err) {
					panic(http.ErrAbortHandler)
				}
				if r.Context().Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					connection, request := plugin.IDs(r.Context())
					h.options.Logger.WithFields(logrus.Fields{
						"connection_id": connection, "request_id": request, "host": host, "method": r.Method,
					}).WithError(resource.RedactError(err)).Trace("MITM request failed")
				}
				status := http.StatusBadGateway
				if failure, ok := errors.AsType[*plugin.HTTPError](err); ok && failure.Status >= 400 && failure.Status <= 599 {
					status = failure.Status
				}
				http.Error(w, "MITM upstream processing failed", status)
			}, ErrorLog: log.New(requestLogWriter{h, r}, "", 0),
		}
		// ReverseProxy derives X-Forwarded-For from its incoming request, not
		// the Director's copy. Transparent forwarding must not append our
		// client's address or change an existing forwarding header.
		r.RemoteAddr = ""
		proxy.ServeHTTP(w, r)
	})
}

type requestLogWriter struct {
	host    *Host
	request *http.Request
}

func (w requestLogWriter) Write(p []byte) (int, error) {
	return (logWriter{w.host.requestLogger(w.request), logrus.TraceLevel}).Write(p)
}

type logWriter struct {
	logger *logrus.Entry
	level  logrus.Level
}

func (w logWriter) Write(p []byte) (int, error) {
	message := strings.TrimSpace(string(p))
	level := w.level
	// net/http also sends recovered handler panics through ErrorLog. Keep
	// those visible while ordinary client and stream errors stay diagnostic.
	if strings.HasPrefix(message, "http: panic serving ") || strings.HasPrefix(message, "http2: panic serving ") {
		level = logrus.ErrorLevel
	}
	w.logger.Log(level, resource.RedactText(message))
	return len(p), nil
}
