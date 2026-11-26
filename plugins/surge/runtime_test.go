package surge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/daeuniverse/dae/pkg/membuffer"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

type runtimeHarness struct {
	*Runtime
	t      *testing.T
	budget *membuffer.Budget
}

func (r *runtimeHarness) Run(ctx context.Context, source string, in Invocation) (*Result, error) {
	in.BodyMemory, in.BodyLimit = r.budget, 32<<20
	if in.Scope == (ScriptScope{}) {
		in.Scope = testLocalScope
	}
	result, err := r.Runtime.Run(ctx, source, in)
	r.t.Cleanup(result.Close)
	return result, err
}
func cleanupBackend(t testing.TB, backend *runtimeBackend) {
	t.Helper()
	t.Cleanup(func() {
		if err := backend.Close(); err != nil {
			t.Error(err)
		}
	})
}

func testRuntime(t *testing.T, opts RuntimeOptions) *runtimeHarness {
	t.Helper()
	r, err := NewRuntime(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	// Keep only the backend alive, so store collection tests can release Runtime.
	cleanupBackend(t, r.backend)
	budget := membuffer.NewBudget(256 << 20)
	t.Cleanup(func() {
		if used := budget.Status().Used; used != 0 {
			t.Errorf("leaked body ownership: %d", used)
		}
	})
	return &runtimeHarness{Runtime: r, t: t, budget: budget}
}

func TestRuntimeConsoleLevels(t *testing.T) {
	var logs []string
	r := testRuntime(t, RuntimeOptions{Logger: testSurgeLogger(func(e *log.Entry) {
		logs = append(logs, e.Level.String()+": "+e.Message)
	})})
	_, err := r.Run(context.Background(), `
      console.log("message", {value: 1});
      console.info("info");
      console.warn("warning");
      console.error("error");
      console.debug("debug");
      $notification.post("title", "subtitle", "body");
      $done();
    `, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
	want := "info: message {\"value\":1}\ninfo: info\nwarning: warning\nerror: error\ndebug: debug\ninfo: title subtitle body"
	if got := strings.Join(logs, "\n"); got != want {
		t.Fatalf("console output:\n%s\nwant:\n%s", got, want)
	}
	execution := &scriptExecution{runtime: r.Runtime, ctx: context.Background()}
	for _, level := range []string{"fatal", "panic", "invalid"} {
		if _, err := execution.hostCall([]string{"log", level, "must not terminate daemon"}); err == nil {
			t.Fatalf("script bridge accepted log level %q", level)
		}
	}
}

func TestRuntimeRewrite(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	result, err := r.Run(context.Background(), `
      const body = JSON.parse($response.body);
      body.name = JSON.parse($argument).name;
      $done({body: JSON.stringify(body), headers: {...$response.headers, "X-Script": $script.name}});
    `, Invocation{ScriptName: "demo", ScriptType: "http-response", Argument: `{"name":"测试"}`,
		Request:  &Message{URL: "https://example.test/a"},
		Response: &Message{Status: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"name":"old"}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Body == nil || string(result.Body.Bytes()) != `{"name":"测试"}` || result.Headers.Get("X-Script") != "demo" {
		t.Fatalf("unexpected result: %#v", result)
	}
}

func TestRuntimeBinaryAndText(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	result, err := r.Run(context.Background(), `
      if (!($response.body instanceof Uint8Array)) throw Error("not binary");
      let caught = false;
      try { new TextDecoder("utf-8", {fatal:true}).decode(new Uint8Array([255])); }
      catch (error) { caught = error instanceof Error && String(error).includes("invalid UTF-8"); }
      if (!caught) throw Error("host exception was not catchable");
      const encoded = new TextEncoder().encode("你好🌏");
      if (new TextDecoder().decode(encoded) !== "你好🌏") throw Error("text roundtrip");
      if (atob(btoa("\x00\xffabc")) !== "\x00\xffabc") throw Error("base64 roundtrip");
      const output = new Uint8Array($response.body.length + 1);
      output.set($response.body); output[output.length - 1] = 128;
      $done({body: output.subarray(1)});
    `, Invocation{BinaryBodyMode: true, Response: &Message{Body: []byte{0, 255, 254, 1}}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Body == nil || !bytes.Equal(result.Body.Bytes(), []byte{255, 254, 1, 128}) {
		t.Fatalf("binary body corrupt: %#v", result.Body)
	}
}

func TestRuntimeBase64Bridge(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	_, err := r.Run(context.Background(), `
      for (const [input, output] of [["", ""], ["Zg==", "f"], ["Zg", "f"],
          ["Zh==", "f"], ["Zm8", "fo"], [" Z\tm9v\n", "foo"]]) {
        if (atob(input) !== output) throw Error("base64 decoding: " + input);
      }
      for (const input of ["A", "===", "Zg=", "Zg==A", "Zg\u00a0", "-_=="]) {
        let rejected = false;
        try { atob(input); } catch (e) { rejected = e instanceof TypeError; }
        if (!rejected) throw Error("invalid base64 accepted: " + input);
      }
      // Cover all byte values, padding lengths and nonzero view offsets.
      for (let n = 0; n < 260; n++) {
        const raw = new Uint8Array(n + 2);
        for (let i = 0; i < raw.length; i++) raw[i] = i;
        const view = raw.subarray(1, n + 1);
        const text = String.fromCharCode(...view);
        if (atob(btoa(text)) !== text) throw Error("byte roundtrip: " + n);
      }
      // Script changes to public methods must not replace the host codec.
      Uint8Array.prototype.toBase64 = () => { throw Error("replaced encoder"); };
      Uint8Array.fromBase64 = () => { throw Error("replaced decoder"); };
      if (atob(btoa("\x00\xff")) !== "\x00\xff") throw Error("captured codecs");
      $done();
    `, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeMessageBodyEncoding(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	for _, test := range []struct {
		body []byte
		text string
	}{
		{body: nil},
		{body: []byte{}},
		{body: []byte("\xef\xbb\xbfhello\x00你好🚀"), text: "hello\x00你好🚀"},
		{body: []byte{0xff, 0xfe, 'x'}, text: "\ufffd\ufffdx"},
	} {
		for _, binaryMode := range []bool{false, true} {
			result, err := r.Run(t.Context(), `$done({body: $response.body});`, Invocation{
				BinaryBodyMode: binaryMode, Response: &Message{Body: test.body},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(test.body) == 0 {
				if result.Body != nil {
					t.Fatal("absent body became an empty body")
				}
				continue
			}
			want := test.body
			if !binaryMode {
				want = []byte(test.text)
			}
			if result.Body == nil || !bytes.Equal(result.Body.Bytes(), want) {
				t.Fatalf("body=%v, binary=%v, want %v", result.Body, binaryMode, want)
			}
		}
	}
}

func TestRuntimeResultBodyFitsBudget(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	const size = 512
	body := bytes.Repeat([]byte("x"), size)
	for _, binaryMode := range []bool{false, true} {
		budget := membuffer.NewBudget(size)
		result, err := r.Runtime.Run(t.Context(), `$done({body: $response.body});`, Invocation{
			BinaryBodyMode: binaryMode, Response: &Message{Body: body}, BodyLimit: size, BodyMemory: budget,
		})
		if err != nil {
			t.Fatalf("body at limit (binary=%t): %v", binaryMode, err)
		}
		if result.Body == nil || !bytes.Equal(result.Body.Bytes(), body) {
			result.Close()
			t.Fatalf("wrong body at limit (binary=%t)", binaryMode)
		}
		result.Close()
		if used := budget.Status().Used; used != 0 {
			t.Fatalf("body budget still charged for %d bytes", used)
		}
	}
}

func TestRuntimeResultPresenceAndSyntheticResponse(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	for _, script := range []string{`$done()`, `$done({})`} {
		result, err := r.Run(context.Background(), script, Invocation{})
		if err != nil || result.Body != nil {
			t.Fatalf("omitted body: %v %#v", err, result)
		}
	}
	result, err := r.Run(context.Background(), `$done({response:{status:204,body:""}})`, Invocation{})
	if err != nil || result.Response == nil || result.Response.Status != 204 || result.Response.Body == nil || len(result.Response.Body.Bytes()) != 0 {
		t.Fatalf("synthetic response: %v %#v", err, result)
	}
	_, err = r.Run(context.Background(), `if ("body" in $request) throw Error("unexpected body"); $done()`, Invocation{Request: &Message{}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRuntimePromisesAndTimers(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	result, err := r.Run(context.Background(), `
      const cancelled = setTimeout(() => {throw Error("cancelled timer ran")}, 0);
      clearTimeout(cancelled);
      (async function () {
        await Promise.resolve();
        await new Promise(resolve => setTimeout(resolve, 5));
        $done({body:"async"});
      })();
    `, Invocation{})
	if err != nil || result.Body == nil || string(result.Body.Bytes()) != "async" {
		t.Fatalf("async result: %v %#v", err, result)
	}
}

func TestRuntimeHTTPCallbacks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Test", "ok")
		fmt.Fprintf(w, "%s:%s", r.Method, body)
	}))
	defer server.Close()
	r := testRuntime(t, RuntimeOptions{})
	result, err := r.Run(context.Background(), fmt.Sprintf(`
      $httpClient.post({url:%q,body:"hello"}, (error, response, data) => {
        if(error) throw Error(error);
        if(response.status !== 200 || response.headers["X-Test"] !== "ok") throw Error("response fields");
        Promise.resolve().then(() => $done({body:data}));
      });
    `, server.URL), Invocation{HTTPClient: server.Client()})
	if err != nil || result.Body == nil || string(result.Body.Bytes()) != "POST:hello" {
		t.Fatalf("HTTP result: %v %#v", err, result)
	}
	result, err = r.Run(context.Background(), fmt.Sprintf(`
      $httpClient.post({url:%q,body:new Uint8Array([0,255]),"binary-mode":true}, (error, response, data) => {
        if(error) throw Error(error);
        if(!(data instanceof Uint8Array)) throw Error("binary-mode returned text");
        $done({body:data.subarray(5)});
      });
    `, server.URL), Invocation{HTTPClient: server.Client()})
	if err != nil || result.Body == nil || !bytes.Equal(result.Body.Bytes(), []byte{0, 255}) {
		t.Fatalf("HTTP binary result: %v %#v", err, result)
	}
	result, err = r.Run(context.Background(), `$httpClient.get("file:///etc/passwd", error => $done({body: error}))`, Invocation{})
	if err != nil || result.Body == nil || !strings.Contains(string(result.Body.Bytes()), "only supports") {
		t.Fatalf("HTTP protocol restriction: %v %#v", err, result)
	}
}

// Minimal binary fixtures cover the compatibility contract without loading
// application-specific parsers or scripts from outside the repository.
func TestRuntimeControlHeavyTextBody(t *testing.T) {
	const size = 3 << 20
	r := testRuntime(t, RuntimeOptions{MemoryLimit: 16 << 20})
	msg := &Message{Body: make([]byte, size)}
	result, err := r.Run(t.Context(), `
		const body = $request.body;
		if (typeof body !== "string" || body.length !== (3 << 20) || body.charCodeAt(body.length - 1) !== 0) {
			throw Error("text body did not survive invocation");
		}
		$done();
	`, Invocation{Request: msg})
	if err != nil {
		t.Fatal(err)
	}
	result.Close()
}

func TestRuntimeBinaryRequestAndResponse(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{})
	request := &Message{URL: "https://example.test/message", Method: "POST", Body: []byte{1, 2, 3}, Headers: http.Header{"X-Remove": {"yes"}}}
	result, err := r.Run(t.Context(), `if (!($request.body instanceof Uint8Array)) throw Error("binary request"); delete $request.headers["x-remove"]; $done({body:$request.body.subarray(1), headers:$request.headers});`, Invocation{Request: request, BinaryBodyMode: true, ScriptType: "http-request"})
	if err != nil || result.Body == nil || !bytes.Equal(result.Body.Bytes(), []byte{2, 3}) || result.Headers.Get("X-Remove") != "" {
		t.Fatalf("request transform: %#v %v", result, err)
	}
	result, err = r.Run(t.Context(), `$done({body:new Uint8Array([$response.body[2],$response.body[0]]), h2_trailers:{"grpc-status":"0"}});`, Invocation{Request: request, Response: &Message{Status: 200, Body: []byte{4, 5, 6}}, BinaryBodyMode: true, ScriptType: "http-response"})
	if err != nil || result.Body == nil || !bytes.Equal(result.Body.Bytes(), []byte{6, 4}) || result.Trailers.Get("Grpc-Status") != "0" {
		t.Fatalf("response transform: %#v %v", result, err)
	}
}

func TestRuntimeExecutionLimits(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{Timeout: 50 * time.Millisecond})
	for _, source := range []string{
		`while (true) {}`,
		`Promise.resolve().then(() => {while(true){}})`,
		`function spin(){Promise.resolve().then(spin)}; spin()`,
		`setTimeout(() => {while (true) {}}, 0)`,
		`setTimeout(() => $done(), 10000)`,
	} {
		t.Run(source, func(t *testing.T) {
			start := time.Now()
			_, err := r.Run(context.Background(), source, Invocation{})
			if err == nil || time.Since(start) > time.Second {
				t.Fatalf("execution budget failed: %v elapsed %v", err, time.Since(start))
			}
		})
	}
}

func TestRuntimeErrors(t *testing.T) {
	r := testRuntime(t, RuntimeOptions{Timeout: 20 * time.Millisecond})
	started := time.Now()
	_, err := r.Run(t.Context(), `42`, Invocation{})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) < 20*time.Millisecond {
		t.Fatalf("missing done: %v", err)
	}
	_, err = r.Run(t.Context(), `throw Error("test failure")`, Invocation{Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "test failure") {
		t.Fatalf("exception: %v", err)
	}
}

func TestRuntimePersistentStoreGlobalVar(t *testing.T) {
	for _, directive := range []string{"", `"use strict";`} {
		t.Run(directive, func(t *testing.T) {
			r := testRuntime(t, RuntimeOptions{StorePath: filepath.Join(t.TempDir(), "store.json")})
			result, err := r.Run(t.Context(), directive+`
				if (!$persistentStore.write("value", "key")) throw Error("store failed");
				var $persistentStore;
				$done({body: $persistentStore.read("key")});
			`, Invocation{})
			if err != nil {
				t.Fatal(err)
			}
			if result.Body == nil || string(result.Body.Bytes()) != "value" {
				t.Fatalf("global var replaced the host store: %#v", result)
			}
			if got, err := r.data.read(t.Context(), testLocalScope, "key"); err != nil || got != "value" {
				t.Fatalf("host store read = %v, %v; want value, nil", got, err)
			}
		})
	}
}

func TestRuntimePersistentStoreIsLazy(t *testing.T) {
	for _, fixture := range []string{"missing", "invalid-json", "fifo"} {
		t.Run(fixture, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store", "store.json")
			if fixture != "missing" {
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if fixture == "fifo" {
					if err := unix.Mkfifo(path, 0600); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, []byte(`{`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			r := testRuntime(t, RuntimeOptions{StorePath: path})
			check := func() {
				t.Helper()
				if r.data.info != nil || len(r.data.values) != 0 {
					t.Fatal("unused store loaded contents")
				}
				switch fixture {
				case "missing":
					if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unused store created a directory: %v", err)
					}
				case "invalid-json":
					if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
						t.Fatalf("unused store changed invalid JSON: %q, %v", data, err)
					}
				case "fifo":
					if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
						t.Fatalf("unused store replaced FIFO: %v, %v", info, err)
					}
				}
				if _, err := os.Stat(path + ".lock"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unused store created a lock: %v", err)
				}
			}
			check()
			if err := r.Warm(t.Context()); err != nil {
				t.Fatal(err)
			}
			check()
			result, err := r.Run(t.Context(), `$done()`, Invocation{})
			if err != nil {
				t.Fatal(err)
			}
			result.Close()
			check()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}

func TestRuntimePersistentStoreSharedBeforeFirstAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	if err := os.WriteFile(path, []byte(`{"local":{"seed":"initial"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	a := testRuntime(t, RuntimeOptions{StorePath: path})
	b := testRuntime(t, RuntimeOptions{StorePath: path})
	if a.data != b.data {
		t.Fatal("runtimes did not share their unused store")
	}
	if a.data.info != nil || len(a.data.values) != 0 {
		t.Fatal("shared store loaded contents before first access")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := b.Run(t.Context(), `
      if ($persistentStore.read("seed") !== "initial") throw Error("initial snapshot lost");
      if (!$persistentStore.write("alive", "result")) throw Error("shared store closed");
      if ($persistentStore.read("result") !== "alive") throw Error("write lost");
      $done();`, Invocation{})
	if err != nil {
		t.Fatal(err)
	}
	values, _, err := readRuntimeStoreSnapshot(path)
	if err != nil || len(values["local"]) != 2 || values["local"]["seed"] != "initial" || values["local"]["result"] != "alive" {
		t.Fatalf("remaining runtime lost store data: %v, %v", values, err)
	}
}

func TestRuntimePersistentStoreConcurrentReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	a := testRuntime(t, RuntimeOptions{StorePath: path})
	b := testRuntime(t, RuntimeOptions{StorePath: path})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			r := a
			if i%2 == 0 {
				r = b
			}
			_, err := r.Run(context.Background(), fmt.Sprintf(`
              if(!$persistentStore.write(%q,%q)) throw Error("store failed"); $done();
            `, fmt.Sprint(i), fmt.Sprint(i)), Invocation{})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	result, err := b.Run(context.Background(), `
      let sum = 0; for(let i = 0; i < 8; i++) sum += Number($persistentStore.read(String(i)));
      $done({body:String(sum)});
    `, Invocation{})
	if err != nil || result.Body == nil || string(result.Body.Bytes()) != "28" {
		t.Fatalf("concurrent store data lost: %v %#v", err, result)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("store permissions: %v %v", st, err)
	}
}

func TestRuntimeRetiredStoreIsReleased(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	previous := func() weak.Pointer[runtimeStore] {
		r := testRuntime(t, RuntimeOptions{StorePath: path})
		if !r.data.write(t.Context(), testLocalScope, "value", "initial", false) {
			t.Fatal("could not write store")
		}
		return weak.Make(r.data)
	}()
	for range 10 {
		goruntime.GC()
		if previous.Value() == nil {
			break
		}
	}
	if previous.Value() != nil {
		t.Fatal("retired runtime's store is retained by the global cache")
	}
	// With no live runtime sharing the path, a fresh instance reloads the file.
	if err := os.WriteFile(path, []byte(`{"local":{"value":"updated"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	next := testRuntime(t, RuntimeOptions{StorePath: path})
	if got, err := next.data.read(t.Context(), testLocalScope, "value"); err != nil || got != "updated" {
		t.Fatalf("fresh runtime read stale data: %v, %v", got, err)
	}
}
