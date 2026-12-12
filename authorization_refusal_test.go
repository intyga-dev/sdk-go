package intyga

// The Go SDK against the shared refusal/withdrawal contract
// (packages/mcp-schemas/vectors/authorization-refusal-vectors.json). It reads the COMMITTED file, so a
// code or reason added to authorizationRefusal / authorizationWithdrawReason in mcp-schemas and not
// ported here fails.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const authorizationRefusalVectorsPath = "vectors/authorization-refusal-vectors.json"

type authorizationRefusalVectors struct {
	Header          string   `json:"header"`
	Refusals        []string `json:"refusals"`
	WithdrawReasons []string `json:"withdrawReasons"`
	Withdraw        struct {
		Method   string                 `json:"method"`
		Path     string                 `json:"path"`
		Body     map[string]interface{} `json:"body"`
		Response map[string]interface{} `json:"response"`
	} `json:"withdraw"`
	StatusWithdrawn string `json:"statusWithdrawn"`
	Cases           []struct {
		Name    string  `json:"name"`
		Status  int     `json:"status"`
		Header  *string `json:"header"`
		Refusal *string `json:"refusal"`
	} `json:"cases"`
}

func loadAuthorizationRefusalVectors(t *testing.T) authorizationRefusalVectors {
	t.Helper()
	raw, err := os.ReadFile(authorizationRefusalVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v authorizationRefusalVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	// A renamed member must not turn the tests below into loops over nothing.
	if v.Header == "" || len(v.Refusals) == 0 || len(v.WithdrawReasons) == 0 || len(v.Cases) == 0 ||
		v.Withdraw.Method == "" || v.Withdraw.Path == "" || len(v.Withdraw.Body) == 0 ||
		len(v.Withdraw.Response) == 0 || v.StatusWithdrawn == "" {
		t.Fatalf("authorization-refusal vectors are incomplete: %+v", v)
	}
	return v
}

// publicErrorEnvelope is the one body every gateway failure carries (docs/API.md § "Error
// responses"): the cause of a refusal is in the header, never here.
const publicErrorEnvelope = `{"error":{"code":"CONFLICT","message":"The request conflicts with the current state.","requestId":"req-1"}}`

// refusingGateway answers every request with status, the public error envelope and, when header is
// non-nil, that x-intyga-refusal value.
func refusingGateway(t *testing.T, headerName string, status int, header *string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if header != nil {
			w.Header().Set(headerName, *header)
		}
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, publicErrorEnvelope)
	}))
	t.Cleanup(srv.Close)
	return mustClient(t, ClientOptions{GatewayURL: srv.URL, Token: "t"})
}

func TestAuthorizationRefusalListsMatchTheContract(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	if authorizationRefusalHeader != v.Header {
		t.Errorf("refusal header %q, contract says %q", authorizationRefusalHeader, v.Header)
	}
	if !reflect.DeepEqual(AuthorizationRefusals, v.Refusals) {
		t.Errorf("AuthorizationRefusals = %v, contract says %v", AuthorizationRefusals, v.Refusals)
	}
	reasons := make([]string, 0, len(WithdrawReasons))
	for _, reason := range WithdrawReasons {
		reasons = append(reasons, string(reason))
	}
	if !reflect.DeepEqual(reasons, v.WithdrawReasons) {
		t.Errorf("WithdrawReasons = %v, contract says %v", reasons, v.WithdrawReasons)
	}
	if string(StatusWithdrawn) != v.StatusWithdrawn {
		t.Errorf("StatusWithdrawn = %q, contract says %q", StatusWithdrawn, v.StatusWithdrawn)
	}
	// The exported slices are copies: editing one cannot widen what the SDK accepts.
	saved := AuthorizationRefusals[0]
	AuthorizationRefusals[0] = "something_new"
	header := http.Header{}
	header.Set(v.Header, "something_new")
	got := refusalFromHeader(header)
	AuthorizationRefusals[0] = saved
	if got != "" {
		t.Errorf("an edited exported list changed what a header may say: %q", got)
	}
}

func TestConsumeRefusalCarriesTheContractCode(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	for _, c := range v.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			client := refusingGateway(t, v.Header, c.Status, c.Header)
			out, err := client.Consume(context.Background(), "n1", "prod-db", "wipe", map[string]interface{}{"a": 1})
			var refused *GatewayRefusedError
			if !errors.As(err, &refused) {
				t.Fatalf("a refused Consume must return a GatewayRefusedError, got %+v, %v", out, err)
			}
			want := ""
			if c.Refusal != nil {
				want = *c.Refusal
			}
			if refused.Refusal != want || refused.StatusCode != c.Status || out.OK {
				t.Fatalf("Refusal %q (want %q), status %d (want %d), ok %v", refused.Refusal, want, refused.StatusCode, c.Status, out.OK)
			}
			if refused.Body != publicErrorEnvelope {
				t.Fatalf("the envelope was not kept as the body: %q", refused.Body)
			}
		})
	}
}

// The cases name four codes; every code in the closed list reads back as itself.
func TestEveryContractRefusalIsRecognized(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	for _, code := range v.Refusals {
		code := code
		client := refusingGateway(t, v.Header, http.StatusConflict, &code)
		_, err := client.Consume(context.Background(), "n1", "prod-db", "wipe", nil)
		var refused *GatewayRefusedError
		if !errors.As(err, &refused) || refused.Refusal != code {
			t.Errorf("%s: got %v", code, err)
		}
	}
}

// One closed code, not a list of them: a repeated header names no cause.
func TestRepeatedRefusalHeaderIsAbsent(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	header := http.Header{}
	header.Add(v.Header, v.Refusals[0])
	header.Add(v.Header, v.Refusals[0])
	if got := refusalFromHeader(header); got != "" {
		t.Errorf("a repeated header was read as %q", got)
	}
	joined := http.Header{}
	joined.Set(v.Header, v.Refusals[0]+", "+v.Refusals[1])
	if got := refusalFromHeader(joined); got != "" {
		t.Errorf("a list of codes was read as %q", got)
	}
}

func TestWithdrawSendsTheContractRequest(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	var methods, paths, auth []string
	var bodies []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		methods = append(methods, r.Method)
		paths = append(paths, r.URL.EscapedPath())
		auth = append(auth, r.Header.Get("authorization"))
		bodies = append(bodies, body)
		writeJSON(w, v.Withdraw.Response)
	}))
	defer srv.Close()
	client := mustClient(t, ClientOptions{GatewayURL: srv.URL, Token: "t"})

	reason := WithdrawReason(v.Withdraw.Body["reason"].(string))
	out, err := client.Withdraw(context.Background(), "n 1/x", reason)
	if err != nil {
		t.Fatalf("Withdraw: %v", err)
	}
	// The nonce is one path segment, escaped.
	wantPath := strings.Replace(v.Withdraw.Path, "{nonce}", "n%201%2Fx", 1)
	if len(paths) != 1 || methods[0] != v.Withdraw.Method || paths[0] != wantPath || auth[0] != "Bearer t" {
		t.Fatalf("sent %v %v (auth %v), contract says %s %s", methods, paths, auth, v.Withdraw.Method, wantPath)
	}
	if !reflect.DeepEqual(bodies[0], v.Withdraw.Body) {
		t.Fatalf("sent body %v, contract says %v", bodies[0], v.Withdraw.Body)
	}
	// The result is the contract's response, member for member.
	encoded, _ := json.Marshal(out)
	var returned map[string]interface{}
	_ = json.Unmarshal(encoded, &returned)
	if !reflect.DeepEqual(returned, v.Withdraw.Response) || !out.OK || out.Status != StatusWithdrawn {
		t.Fatalf("returned %s, contract says %v", encoded, v.Withdraw.Response)
	}

	// Every contract reason is sent as written.
	for _, r := range v.WithdrawReasons {
		if _, err := client.Withdraw(context.Background(), "n1", WithdrawReason(r)); err != nil {
			t.Fatalf("%s: %v", r, err)
		}
		if got := bodies[len(bodies)-1]; !reflect.DeepEqual(got, map[string]interface{}{"reason": r}) {
			t.Fatalf("%s: sent %v", r, got)
		}
	}
}

func TestWithdrawRefusesAnUnknownReasonBeforeAnyRequest(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	var requests int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		writeJSON(w, map[string]interface{}{"access_token": "exchanged", "expires_in": 900, "ok": true, "status": "WITHDRAWN"})
	}))
	defer srv.Close()
	// Client credentials, so a token exchange would count as a request too.
	client := mustClient(t, ClientOptions{GatewayURL: srv.URL, ClientID: "cid", ClientSecret: "secret"})
	for _, reason := range []WithdrawReason{"", "changed_my_mind", WithdrawReason(strings.ToUpper(v.WithdrawReasons[0])), WithdrawReason(v.WithdrawReasons[0] + " ")} {
		out, err := client.Withdraw(context.Background(), "n1", reason)
		if err == nil || out.OK || out.Status != "" {
			t.Errorf("%q: accepted (%+v)", reason, out)
			continue
		}
		var refused *GatewayRefusedError
		if errors.As(err, &refused) || couldNotAsk(err) {
			t.Errorf("%q: a local refusal must not read as the gateway's answer or an outage: %v", reason, err)
		}
	}
	if got := atomic.LoadInt32(&requests); got != 0 {
		t.Fatalf("%d requests were made for reasons outside the contract", got)
	}
}

func TestWithdrawRefusalCarriesTheContractCode(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	code := "already_used"
	client := refusingGateway(t, v.Header, http.StatusConflict, &code)
	out, err := client.Withdraw(context.Background(), "n1", WithdrawExecutionRefused)
	var refused *GatewayRefusedError
	if !errors.As(err, &refused) || refused.Refusal != code || refused.StatusCode != http.StatusConflict {
		t.Fatalf("got %+v, %v", out, err)
	}
	if out.OK || out.Status != "" {
		t.Fatalf("a refused withdrawal returned a result: %+v", out)
	}
}

func TestWithdrawnEndsPollingAndDoesNotAuthorize(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	var polls int32
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{"nonce": "n_w", "status": "PENDING"})
	})
	mux.HandleFunc("/authorize/n_w", func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&polls, 1) < 2 {
			writeJSON(w, map[string]interface{}{"status": "PENDING"})
			return
		}
		writeJSON(w, map[string]interface{}{"status": v.StatusWithdrawn})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := mustClient(t, ClientOptions{GatewayURL: srv.URL, Token: "t"})
	started := time.Now()
	res, err := client.RequireApproval(context.Background(), "delete prod", RequireApprovalOptions{
		AuthorizeOptions: AuthorizeOptions{Target: "prod-db"},
		Interval:         5 * time.Millisecond,
		Timeout:          30 * time.Second,
	})
	if err != nil {
		t.Fatalf("RequireApproval: %v", err)
	}
	if res.Status != StatusWithdrawn || res.Status == StatusApproved || res.Nonce != "n_w" {
		t.Fatalf("got %+v, want WITHDRAWN for n_w", res)
	}
	// Terminal: it returned on the poll that saw WITHDRAWN, not at the 30 s deadline.
	if got := atomic.LoadInt32(&polls); got != 2 {
		t.Fatalf("polled %d times, want 2", got)
	}
	if waited := time.Since(started); waited > 10*time.Second {
		t.Fatalf("WITHDRAWN did not end polling (waited %s)", waited)
	}
}

// The offline fallback answers a gateway that could not be asked, never one that said WITHDRAWN.
func TestRequireApprovalNeverFallsBackOnWithdrawn(t *testing.T) {
	f := newOfflineFixture(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{"nonce": "n1", "status": "PENDING"})
	})
	mux.HandleFunc("/authorize/n1", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]interface{}{"status": string(StatusWithdrawn)})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := mustClient(t, ClientOptions{GatewayURL: srv.URL, Token: "t"})
	res, err := client.RequireApproval(context.Background(), f.action().Display, requireApprovalOpts(f, t, true))
	if err != nil || res.Status != StatusWithdrawn {
		t.Fatalf("got %+v, %v", res, err)
	}
	if f.collected != 0 {
		t.Error("a withdrawn challenge was answered with an offline approval")
	}
	if pending, _ := PendingApprovals(PendingOptions{BundleDir: f.dir}); len(pending) != 0 {
		t.Error("something was buffered")
	}
}

// The fixture's WITHDRAWN answer still carries a receipt that verifies: the status alone refuses.
func TestGuardRefusesAWithdrawnChallenge(t *testing.T) {
	f := newGuardFixture(t)
	f.status = string(StatusWithdrawn)
	guard, err := NewApprovalGuard(f.client, f.opts, func(context.Context, map[string]interface{}) (string, error) {
		t.Fatal("executed a withdrawn approval")
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = guard(context.Background(), f.params)
	var refused *ApprovalGuardError
	if !errors.As(err, &refused) || refused.Status != string(StatusWithdrawn) {
		t.Fatalf("expected a WITHDRAWN guard refusal, got %v", err)
	}
	for _, e := range f.events {
		if e == "consume" || e == "dispatch" {
			t.Fatalf("a withdrawn approval reached %s: %v", e, f.events)
		}
	}
}

// Withdrawn between the approving poll and redemption: the gateway refuses the Consume, the tool does
// not run, and the cause reaches the guard's caller.
func TestGuardSurfacesARefusedConsume(t *testing.T) {
	v := loadAuthorizationRefusalVectors(t)
	f := newGuardFixture(t)
	inner := f.client.http.Transport
	f.client = mustClient(t, ClientOptions{GatewayURL: "https://gateway.example", Token: "test-token",
		HTTPClient: &http.Client{Transport: guardTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/authorize/verify" {
				return inner.RoundTrip(req)
			}
			header := http.Header{}
			header.Set(v.Header, "withdrawn")
			return &http.Response{StatusCode: http.StatusConflict, Header: header, Body: io.NopCloser(strings.NewReader(publicErrorEnvelope))}, nil
		})},
	})
	guard, err := NewApprovalGuard(f.client, f.opts, func(context.Context, map[string]interface{}) (string, error) {
		t.Fatal("executed after a refused Consume")
		return "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = guard(context.Background(), f.params)
	var refused *GatewayRefusedError
	if !errors.As(err, &refused) || refused.Refusal != "withdrawn" || refused.StatusCode != http.StatusConflict {
		t.Fatalf("expected the gateway's withdrawn refusal, got %v", err)
	}
	for _, e := range f.events {
		if e == "dispatch" {
			t.Fatal("reported an unexecuted tool")
		}
	}
}
