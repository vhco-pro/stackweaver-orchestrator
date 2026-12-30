// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/crypto"
	"github.com/michielvha/stackweaver/core/models"
	"github.com/redis/go-redis/v9"
)

const (
	exchangeVerifier = "exchange-test-verifier-0123456789-0123456789-0123456789"
	exchangeRedirect = "http://localhost:10000/login"
)

var exchangeKey = []byte("exchange-test-encryption-key-32b")

// recordingTokens answers every exchange with a fixed token and records whom it was minted for.
type recordingTokens struct {
	mu     sync.Mutex
	minted []uuid.UUID
}

func (r *recordingTokens) CreateUserToken(userID uuid.UUID, _ string, _ *time.Time) (*models.APIKey, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.minted = append(r.minted, userID)
	return &models.APIKey{}, "tfe-test", nil
}

func exchangeChallenge() string {
	sum := sha256.Sum256([]byte(exchangeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func newExchangeHandler(t *testing.T) (*OAuthLoginHandler, *recordingTokens, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	tokens := &recordingTokens{}
	return &OAuthLoginHandler{apiKeyService: tokens, redis: client, codeKeys: crypto.FixedSigningKey(loginCodeKey(exchangeKey))}, tokens, mr
}

func postExchange(h *OAuthLoginHandler, code string) *httptest.ResponseRecorder {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/token", h.Token)
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"code_verifier": {exchangeVerifier}, "redirect_uri": {exchangeRedirect},
	}
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func wantInvalidGrant(t *testing.T, w *httptest.ResponseRecorder, tokens *recordingTokens) {
	t.Helper()
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Errorf("exchange answered %d %s, want 400 invalid_grant", w.Code, w.Body)
	}
	if len(tokens.minted) != 0 {
		t.Errorf("a token was created for %v", tokens.minted)
	}
}

// TestTokenRefusesACodeTheAPIDidNotStore: a complete, well-formed code entry that MintCode did not
// write is not exchanged.
func TestTokenRefusesACodeTheAPIDidNotStore(t *testing.T) {
	h, tokens, mr := newExchangeHandler(t)
	raw, err := json.Marshal(map[string]string{
		"user_id": uuid.NewString(), "code_challenge": exchangeChallenge(),
		"redirect_uri": exchangeRedirect, "client_id": oauthClientID,
	})
	if err != nil {
		t.Fatalf("marshalling the entry: %v", err)
	}
	if err := mr.Set(oauthCodeKeyPrefix+"plain", string(raw)); err != nil {
		t.Fatalf("storing the entry: %v", err)
	}
	wantInvalidGrant(t, postExchange(h, "plain"), tokens)
}

func exchangeEntry(code string) storedAuthCode {
	return storedAuthCode{
		Code: code, UserID: uuid.NewString(), CodeChallenge: exchangeChallenge(),
		RedirectURI: exchangeRedirect, ClientID: oauthClientID,
		ExpiresAt: time.Now().Add(oauthCodeTTL).Unix(),
	}
}

func TestTokenExchangesAStoredCodeOnce(t *testing.T) {
	h, tokens, mr := newExchangeHandler(t)
	entry := exchangeEntry("issued")
	// Sealed under a key derived again from the same ENCRYPTION_KEY, as another replica would.
	sealed, err := sealLoginCode(crypto.FixedSigningKey(loginCodeKey(exchangeKey)), entry)
	if err != nil {
		t.Fatalf("sealing: %v", err)
	}
	if err := mr.Set(oauthCodeKeyPrefix+"issued", sealed); err != nil {
		t.Fatalf("storing the entry: %v", err)
	}
	w := postExchange(h, "issued")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "tfe-test") {
		t.Fatalf("exchange answered %d %s, want 200 with the token", w.Code, w.Body)
	}
	if len(tokens.minted) != 1 || tokens.minted[0].String() != entry.UserID {
		t.Fatalf("tokens created for %v, want one for %s", tokens.minted, entry.UserID)
	}
	tokens.minted = nil
	wantInvalidGrant(t, postExchange(h, "issued"), tokens)
}

func TestTokenRefusesAnEntryThatIsNotTheOneIssued(t *testing.T) {
	mustSeal := func(key []byte, e storedAuthCode) string {
		sealed, err := sealLoginCode(crypto.FixedSigningKey(key), e)
		if err != nil {
			t.Fatalf("sealing: %v", err)
		}
		return sealed
	}
	key := loginCodeKey(exchangeKey)
	expired := exchangeEntry("code")
	expired.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	_, signature, _ := cutLast(mustSeal(key, exchangeEntry("code")), ".")
	otherBody, _, _ := cutLast(mustSeal(key, exchangeEntry("code")), ".")
	emptyKeyMAC := hmac.New(sha256.New, nil)
	emptyKeyMAC.Write([]byte(otherBody))

	for name, sealed := range map[string]string{
		"issued for another code":   mustSeal(key, exchangeEntry("other")),
		"past its expiry":           mustSeal(key, expired),
		"signed under another key":  mustSeal(loginCodeKey([]byte("another-encryption-key-32-bytes!")), exchangeEntry("code")),
		"signed under no key":       otherBody + "." + base64.RawURLEncoding.EncodeToString(emptyKeyMAC.Sum(nil)),
		"another entry's signature": otherBody + "." + signature,
		"no signature":              otherBody,
		"an empty signature":        otherBody + ".",
	} {
		t.Run(name, func(t *testing.T) {
			h, tokens, mr := newExchangeHandler(t)
			if err := mr.Set(oauthCodeKeyPrefix+"code", sealed); err != nil {
				t.Fatalf("storing the entry: %v", err)
			}
			wantInvalidGrant(t, postExchange(h, "code"), tokens)
		})
	}
}

// TestLoginCodeExpiresAtItsExpiry: the entry is good up to its expiry second, not through it.
func TestLoginCodeExpiresAtItsExpiry(t *testing.T) {
	key := crypto.FixedSigningKey(loginCodeKey(exchangeKey))
	entry := exchangeEntry("code")
	sealed, err := sealLoginCode(key, entry)
	if err != nil {
		t.Fatalf("sealing: %v", err)
	}
	expiry := time.Unix(entry.ExpiresAt, 0)
	if _, err := openLoginCode(key, "code", sealed, expiry.Add(-time.Second)); err != nil {
		t.Errorf("a second before its expiry: %v", err)
	}
	if _, err := openLoginCode(key, "code", sealed, expiry); err == nil {
		t.Error("the entry still opens at its expiry")
	}
}

// TestTokenReportsAnUnreadableStore: a Redis failure is the server's error, not a bad code.
func TestTokenReportsAnUnreadableStore(t *testing.T) {
	h, tokens, mr := newExchangeHandler(t)
	mr.SetError("LOADING Redis is loading the dataset in memory")
	w := postExchange(h, "code")
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") {
		t.Errorf("exchange answered %d %s, want 500 server_error", w.Code, w.Body)
	}
	if len(tokens.minted) != 0 {
		t.Errorf("a token was created for %v", tokens.minted)
	}
}

// meetAfterFirst holds each of the first two commands that name a login code, once Redis has answered
// it, until the other one has been answered too.
type meetAfterFirst struct {
	seen atomic.Int32
	both sync.WaitGroup
}

func (*meetAfterFirst) DialHook(next redis.DialHook) redis.DialHook { return next }

func (*meetAfterFirst) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (m *meetAfterFirst) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if m.seen.Add(1) <= 2 {
			m.both.Done()
			m.both.Wait()
		}
		return err
	}
}

// TestTokenExchangesACodeOnceWhenTwoRace: two exchanges that both reach Redis before either goes on
// create one token between them.
func TestTokenExchangesACodeOnceWhenTwoRace(t *testing.T) {
	h, tokens, mr := newExchangeHandler(t)
	storeEntry(t, mr, "raced")
	meet := &meetAfterFirst{}
	meet.both.Add(2)
	h.redis.AddHook(meet)

	var replies [2]*httptest.ResponseRecorder
	var done sync.WaitGroup
	for i := range replies {
		done.Go(func() { replies[i] = postExchange(h, "raced") })
	}
	done.Wait()
	won, lost := replies[0], replies[1]
	if won.Code != http.StatusOK {
		won, lost = lost, won
	}
	if won.Code != http.StatusOK || lost.Code != http.StatusBadRequest || !strings.Contains(lost.Body.String(), `"invalid_grant"`) {
		t.Errorf("the exchanges answered %d and %d %s, want 200 and 400 invalid_grant", won.Code, lost.Code, lost.Body.String())
	}
	if len(tokens.minted) != 1 {
		t.Errorf("%d tokens were created, want 1", len(tokens.minted))
	}
}

func storeEntry(t *testing.T, mr *miniredis.Miniredis, code string) {
	t.Helper()
	sealed, err := sealLoginCode(crypto.FixedSigningKey(loginCodeKey(exchangeKey)), exchangeEntry(code))
	if err != nil {
		t.Fatalf("sealing: %v", err)
	}
	if err := mr.Set(oauthCodeKeyPrefix+code, sealed); err != nil {
		t.Fatalf("storing the entry: %v", err)
	}
}

// lostReply drops the connection once Redis has answered the first command that names a login code.
// Later connections work.
type lostReply struct {
	net.Conn
	sent bool
	lost *atomic.Bool
}

func (c *lostReply) Write(b []byte) (int, error) {
	c.sent = c.sent || strings.Contains(string(b), oauthCodeKeyPrefix)
	return c.Conn.Write(b)
}

func (c *lostReply) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if !c.sent || c.lost.Swap(true) {
		return n, err
	}
	_ = c.Close()
	return 0, io.EOF
}

// TestTokenReportsALostReply: when Redis takes the code but its answer is lost, the exchange reports
// the server's error. Asking again would find no code and blame the caller.
func TestTokenReportsALostReply(t *testing.T) {
	h, tokens, mr := newExchangeHandler(t)
	storeEntry(t, mr, "lost")
	var lost atomic.Bool
	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			return &lostReply{Conn: conn, lost: &lost}, err
		},
	})
	t.Cleanup(func() { _ = client.Close() })
	h.redis = client
	w := postExchange(h, "lost")
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "server_error") {
		t.Errorf("exchange answered %d %s, want 500 server_error", w.Code, w.Body)
	}
	if mr.Exists(oauthCodeKeyPrefix + "lost") {
		t.Error("Redis still holds the code, so the reply was not the part that was lost")
	}
	if len(tokens.minted) != 0 {
		t.Errorf("a token was created for %v", tokens.minted)
	}
}

// TestTokenLogsAStoreFailureWithoutItsText: the log line of a failed exchange names the kind of
// failure and holds neither the code nor what Redis answered.
func TestTokenLogsAStoreFailureWithoutItsText(t *testing.T) {
	h, _, mr := newExchangeHandler(t)
	mr.SetError("ERR unknown command with args 'secret-code'")
	logged := captureLog(t, func() { postExchange(h, "secret-code") })
	if !strings.Contains(logged, "reading the authorization code from Redis: error reply") {
		t.Errorf("the failure is not in the log: %q", logged)
	}
	if strings.Contains(logged, "secret-code") || strings.Contains(logged, "unknown command") {
		t.Errorf("the log holds the text of the failure: %q", logged)
	}
}

// captureLog returns what the logger writes while run runs. The logger writes to the os.Stdout it
// finds when it is initialized.
func captureLog(t *testing.T, run func()) string {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = write.Close() // closed before the read on the normal path; a second close is harmless
		_ = read.Close()
	})
	stdout := os.Stdout
	os.Stdout = write
	logger.Init("info")
	defer func() {
		os.Stdout = stdout
		logger.Init("info")
	}()
	run()
	_ = write.Close()
	out, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestLoginStoreFailureNamesNoServerText: the log names the kind of failure, never the text Redis
// answered with, which can quote the command and so the code.
func TestLoginStoreFailureNamesNoServerText(t *testing.T) {
	h, _, mr := newExchangeHandler(t)
	mr.SetError("ERR unknown command 'getdel' with args 'secret-code'")
	_, replyErr := h.redis.GetDel(context.Background(), "secret-code").Result()
	for want, err := range map[string]error{
		"error reply":       replyErr,
		"timeout":           context.DeadlineExceeded,
		"request canceled":  context.Canceled,
		"connection failed": errors.New("dial tcp secret-code"),
	} {
		if got := loginStoreFailure(err); got != want {
			t.Errorf("loginStoreFailure(%v) = %q, want %q", err, got, want)
		}
	}
}

// TestLoginCodeKeyIgnoresAKnownKey: the all-zero development key derives nothing anyone could
// compute, and a missing one does not sign under an empty key.
func TestLoginCodeKeyIgnoresAKnownKey(t *testing.T) {
	for name, encryptionKey := range map[string][]byte{"all zero": make([]byte, 32), "missing": nil} {
		t.Run(name, func(t *testing.T) {
			key := loginCodeKey(encryptionKey)
			if len(key) != 32 || allZero(key) {
				t.Fatalf("got an unusable key of %d bytes", len(key))
			}
			if string(key) == string(loginCodeKey(encryptionKey)) {
				t.Error("two calls agree on the key, so it can be computed")
			}
		})
	}
}
