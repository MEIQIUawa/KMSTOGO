package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	authCookieName    = "kmsd_session"
	sessionTTL        = 12 * time.Hour
	pbkdf2Iterations  = 210000
	pbkdf2KeyLen      = 32
	minPasswordLen    = 10
	maxPasswordLen    = 128
	powDifficulty     = 4 // leading zero hex chars (16 bits of work)
	powTTL            = 3 * time.Minute
	maxLoginFailures  = 5
	lockoutDuration   = 3 * time.Minute
	loginWindow       = 5 * time.Minute
	maxLoginPerWindow = 20
	totpPeriod        = 30
	totpIssuer        = "KMS TO GO"
	defaultOperator   = "admin"
	defaultPassword   = "Admin@123456"
)

// authData is the persisted state of the single operator account.
type authData struct {
	Username           string    `json:"username"`
	PasswordHash       string    `json:"password_hash"`
	PasswordSalt       string    `json:"password_salt"`
	PasswordIterations int       `json:"password_iterations"`
	MustChangePassword bool      `json:"must_change_password"`
	TOTPSecret         string    `json:"totp_secret,omitempty"`
	TOTPEnabled        bool      `json:"totp_enabled"`
	TOTPLastStep       int64     `json:"totp_last_step,omitempty"`
	PendingTOTPSecret  string    `json:"pending_totp_secret,omitempty"`
	FailedAttempts     int       `json:"failed_attempts"`
	LockedUntil        time.Time `json:"locked_until,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type authSession struct {
	Token     string
	CSRF      string
	Username  string
	CreatedAt time.Time
	ExpiresAt time.Time
	LastSeen  time.Time
}

// AuthManager owns the operator account, sessions, PoW challenges and TOTP.
type AuthManager struct {
	mu         sync.Mutex
	path       string
	data       authData
	secret     []byte
	sessions   map[string]*authSession
	usedTokens map[string]time.Time
	loginHits  map[string][]time.Time
	logf       *log.Logger
}

// NewAuthManager loads (or creates) the operator credentials file at path.
func NewAuthManager(path string, logger *log.Logger) (*AuthManager, error) {
	m := &AuthManager{
		path:       path,
		sessions:   make(map[string]*authSession),
		usedTokens: make(map[string]time.Time),
		loginHits:  make(map[string][]time.Time),
		logf:       logger,
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	m.secret = secret

	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &m.data); err != nil {
			return nil, fmt.Errorf("parse auth file %s: %w", path, err)
		}
		if m.data.Username == "" {
			m.data.Username = defaultOperator
		}
		if m.data.PasswordHash == "" || m.data.PasswordSalt == "" {
			return nil, fmt.Errorf("auth file %s is missing password hash", path)
		}
		if m.data.PasswordIterations <= 0 {
			m.data.PasswordIterations = pbkdf2Iterations
		}
	case errors.Is(err, os.ErrNotExist):
		m.data = authData{
			Username:           defaultOperator,
			PasswordIterations: pbkdf2Iterations,
			MustChangePassword: true,
			UpdatedAt:          time.Now(),
		}
		if err := m.setPasswordLocked(defaultPassword); err != nil {
			return nil, err
		}
		if err := m.saveLocked(); err != nil {
			return nil, err
		}
		if logger != nil {
			logger.Printf("initialized operator account %q with default password %q (must change on first login); auth file: %s",
				defaultOperator, defaultPassword, path)
		}
	default:
		return nil, err
	}
	return m, nil
}

func (m *AuthManager) saveLocked() error {
	data, err := json.MarshalIndent(m.data, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(m.path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if err := os.WriteFile(m.path, append(data, '\n'), 0o600); err != nil {
		return err
	}
	_ = os.Chmod(m.path, 0o600)
	return nil
}

func (m *AuthManager) setPasswordLocked(password string) error {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	m.data.PasswordSalt = base64.StdEncoding.EncodeToString(salt)
	m.data.PasswordIterations = pbkdf2Iterations
	m.data.PasswordHash = base64.StdEncoding.EncodeToString(
		pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, pbkdf2KeyLen))
	m.data.UpdatedAt = time.Now()
	return nil
}

func (m *AuthManager) verifyPasswordLocked(password string) bool {
	salt, err := base64.StdEncoding.DecodeString(m.data.PasswordSalt)
	if err != nil {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(m.data.PasswordHash)
	if err != nil {
		return false
	}
	iter := m.data.PasswordIterations
	if iter <= 0 {
		iter = pbkdf2Iterations
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func (m *AuthManager) userViewLocked() map[string]interface{} {
	return map[string]interface{}{
		"username":             m.data.Username,
		"must_change_password": m.data.MustChangePassword,
		"totp_enabled":         m.data.TOTPEnabled,
		"totp_pending":         m.data.PendingTOTPSecret != "",
		"updated_at":           m.data.UpdatedAt,
	}
}

func (m *AuthManager) mustChangePassword() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data.MustChangePassword
}

func randToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *AuthManager) createSessionLocked(username string) *authSession {
	token, err := randToken(32)
	if err != nil {
		token = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	csrf, err := randToken(24)
	if err != nil {
		csrf = token
	}
	now := time.Now()
	s := &authSession{
		Token:     token,
		CSRF:      csrf,
		Username:  username,
		CreatedAt: now,
		ExpiresAt: now.Add(sessionTTL),
		LastSeen:  now,
	}
	m.sessions[token] = s
	return s
}

func (m *AuthManager) dropSessionLocked(token string) {
	delete(m.sessions, token)
}

func (m *AuthManager) dropOtherSessionsLocked(keep string) {
	for t := range m.sessions {
		if t != keep {
			delete(m.sessions, t)
		}
	}
}

func (m *AuthManager) cleanupLocked(now time.Time) {
	for t, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			delete(m.sessions, t)
		}
	}
	for t, exp := range m.usedTokens {
		if now.After(exp) {
			delete(m.usedTokens, t)
		}
	}
}

// sessionFromRequest resolves the HttpOnly session cookie. It returns nil when
// the cookie is missing, unknown or expired.
func (m *AuthManager) sessionFromRequest(r *http.Request) *authSession {
	c, err := r.Cookie(authCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	s, ok := m.sessions[c.Value]
	if !ok {
		return nil
	}
	if now.After(s.ExpiresAt) {
		delete(m.sessions, c.Value)
		return nil
	}
	s.LastSeen = now
	return s
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
		Expires:  time.Now().Add(sessionTTL),
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

func csrfOK(r *http.Request, s *authSession) bool {
	got := r.Header.Get("X-CSRF-Token")
	if got == "" || s == nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) == 1
}

func requestIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ---- Password hashing ----

// pbkdf2SHA256 implements PBKDF2 with HMAC-SHA256 using only the standard
// library (RFC 2898 / RFC 8018).
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	U := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		T := dk[len(dk)-hashLen:]
		copy(U, T)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(U)
			U = U[:0]
			U = prf.Sum(U)
			for x := range U {
				T[x] ^= U[x]
			}
		}
	}
	return dk[:keyLen]
}

func validatePassword(pw, username string) error {
	if len(pw) < minPasswordLen {
		return fmt.Errorf("密码长度至少 %d 位", minPasswordLen)
	}
	if len(pw) > maxPasswordLen {
		return fmt.Errorf("密码长度不能超过 %d 位", maxPasswordLen)
	}
	if strings.EqualFold(pw, username) {
		return errors.New("密码不能与用户名相同")
	}
	var lower, upper, digit, special bool
	for _, c := range pw {
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			special = true
		}
	}
	classes := 0
	for _, ok := range []bool{lower, upper, digit, special} {
		if ok {
			classes++
		}
	}
	if classes < 3 {
		return errors.New("密码需至少包含大写字母、小写字母、数字、特殊字符中的三类")
	}
	return nil
}

// ---- TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30s) ----

func generateTOTP(key []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000)
}

// verifyTOTPCode validates a 6-digit code against the base32 secret within a
// +-1 step window. When rejectReplay is true, steps <= lastStep are refused.
func verifyTOTPCode(secretB32, code string, lastStep int64, rejectReplay bool) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secretB32)))
	if err != nil || len(key) == 0 {
		return 0, false
	}
	nowStep := time.Now().Unix() / totpPeriod
	for _, d := range []int64{0, -1, 1} {
		step := nowStep + d
		if step < 0 {
			continue
		}
		expected := generateTOTP(key, step)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			if rejectReplay && step <= lastStep {
				return 0, false
			}
			return step, true
		}
	}
	return 0, false
}

func newTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

func totpURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", fmt.Sprintf("%d", totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// ---- Offline (network-free) proof-of-work challenge ----

type powPayload struct {
	V int    `json:"v"`
	N string `json:"n"`
	E int64  `json:"e"`
	D int    `json:"d"`
	I string `json:"i"`
}

func (m *AuthManager) ipHash(ip string) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte("kmsd-pow-ip:" + ip))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func (m *AuthManager) signPayload(payload []byte) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte("kmsd-pow-token:"))
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// issueChallengeLocked creates a signed, IP-bound, single-use challenge.
func (m *AuthManager) issueChallengeLocked(ip string) (string, int, int, error) {
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", 0, 0, err
	}
	p := powPayload{
		V: 1,
		N: hex.EncodeToString(idBytes),
		E: time.Now().Add(powTTL).Unix(),
		D: powDifficulty,
		I: m.ipHash(ip),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", 0, 0, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw) + "." + m.signPayload(raw)
	return token, p.D, int(powTTL.Seconds()), nil
}

// verifyChallengeLocked checks the signed token, expiry, IP binding, proof of
// work and single-use property. On success the token id is marked used.
func (m *AuthManager) verifyChallengeLocked(token, nonce, ip string) error {
	if token == "" || nonce == "" {
		return errors.New("缺少人机验证信息")
	}
	if len(nonce) > 128 {
		return errors.New("人机验证参数无效")
	}
	for i := 0; i < len(nonce); i++ {
		if nonce[i] < 0x21 || nonce[i] > 0x7e {
			return errors.New("人机验证参数无效")
		}
	}
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 {
		return errors.New("人机验证令牌无效")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("人机验证令牌无效")
	}
	expectedSig := m.signPayload(raw)
	if subtle.ConstantTimeCompare([]byte(expectedSig), []byte(parts[1])) != 1 {
		return errors.New("人机验证令牌签名无效")
	}
	var p powPayload
	if err := json.Unmarshal(raw, &p); err != nil || p.V != 1 {
		return errors.New("人机验证令牌无效")
	}
	now := time.Now()
	if now.Unix() > p.E {
		return errors.New("人机验证已过期，请重试")
	}
	if p.I != m.ipHash(ip) {
		return errors.New("人机验证与当前网络不匹配，请刷新页面重试")
	}
	if _, used := m.usedTokens[p.N]; used {
		return errors.New("人机验证已使用，请重试")
	}
	if p.D < 1 || p.D > 8 {
		return errors.New("人机验证令牌无效")
	}
	sum := sha256.Sum256([]byte(token + ":" + nonce))
	digest := hex.EncodeToString(sum[:])
	prefix := strings.Repeat("0", p.D)
	if !strings.HasPrefix(digest, prefix) {
		return errors.New("人机验证未通过")
	}
	m.usedTokens[p.N] = time.Unix(p.E, 0)
	return nil
}

func (m *AuthManager) allowLoginLocked(ip string) (bool, int) {
	now := time.Now()
	hits := m.loginHits[ip]
	keep := hits[:0]
	for _, t := range hits {
		if now.Sub(t) < loginWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) >= maxLoginPerWindow {
		m.loginHits[ip] = keep
		retry := int((loginWindow - now.Sub(keep[0])).Seconds()) + 1
		return false, retry
	}
	keep = append(keep, now)
	m.loginHits[ip] = keep
	return true, 0
}

func (m *AuthManager) registerFailureLocked() {
	m.data.FailedAttempts++
	if m.data.FailedAttempts >= maxLoginFailures {
		lock := lockoutDuration
		extra := m.data.FailedAttempts - maxLoginFailures
		for i := 0; i < extra && lock < 30*time.Minute; i++ {
			lock *= 2
		}
		if lock > 30*time.Minute {
			lock = 30 * time.Minute
		}
		m.data.LockedUntil = time.Now().Add(lock)
	}
	_ = m.saveLocked()
}

func (m *AuthManager) resetFailuresLocked() {
	if m.data.FailedAttempts != 0 || !m.data.LockedUntil.IsZero() {
		m.data.FailedAttempts = 0
		m.data.LockedUntil = time.Time{}
		_ = m.saveLocked()
	}
}

// ---- HTTP handlers ----

func decodeBody(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return errors.New("请求体不是有效的 JSON")
	}
	return nil
}

func (a *App) handleAuthChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET/POST 请求")
		return
	}
	auth := a.auth
	auth.mu.Lock()
	token, difficulty, expiresIn, err := auth.issueChallengeLocked(requestIP(r))
	auth.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "challenge_failed", "生成人机验证失败")
		return
	}
	writeJSON(w, map[string]interface{}{
		"challenge_token": token,
		"difficulty":      difficulty,
		"algorithm":       "sha256",
		"expires_in":      expiresIn,
	})
}

func (a *App) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET 请求")
		return
	}
	auth := a.auth
	sess := auth.sessionFromRequest(r)
	auth.mu.Lock()
	defer auth.mu.Unlock()
	view := auth.userViewLocked()
	if sess == nil {
		writeJSON(w, map[string]interface{}{
			"authenticated": false,
			"totp_enabled":  auth.data.TOTPEnabled,
		})
		return
	}
	view["authenticated"] = true
	view["csrf_token"] = sess.CSRF
	writeJSON(w, view)
}

func (a *App) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST 请求")
		return
	}
	var req struct {
		Username       string `json:"username"`
		Password       string `json:"password"`
		TOTP           string `json:"totp"`
		ChallengeToken string `json:"challenge_token"`
		Nonce          string `json:"nonce"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	ip := requestIP(r)
	auth := a.auth

	auth.mu.Lock()
	defer auth.mu.Unlock()
	now := time.Now()
	auth.cleanupLocked(now)

	if ok, retry := auth.allowLoginLocked(ip); !ok {
		writeJSONStatus(w, http.StatusTooManyRequests, map[string]interface{}{
			"error":       "登录请求过于频繁，请稍后再试",
			"code":        "rate_limited",
			"retry_after": retry,
		})
		return
	}
	if err := auth.verifyChallengeLocked(req.ChallengeToken, req.Nonce, ip); err != nil {
		writeError(w, http.StatusBadRequest, "captcha_invalid", err.Error())
		return
	}

	// Expired lockouts start a fresh counter.
	if !auth.data.LockedUntil.IsZero() && now.After(auth.data.LockedUntil) {
		auth.data.FailedAttempts = 0
		auth.data.LockedUntil = time.Time{}
		_ = auth.saveLocked()
	}
	if !auth.data.LockedUntil.IsZero() && now.Before(auth.data.LockedUntil) {
		retry := int(auth.data.LockedUntil.Sub(now).Seconds()) + 1
		writeJSONStatus(w, http.StatusTooManyRequests, map[string]interface{}{
			"error":       fmt.Sprintf("登录失败次数过多，请在 %d 秒后重试", retry),
			"code":        "account_locked",
			"retry_after": retry,
		})
		return
	}

	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(auth.data.Username)) == 1
	passOK := auth.verifyPasswordLocked(req.Password)
	if !userOK || !passOK {
		auth.registerFailureLocked()
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "用户名或密码错误")
		return
	}

	if auth.data.TOTPEnabled {
		code := strings.TrimSpace(req.TOTP)
		if code == "" {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]interface{}{
				"error": "请输入两步验证动态码",
				"code":  "totp_required",
			})
			return
		}
		step, ok := verifyTOTPCode(auth.data.TOTPSecret, code, auth.data.TOTPLastStep, true)
		if !ok {
			auth.registerFailureLocked()
			writeError(w, http.StatusUnauthorized, "invalid_totp", "两步验证动态码错误或已使用")
			return
		}
		auth.data.TOTPLastStep = step
	}

	auth.data.FailedAttempts = 0
	auth.data.LockedUntil = time.Time{}
	_ = auth.saveLocked()
	sess := auth.createSessionLocked(auth.data.Username)
	setSessionCookie(w, r, sess.Token)

	view := auth.userViewLocked()
	view["authenticated"] = true
	view["csrf_token"] = sess.CSRF
	writeJSON(w, map[string]interface{}{
		"ok":   true,
		"user": view,
	})
}

func (a *App) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST 请求")
		return
	}
	sess := a.auth.sessionFromRequest(r)
	if sess != nil {
		if !csrfOK(r, sess) {
			writeError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败，请刷新页面重试")
			return
		}
		a.auth.mu.Lock()
		a.auth.dropSessionLocked(sess.Token)
		a.auth.mu.Unlock()
	}
	clearSessionCookie(w, r)
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *App) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST 请求")
		return
	}
	sess := a.auth.sessionFromRequest(r)
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
		return
	}
	if !csrfOK(r, sess) {
		writeError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败，请刷新页面重试")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	auth := a.auth
	auth.mu.Lock()
	defer auth.mu.Unlock()
	if !auth.verifyPasswordLocked(req.CurrentPassword) {
		writeError(w, http.StatusBadRequest, "invalid_current_password", "当前密码不正确")
		return
	}
	if req.NewPassword == req.CurrentPassword {
		writeError(w, http.StatusBadRequest, "weak_password", "新密码不能与当前密码相同")
		return
	}
	if err := validatePassword(req.NewPassword, auth.data.Username); err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := auth.setPasswordLocked(req.NewPassword); err != nil {
		writeError(w, http.StatusInternalServerError, "password_save_failed", "保存新密码失败")
		return
	}
	auth.data.MustChangePassword = false
	if err := auth.saveLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "password_save_failed", "保存新密码失败")
		return
	}
	// Invalidate all existing sessions and issue a fresh one for this client.
	auth.sessions = make(map[string]*authSession)
	sess = auth.createSessionLocked(auth.data.Username)
	setSessionCookie(w, r, sess.Token)

	view := auth.userViewLocked()
	view["authenticated"] = true
	view["csrf_token"] = sess.CSRF
	writeJSON(w, map[string]interface{}{"ok": true, "user": view})
}

func (a *App) handleAuthForceChange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST 请求")
		return
	}
	sess := a.auth.sessionFromRequest(r)
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
		return
	}
	if !csrfOK(r, sess) {
		writeError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败，请刷新页面重试")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	auth := a.auth
	auth.mu.Lock()
	defer auth.mu.Unlock()
	if auth.data.MustChangePassword {
		writeError(w, http.StatusForbidden, "password_change_required", "请先修改密码")
		return
	}
	auth.data.MustChangePassword = req.Enabled
	auth.data.UpdatedAt = time.Now()
	if err := auth.saveLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "保存失败")
		return
	}
	view := auth.userViewLocked()
	view["authenticated"] = true
	view["csrf_token"] = sess.CSRF
	writeJSON(w, map[string]interface{}{"ok": true, "user": view})
}

func (a *App) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST 请求")
		return
	}
	sess := a.auth.sessionFromRequest(r)
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
		return
	}
	if !csrfOK(r, sess) {
		writeError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败，请刷新页面重试")
		return
	}
	auth := a.auth
	auth.mu.Lock()
	defer auth.mu.Unlock()
	if auth.data.MustChangePassword {
		writeError(w, http.StatusForbidden, "password_change_required", "请先修改密码")
		return
	}
	secret, err := newTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "totp_failed", "生成两步验证密钥失败")
		return
	}
	auth.data.PendingTOTPSecret = secret
	if err := auth.saveLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "保存失败")
		return
	}
	writeJSON(w, map[string]interface{}{
		"secret":      secret,
		"otpauth_uri": totpURI(totpIssuer, auth.data.Username, secret),
		"issuer":      totpIssuer,
		"account":     auth.data.Username,
		"digits":      6,
		"period":      totpPeriod,
		"algorithm":   "SHA1",
	})
}

func (a *App) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST 请求")
		return
	}
	sess := a.auth.sessionFromRequest(r)
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
		return
	}
	if !csrfOK(r, sess) {
		writeError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败，请刷新页面重试")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	auth := a.auth
	auth.mu.Lock()
	defer auth.mu.Unlock()
	if auth.data.MustChangePassword {
		writeError(w, http.StatusForbidden, "password_change_required", "请先修改密码")
		return
	}
	if auth.data.PendingTOTPSecret == "" {
		writeError(w, http.StatusBadRequest, "totp_not_setup", "请先生成两步验证密钥")
		return
	}
	_, ok := verifyTOTPCode(auth.data.PendingTOTPSecret, req.Code, 0, false)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_totp", "动态码错误，请检查设备时间后重试")
		return
	}
	auth.data.TOTPSecret = auth.data.PendingTOTPSecret
	auth.data.PendingTOTPSecret = ""
	auth.data.TOTPEnabled = true
	auth.data.TOTPLastStep = 0
	auth.data.UpdatedAt = time.Now()
	if err := auth.saveLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "保存失败")
		return
	}
	view := auth.userViewLocked()
	view["authenticated"] = true
	view["csrf_token"] = sess.CSRF
	writeJSON(w, map[string]interface{}{"ok": true, "user": view})
}

func (a *App) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST 请求")
		return
	}
	sess := a.auth.sessionFromRequest(r)
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "请先登录")
		return
	}
	if !csrfOK(r, sess) {
		writeError(w, http.StatusForbidden, "invalid_csrf", "CSRF 校验失败，请刷新页面重试")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	auth := a.auth
	auth.mu.Lock()
	defer auth.mu.Unlock()
	if auth.data.MustChangePassword {
		writeError(w, http.StatusForbidden, "password_change_required", "请先修改密码")
		return
	}
	if !auth.data.TOTPEnabled {
		writeError(w, http.StatusBadRequest, "totp_not_enabled", "两步验证尚未启用")
		return
	}
	if !auth.verifyPasswordLocked(req.Password) {
		writeError(w, http.StatusBadRequest, "invalid_current_password", "当前密码不正确")
		return
	}
	if _, ok := verifyTOTPCode(auth.data.TOTPSecret, req.Code, 0, false); !ok {
		writeError(w, http.StatusBadRequest, "invalid_totp", "动态码错误，请检查设备时间后重试")
		return
	}
	auth.data.TOTPSecret = ""
	auth.data.PendingTOTPSecret = ""
	auth.data.TOTPEnabled = false
	auth.data.TOTPLastStep = 0
	auth.data.UpdatedAt = time.Now()
	if err := auth.saveLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "save_failed", "保存失败")
		return
	}
	view := auth.userViewLocked()
	view["authenticated"] = true
	view["csrf_token"] = sess.CSRF
	writeJSON(w, map[string]interface{}{"ok": true, "user": view})
}
