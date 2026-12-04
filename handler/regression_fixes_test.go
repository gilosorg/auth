package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gilosauth/config"
	"gilosauth/database"
	"gilosauth/handler/client"
	"gilosauth/middleware"
	"gilosauth/storage"
	"gilosauth/utils"
)

func TestRegressionLegalContentTypeAndOTPGeneration(t *testing.T) {
	env := setupHandlerTestEnv(t)

	for _, path := range []string{"/privacy", "/terms"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		env.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("GET %s Content-Type = %q, want text/html prefix", path, ct)
		}
	}

	otp, err := utils.GenerateOTP()
	if err != nil {
		t.Fatalf("GenerateOTP unexpected error: %v", err)
	}
	if len(otp) != 6 {
		t.Fatalf("GenerateOTP length = %d, want 6", len(otp))
	}
}

func TestRegressionLoginMultiMFATOTPError(t *testing.T) {
	env := setupHandlerTestEnv(t)
	user := createTestUser(t, "multimfa1", "ValidPass123!", "active")

	encSecret, err := utils.EncryptTOTPSecret("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("EncryptTOTPSecret: %v", err)
	}
	user.Email = "multimfa@example.com"
	user.EmailVerified = true
	user.MFAEmailEnabled = true
	user.MFATOTPEnabled = true
	user.TOTPSecret = encSecret
	if err := database.DB.Save(&user).Error; err != nil {
		t.Fatalf("update user MFA: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"username":"multimfa1","password":"ValidPass123!","two_step_code":"000000"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("multi-MFA wrong TOTP status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "4 attempts left") {
		t.Fatalf("multi-MFA error = %q, expected TOTP countdown instead of missing session OTP", rec.Body.String())
	}
}

func TestRegressionVerifyOTPThirdAttemptAndBlock(t *testing.T) {
	h := setupExtendedMux(t)
	user := createTestUser(t, "otpuser1", "ValidPass123!", "active")
	user.Email = "otpuser1@example.com"
	user.EmailVerified = true
	user.MFAEmailEnabled = true
	if err := database.DB.Save(&user).Error; err != nil {
		t.Fatalf("update user: %v", err)
	}

	startSessionWithOTP := func(plainOTP string) *http.Cookie {
		req := httptest.NewRequest(http.MethodGet, "/auth/state", nil)
		rec := httptest.NewRecorder()
		sess, err := database.SM.Start(req.Context(), rec, req, nil)
		if err != nil {
			t.Fatalf("SM.Start: %v", err)
		}
		if err := database.SM.SetData(sess, "username", "otpuser1"); err != nil {
			t.Fatalf("SetData username: %v", err)
		}
		_ = database.SM.SetData(sess, "step", "otp")
		_ = database.SM.SetData(sess, "contact_type", "email")
		_ = database.SM.SetData(sess, "contact", "otpuser1@example.com")
		_ = database.SM.SetData(sess, "otp", utils.HashToken(plainOTP))
		_ = database.SM.SetData(sess, "otp_sent_at", time.Now().Format(time.RFC3339))
		_ = database.SM.SetData(sess, "attempts", 0)
		_ = database.SM.SetData(sess, "password_verified", true)
		return rec.Result().Cookies()[0]
	}

	// Valid OTP on the 3rd attempt (after 2 failed tries) must succeed
	c1 := startSessionWithOTP("654321")
	for i, wantMsg := range []string{"2 attempts left", "1 attempt left"} {
		req := httptest.NewRequest(http.MethodPost, "/auth/otp/verify", strings.NewReader(`{"username":"otpuser1","otp":"000000"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(c1)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), wantMsg) {
			t.Fatalf("attempt %d status=%d body=%q, want 400 with %q", i+1, rec.Code, rec.Body.String(), wantMsg)
		}
	}

	reqPass := httptest.NewRequest(http.MethodPost, "/auth/otp/verify", strings.NewReader(`{"username":"otpuser1","otp":"654321"}`))
	reqPass.Header.Set("Content-Type", "application/json")
	reqPass.AddCookie(c1)
	recPass := httptest.NewRecorder()
	h.ServeHTTP(recPass, reqPass)
	if recPass.Code != http.StatusOK {
		t.Fatalf("3rd attempt with valid OTP = %d, want 200: %s", recPass.Code, recPass.Body.String())
	}

	// 3rd wrong attempt blocks immediately with 429 (never "0 attempts left")
	c2 := startSessionWithOTP("111222")
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/auth/otp/verify", strings.NewReader(`{"username":"otpuser1","otp":"000000"}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(c2)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("wrong try %d = %d, want 400", i+1, rec.Code)
		}
	}
	reqBlock := httptest.NewRequest(http.MethodPost, "/auth/otp/verify", strings.NewReader(`{"username":"otpuser1","otp":"000000"}`))
	reqBlock.Header.Set("Content-Type", "application/json")
	reqBlock.AddCookie(c2)
	recBlock := httptest.NewRecorder()
	h.ServeHTTP(recBlock, reqBlock)
	if recBlock.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd wrong OTP attempt = %d, want 429: %s", recBlock.Code, recBlock.Body.String())
	}
}

func TestRegressionUsernameCooldownDoesNotBlockContactAndPasswordUpdateRejectsEmpty(t *testing.T) {
	env := setupHandlerTestEnv(t)
	user := createTestUser(t, "cooluser1", "ValidPass123!", "active")
	cookie, csrfToken, sess := createNativeSessionCookie(t, user.ID)

	// Simulate active 30-day username cooldown block
	if err := database.SM.ApplyBlock(fmt.Sprintf("user:%d:username", user.ID), sess, 30*24*time.Hour, "username"); err != nil {
		t.Fatalf("ApplyBlock username: %v", err)
	}

	// Contact pending endpoint must NOT be blocked by username cooldown
	reqPending := httptest.NewRequest(http.MethodGet, "/profile/contact/pending", nil)
	reqPending.AddCookie(cookie)
	recPending := httptest.NewRecorder()
	env.mux.ServeHTTP(recPending, reqPending)
	if recPending.Code != http.StatusOK {
		t.Fatalf("GET /profile/contact/pending with username cooldown = %d, want 200: %s", recPending.Code, recPending.Body.String())
	}

	// Empty password update must fail closed with 400 instead of silently succeeding
	mux := http.NewServeMux()
	mux.HandleFunc("POST /profile/password", middleware.RequireCookieToken(PasswordUpdateHandler))
	wrapped := middleware.CSRFMiddleware(mux)

	form := url.Values{"password": {""}, "confirm_password": {""}}
	reqPw := httptest.NewRequest(http.MethodPost, "/profile/password", strings.NewReader(form.Encode()))
	reqPw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPw.Header.Set("X-CSRF-Token", csrfToken)
	reqPw.AddCookie(cookie)
	recPw := httptest.NewRecorder()
	wrapped.ServeHTTP(recPw, reqPw)
	if recPw.Code != http.StatusBadRequest {
		t.Fatalf("POST /profile/password empty = %d, want 400: %s", recPw.Code, recPw.Body.String())
	}
}

func TestRegressionClientAPIPasswordJSONTerminateAndTOTPFailClosed(t *testing.T) {
	h := setupExtendedMux(t)
	user := createTestUser(t, "clientsec1", "ValidPass123!", "active")
	cookie, csrfToken, _ := createNativeSessionCookie(t, user.ID)

	// Create confidential client and mint real OAuth access token
	c := database.Client{
		Name:         "Regression OAuth Client",
		UserID:       user.ID,
		Type:         "public",
		RedirectURIs: "https://client.example.com/cb",
		Scopes:       "openid,profile",
	}
	if err := database.DB.Create(&c).Error; err != nil {
		t.Fatalf("create client: %v", err)
	}
	accessToken, _ := issueAuthorizationCodeTokens(t, h, cookie, csrfToken, c, "", "https://client.example.com/cb", "openid profile")

	// Mount client API endpoints behind RequireAccessToken
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("POST /api/sessions/terminate", middleware.RequireAccessToken(client.TerminateSessionHandler))
	apiMux.HandleFunc("POST /api/profile/password", middleware.RequireAccessToken(client.PasswordUpdateHandler))
	apiMux.HandleFunc("POST /api/profile/delete", middleware.RequireAccessToken(client.DeleteAccountHandler))
	apiMux.HandleFunc("POST /api/profile/totp/disable", middleware.RequireAccessToken(client.TOTPDisableHandler))
	apiMux.HandleFunc("GET /api/totp/list", middleware.RequireAccessToken(client.ListTOTPsHandler))

	// 1. Missing X-Current-Password rejected on sensitive client profile endpoints
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/profile/password", `{"password":"NewPass123!","confirm_password":"NewPass123!"}`},
		{"/api/profile/delete", `{"reason":"privacy"}`},
		{"/api/profile/totp/disable", `{}`},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		apiMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "password_required") {
			t.Fatalf("%s without X-Current-Password = %d %q, want 400 password_required", tc.path, rec.Code, rec.Body.String())
		}
	}

	// 2. JSON body session termination succeeds on client API
	_, _, targetSess := createNativeSessionCookie(t, user.ID)
	termReq := httptest.NewRequest(http.MethodPost, "/api/sessions/terminate", strings.NewReader(fmt.Sprintf(`{"session_id": %d}`, targetSess.ID)))
	termReq.Header.Set("Authorization", "Bearer "+accessToken)
	termReq.Header.Set("Content-Type", "application/json")
	termRec := httptest.NewRecorder()
	apiMux.ServeHTTP(termRec, termReq)
	if termRec.Code != http.StatusOK {
		t.Fatalf("POST /api/sessions/terminate JSON = %d, want 200: %s", termRec.Code, termRec.Body.String())
	}

	// 3. ListTOTPsHandler fails closed with 500 when secret cannot be decrypted
	if err := database.DB.Create(&database.TOTPSecret{
		UserID:    user.ID,
		UUID:      "11111111-1111-4111-8111-111111111111",
		Secret:    "corrupted-non-aes-ciphertext",
		Label:     "Broken",
		Algorithm: "SHA1",
		Digits:    6,
		Period:    30,
	}).Error; err != nil {
		t.Fatalf("create corrupt totp: %v", err)
	}
	listReq := httptest.NewRequest(http.MethodGet, "/api/totp/list", nil)
	listReq.Header.Set("Authorization", "Bearer "+accessToken)
	listRec := httptest.NewRecorder()
	apiMux.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusInternalServerError {
		t.Fatalf("GET /api/totp/list corrupt ciphertext = %d, want 500: %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), "corrupted-non-aes-ciphertext") {
		t.Fatalf("GET /api/totp/list leaked ciphertext in response")
	}

	_ = config.AppName
}

func TestRegressionAuthTargetAppNameAndOAuthTOTPResume(t *testing.T) {
	env := setupHandlerTestEnv(t)
	user := createTestUser(t, "totpresume1", "ValidPass123!", "active")

	encSecret, err := utils.EncryptTOTPSecret("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatalf("EncryptTOTPSecret: %v", err)
	}
	user.MFATOTPEnabled = true
	user.TOTPSecret = encSecret
	if err := database.DB.Save(&user).Error; err != nil {
		t.Fatalf("save user mfa: %v", err)
	}

	appClient := database.Client{
		UserID:       user.ID,
		Type:         "public",
		Name:         "Acme Music",
		Icon:         "/media/client/icon/99_logo.png",
		RedirectURIs: "myapp://callback,https://acme.example.com/cb",
		Scopes:       "openid,profile",
	}
	if err := database.DB.Create(&appClient).Error; err != nil {
		t.Fatalf("create client: %v", err)
	}
	clientIDStr := fmt.Sprint(appClient.ID)

	authH := AuthHandler(env.tmpls)

	validTarget := url.QueryEscape("/o/authorize?client_id=" + clientIDStr + "&redirect_uri=" + url.QueryEscape("myapp://callback"))
	reqValid := httptest.NewRequest(http.MethodGet, "/?target="+validTarget, nil)
	recValid := httptest.NewRecorder()
	authH.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("GET / valid target = %d, want 200", recValid.Code)
	}
	if !strings.Contains(recValid.Body.String(), `const serverTargetAppName = "Acme Music";`) {
		t.Fatalf("expected valid target to resolve serverTargetAppName = Acme Music")
	}
	if !strings.Contains(recValid.Body.String(), `const serverTargetAppIcon = "/media/client/icon/99_logo.png";`) {
		t.Fatalf("expected valid target to resolve serverTargetAppIcon")
	}

	unregisteredTarget := url.QueryEscape("/o/authorize?client_id=" + clientIDStr + "&redirect_uri=" + url.QueryEscape("https://evil.example.com/cb"))
	reqBadRedir := httptest.NewRequest(http.MethodGet, "/?target="+unregisteredTarget, nil)
	recBadRedir := httptest.NewRecorder()
	authH.ServeHTTP(recBadRedir, reqBadRedir)
	if recBadRedir.Code != http.StatusOK {
		t.Fatalf("GET / invalid redirect target = %d, want 200", recBadRedir.Code)
	}
	if strings.Contains(recBadRedir.Body.String(), "Acme Music") || strings.Contains(recBadRedir.Body.String(), "99_logo.png") {
		t.Fatalf("unregistered redirect_uri must not leak client name or icon")
	}

	cookie, csrfTok, _ := createNativeSessionCookie(t, user.ID)
	authPath := "/o/authorize?client_id=" + url.QueryEscape(clientIDStr) +
		"&redirect_uri=" + url.QueryEscape("myapp://callback") +
		"&response_type=code&scope=openid+profile&state=test-state-123" +
		"&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
	form := url.Values{
		"csrf_token": {csrfTok},
		"approve":    {"true"},
		"totp_code":  {"000000"},
	}
	postReq := httptest.NewRequest(http.MethodPost, authPath, strings.NewReader(form.Encode()))
	postReq.AddCookie(cookie)
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRec := httptest.NewRecorder()
	env.mux.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /o/authorize wrong TOTP = %d, want 200: %s", postRec.Code, postRec.Body.String())
	}
	if !strings.Contains(postRec.Body.String(), "const startOnTOTP = true;") {
		t.Fatalf("POST /o/authorize failed TOTP should resume directly on Step 2 (startOnTOTP = true)")
	}
}

func makeMultipartAvatarRequest(t *testing.T, path string, payload []byte) (*http.Request, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("icon", "avatar.jpg")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(payload); err != nil {
		t.Fatalf("Write part: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req, writer.FormDataContentType()
}

func makeSampleJPEG(t *testing.T, shade uint8) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 12, 12))
	for y := 0; y < 12; y++ {
		for x := 0; x < 12; x++ {
			img.Set(x, y, color.RGBA{R: shade, G: 120, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestRegressionMediaR2UploadServeRotateAndPurge(t *testing.T) {
	env := setupHandlerTestEnv(t)
	user := createTestUser(t, "mediauser1", "ValidPass123!", "active")
	cookie, csrfTok, _ := createNativeSessionCookie(t, user.ID)

	// Reject non-JPEG avatar upload
	badReq, _ := makeMultipartAvatarRequest(t, "/profile/icon", []byte("not-a-jpeg"))
	badReq.AddCookie(cookie)
	badReq.Header.Set("X-CSRF-Token", csrfTok)
	badRec := httptest.NewRecorder()
	env.mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /profile/icon invalid payload = %d, want 400: %s", badRec.Code, badRec.Body.String())
	}

	// Upload first avatar via session endpoint
	req1, _ := makeMultipartAvatarRequest(t, "/profile/icon", makeSampleJPEG(t, 40))
	req1.AddCookie(cookie)
	req1.Header.Set("X-CSRF-Token", csrfTok)
	rec1 := httptest.NewRecorder()
	env.mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("POST /profile/icon upload 1 = %d, want 200: %s", rec1.Code, rec1.Body.String())
	}
	var res1 map[string]interface{}
	if err := json.Unmarshal(rec1.Body.Bytes(), &res1); err != nil {
		t.Fatalf("unmarshal upload 1: %v", err)
	}
	iconURL1, _ := res1["icon_url"].(string)
	if !strings.HasPrefix(iconURL1, "/media/user/icon/") {
		t.Fatalf("unexpected icon_url %q", iconURL1)
	}

	// GET & HEAD & 304 & Range via /media/
	getReq := httptest.NewRequest(http.MethodGet, iconURL1, nil)
	getRec := httptest.NewRecorder()
	env.mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || getRec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("GET %s = %d (ct=%q), want 200 image/jpeg", iconURL1, getRec.Code, getRec.Header().Get("Content-Type"))
	}
	etag := getRec.Header().Get("ETag")
	if etag == "" {
		t.Fatalf("expected non-empty ETag from MediaHandler")
	}

	headReq := httptest.NewRequest(http.MethodHead, iconURL1, nil)
	headRec := httptest.NewRecorder()
	env.mux.ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD %s = %d body=%d, want 200 empty body", iconURL1, headRec.Code, headRec.Body.Len())
	}

	condReq := httptest.NewRequest(http.MethodGet, iconURL1, nil)
	condReq.Header.Set("If-None-Match", etag)
	condRec := httptest.NewRecorder()
	env.mux.ServeHTTP(condRec, condReq)
	if condRec.Code != http.StatusNotModified {
		t.Fatalf("conditional GET If-None-Match = %d, want 304", condRec.Code)
	}

	rangeReq := httptest.NewRequest(http.MethodGet, iconURL1, nil)
	rangeReq.Header.Set("Range", "bytes=0-15")
	rangeRec := httptest.NewRecorder()
	env.mux.ServeHTTP(rangeRec, rangeReq)
	if rangeRec.Code != http.StatusPartialContent || rangeRec.Body.Len() != 16 {
		t.Fatalf("ranged GET = %d len=%d, want 206 len=16", rangeRec.Code, rangeRec.Body.Len())
	}

	// Traversal and private paths must return 404
	for _, badPath := range []string{"/media/user/icon/..%2F..%2Fsecret.jpg", "/media/private/backup.db", "/media/user/icon/missing.jpg"} {
		rBad := httptest.NewRequest(http.MethodGet, badPath, nil)
		wBad := httptest.NewRecorder()
		env.mux.ServeHTTP(wBad, rBad)
		if wBad.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", badPath, wBad.Code)
		}
	}
	wTraversal := httptest.NewRecorder()
	MediaHandler(wTraversal, httptest.NewRequest(http.MethodGet, "/media/../etc/passwd", nil))
	if wTraversal.Code != http.StatusNotFound {
		t.Fatalf("direct MediaHandler traversal = %d, want 404", wTraversal.Code)
	}

	// Rotate avatar via client Bearer API and ensure first object is removed from storage
	c := database.Client{
		Name:         "Avatar Client",
		UserID:       user.ID,
		Type:         "public",
		RedirectURIs: "https://avatar.example.com/cb",
		Scopes:       "openid,profile,user_manage_account",
	}
	if err := database.DB.Create(&c).Error; err != nil {
		t.Fatalf("create client: %v", err)
	}
	accessToken, _ := issueAuthorizationCodeTokens(t, env.mux, cookie, csrfTok, c, "", "https://avatar.example.com/cb", "openid profile user_manage_account")

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("POST /api/profile/icon", middleware.RequireAccessToken(middleware.RequireScope("user_manage_account", client.IconUpdateHandler)))
	req2, _ := makeMultipartAvatarRequest(t, "/api/profile/icon", makeSampleJPEG(t, 200))
	req2.Header.Set("Authorization", "Bearer "+accessToken)
	rec2 := httptest.NewRecorder()
	apiMux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("POST /api/profile/icon = %d, want 200: %s", rec2.Code, rec2.Body.String())
	}
	var res2 map[string]interface{}
	_ = json.Unmarshal(rec2.Body.Bytes(), &res2)
	iconURL2, _ := res2["icon_url"].(string)
	if iconURL2 == "" || iconURL2 == iconURL1 {
		t.Fatalf("expected rotated icon URL different from %q, got %q", iconURL1, iconURL2)
	}

	// Previous avatar must now be 404 in object storage
	oldRec := httptest.NewRecorder()
	env.mux.ServeHTTP(oldRec, httptest.NewRequest(http.MethodGet, iconURL1, nil))
	if oldRec.Code != http.StatusNotFound {
		t.Fatalf("old avatar %s still present after rotation: %d", iconURL1, oldRec.Code)
	}

	// PurgeUserData removes current user's avatar from storage
	if err := database.PurgeUserData(database.DB, user.ID); err != nil {
		t.Fatalf("PurgeUserData: %v", err)
	}
	purgedRec := httptest.NewRecorder()
	env.mux.ServeHTTP(purgedRec, httptest.NewRequest(http.MethodGet, iconURL2, nil))
	if purgedRec.Code != http.StatusNotFound {
		t.Fatalf("avatar %s still present after user purge: %d", iconURL2, purgedRec.Code)
	}

	// Picture URL resolution & CSP img-src with custom R2 CDN URL
	if got := ResolvePictureURL(iconURL2); got != "https://auth.example.com"+iconURL2 {
		t.Fatalf("ResolvePictureURL relative = %q", got)
	}
	if got := ResolvePictureURL("https://cdn.gilos.org/user/icon/abc.jpg"); got != "https://cdn.gilos.org/user/icon/abc.jpg" {
		t.Fatalf("ResolvePictureURL external = %q", got)
	}
	config.R2PublicURL = "https://cdn.gilos.org/assets"
	cspRec := httptest.NewRecorder()
	middleware.SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(cspRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if csp := cspRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "https://cdn.gilos.org") {
		t.Fatalf("CSP missing R2PublicURL origin: %q", csp)
	}
	_ = storage.ErrNotFound
}

func makeSamplePNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 16, 16))
	img.SetNRGBA(0, 0, color.NRGBA{R: 0, G: 0, B: 0, A: 0})
	img.SetNRGBA(8, 8, color.NRGBA{R: 0, G: 95, B: 184, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func TestRegressionClientIconLifecycleAndEdgeCases(t *testing.T) {
	env := setupHandlerTestEnv(t)
	owner := createTestUser(t, "clientowner1", "ValidPass123!", "active")
	otherUser := createTestUser(t, "otheruser99", "ValidPass123!", "active")

	ownerCookie, ownerCSRF, _ := createNativeSessionCookie(t, owner.ID)
	otherCookie, otherCSRF, _ := createNativeSessionCookie(t, otherUser.ID)

	svcClient := database.Client{
		UserID:       owner.ID,
		Type:         "public",
		Name:         "Gilos Drive",
		RedirectURIs: "https://drive.gilos.org/cb",
		Scopes:       "openid,profile,user_manage_account",
	}
	if err := database.DB.Create(&svcClient).Error; err != nil {
		t.Fatalf("create client: %v", err)
	}

	// Non-owner cannot upload or delete another user's client logo
	unauthReq, _ := makeMultipartAvatarRequest(t, fmt.Sprintf("/clients/icon?id=%d", svcClient.ID), makeSamplePNG(t))
	unauthReq.AddCookie(otherCookie)
	unauthReq.Header.Set("X-CSRF-Token", otherCSRF)
	unauthRec := httptest.NewRecorder()
	env.mux.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusNotFound {
		t.Fatalf("non-owner POST /clients/icon = %d, want 404", unauthRec.Code)
	}

	// Owner uploads transparent PNG logo
	pngReq, _ := makeMultipartAvatarRequest(t, fmt.Sprintf("/clients/icon?id=%d", svcClient.ID), makeSamplePNG(t))
	pngReq.AddCookie(ownerCookie)
	pngReq.Header.Set("X-CSRF-Token", ownerCSRF)
	pngRec := httptest.NewRecorder()
	env.mux.ServeHTTP(pngRec, pngReq)
	if pngRec.Code != http.StatusOK {
		t.Fatalf("POST /clients/icon PNG = %d, want 200: %s", pngRec.Code, pngRec.Body.String())
	}
	var res1 map[string]interface{}
	_ = json.Unmarshal(pngRec.Body.Bytes(), &res1)
	logoURL1, _ := res1["icon_url"].(string)
	if !strings.HasPrefix(logoURL1, "/media/client/icon/") || !strings.HasSuffix(logoURL1, ".png") {
		t.Fatalf("unexpected client PNG icon_url %q", logoURL1)
	}

	// GET serves PNG cleanly, multi-ETag If-None-Match returns 304, invalid Range returns 416
	getRec := httptest.NewRecorder()
	env.mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, logoURL1, nil))
	if getRec.Code != http.StatusOK || getRec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("GET %s = %d ct=%q, want 200 image/png", logoURL1, getRec.Code, getRec.Header().Get("Content-Type"))
	}
	etag := getRec.Header().Get("ETag")
	condReq := httptest.NewRequest(http.MethodGet, logoURL1, nil)
	condReq.Header.Set("If-None-Match", `"stale-tag", W/`+etag)
	condRec := httptest.NewRecorder()
	env.mux.ServeHTTP(condRec, condReq)
	if condRec.Code != http.StatusNotModified {
		t.Fatalf("multi-ETag If-None-Match = %d, want 304", condRec.Code)
	}
	for _, badRange := range []string{"bytes=0-1,2-3", "bytes=999999-"} {
		rngReq := httptest.NewRequest(http.MethodGet, logoURL1, nil)
		rngReq.Header.Set("Range", badRange)
		rngRec := httptest.NewRecorder()
		env.mux.ServeHTTP(rngRec, rngReq)
		if rngRec.Code != http.StatusRequestedRangeNotSatisfiable {
			t.Fatalf("Range %q = %d, want 416", badRange, rngRec.Code)
		}
	}

	// OAuth consent page & Sessions & Browserless inquiry API surface the uploaded logo
	authGET := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/o/authorize?client_id=%d&redirect_uri=%s&response_type=code&scope=openid+profile&state=st1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
		svcClient.ID, url.QueryEscape("https://drive.gilos.org/cb")), nil)
	authGET.AddCookie(ownerCookie)
	authRec := httptest.NewRecorder()
	env.mux.ServeHTTP(authRec, authGET)
	if authRec.Code != http.StatusOK || !strings.Contains(authRec.Body.String(), fmt.Sprintf(`data-app-icon="%s"`, logoURL1)) {
		t.Fatalf("GET /o/authorize missing uploaded client icon %q (status=%d)", logoURL1, authRec.Code)
	}

	accessToken, _ := issueAuthorizationCodeTokens(t, env.mux, ownerCookie, ownerCSRF, svcClient, "", "https://drive.gilos.org/cb", "openid profile user_manage_account")
	sessReq := httptest.NewRequest(http.MethodGet, "/sessions", nil)
	sessReq.AddCookie(ownerCookie)
	sessRec := httptest.NewRecorder()
	env.mux.ServeHTTP(sessRec, sessReq)
	if sessRec.Code != http.StatusOK || !strings.Contains(sessRec.Body.String(), logoURL1) {
		t.Fatalf("GET /sessions missing client logo %q: %d %s", logoURL1, sessRec.Code, sessRec.Body.String())
	}

	inqMux := http.NewServeMux()
	inqMux.HandleFunc("GET /api/o/info", middleware.RequireAccessToken(middleware.RequireScope("user_manage_account", client.GetOAuthInquiryHandler)))
	inqReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/o/info?client_id=%d&scope=openid+profile&redirect_uri=%s",
		svcClient.ID, url.QueryEscape("https://drive.gilos.org/cb")), nil)
	inqReq.Header.Set("Authorization", "Bearer "+accessToken)
	inqRec := httptest.NewRecorder()
	inqMux.ServeHTTP(inqRec, inqReq)
	if inqRec.Code != http.StatusOK || !strings.Contains(inqRec.Body.String(), logoURL1) {
		t.Fatalf("GET /api/o/info missing client icon: %d %s", inqRec.Code, inqRec.Body.String())
	}

	// Replace PNG with JPEG -> old PNG removed
	jpgReq, _ := makeMultipartAvatarRequest(t, fmt.Sprintf("/clients/icon?id=%d", svcClient.ID), makeSampleJPEG(t, 90))
	jpgReq.AddCookie(ownerCookie)
	jpgReq.Header.Set("X-CSRF-Token", ownerCSRF)
	jpgRec := httptest.NewRecorder()
	env.mux.ServeHTTP(jpgRec, jpgReq)
	if jpgRec.Code != http.StatusOK {
		t.Fatalf("POST /clients/icon JPEG = %d, want 200", jpgRec.Code)
	}
	var res2 map[string]interface{}
	_ = json.Unmarshal(jpgRec.Body.Bytes(), &res2)
	logoURL2, _ := res2["icon_url"].(string)
	oldCheck := httptest.NewRecorder()
	env.mux.ServeHTTP(oldCheck, httptest.NewRequest(http.MethodGet, logoURL1, nil))
	if oldCheck.Code != http.StatusNotFound {
		t.Fatalf("expected replaced client PNG %s removed from storage, got %d", logoURL1, oldCheck.Code)
	}

	// Delete optional logo without deleting client
	delLogoReq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/clients/icon?id=%d", svcClient.ID), nil)
	delLogoReq.AddCookie(ownerCookie)
	delLogoReq.Header.Set("X-CSRF-Token", ownerCSRF)
	delLogoRec := httptest.NewRecorder()
	env.mux.ServeHTTP(delLogoRec, delLogoReq)
	if delLogoRec.Code != http.StatusOK {
		t.Fatalf("DELETE /clients/icon = %d, want 200: %s", delLogoRec.Code, delLogoRec.Body.String())
	}
	afterLogoCheck := httptest.NewRecorder()
	env.mux.ServeHTTP(afterLogoCheck, httptest.NewRequest(http.MethodGet, logoURL2, nil))
	if afterLogoCheck.Code != http.StatusNotFound {
		t.Fatalf("expected removed client logo %s deleted from storage, got %d", logoURL2, afterLogoCheck.Code)
	}

	// Re-upload logo and verify DeleteClientHandler AND PurgeUserData remove client logos
	pngReq2, _ := makeMultipartAvatarRequest(t, fmt.Sprintf("/clients/icon?id=%d", svcClient.ID), makeSamplePNG(t))
	pngReq2.AddCookie(ownerCookie)
	pngReq2.Header.Set("X-CSRF-Token", ownerCSRF)
	pngRec2 := httptest.NewRecorder()
	env.mux.ServeHTTP(pngRec2, pngReq2)
	if pngRec2.Code != http.StatusOK {
		t.Fatalf("re-upload client logo = %d", pngRec2.Code)
	}
	var res3 map[string]interface{}
	_ = json.Unmarshal(pngRec2.Body.Bytes(), &res3)
	logoURL3, _ := res3["icon_url"].(string)

	delClientReq := httptest.NewRequest(http.MethodPost, "/clients/delete", strings.NewReader(url.Values{"client_id": {fmt.Sprint(svcClient.ID)}}.Encode()))
	delClientReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	delClientReq.Header.Set("X-CSRF-Token", ownerCSRF)
	delClientReq.AddCookie(ownerCookie)
	delClientRec := httptest.NewRecorder()
	env.mux.ServeHTTP(delClientRec, delClientReq)
	if delClientRec.Code != http.StatusOK {
		t.Fatalf("POST /clients/delete = %d: %s", delClientRec.Code, delClientRec.Body.String())
	}
	afterDelClient := httptest.NewRecorder()
	env.mux.ServeHTTP(afterDelClient, httptest.NewRequest(http.MethodGet, logoURL3, nil))
	if afterDelClient.Code != http.StatusNotFound {
		t.Fatalf("expected deleted client logo removed from storage, got %d", afterDelClient.Code)
	}

	// User purge cleans up owned client logos too
	svcClient2 := database.Client{
		UserID:       owner.ID,
		Type:         "public",
		Name:         "Gilos Notes",
		RedirectURIs: "https://notes.gilos.org/cb",
		Scopes:       "openid,profile",
	}
	if err := database.DB.Create(&svcClient2).Error; err != nil {
		t.Fatalf("create client 2: %v", err)
	}
	pngReq3, _ := makeMultipartAvatarRequest(t, fmt.Sprintf("/clients/icon?id=%d", svcClient2.ID), makeSamplePNG(t))
	pngReq3.AddCookie(ownerCookie)
	pngReq3.Header.Set("X-CSRF-Token", ownerCSRF)
	pngRec3 := httptest.NewRecorder()
	env.mux.ServeHTTP(pngRec3, pngReq3)
	if pngRec3.Code != http.StatusOK {
		t.Fatalf("upload client 2 logo = %d", pngRec3.Code)
	}
	var res4 map[string]interface{}
	_ = json.Unmarshal(pngRec3.Body.Bytes(), &res4)
	logoURL4, _ := res4["icon_url"].(string)

	if err := database.PurgeUserData(database.DB, owner.ID); err != nil {
		t.Fatalf("PurgeUserData: %v", err)
	}
	afterPurge := httptest.NewRecorder()
	env.mux.ServeHTTP(afterPurge, httptest.NewRequest(http.MethodGet, logoURL4, nil))
	if afterPurge.Code != http.StatusNotFound {
		t.Fatalf("expected purged owner's client logo %s deleted from storage, got %d", logoURL4, afterPurge.Code)
	}
}

func TestRegressionProfileIconDeleteCleansStorageAndChecksAuth(t *testing.T) {
	env := setupHandlerTestEnv(t)
	user := createTestUser(t, "avatardel1", "ValidPass123!", "active")
	cookie, csrfToken, _ := createNativeSessionCookie(t, user.ID)

	// Unauthenticated request rejected
	unauthRec := httptest.NewRecorder()
	env.mux.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodDelete, "/profile/icon", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated DELETE /profile/icon = %d, want 401", unauthRec.Code)
	}

	// Wrong HTTP method returns 405
	methodRec := httptest.NewRecorder()
	IconDeleteHandler(methodRec, httptest.NewRequest(http.MethodGet, "/profile/icon/delete", nil))
	if methodRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET IconDeleteHandler = %d, want 405", methodRec.Code)
	}

	// Upload avatar then remove via POST /profile/icon/delete
	upReq1, _ := makeMultipartAvatarRequest(t, "/profile/icon", makeSampleJPEG(t, 40))
	upReq1.AddCookie(cookie)
	upReq1.Header.Set("X-CSRF-Token", csrfToken)
	upRec1 := httptest.NewRecorder()
	env.mux.ServeHTTP(upRec1, upReq1)
	if upRec1.Code != http.StatusOK {
		t.Fatalf("POST /profile/icon upload 1 = %d: %s", upRec1.Code, upRec1.Body.String())
	}
	var res1 map[string]interface{}
	_ = json.Unmarshal(upRec1.Body.Bytes(), &res1)
	iconURL1, _ := res1["icon_url"].(string)
	if iconURL1 == "" {
		t.Fatalf("expected non-empty icon_url")
	}

	delPostReq := httptest.NewRequest(http.MethodPost, "/profile/icon/delete", nil)
	delPostReq.AddCookie(cookie)
	delPostReq.Header.Set("X-CSRF-Token", csrfToken)
	delPostRec := httptest.NewRecorder()
	env.mux.ServeHTTP(delPostRec, delPostReq)
	if delPostRec.Code != http.StatusOK {
		t.Fatalf("POST /profile/icon/delete = %d, want 200: %s", delPostRec.Code, delPostRec.Body.String())
	}

	var refreshed database.User
	if err := database.DB.First(&refreshed, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if refreshed.Icon != "" {
		t.Fatalf("expected User.Icon cleared, got %q", refreshed.Icon)
	}
	afterPostDel := httptest.NewRecorder()
	env.mux.ServeHTTP(afterPostDel, httptest.NewRequest(http.MethodGet, iconURL1, nil))
	if afterPostDel.Code != http.StatusNotFound {
		t.Fatalf("expected deleted avatar %s removed from storage, got %d", iconURL1, afterPostDel.Code)
	}

	// Upload again then remove via DELETE /profile/icon
	upReq2, _ := makeMultipartAvatarRequest(t, "/profile/icon", makeSampleJPEG(t, 44))
	upReq2.AddCookie(cookie)
	upReq2.Header.Set("X-CSRF-Token", csrfToken)
	upRec2 := httptest.NewRecorder()
	env.mux.ServeHTTP(upRec2, upReq2)
	if upRec2.Code != http.StatusOK {
		t.Fatalf("POST /profile/icon upload 2 = %d: %s", upRec2.Code, upRec2.Body.String())
	}
	var res2 map[string]interface{}
	_ = json.Unmarshal(upRec2.Body.Bytes(), &res2)
	iconURL2, _ := res2["icon_url"].(string)

	delReq := httptest.NewRequest(http.MethodDelete, "/profile/icon", nil)
	delReq.AddCookie(cookie)
	delReq.Header.Set("X-CSRF-Token", csrfToken)
	delRec := httptest.NewRecorder()
	env.mux.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /profile/icon = %d, want 200: %s", delRec.Code, delRec.Body.String())
	}
	afterDel := httptest.NewRecorder()
	env.mux.ServeHTTP(afterDel, httptest.NewRequest(http.MethodGet, iconURL2, nil))
	if afterDel.Code != http.StatusNotFound {
		t.Fatalf("expected deleted avatar %s removed from storage, got %d", iconURL2, afterDel.Code)
	}

	// Idempotent delete when no avatar exists still succeeds
	idemReq := httptest.NewRequest(http.MethodPost, "/profile/icon/delete", nil)
	idemReq.AddCookie(cookie)
	idemReq.Header.Set("X-CSRF-Token", csrfToken)
	idemRec := httptest.NewRecorder()
	env.mux.ServeHTTP(idemRec, idemReq)
	if idemRec.Code != http.StatusOK {
		t.Fatalf("idempotent POST /profile/icon/delete = %d, want 200: %s", idemRec.Code, idemRec.Body.String())
	}
}
