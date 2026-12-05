//go:build e2e

// 这一组测试打**真服务**，不打 httptest 假服务端。
//
// 为什么必须这样：`client_paths_test.go` 只验了「请求打到正确的 path」，
// 于是 pentest 一下全是绿的 —— 而真服务上 Exchange/Refresh/Introspect/Logout
// 四个方法全 400、Introspect 还会因为类型不对解码失败。假服务端按 SDK 自己的
// 写法收，永远收不出这类错。**测试的眼界不能窄于被验行为的眼界。**
//
// 由 tooling/e2e-oidc.sh 起服务、造夹具后调用：
//
//	go test -tags e2e ./utility/sdk -run TestE2E -count=1
//
// 需要的环境变量（缺任一条直接 Skip，不算失败）：
//
//	LANDC_SSO_E2E_BASE       真服务地址，如 http://127.0.0.1:18099
//	LANDC_SSO_E2E_USER       夹具用户名
//	LANDC_SSO_E2E_PASS       夹具用户密码
//	LANDC_SSO_E2E_EXPECT_UID 期望的 user id（数值，用来钉住 sub 的类型）
//
// 令牌一律由用例自己登录获得，不由脚本注入 —— 否则「先跑哪个用例」会悄悄决定
// 结果（主用例末尾登出会作废令牌，后面的用例就拿到一个失效令牌）。
package sdk_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LandcLi/LandcSSO/utility/sdk"
)

const (
	clientID     = "landc-sso-demo"
	clientSecret = "landc-sso-demo-secret"
	redirectURI  = "http://localhost:3000/callback"
)

func envOrSkip(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Skipf("未设置 %s，跳过真服务端到端（由 tooling/e2e-oidc.sh 提供）", key)
	}
	return v
}

func newClient(base string) *sdk.Client {
	return sdk.NewClient(&sdk.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURI:  redirectURI,
		Issuer:       base,
		Scope:        "openid profile email",
	})
}

// login 用夹具账号走真实的 POST /auth/login 拿令牌。
// 不预置令牌：那会把「登录坏了」这件事从测试里藏掉。
func login(t *testing.T, base string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"identifier": envOrSkip(t, "LANDC_SSO_E2E_USER"),
		"verifyCode": envOrSkip(t, "LANDC_SSO_E2E_PASS"),
		"verifyType": "USERNAME",
		"authType":   "PASSWORD",
	})
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Post(base+"/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("登录请求失败: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("登录返回 %d: %s", resp.StatusCode, raw)
	}
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			AccessToken string `json:"access_token"`
			IsTmp       bool   `json:"is_tmp"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("解析登录响应失败: %v（原文 %s）", err, raw)
	}
	if env.Code != 10000 || env.Data.AccessToken == "" {
		t.Fatalf("登录未给出令牌: code=%d msg=%s", env.Code, env.Message)
	}
	// 新设备首次登录会返回临时令牌（is_tmp），它不能用于业务调用。
	// 这里必须显式拒绝 —— 否则用例后面的 401 会被误读成「SDK 坏了」。
	if env.Data.IsTmp {
		t.Fatal("拿到的是临时令牌（is_tmp=true），需先用 /auth/exchange-temp-token 换正式令牌")
	}
	return env.Data.AccessToken
}

// requestCode 用已登录用户的令牌换一个授权码。
//
// 注意这里走的是 **POST + Bearer**，不是浏览器的 GET 跳转 ——
// 本服务没有给 /auth/authorize 注册 GET 路由，discovery 里的
// authorization_endpoint 因此对标准 OIDC 客户端不可用（已在脚本里单独记 GAP）。
// 这个差异是产品语义，不是本测试要修的东西。
func requestCode(t *testing.T, base, token string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"client_id":     clientID,
		"redirect_uri":  redirectURI,
		"response_type": "code",
		"state":         "e2e-state",
		"scope":         "openid",
	})
	req, err := http.NewRequest(http.MethodPost, base+"/auth/authorize", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("构造 authorize 请求失败: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("authorize 请求失败: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authorize 返回 %d: %s", resp.StatusCode, raw)
	}
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Code string `json:"code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("解析 authorize 响应失败: %v（原文 %s）", err, raw)
	}
	if env.Code != 10000 || env.Data.Code == "" {
		t.Fatalf("authorize 未给出授权码: code=%d msg=%s 原文=%s", env.Code, env.Message, raw)
	}
	return env.Data.Code
}

// TestE2EAuthorizationCodeChain 是本组的主用例：一条链走完
// 换令牌 → 刷新 → 自省 → 用户信息 → 登出 → 自省变 false。
//
// 每一步都在验「SDK 与真服务的契约」，而不是「SDK 自己觉得对」：
//   - 换令牌：验请求必须是 JSON（表单会被 binding:"required" 打回 400）
//   - 换令牌：验响应**封套**被解开（不解封套会拿到空字符串且无错误）
//   - 自省：验 Sub/UserID 是数值（写成 string 会 200 但解码失败）
//   - 用户信息：验 sub 是字符串（与自省相反，两个端点形状确实不同）
//   - 登出：验必须带 Authorization（否则恒 401），且登出后自省必须 false
func TestE2EAuthorizationCodeChain(t *testing.T) {
	base := envOrSkip(t, "LANDC_SSO_E2E_BASE")
	token := login(t, base)
	wantUID, err := strconv.ParseUint(envOrSkip(t, "LANDC_SSO_E2E_EXPECT_UID"), 10, 64)
	if err != nil {
		t.Fatalf("LANDC_SSO_E2E_EXPECT_UID 不是数值: %v", err)
	}

	c := newClient(base)
	code := requestCode(t, base, token)

	// 1) 换令牌
	tok, err := c.ExchangeToken(code)
	if err != nil {
		t.Fatalf("ExchangeToken 失败: %v", err)
	}
	if tok.AccessToken == "" || tok.RefreshToken == "" {
		t.Fatalf("换到空令牌: access=%q refresh=%q（封套没解开时就是这个样子）", tok.AccessToken, tok.RefreshToken)
	}
	if tok.TokenType != "Bearer" {
		t.Fatalf("token_type 期望 Bearer，实际 %q", tok.TokenType)
	}

	// 2) 刷新令牌（会轮换，所以后续用新令牌）
	tok2, err := c.RefreshToken(tok.RefreshToken)
	if err != nil {
		t.Fatalf("RefreshToken 失败: %v", err)
	}
	if tok2.AccessToken == "" {
		t.Fatal("刷新后 access_token 为空")
	}

	// 3) 自省：active 必须真、sub 必须是数值
	in, err := c.IntrospectToken(tok2.AccessToken)
	if err != nil {
		t.Fatalf("IntrospectToken 失败（类型不对会在这里炸）: %v", err)
	}
	if !in.Active {
		t.Fatal("刚签发的令牌自省却是 active=false")
	}
	// 用 fmt.Sprint 比较而不是 uint64(...)：后者在 Sub 被误写成 string 时
	// 会让**测试编译失败**，那不算「断言抓住了错误」，红色来自编译而不是判据。
	// 类型本身由 TestE2EBusinessCodeIsNotZero 里的 %T 断言单独钉住。
	want := strconv.FormatUint(wantUID, 10)
	if fmt.Sprint(in.Sub) != want || fmt.Sprint(in.UserID) != want {
		t.Fatalf("自省的 sub=%v user_id=%v，期望 %s", in.Sub, in.UserID, want)
	}

	// 4) 用户信息：sub 在这里是**字符串**（OIDC 规范），与自省的数字刻意不同
	ui, err := c.GetUserInfo(tok2.AccessToken)
	if err != nil {
		t.Fatalf("GetUserInfo 失败: %v", err)
	}
	if ui.Sub != strconv.FormatUint(wantUID, 10) {
		t.Fatalf("userinfo 的 sub 期望 %q，实际 %q", strconv.FormatUint(wantUID, 10), ui.Sub)
	}
	if ui.PreferredUsername == "" {
		t.Fatal("userinfo 没返回 preferred_username，说明档案没取到")
	}

	// 5) 登出：不带 Authorization 会 401，这一步同时钉住了这一点
	if err := c.Logout(tok2.AccessToken); err != nil {
		t.Fatalf("Logout 失败: %v", err)
	}

	// 6) 登出后必须失效 —— 只验「登出返回 nil」是不够的
	after, err := c.IntrospectToken(tok2.AccessToken)
	if err != nil {
		t.Fatalf("登出后自省失败: %v", err)
	}
	if after.Active {
		t.Fatal("登出后令牌仍然 active —— 登出没真的作废令牌")
	}
}

// TestE2EErrorCarriesServerMessage 是失败路径的正对照。
//
// 两件事一起钉：
//  1. 业务错误必须是 4xx，不能是 5xx —— 无效授权码触发 500 会让监控把它算成
//     服务故障，也会让客户端按「可重试」处理（500 通常意味着稍后再试）。
//     这一条是本测试第一版抓出来的真缺陷：ValidateAuthorizationCode 里
//     `errors.New(...)` 被框架当成未知错误，统一回 500 + internal server error。
//  2. 错误必须带上服务端原话 —— 早先每个方法只返回 errors.New("交换令牌失败")，
//     排查时连「授权码不存在」还是「密钥不对」都分不出来。
func TestE2EErrorCarriesServerMessage(t *testing.T) {
	base := envOrSkip(t, "LANDC_SSO_E2E_BASE")
	c := newClient(base)

	_, err := c.ExchangeToken("definitely-not-a-real-code")
	if err == nil {
		t.Fatal("用一个不存在的授权码换令牌居然成功了")
	}
	he, ok := err.(*sdk.HTTPError)
	if !ok {
		t.Fatalf("期望 *sdk.HTTPError，实际 %T: %v", err, err)
	}
	if he.Status != http.StatusBadRequest {
		t.Fatalf("无效授权码期望 400，实际 %d: %s", he.Status, he.Body)
	}
	if he.Body == "" {
		t.Fatal("HTTPError 没有带服务端响应体，排查时仍然看不到原因")
	}
	if !strings.Contains(he.Body, "授权码") {
		t.Fatalf("响应体里没有具体原因（期望含「授权码」），实际: %s", he.Body)
	}
	if he.Path != "/auth/token" {
		t.Fatalf("HTTPError.Path 期望 /auth/token，实际 %q", he.Path)
	}
}

// TestE2ECodeIsSingleUse 钉住「授权码用一次就作废」。
// README 与 docs 都写了这一点，写文档时我没有实测过；这条断言是补证。
func TestE2ECodeIsSingleUse(t *testing.T) {
	base := envOrSkip(t, "LANDC_SSO_E2E_BASE")
	token := login(t, base)
	c := newClient(base)

	code := requestCode(t, base, token)
	if _, err := c.ExchangeToken(code); err != nil {
		t.Fatalf("第一次换令牌失败: %v", err)
	}

	_, err := c.ExchangeToken(code)
	if err == nil {
		t.Fatal("同一个授权码第二次换令牌居然成功了 —— 授权码不是一次性的")
	}
	he, ok := err.(*sdk.HTTPError)
	if !ok {
		t.Fatalf("期望 *sdk.HTTPError，实际 %T: %v", err, err)
	}
	if he.Status != http.StatusBadRequest {
		t.Fatalf("重复使用授权码期望 400，实际 %d: %s", he.Status, he.Body)
	}
	if !strings.Contains(he.Body, "已使用") {
		t.Fatalf("重复使用的错误里没写「已使用」，实际: %s", he.Body)
	}
}

// TestE2EBusinessCodeIsNotZero 钉住「成功码是 10000 不是 0」。
// 按 0 判成功会让全部失败都看起来像成功。
func TestE2EBusinessCodeIsNotZero(t *testing.T) {
	base := envOrSkip(t, "LANDC_SSO_E2E_BASE")
	token := login(t, base)
	c := newClient(base)

	in, err := c.IntrospectToken(token)
	if err != nil {
		t.Fatalf("IntrospectToken 失败: %v", err)
	}
	if !in.Active {
		t.Fatalf("夹具令牌本身就不 active，后续用例没有意义")
	}
	if in.Iss == "" {
		t.Fatal("自省没返回 iss，说明封套里的 data 没解出来")
	}
	if got := fmt.Sprintf("%T", in.Sub); got != "uint" {
		t.Fatalf("Sub 的类型期望 uint（与服务端一致），实际 %s", got)
	}
}
