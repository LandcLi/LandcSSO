package auth

import (
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	authApi "github.com/LandcLi/LandcSSO/api/auth"
	v1 "github.com/LandcLi/LandcSSO/api/auth/v1"
	"github.com/LandcLi/LandcSSO/service"
	"github.com/LandcLi/LandcSSO/utility/config"
)

// 本文件补的是 OIDC 的**浏览器那条路**：GET /auth/authorize + 登录页 + 302。
//
// 在此之前只有 POST /auth/authorize（前端拿 Bearer 令牌换授权码，返回 JSON），
// 而 discovery 里声明的 authorization_endpoint 是给标准客户端做浏览器跳转用的 ——
// Grafana / GitLab / ArgoCD 拿到它就直接 302 用户浏览器过去，落到本服务是 404。
// 也就是说「声明了但用不了」，这是本轮要补的洞。
//
// 两个分支的身份来源不同，不能混：
//
//	POST /auth/authorize  Bearer 令牌（供已有会话的前端/后端直调）
//	GET  /auth/authorize  Cookie 会话（供浏览器跳转，标准 RP 走这条）
//
// 会话 Cookie 里存的是 access_token 原文（JWT），不是另造的 session id。
// 这样「撤销/注销/改密」对浏览器会话同样生效 —— 复用 ValidateToken 那一条收口，
// 不再多一套会话存储（多一套就多一处能忘了失效的地方）。

// sessionCookieName 浏览器会话 Cookie 名。
const sessionCookieName = "landc_sso_session"

// BrowserAuthorizeHandler 处理 OIDC 授权请求的浏览器分支（GET /auth/authorize）。
//
// 流程：校验 client / redirect_uri → 无会话则跳登录页 → 有会话则签发 code 并 302 回 redirect_uri。
// 不显示同意页（自动同意）：本系统是单用户、单租户、内部 RP，同意页只是多一次点击；
// 若将来要接第三方 RP，这里必须补同意页与 scope 授权记录。
func BrowserAuthorizeHandler(c *gin.Context) {
	q := c.Request.URL.Query()

	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")

	// ---- 第一步：客户端与回调地址。这一步失败**不能重定向**。
	//
	// 未经验证的 redirect_uri 若被拿来 302，就是一个开放重定向 ——
	// 攻击者构造 ?redirect_uri=https://evil.example 就能把授权码送去别处。
	// 所以校验失败只在本地返回 400，绝不跳到用户给的地址。
	if clientID == "" || redirectURI == "" {
		badRequestPage(c, "缺少 client_id 或 redirect_uri")
		return
	}
	client, err := service.GetClientService().GetByClientID(clientID)
	if err != nil || client == nil {
		badRequestPage(c, "未知的 client_id："+clientID)
		return
	}
	if client.Status != 1 {
		badRequestPage(c, "该客户端已被禁用")
		return
	}
	if !isRedirectURIRegistered(client.RedirectURIs, redirectURI) {
		badRequestPage(c, "redirect_uri 未在该客户端注册："+redirectURI)
		return
	}

	// ---- 第二步：参数错误。此时 redirect_uri 已验证，可以按 RFC 6749 §4.1.2.1 重定向回去。
	if q.Get("response_type") != "code" {
		redirectError(c, redirectURI, "unsupported_response_type", "只支持 response_type=code", q.Get("state"))
		return
	}
	state := q.Get("state")
	if state == "" {
		// RFC 允许省略 state，但省略后本服务无法防 CSRF，也回不了 state 给客户端校验。
		// 明确拒绝比静默放行好：后者会让调用方以为「state 可选」。
		redirectError(c, redirectURI, "invalid_request", "必须带 state（用于防 CSRF，并原样回传）", "")
		return
	}

	// ---- 第三步：会话。
	userID, ok := sessionUserID(c)
	if !ok {
		// 未登录：跳登录页，登录后回到本条 URL 的完整路径与查询串。
		next := c.Request.URL.RequestURI()
		c.Redirect(http.StatusFound, "/auth/login?next="+url.QueryEscape(next))
		return
	}

	// ---- 第四步：签发授权码并 302 回去。
	scope := q.Get("scope")
	if scope == "" {
		// 客户端没要 scope 时用它在注册时申请的那份，而不是给一个空 scope 的令牌。
		scope = client.Scope
	}
	code, err := service.GetAuthService().GenerateAuthorizationCode(
		c.Request.Context(), userID, clientID, redirectURI, scope, state,
		q.Get("nonce"), q.Get("code_challenge"), q.Get("code_challenge_method"))
	if err != nil {
		redirectError(c, redirectURI, "server_error", "签发授权码失败", state)
		return
	}

	u, err := url.Parse(redirectURI)
	if err != nil {
		// 走到这里说明注册的 redirect_uri 本身不是合法 URL —— 是配置问题，不是用户输入问题。
		badRequestPage(c, "该客户端注册的 redirect_uri 不是合法 URL")
		return
	}
	uq := u.Query()
	uq.Set("code", code)
	uq.Set("state", state)
	u.RawQuery = uq.Encode()
	c.Redirect(http.StatusFound, u.String())
}

// LoginPageHandler 返回登录表单（GET /auth/login）。
//
// 与 POST /auth/login（JSON API）同路径不同方法：浏览器要的是一个能填的页面，
// 前端/移动端要的是 JSON。把两者混在一个方法里会让「谁在用」变得含糊。
func LoginPageHandler(c *gin.Context) {
	next := safeNext(c.Query("next"))
	if _, ok := sessionUserID(c); ok && next != "/" {
		// 已经登录过就不要再让用户登一次
		c.Redirect(http.StatusFound, next)
		return
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.String(http.StatusOK, loginPageHTML(c.Query("err"), next))
}

// BrowserLoginHandler 处理登录表单提交（POST /auth/browser-login）。
//
// 表单是 application/x-www-form-urlencoded（浏览器默认），与 JSON API 分开；
// 成功后把 access_token 写进 HttpOnly Cookie 并 302 回 next。
func BrowserLoginHandler(c *gin.Context) {
	username := strings.TrimSpace(c.PostForm("username"))
	password := c.PostForm("password")
	next := safeNext(c.PostForm("next"))

	if username == "" || password == "" {
		redirectLogin(c, "用户名和密码都要填", next)
		return
	}

	// 复用控制器上的登录实现：密码校验、LUM 调用、令牌签发都在那一条路上，
	// 这里不重写一遍 —— 重写就多一处会漂的实现。
	// RequestInfoEnricher 把 ip / 设备指纹 / UA 放进 ctx，登录与审计都要用。
	ctx := authApi.RequestInfoEnricher(c.Request.Context(), c)
	resp, err := authApi.GetAuthController().Login(ctx, &v1.LoginRequest{
		Identifier: username,
		AuthCode:   password,
		VerifyType: "USERNAME",
		AuthType:   "PASSWORD",
	})
	if err != nil {
		// 不把底层错误原样回给浏览器：那会把「用户不存在」与「密码错」区分开，
		// 等于送一个账号枚举接口。
		redirectLogin(c, "用户名或密码不正确", next)
		return
	}

	token := resp.AccessToken
	if resp.IsTmp {
		// 新设备首次登录返回的是临时令牌（token_type=temp，不入库、自省恒 false），
		// 直接塞进 Cookie 会得到一个「登录成功但立即 401」的会话。
		exchanged, exErr := service.GetAuthService().ExchangeTempToken(
			c.Request.Context(), token, c.ClientIP(), c.GetHeader("X-Device-Fingerprint"), c.GetHeader("User-Agent"))
		if exErr != nil {
			redirectLogin(c, "登录会话初始化失败，请重试", next)
			return
		}
		token = exchanged.AccessToken
	}

	// 会话有效期跟 access_token 一致：过期即回登录页，不做静默续期。
	// （若要「记住我」，正确做法是加 refresh_token 轮换，而不是把 Cookie 时长拉长。）
	maxAge := 1800
	if cfg := config.GetConfig(); cfg != nil && cfg.JWT.AccessTokenExpiry > 0 {
		maxAge = cfg.JWT.AccessTokenExpiry
	}
	c.SetSameSite(http.SameSiteLaxMode)
	// Secure 按请求是否 HTTPS 决定（见 cookieSecure），不写死：
	// 写死 false 会在生产漏掉 Secure，写死 true 会让本机 http 开发直接登不进去。
	c.SetCookie(sessionCookieName, token, maxAge, "/", "", cookieSecure(c), true)
	c.Redirect(http.StatusFound, next)
}

// BrowserLogoutHandler 清会话（GET /auth/browser-logout）。
//
// 只清本地 Cookie，不调服务端注销：浏览器登出后其它设备不该被一起踢下线。
// 要作废令牌本身，走 POST /auth/logout（带 Bearer）。
func BrowserLogoutHandler(c *gin.Context) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(sessionCookieName, "", -1, "/", "", cookieSecure(c), true)
	c.Redirect(http.StatusFound, "/auth/login")
}

// cookieSecure 判断这条请求该不该给 Cookie 带 Secure。
//
// 不写死 false：写死的话，部署到 HTTPS 后 Cookie 仍走明文可发，降级攻击就能直接捞会话。
// 也不写死 true：本机 http 开发时浏览器会直接丢弃 Secure Cookie，登录永远不生效，
// 排查方向还会被引到「密码错」上。
//
// 反代后面（nginx / traefik）需要透传 X-Forwarded-Proto，否则这里看到的是 http，
// 仍然会给一个不带 Secure 的 Cookie。README 的部署说明里写了这一点。
func cookieSecure(c *gin.Context) bool {
	if c.Request.TLS != nil {
		return true
	}
	return strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

// sessionUserID 从会话 Cookie 校验出用户。
//
// 复用 ValidateToken：签名、过期、撤销标记、账号状态（注销/禁用）全在那一条收口上，
// 所以「注销后浏览器会话立刻失效」不需要另写一套判断。
func sessionUserID(c *gin.Context) (uint, bool) {
	raw, err := c.Cookie(sessionCookieName)
	if err != nil || raw == "" {
		return 0, false
	}
	svc := service.GetAuthService()
	if svc == nil {
		return 0, false
	}
	claims, err := svc.ValidateToken(c.Request.Context(), raw, c.ClientIP(), c.GetHeader("X-Device-Fingerprint"))
	if err != nil || claims == nil {
		return 0, false
	}
	return claims.UserID, true
}

// safeNext 只放行站内相对路径，防开放重定向。
//
// 拒绝：空、绝对 URL（`https://evil`）、协议相对（`//evil`）、反斜杠变体（`/\evil`，
// 部分浏览器会把 `\` 当 `/`）、含换行的头注入。任何一条不满足就回到首页。
func safeNext(v string) string {
	if v == "" {
		return "/"
	}
	if strings.ContainsAny(v, "\r\n\t") {
		return "/"
	}
	if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, "/\\") {
		return "/"
	}
	return v
}

// redirectLogin 带错误信息回登录页。
func redirectLogin(c *gin.Context, msg, next string) {
	c.Redirect(http.StatusFound,
		"/auth/login?err="+url.QueryEscape(msg)+"&next="+url.QueryEscape(next))
}

// redirectError 按 RFC 6749 §4.1.2.1 把错误回给客户端（redirect_uri 已验证过）。
func redirectError(c *gin.Context, redirectURI, code, desc, state string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		badRequestPage(c, "注册的 redirect_uri 不是合法 URL")
		return
	}
	q := u.Query()
	q.Set("error", code)
	q.Set("error_description", desc)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	c.Redirect(http.StatusFound, u.String())
}

// badRequestPage 在**不能重定向**的场景下直接回一页错误。
//
// 用 HTML 而不是 JSON：这条路是浏览器在走，给它一段 JSON 只会显示成一坨文本，
// 用户看不出发生了什么。
func badRequestPage(c *gin.Context, msg string) {
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Header("Cache-Control", "no-store")
	c.String(http.StatusBadRequest, errorPageHTML(msg))
}

// loginPageHTML 是登录页。刻意不引任何外部资源（CSS/JS/字体）：
// 授权页是凭据入口，引用 CDN 等于把「谁在什么时候登录」告诉第三方。
func loginPageHTML(errMsg, next string) string {
	errBlock := ""
	if errMsg != "" {
		errBlock = `<p class="err" role="alert">` + html.EscapeString(errMsg) + `</p>`
	}
	return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · LandcSSO</title>
<style>
  :root { color-scheme: light dark; }
  body { margin:0; min-height:100vh; display:grid; place-items:center;
         font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
         background:#f6f6f4; color:#2b2f31; }
  main { width:min(92vw,340px); padding:28px 26px; background:#fff;
         border:1px solid #e3e3df; border-radius:10px; }
  h1 { margin:0 0 4px; font-size:17px; font-weight:600; letter-spacing:.02em; }
  p.sub { margin:0 0 18px; color:#73756f; font-size:13px; }
  label { display:block; margin-bottom:12px; font-size:13px; color:#3f4548; }
  input { display:block; width:100%; box-sizing:border-box; margin-top:5px;
          padding:9px 10px; font:inherit; border:1px solid #d5d5d0; border-radius:6px; background:#fff; }
  input:focus { outline:2px solid #3f4548; outline-offset:1px; border-color:#3f4548; }
  button { width:100%; margin-top:6px; padding:10px; font:inherit; font-weight:500;
           color:#fff; background:#3f4548; border:0; border-radius:6px; cursor:pointer; }
  button:hover { background:#2b2f31; }
  p.err { margin:0 0 14px; padding:8px 10px; font-size:13px; color:#8c2f24;
          background:#fbf0ee; border:1px solid #f0d5d1; border-radius:6px; }
  @media (prefers-color-scheme: dark) {
    body { background:#1b1e20; color:#e8e8e4; }
    main { background:#232729; border-color:#33383a; }
    p.sub { color:#9a9d98; }
    label { color:#c6c8c4; }
    input { background:#1b1e20; border-color:#3c4143; color:#e8e8e4; }
    button { background:#aeb6b8; color:#1b1e20; }
    button:hover { background:#c6c8c4; }
    p.err { color:#e8b4ac; background:#2c2220; border-color:#4a3330; }
  }
</style>
</head>
<body>
<main>
  <h1>LandcSSO</h1>
  <p class="sub">登录后继续访问应用</p>
  ` + errBlock + `
  <form method="post" action="/auth/browser-login">
    <input type="hidden" name="next" value="` + html.EscapeString(next) + `">
    <label>用户名
      <input name="username" autocomplete="username" autocapitalize="off" spellcheck="false" required autofocus>
    </label>
    <label>密码
      <input name="password" type="password" autocomplete="current-password" required>
    </label>
    <button type="submit">登录</button>
  </form>
</main>
</body>
</html>`
}

func errorPageHTML(msg string) string {
	return `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>授权请求无效 · LandcSSO</title>
<style>
  body { margin:0; min-height:100vh; display:grid; place-items:center;
         font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
         background:#f6f6f4; color:#2b2f31; }
  main { width:min(92vw,420px); padding:26px; background:#fff; border:1px solid #e3e3df; border-radius:10px; }
  h1 { margin:0 0 10px; font-size:16px; }
  code { background:#f2f2ef; padding:1px 5px; border-radius:4px; font-size:13px; }
</style></head>
<body><main>
  <h1>授权请求无效</h1>
  <p>` + html.EscapeString(msg) + `</p>
  <p style="color:#73756f;font-size:13px">请回到应用重新发起登录；若反复出现，检查该应用登记的 <code>redirect_uri</code> 与服务端是否一致。</p>
</main></body></html>`
}
