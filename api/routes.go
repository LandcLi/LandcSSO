package api

import (
	"github.com/LandcLi/landc-go/frame/pkg/web"

	"github.com/LandcLi/LandcSSO/api/auth"
	"github.com/LandcLi/LandcSSO/api/client"
	authcontroller "github.com/LandcLi/LandcSSO/internal/controller/auth"
)

// RegisterDefaultRoutes 注册 SSO 的全部 HTTP 路由。
// 控制器路由由 meta.Meta 标签声明，框架自动生成；OAuth 回调需要浏览器 302，
// 因此单独以 gin 原生路由注册。
func RegisterDefaultRoutes(server *web.Server) error {
	if err := server.RegisterHandler(auth.GetAuthController()); err != nil {
		return err
	}
	if err := server.RegisterHandler(client.GetClientController()); err != nil {
		return err
	}

	// 第三方 OAuth 授权回调端点（GET + 302 重定向，需 gin 原生路由）
	// 浏览器被第三方授权后重定向到 /auth/callback/:provider?code=xxx&state=xxx
	server.Engine().GET("/auth/callback/:provider", authcontroller.ThirdPartyCallbackHandler)

	// --- OIDC 标准只读端点 ---
	//
	// 这三条此前只有实现、没有路由（README 与 docs/api.md 却都写着能访问），
	// 任何标准 OIDC 客户端拉 discovery 就直接 404，接入失败。
	//
	// 用 gin 原生注册而不是 meta.Meta：都是无请求体的 GET，
	// 且 userinfo 依赖 AuthRequired 中间件放进 gin.Context 的用户身份。
	engine := server.Engine()
	engine.GET("/.well-known/openid-configuration", authcontroller.DiscoveryHandler)
	engine.GET("/auth/jwks", authcontroller.JWKSHandler)
	engine.GET("/auth/userinfo", authcontroller.UserInfoHandler)

	// --- OIDC 浏览器授权分支（标准 RP 走这条）---
	//
	// 与 POST /auth/authorize 是**同一个语义的两种入站方式**，身份来源不同：
	//   POST  带 Bearer，返回 JSON（供已有会话的前端/后端直调）
	//   GET   带 Cookie，302 跳转（供浏览器；Grafana / GitLab / ArgoCD 走这条）
	//
	// 之前只有 POST，而 discovery 声明的 authorization_endpoint 是给浏览器用的 URL
	// —— 声明了却 404，任何标准 OIDC 客户端接入的第一步就断。
	engine.GET("/auth/authorize", authcontroller.BrowserAuthorizeHandler)
	engine.GET("/auth/login", authcontroller.LoginPageHandler)
	engine.POST("/auth/browser-login", authcontroller.BrowserLoginHandler)
	engine.GET("/auth/browser-logout", authcontroller.BrowserLogoutHandler)

	return nil
}
