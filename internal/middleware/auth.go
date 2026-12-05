package middleware

import (
	"net/http"
	"strings"

	authApi "github.com/LandcLi/LandcSSO/api/auth"
	"github.com/LandcLi/LandcSSO/service"
	"github.com/gin-gonic/gin"
)

// publicPrefixes 免鉴权前缀。**每一条都必须对应一条真实注册的路由** ——
// 2026-12-05 清掉了两条幽灵条目：`/auth/register`（注册在 LandcUserManager，
// 本仓库从来没有这个端点）和 `/getjwks`（真实路径是 `/auth/jwks`）。
// 幽灵条目不报错，但会让读代码的人以为存在这些端点，排查时会走错方向。
var publicPrefixes = []string{
	// OIDC Discovery 与 JWKS 必须匿名可访问：
	// 客户端在拿到任何凭据之前就要拉 discovery，验证签名又要拉 JWKS。
	"/.well-known/",
	"/auth/jwks",
	"/auth/login",
	"/auth/token",
	"/auth/refresh-token",
	"/auth/third-party-login",
	// 第三方 OAuth 授权回调（浏览器被第三方 302 重定向，无 Bearer token）
	"/auth/callback",
	"/auth/verify-auth-code",
	"/auth/introspect",
	"/auth/exchange-temp-token",
	// 账号生命周期钩子：调用方是 LandcUserManager（服务间共享密钥），
	// 调用时机在改密流程之中 —— 用户手里的令牌正在作废，不能拿它鉴权。
	// 跳过本中间件不等于不鉴权：控制器第一行校验 X-Service-Key（未配置即 401）。
	"/auth/revoke-user-tokens",
	// 浏览器登录表单提交：提交时**必然还没有令牌**（要登录才会有），
	// 只能靠用户名密码自证。与 POST /auth/login 是同一条业务路径的两种入站方式。
	"/auth/browser-login",
}

// publicGetOnly 只在 GET 时免鉴权。同一路径的其它方法**仍然要 Bearer**。
//
// `/auth/authorize` 就是这种双形态：GET 是浏览器跳转（身份来自 Cookie），
// POST 是后端直调（身份来自 Bearer）。按路径一律放行会把 POST 也变成免鉴权，
// 那等于让任何人指定 client_id 就能换出授权码。
var publicGetOnly = map[string]bool{
	"/auth/authorize":      true,
	"/auth/browser-logout": true,
}

func isPublicPath(method, path string) bool {
	if method == http.MethodGet && publicGetOnly[path] {
		return true
	}
	for _, prefix := range publicPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// AuthRequired validates the Bearer token and injects UserID into gin context.
// Public routes are skipped; protected routes require a valid token.
func AuthRequired() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Skip auth check for public endpoints
		if isPublicPath(c.Request.Method, c.Request.URL.Path) {
			c.Next()
			return
		}

		tokenString := c.GetHeader("Authorization")
		if tokenString == "" {
			c.AbortWithStatusJSON(401, gin.H{"error": "未认证"})
			return
		}

		if len(tokenString) > 7 && tokenString[:7] == "Bearer " {
			tokenString = tokenString[7:]
		}

		if tokenString == "" {
			c.AbortWithStatusJSON(401, gin.H{"error": "未认证"})
			return
		}

		authService := service.GetAuthService()
		if authService == nil {
			c.AbortWithStatusJSON(500, gin.H{"error": "认证服务未初始化"})
			return
		}

		claims, err := authService.ValidateToken(c.Request.Context(), tokenString, c.ClientIP(), c.GetHeader("X-Device-Fingerprint"))
		if err != nil {
			c.AbortWithStatusJSON(401, gin.H{"error": "未认证"})
			return
		}

		c.Set("UserID", claims.UserID)
		c.Set("Username", claims.Username)
		c.Set("Email", claims.Email)
		c.Set("Scope", claims.Scope)
		c.Set("ClientID", claims.ClientID)

		// 同步写入 request context，供以 context.Context 为参数的 handler 读取。
		//
		// 只写 UserID：此前还写了 Username / Email / Scope / ClientID 四个键，
		// 但全仓库没有任何读取方，属于只写不读的死代码。
		// 键类型统一用 api/auth 的自定义类型，避免字符串键冲突（SA1029）。
		reqCtx := authApi.WithUserID(c.Request.Context(), claims.UserID)
		c.Request = c.Request.WithContext(reqCtx)

		c.Next()
	}
}
