package sqlite_test

import (
	"context"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/LandcLi/landc-go/frame/pkg/web"

	userapi "github.com/LandcLi/LandcUserManager/api/user"
	userv1 "github.com/LandcLi/LandcUserManager/api/user/v1"

	"github.com/LandcLi/LandcSSO/serverlib"
)

// buildRouter 用 serverlib 组装出完整的 SSO 路由，返回 gin 引擎。
func buildRouter(t *testing.T) *gin.Engine {
	t.Helper()
	server := web.New()
	if err := serverlib.RegisterToRouter(server); err != nil {
		t.Fatalf("register routes: %v", err)
	}
	return server.Engine()
}

// userService 取用户中心控制器（local 模式为进程内实现，remote 模式为 HTTP 代理）。
func userService() userapi.UserController {
	return userapi.UserGateway.Get()
}

// registerRequest 构造一个密码注册请求（authType=PASSWORD 时无需验证码）。
func registerRequest(username, password string) *userv1.RegisterRequest {
	return &userv1.RegisterRequest{
		Identifier:        username,
		Password:          password,
		AuthCode:          password,
		AuthType:          "PASSWORD",
		VerifyType:        "USERNAME",
		IP:                "127.0.0.1",
		DeviceFingerprint: "sso-sqlite-smoke",
		UserAgent:         "sso-sqlite-smoke-test",
	}
}

// registerActiveUser 注册一个活跃用户并返回其 ID。
//
// 为什么令牌测试必须走这里，而不能像以前那样随手写一个 userID：
// 2026-12-01 起 ValidateToken 会回源用户中心检查账号状态，令牌不能再属于
// 「一个凭空捏造的数字」。这也顺带说明那个洞曾经有多真 —— 之前 501/502/503
// 这类用户ID 根本不存在，令牌照样畅通，因为授权链从头到尾没人问过「这个人还在吗」。
func registerActiveUser(t *testing.T, username string) uint {
	t.Helper()
	const password = "Passw0rd!"
	resp, err := userService().Register(context.Background(), registerRequest(username, password))
	if err != nil {
		t.Fatalf("register %s: %v", username, err)
	}
	if resp == nil || resp.UserID == 0 {
		t.Fatalf("register %s 返回空用户ID", username)
	}
	return resp.UserID
}
