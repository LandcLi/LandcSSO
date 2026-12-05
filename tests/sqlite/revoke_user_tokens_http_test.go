package sqlite_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	framedb "github.com/LandcLi/landc-go/frame/pkg/db"

	"github.com/LandcLi/LandcSSO/model"
	"github.com/LandcLi/LandcSSO/service"
)

// 端点的鉴权面：这个端点只接受 X-Service-Key，不接受用户令牌。
//
// 为什么必须单独验：控制器是唯一做鉴权的地方（AuthRequired 中间件按
// publicPrefixes 把它跳过了）。忘了控制器第一行，端点就是裸的 ——
// 任何人传一个 user_id 就能把别人所有设备踢下线，而功能测试照样全绿。
func TestRevokeUserTokensEndpointRequiresServiceKey(t *testing.T) {
	setupSQLiteEnv(t)
	engine := buildRouter(t)

	userID := registerActiveUser(t, "revoke_http_user")
	p := issueToken(t, userID, "revoke_http_user")
	// 与 revoke_user_tokens_test 同一理由：共用库，别把已撤销的令牌留给后面的计数断言。
	t.Cleanup(func() {
		framedb.GetDB().Where("user_id = ?", userID).Delete(&model.Token{})
	})

	post := func(key, bearer string) (int, map[string]any) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"user_id": userID, "reason": "password-changed"})
		req, _ := http.NewRequest(http.MethodPost, "/auth/revoke-user-tokens", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("X-Service-Key", key)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	if code, _ := post("", ""); code != http.StatusUnauthorized {
		t.Errorf("不带密钥应 401，实际 %d", code)
	}
	if code, _ := post("wrong-key", ""); code != http.StatusUnauthorized {
		t.Errorf("密钥错误应 401，实际 %d", code)
	}
	// 用户令牌不能替代服务密钥：这个端点不受理「本人授权」这种语义。
	if code, _ := post("", p.access); code != http.StatusUnauthorized {
		t.Errorf("只带用户令牌也应 401，实际 %d（否则任意用户能踢任意账号）", code)
	}

	// 反向对照：带对密钥必须真的生效，否则「前三次 401」可能只是因为端点整个坏了。
	code, out := post("test-service-key", "")
	if code != http.StatusOK {
		t.Fatalf("正确密钥应 200，实际 %d：%v", code, out)
	}
	data, _ := out["data"].(map[string]any)
	if data == nil || data["revoked"] == nil {
		t.Fatalf("响应缺 data.revoked：%v", out)
	}
	if _, err := service.GetAuthService().ValidateToken(context.Background(), p.access, testIP, testFP); err == nil {
		t.Error("HTTP 200 但令牌仍可用：端点只回了个成功")
	}

	_ = gin.Mode()
}
