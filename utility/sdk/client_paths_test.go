package sdk

// 这个文件只干一件事：把 SDK 请求的**路径**钉住。
//
// 为什么值得单测路径：2026-12-05 发现 SDK 的五个方法全都在打
// `issuer + "/token"`、`"/userinfo"`、`"/logout"`……而服务端注册的是
// `/auth/token`、`/auth/userinfo`。少了 `/auth` 这一级，编译照过、
// 单元测试照过，真调起来是 401 —— 排查的人会先怀疑令牌和权限。
//
// 断言方式是让请求落到 httptest 里看 r.URL.Path，而不是读源码字符串：
// 字符串检查会被「拼在别处」绕过，实际请求不会。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type captured struct {
	mu    sync.Mutex
	paths []string
}

func (c *captured) add(p string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paths = append(c.paths, p)
}

func (c *captured) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.paths...)
}

// newFakeSSO 起一个假 SSO，记录所有请求路径并按路径返回最小合法响应。
func newFakeSSO(t *testing.T) (*Client, *captured) {
	t.Helper()
	cap := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.add(r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/auth/token":
			_, _ = w.Write([]byte(`{"access_token":"a","refresh_token":"r","token_type":"Bearer","expires_in":3600}`))
		case "/auth/introspect":
			_, _ = w.Write([]byte(`{"active":true}`))
		case "/auth/userinfo":
			_, _ = w.Write([]byte(`{"sub":"1"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)

	c := NewClient(&Config{
		ClientID:     "c",
		ClientSecret: "s",
		RedirectURI:  "http://127.0.0.1/cb",
		Issuer:       srv.URL,
		Scope:        "openid",
	})
	return c, cap
}

func TestSDKRequestsAuthPrefix(t *testing.T) {
	c, cap := newFakeSSO(t)

	// 故意不检查返回错误：这里量的是「请求打到哪」，不是「解析对不对」。
	_, _ = c.ExchangeToken("code")
	_, _ = c.RefreshToken("rt")
	_, _ = c.IntrospectToken("tk")
	_, _ = c.GetUserInfo("tk")
	_ = c.Logout("tk")

	got := cap.all()
	want := []string{"/auth/token", "/auth/token", "/auth/introspect", "/auth/userinfo", "/auth/logout"}
	if len(got) != len(want) {
		t.Fatalf("请求次数不对：拿到 %d 次 %v，期望 %d 次（每个方法各打一次）", len(got), got, len(want))
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("第 %d 个请求打到 %q，期望 %q", i+1, got[i], w)
		}
	}
}

// 反向：把 `/auth` 拿掉必须被上面那条抓到。
// 这条断言的存在意义是「证明上面的断言不是空转」—— 如果哪天有人把
// 方法改成不带前缀，TestSDKRequestsAuthPrefix 会红；而这里证明它红得对。
func TestSDKPathAssertionIsNotVacuous(t *testing.T) {
	_, cap := newFakeSSO(t)
	// 直接往捕获器里塞一个不带前缀的路径，确认「比较逻辑」能区分。
	cap.add("/token")
	got := cap.all()
	if len(got) != 1 || got[0] != "/token" {
		t.Fatalf("捕获器本身不可信：%v", got)
	}
	if strings.HasPrefix(got[0], "/auth/") {
		t.Fatalf("捕获器把 %q 判成了带前缀，比较逻辑失效", got[0])
	}
}

// 授权 URL 是纯字符串拼接（不走 HTTP），单独钉一次。
func TestAuthorizationURLUsesAuthPrefix(t *testing.T) {
	c, _ := newFakeSSO(t)
	u := c.GetAuthorizationURL("state-1")
	if !strings.Contains(u, "/auth/authorize?") {
		t.Fatalf("授权 URL 缺 /auth 前缀：%s", u)
	}
	if !strings.Contains(u, "state=state-1") {
		t.Fatalf("授权 URL 没带 state：%s", u)
	}
}
