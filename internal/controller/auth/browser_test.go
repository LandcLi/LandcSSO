package auth

import (
	"strings"
	"testing"
)

// TestSafeNext 钉住开放重定向防护。
//
// 这是「登录后跳回哪」的唯一入口：`next` 直接来自 URL 查询串，若原样使用，
// `?next=https://evil.example` 就会把刚登录的用户送走（并且 Referer 里带着授权码）。
// 表里每一条都对应一种真实存在的绕过写法。
func TestSafeNext(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"空值回首页", "", "/"},
		{"站内绝对路径原样保留", "/auth/authorize?client_id=x&state=y", "/auth/authorize?client_id=x&state=y"},
		{"普通路径", "/notebooks/1", "/notebooks/1"},
		{"拒绝绝对 URL", "https://evil.example/cb", "/"},
		{"拒绝协议相对", "//evil.example/cb", "/"},
		{"拒绝反斜杠变体", "/\\evil.example", "/"},
		{"拒绝相对路径", "evil.example/cb", "/"},
		{"拒绝 javascript 伪协议", "javascript:alert(1)", "/"},
		{"拒绝换行头注入", "/ok\r\nX-Injected: 1", "/"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := safeNext(c.in); got != c.want {
				t.Fatalf("safeNext(%q) = %q，期望 %q", c.in, got, c.want)
			}
		})
	}
}

// TestLoginPageHTMLEscapes 钉住登录页的转义。
//
// `next` 与 `err` 都来自查询串，会被写进 HTML（hidden input 与错误提示）。
// 不转义就是一个反射型 XSS —— 而登录页正是最不该出 XSS 的地方：
// 攻击链接可以伪装成「点这里登录」。
func TestLoginPageHTMLEscapes(t *testing.T) {
	payload := `"><script>alert(1)</script>`
	page := loginPageHTML(payload, payload)

	if strings.Contains(page, "<script>") {
		t.Fatal("登录页原样输出了 <script>，存在反射型 XSS")
	}
	if !strings.Contains(page, "&lt;script&gt;") && !strings.Contains(page, "&lt;script") {
		t.Fatal("登录页既没原样输出也没转义，说明输入的 payload 没被渲染进去 —— 断言可能没测到东西")
	}
	if strings.Contains(page, `value="`+payload+`"`) {
		t.Fatal("hidden input 的 value 未转义")
	}
}

// TestErrorPageHTMLEscapes 同上：错误页里的 msg 含用户输入（client_id / redirect_uri）。
func TestErrorPageHTMLEscapes(t *testing.T) {
	page := errorPageHTML(`<img src=x onerror=alert(1)>`)
	if strings.Contains(page, "<img") {
		t.Fatal("错误页原样输出了 <img>，存在反射型 XSS")
	}
}
