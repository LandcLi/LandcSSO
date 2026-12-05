package sdk

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/LandcLi/landc-go/api/core"
	"github.com/LandcLi/landc-go/log/facade"
)

// Client SDK客户端
type Client struct {
	config     *Config
	httpClient *http.Client
}

// NewClient 创建SDK客户端实例
func NewClient(config *Config) *Client {
	return &Client{
		config: config,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// envelope 是 landc-go 统一的响应封套。
//
// SDK 此前直接 `Decode(&TokenResponse)`，解的是**封套**而不是封套里的 data ——
// 于是即使 HTTP 200，拿到的也是零值（AccessToken 空字符串、Active false），
// 调用方会以为「登录成功但没令牌」。唯一能用的 GetUserInfo 之所以能用，
// 恰因为 /auth/userinfo 是 gin 原生 handler、返回裸 JSON、不走封套。
// 两种响应形状并存本身就是坑，所以这里显式解封套并在注释里说清区别。
type envelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// 成功码直接用框架的常量，不在本仓库再写一遍 10000。
// 两个原因：一是两边各自定义必然漂（框架改了这个数，SDK 会静默把成功判成失败）；
// 二是文档契约检查器会把「本仓库定义的码」要求写进文档的错误码表，
// 而 10000 是框架的码，不该由本仓库宣称。
//
// 注意它不是 0 —— 0 表示「未填写」，按 0 判成功会把全部失败当成成功。
const codeSuccess = int(core.CodeSuccess)

// HTTPError 带状态码与服务端原话。
//
// 原来每个方法都只返回 errors.New("交换令牌失败")，服务端说了什么全丢了 ——
// 排查时只能猜。400 可能是缺字段、可能是字段名不对，必须看见原文。
type HTTPError struct {
	Status int
	Path   string
	Body   string
}

func (e *HTTPError) Error() string {
	body := e.Body
	if len(body) > 300 {
		body = body[:300] + "…"
	}
	return fmt.Sprintf("POST %s 返回 %d: %s", e.Path, e.Status, body)
}

// postJSON 发送 JSON 请求并解封套。
//
// 为什么必须是 JSON：服务端请求结构体上全是 `json:` 标签，landc-go 的绑定
// 按 Content-Type 选 binder，`application/x-www-form-urlencoded` 送过去的字段
// 一个也绑不上，`binding:"required"` 直接 400。此前四个方法都用 PostForm，
// 对真服务的表现是「token / refresh / introspect / logout 全部 400」，
// 而单测里用假服务端按 SDK 自己的写法收，所以一直绿。
func (c *Client) postJSON(path string, in any, out any, bearer string) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.config.Issuer+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		facade.Errorf("%s 请求失败: %v", path, err)
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		facade.Errorf("%s 失败，状态码: %d", path, resp.StatusCode)
		return &HTTPError{Status: resp.StatusCode, Path: path, Body: string(raw)}
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("解封套失败: %w（原文: %.200s）", err, raw)
	}
	if env.Code != codeSuccess {
		return fmt.Errorf("POST %s 业务错误 code=%d: %s", path, env.Code, env.Message)
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("解析 %s 的 data 失败: %w", path, err)
		}
	}
	return nil
}

// GetAuthorizationURL 获取授权URL
func (c *Client) GetAuthorizationURL(state string) string {
	params := url.Values{}
	params.Add("client_id", c.config.ClientID)
	params.Add("redirect_uri", c.config.RedirectURI)
	params.Add("response_type", "code")
	params.Add("scope", c.config.Scope)
	params.Add("state", state)

	return fmt.Sprintf("%s/auth/authorize?%s", c.config.Issuer, params.Encode())
}

// ExchangeToken 交换令牌
func (c *Client) ExchangeToken(code string) (*TokenResponse, error) {
	in := map[string]string{
		"grant_type":    "authorization_code",
		"code":          code,
		"client_id":     c.config.ClientID,
		"client_secret": c.config.ClientSecret,
		"redirect_uri":  c.config.RedirectURI,
	}
	var out TokenResponse
	if err := c.postJSON("/auth/token", in, &out, ""); err != nil {
		return nil, err
	}
	return &out, nil
}

// RefreshToken 刷新令牌
func (c *Client) RefreshToken(refreshToken string) (*TokenResponse, error) {
	in := map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
		"client_id":     c.config.ClientID,
		"client_secret": c.config.ClientSecret,
	}
	var out TokenResponse
	if err := c.postJSON("/auth/token", in, &out, ""); err != nil {
		return nil, err
	}
	return &out, nil
}

// IntrospectToken 验证令牌
func (c *Client) IntrospectToken(token string) (*IntrospectResponse, error) {
	in := map[string]string{
		"token":         token,
		"client_id":     c.config.ClientID,
		"client_secret": c.config.ClientSecret,
	}
	var out IntrospectResponse
	if err := c.postJSON("/auth/introspect", in, &out, ""); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetUserInfo 获取用户信息
func (c *Client) GetUserInfo(accessToken string) (*UserInfoResponse, error) {
	// 创建请求
	req, err := http.NewRequest("GET", fmt.Sprintf("%s/auth/userinfo", c.config.Issuer), nil)
	if err != nil {
		facade.Errorf("创建用户信息请求失败: %v", err)
		return nil, err
	}

	// 添加Authorization头
	req.Header.Add("Authorization", "Bearer "+accessToken)

	// 发送请求
	resp, err := c.httpClient.Do(req)
	if err != nil {
		facade.Errorf("获取用户信息请求失败: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	// 检查响应状态
	if resp.StatusCode != http.StatusOK {
		facade.Errorf("获取用户信息失败，状态码: %d", resp.StatusCode)
		return nil, errors.New("获取用户信息失败")
	}

	// 解析响应
	var userInfoResp UserInfoResponse
	if err := json.NewDecoder(resp.Body).Decode(&userInfoResp); err != nil {
		facade.Errorf("解析用户信息响应失败: %v", err)
		return nil, err
	}

	return &userInfoResp, nil
}

// Logout 登出
func (c *Client) Logout(accessToken string) error {
	in := map[string]string{
		"token":     accessToken,
		"client_id": c.config.ClientID,
	}
	// `/auth/logout` 不在中间件的免鉴权白名单里 —— 服务端要求「先认证，再登出」，
	// body 里的 token 是要作废的那一个。此前不带 Authorization 头，对真服务恒 401。
	return c.postJSON("/auth/logout", in, nil, accessToken)
}

// ThirdPartyLogin 已删除（2026-12-05）
//
// 它和服务端的 `/auth/third-party-login` 不是同一件事：
//   - SDK 的语义是「拿 provider 的 code 换令牌」，请求体 {provider, code, state}，
//     返回 TokenResponse；
//   - 服务端该端点语义是「生成第三方授权 URL」，请求体 {provider, redirect_uri, state,
//     scope, params}，返回 {auth_url, state}，且 redirect_uri 是必填。
//
// 共同点只有路径。对真服务必然 400（缺 redirect_uri），而 SDK 又把错误解成
// 「第三方登录失败」四个字，看不出缺字段。第三方登录这一整条链（四个 provider
// 的 app_id 全是占位符）从未验过，本轮不补实现 —— 需要时按服务端真实契约重写，
// 而不是把这两个不同语义硬拼在一起。

// 已删除的方法（2026-12-05，甲方按「最小功能拆分」拍板）
//
// 这些方法请求的都是 `/user/*` —— 而 LandcSSO 一个 `/user/*` 路由都没有注册过。
// 用户注册/登录/资料/改密在 LandcUserManager，审计在 LandcPermission，
// 监控三仓都没实现。留着它们比文档过期更坏：**编译通过、运行 401**，
// 调用方会先怀疑权限而不是怀疑客户端库。
//
//   BiometricLogin / StartScanCodeLogin / VerifyScanCodeLogin /
//   CheckScanCodeStatus / CompleteScanCodeLogin / GetWechatAuthURL /
//   GetGitHubAuthURL / GetAlipayAuthURL / GetAuditLogs / GetSystemStatus /
//   GetAuthMetrics / GetTokenMetrics / GetAnomalyEvents
//
// 需要扫码登录、生物识别、第三方授权链接或监控数据时，先在服务端注册端点，
// 再把这个客户端补回来 —— 顺序不能反。原始实现见 git 历史（本文件 2026-12-05 之前）。
