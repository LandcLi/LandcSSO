package sdk

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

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
	// 构建请求体
	data := url.Values{}
	data.Add("grant_type", "authorization_code")
	data.Add("code", code)
	data.Add("client_id", c.config.ClientID)
	data.Add("client_secret", c.config.ClientSecret)
	data.Add("redirect_uri", c.config.RedirectURI)

	// 发送请求
	resp, err := c.httpClient.PostForm(fmt.Sprintf("%s/auth/token", c.config.Issuer), data)
	if err != nil {
		facade.Errorf("交换令牌请求失败: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	// 检查响应状态
	if resp.StatusCode != http.StatusOK {
		facade.Errorf("交换令牌失败，状态码: %d", resp.StatusCode)
		return nil, errors.New("交换令牌失败")
	}

	// 解析响应
	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		facade.Errorf("解析令牌响应失败: %v", err)
		return nil, err
	}

	return &tokenResp, nil
}

// RefreshToken 刷新令牌
func (c *Client) RefreshToken(refreshToken string) (*TokenResponse, error) {
	// 构建请求体
	data := url.Values{}
	data.Add("grant_type", "refresh_token")
	data.Add("refresh_token", refreshToken)
	data.Add("client_id", c.config.ClientID)
	data.Add("client_secret", c.config.ClientSecret)

	// 发送请求
	resp, err := c.httpClient.PostForm(fmt.Sprintf("%s/auth/token", c.config.Issuer), data)
	if err != nil {
		facade.Errorf("刷新令牌请求失败: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	// 检查响应状态
	if resp.StatusCode != http.StatusOK {
		facade.Errorf("刷新令牌失败，状态码: %d", resp.StatusCode)
		return nil, errors.New("刷新令牌失败")
	}

	// 解析响应
	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		facade.Errorf("解析令牌响应失败: %v", err)
		return nil, err
	}

	return &tokenResp, nil
}

// IntrospectToken 验证令牌
func (c *Client) IntrospectToken(token string) (*IntrospectResponse, error) {
	// 构建请求体
	data := url.Values{}
	data.Add("token", token)
	data.Add("client_id", c.config.ClientID)
	data.Add("client_secret", c.config.ClientSecret)

	// 发送请求
	resp, err := c.httpClient.PostForm(fmt.Sprintf("%s/auth/introspect", c.config.Issuer), data)
	if err != nil {
		facade.Errorf("验证令牌请求失败: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	// 检查响应状态
	if resp.StatusCode != http.StatusOK {
		facade.Errorf("验证令牌失败，状态码: %d", resp.StatusCode)
		return nil, errors.New("验证令牌失败")
	}

	// 解析响应
	var introspectResp IntrospectResponse
	if err := json.NewDecoder(resp.Body).Decode(&introspectResp); err != nil {
		facade.Errorf("解析验证响应失败: %v", err)
		return nil, err
	}

	return &introspectResp, nil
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
	// 构建请求体
	data := url.Values{}
	data.Add("token", accessToken)

	// 发送请求
	resp, err := c.httpClient.PostForm(fmt.Sprintf("%s/auth/logout", c.config.Issuer), data)
	if err != nil {
		facade.Errorf("登出请求失败: %v", err)
		return err
	}
	defer resp.Body.Close()

	// 检查响应状态
	if resp.StatusCode != http.StatusOK {
		facade.Errorf("登出失败，状态码: %d", resp.StatusCode)
		return errors.New("登出失败")
	}

	return nil
}

// ThirdPartyLogin 第三方登录
func (c *Client) ThirdPartyLogin(req *ThirdPartyLoginRequest) (*TokenResponse, error) {
	// 构建请求体
	data, err := json.Marshal(req)
	if err != nil {
		facade.Errorf("序列化第三方登录请求失败: %v", err)
		return nil, err
	}

	// 创建请求
	httpReq, err := http.NewRequest("POST", fmt.Sprintf("%s/auth/third-party-login", c.config.Issuer), bytes.NewBuffer(data))
	if err != nil {
		facade.Errorf("创建第三方登录请求失败: %v", err)
		return nil, err
	}

	// 添加请求头
	httpReq.Header.Add("Content-Type", "application/json")
	httpReq.Header.Add("X-Client-ID", c.config.ClientID)

	// 发送请求
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		facade.Errorf("第三方登录请求失败: %v", err)
		return nil, err
	}
	defer resp.Body.Close()

	// 检查响应状态
	if resp.StatusCode != http.StatusOK {
		facade.Errorf("第三方登录失败，状态码: %d", resp.StatusCode)
		return nil, errors.New("第三方登录失败")
	}

	// 解析响应
	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		facade.Errorf("解析第三方登录响应失败: %v", err)
		return nil, err
	}

	return &tokenResp, nil
}

// BiometricLogin 生物识别登录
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
