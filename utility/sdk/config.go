package sdk

// Config SDK配置
type Config struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	RedirectURI  string `json:"redirect_uri"`
	Issuer       string `json:"issuer"`
	Scope        string `json:"scope"`
}

// TokenResponse 令牌响应
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
}

// IntrospectResponse 令牌验证响应
//
// UserID / Sub 必须是数值：服务端 `v1.IntrospectResponse` 用的是 `uint`，
// JSON 里就是 `1` 而不是 `"1"`。此前这里写成 string，对真服务的表现是
// **HTTP 200 但 json 解码失败**（cannot unmarshal number into Go value of type string）
// —— 比路径写错更难查，因为状态码是对的。
//
// 注意这与 UserInfoResponse.Sub（string）不一致，那个是服务端自己的选择：
// /auth/userinfo 是 gin 原生 handler、按 OIDC 规范返回字符串 sub（`"1"`），
// /auth/introspect 走框架结构体、返回数字。两个端点都实测过，不是笔误。
type IntrospectResponse struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	UserID    uint   `json:"user_id,omitempty"`
	Username  string `json:"username,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Exp       int64  `json:"exp,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Nbf       int64  `json:"nbf,omitempty"`
	Iss       string `json:"iss,omitempty"`
	Sub       uint   `json:"sub,omitempty"`
	Aud       string `json:"aud,omitempty"`
}

// UserInfoResponse 用户信息响应
type UserInfoResponse struct {
	Sub                 string  `json:"sub"`
	Name                string  `json:"name,omitempty"`
	GivenName           string  `json:"given_name,omitempty"`
	FamilyName          string  `json:"family_name,omitempty"`
	MiddleName          string  `json:"middle_name,omitempty"`
	Nickname            string  `json:"nickname,omitempty"`
	PreferredUsername   string  `json:"preferred_username,omitempty"`
	Profile             string  `json:"profile,omitempty"`
	Picture             string  `json:"picture,omitempty"`
	Website             string  `json:"website,omitempty"`
	Email               string  `json:"email,omitempty"`
	EmailVerified       bool    `json:"email_verified,omitempty"`
	Gender              string  `json:"gender,omitempty"`
	Birthdate           string  `json:"birthdate,omitempty"`
	Zoneinfo            string  `json:"zoneinfo,omitempty"`
	Locale              string  `json:"locale,omitempty"`
	PhoneNumber         string  `json:"phone_number,omitempty"`
	PhoneNumberVerified bool    `json:"phone_number_verified,omitempty"`
	Address             Address `json:"address,omitempty"`
	UpdatedAt           int64   `json:"updated_at,omitempty"`
}

// Address 地址信息
type Address struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"street_address,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postal_code,omitempty"`
	Country       string `json:"country,omitempty"`
}

// ErrorResponse 错误响应
type ErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
	ErrorURI         string `json:"error_uri,omitempty"`
}

// 已删除的类型（2026-12-05，同上）：BiometricLoginRequest、ScanCodeLoginRequest、
// ScanCodeVerifyRequest、ScanCodeStatusRequest、ScanCodeCompleteRequest、
// ScanCodeLoginResponse、ScanCodeStatusResponse、AuditLogEntry、SystemStatusResponse、
// MetricEntry、AnomalyEvent —— 它们只服务于那些打 `/user/*` 与 `/audit/*`、
// `/monitor/*` 的方法，方法删了类型就没有使用者。原始定义见 git 历史。
//
// 同日又删两个（同一判据：零使用者的类型会让人以为能力存在）：
//   ThirdPartyLoginRequest —— 字段是 {provider, code, state}，服务端要的是
//     {provider, redirect_uri, ...}，语义都不是一回事（见 client.go 的说明）；
//   DeviceInfo —— 全仓无引用，且它描述的是「可信设备」列表，那是 LUM 的领域。
// ErrorResponse 保留：它是 OIDC 错误体的标准形状，与具体端点无关。
