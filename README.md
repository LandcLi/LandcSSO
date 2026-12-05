# LandcSSO

LandcSSO是一个基于Go语言开发的单点登录（SSO）系统，支持OAuth 2.0和OpenID Connect协议，为企业应用提供统一的身份认证和授权服务。

## 功能特性

- **统一认证**：用户只需登录一次即可访问所有信任的应用
- **多协议支持**：实现了OAuth 2.0和OpenID Connect协议
- **多登录方式**：支持用户名/密码登录、邮箱验证码登录、第三方登录（微信、钉钉、GitHub、支付宝）
- **安全可靠**：JWT 令牌、PKCE、令牌轮换、CORS 白名单、客户端密钥 bcrypt 哈希存储
- **会话管理**：支持并发会话数限制，超过限制时自动撤销最旧的会话
- **完整登出**：支持完整的登出流程，包括通知所有已登录应用
- **高性能**：基于Go语言和Redis实现，支持高并发
- **可扩展**：模块化设计，易于扩展和集成
- **完整的SDK**：提供服务提供方（SP）SDK，方便应用集成
- **详细的文档**：完善的设计文档（[docs/design.md](docs/design.md)）和 API 文档（[docs/api.md](docs/api.md)）
- **单元测试**：覆盖随机令牌生成、RSA 密钥持久化、客户端密钥哈希、redirect_uri 校验、SSRF 防护等

> **功能状态说明（2026-12-05 按代码核对）**：扫码登录、生物识别登录、获取第三方授权链接
> 在服务端**没有注册任何端点**，SDK 里对应的方法已删除（它们请求的是 `/user/*`，
> 而本仓库从未注册过 `/user/*`）。短信验证码、静默登录、异地登录检测同样未实现。
> 这些都属于 SSO 职责内但尚未做的事，不是「依赖 LandcUserManager」——
> 用户账号在 LUM，认证方式的编排在 SSO。要用时先加服务端端点，再加 SDK 方法。

## 技术栈

- **后端**：Go 1.26 + Gin
- **框架**：`github.com/LandcLi/landc-go/frame`（配置 / DB / 缓存 / JWT / DI / Web / 健康检查 / 限流）
- **数据存储**：SQLite（默认，纯 Go 驱动，零外部依赖）｜MySQL（生产）｜Redis（可选，缺失时降级为进程内缓存）
- **认证协议**：OAuth 2.0 + OpenID Connect（授权码 + PKCE、客户端凭证、刷新令牌、密码、令牌自省、JWKS、Discovery）
- **用户数据**：LandcUserManager 统一维护，SSO 只持有 OAuth2/OIDC 自身数据

## 职责边界

| 系统 | 负责 |
| --- | --- |
| **LandcSSO**（本仓库） | 客户端注册、授权码、令牌签发与校验、会话、第三方登录、OIDC 元数据。**不含**用户资料、审计、监控 |
| **LandcUserManager** | 用户账号、密码、登录历史、可信设备、第三方账号绑定 |
| **LandcPermission** / **LandcOrg** | 角色权限、组织架构、审计日志（`/api/permission/audit/list`、`/api/ticket/audit`，由业务方按需接入） |

最小功能拆分：SSO 只做「认证」这一件事。2026-12-05 按这条原则删掉了
`docs/api.md` 里三整章（用户管理 `/user/*`、审计 `/audit/*`、监控 `/monitor/*`）
以及服务层的 `audit`/`monitor` 实现、SDK 里指向这些路径的方法 —— 它们**从来没有
注册过路由**，属于职责越界与未接线代码，留着只会让调用方按文档调到 401。

SSO 不直接读写用户表：用户相关操作全部经 `LandcUserManager`。
`user_manager.mode` 可选 `local`（进程内，单二进制部署）或 `remote`（独立部署，HTTP 调用），
两种模式下 SSO 的代码路径完全一致。

## 目录结构

```
cmd/api/              独立部署入口（thin main）
api/                  接口定义（请求/响应 + meta 路由标签）
internal/
  controller/         控制器
  service_impl/       业务实现（auth / client / key / session / third_party / audit / monitor）
  dao_impl/           数据访问实现
  middleware/         鉴权、CORS、上下文增强、请求日志
  cmd/                命令注册
model/                数据模型
serverlib/            库模式入口（RegisterToRouter / EnsureSchema / Seed）
service/              服务接口
dao/                  数据访问接口
utility/config/       类型化配置（log 段由框架解析）
utility/security/     密码/密钥哈希
sqls/                 MySQL 初始化脚本
docs/                 API 文档
tests/sqlite/         SQLite 端到端冒烟
```

## 快速开始

### 1. 环境准备

- Go 1.26 或更高版本
- 无需 MySQL / Redis：默认使用 SQLite + 进程内缓存

### 2. 生成配置并启动

```bash
cp config.example.yaml config.yaml
go run ./cmd/api
```

首次启动会自动：
1. 在 `data/sso.db` 创建 SQLite 库并建表（`database.auto_migrate: true`）
2. 写入示例 OAuth 客户端（`seed.enabled: true`）：
   - `client_id`: `landc-sso-demo`
   - `client_secret`: `landc-sso-demo-secret`
   - `redirect_uri`: `http://localhost:3000/callback`
3. 在进程内装配 LandcUserManager（`user_manager.mode: local`），用户表建在同一库中

服务在 `http://localhost:8080` 启动。

### 3. 验证

```bash
# 健康检查
curl http://127.0.0.1:8080/health

# OIDC Discovery（匿名可访问，返回扁平 JSON，不套 {code,message,data}）
curl http://127.0.0.1:8080/.well-known/openid-configuration

# 签名公钥（jwks_uri，匿名可访问）
curl http://127.0.0.1:8080/auth/jwks

# 当前令牌对应的用户信息（需 Bearer）
curl http://127.0.0.1:8080/auth/userinfo \
  -H "Authorization: Bearer <access_token>"

# 客户端凭证模式取令牌（响应为框架统一包装：{code,message,data}）
curl -X POST http://127.0.0.1:8080/auth/token \
  -H 'Content-Type: application/json' \
  -d '{"grant_type":"client_credentials",
       "client_id":"landc-sso-demo",
       "client_secret":"landc-sso-demo-secret"}'
```

### 4. 切换到生产形态

```yaml
database:
  driver: "mysql"
  dsn: "user:password@tcp(127.0.0.1:3306)/sso_db?charset=utf8mb4&parseTime=True&loc=Local"
  auto_migrate: false        # 改用 sqls/init.sql

redis:
  addr: "redis:6379"         # 多实例部署必须配置

seed:
  enabled: false             # 改用 /client/create 管理接口创建客户端

user_manager:
  mode: "remote"             # LUM 独立部署时
  baseUrl: "http://lum:18081"
```

```bash
mysql -u root -p < sqls/init.sql
```

### 5. 作为库嵌入（进程内组合）

```go
server := web.New()
if err := serverlib.RegisterToRouter(server); err != nil {
    return err
}
return server.RunWithContext(ctx)
```

`RegisterToRouter` 内部完成建表、种子数据、用户中心接入、中间件与路由注册；
`internal/cmd` 的独立部署入口只是它的薄封装，两种形态行为一致。

## 响应约定

成功：HTTP 200 + `{"code":10000,"message":"success","data":{...}}`（框架统一包装，
`landc-go` 的 SDK / `di.Call` 会自动解包 `data`）。
失败：非 2xx + `{"code":<业务错误码>,"message":"..."}`。


## 使用示例

### 0. 先看 `is_tmp`：登录返回的未必是可用的令牌

**密码 / 验证码登录在「新设备」上返回的是临时令牌**，不是正式 `access_token`：

```json
{"code":10000,"data":{"access_token":"eyJ...","is_tmp":true,"expires_in":1800,"token_type":"Bearer"}}
```

临时令牌的特征（解 JWT 可见）：`token_type = "temp"`、`scope = "temp"`，且**不会写入 `tokens` 表，
因此 `/auth/introspect` 对它恒返回 `active:false`**。用它去调任何下游（例如 LandcPermission
的签票 / 管理接口）都会得到 `40100 令牌无效`。

正确做法是**先换正式令牌**：

```http
POST /auth/exchange-temp-token
Content-Type: application/json

{"temp_token": "<登录返回的 access_token>"}
```

响应里的 `access_token` 才是正式令牌（`scope` 有真实值、会入库、可自省）。

> 实测（2026-12-05，本机）：用 8 个全新 `X-Device-Fingerprint` 登录，**8/8 都返回 `is_tmp:true`**；
> 换正式令牌后 `tokens` 表 +1 行、自省 `active:true`。所以「登录 200 → 立刻 401」的头号原因是
> 漏了这一步，不是鉴权坏了。
>
> 设备指纹从哪来：登录请求头 `X-Device-Fingerprint`。同一个指纹第二次登录起会被记为可信设备，
> 不再返回临时令牌（信任记录在 LandcUserManager 的 `trusted_device` 表）。

### 1. 授权码模式（同一路径的两种入站方式）

`/auth/authorize` 有两条路，**身份来源不同，别混用**：

| | 方法 | 凭证 | 响应 | 谁用 |
|---|---|---|---|---|
| 后端直调 | `POST` | `Authorization: Bearer` | JSON（code + 拼好的 redirect_uri） | 前端 / 移动端 / 服务端 |
| 浏览器跳转 | `GET` | `landc_sso_session` Cookie | `302` 回 `redirect_uri` | **标准 OIDC 客户端**（Grafana / GitLab / ArgoCD / Keycloak 联邦） |

两条路最终都拿到同一个东西：一次性的授权码。下面先讲 POST（后端直调），
再讲 GET（标准 RP）；`docs/api.md` 1.1 有完整参数表与错误矩阵。

1. **先登录拿令牌**（新设备首次登录可能返回 `is_tmp:true` 的临时令牌，
   需按上一节换正式令牌）：

```http
POST /auth/login
Content-Type: application/json

{"identifier":"alice","verifyCode":"<密码>","verifyType":"USERNAME","authType":"PASSWORD"}
```

2. **用登录令牌换授权码**（`state` 必填；`redirect_uri` 必须与客户端注册值**完全一致**）：

```http
POST /auth/authorize
Content-Type: application/json
Authorization: Bearer <access_token>

{"client_id":"test-client","redirect_uri":"http://localhost:3000/callback","response_type":"code","state":"123456","scope":"openid profile email"}
```

响应给出 `code` 和拼好的 `redirect_uri`，但**跳不跳由调用方决定**：

```json
{"code":10000,"message":"success","data":{"code":"Bz5KYQ0G…","state":"123456","redirect_uri":"http://localhost:3000/callback?code=Bz5KYQ0G…&state=123456"}}
```

3. **用授权码换令牌**（**必须是 JSON**：服务端请求结构体只有 `json:` 标签，
   表单编码一个字段也绑不上，会因缺少 `grant_type` 直接 400）：

```http
POST /auth/token
Content-Type: application/json

{"grant_type":"authorization_code","code":"<code>","client_id":"test-client","client_secret":"<secret>","redirect_uri":"http://localhost:3000/callback"}
```

授权码一次性：用过即作废，再换会得到 `400` + 「授权码已使用」。

4. **获取用户信息**：

使用访问令牌获取用户信息：

```http
GET /auth/userinfo
Authorization: Bearer access_token
```

返回标准的扁平 JSON（不套 `{code,message,data}`）：

```json
{
  "sub": "1001",
  "preferred_username": "alice",
  "name": "Alice",
  "email": "alice@example.com",
  "email_verified": false,
  "phone_number": "13800000000",
  "picture": "https://.../avatar.png"
}
```

`sub` 是用户的稳定标识（十进制 userID 的**字符串**形式），客户端应当把它当作本地账号的
外部主键长期保存。注意 `/auth/introspect` 的 `sub` 是**数字**，两个端点形状不同，
都是服务端现状，已实测。

> **能力边界（重要）**：本服务当前签发 `access_token` / `refresh_token`，
> **不签发 `id_token`**。因此它是「OAuth2 授权服务器 + OIDC 的 userinfo/jwks
> 子集」，而不是完整的 OIDC Provider。接入方请用 `authorization_code`
> 换令牌后调 `/auth/userinfo` 取用户信息，不要期待 ID Token 里的 claims。
> `/.well-known/openid-configuration` 如实声明了这一点（`response_types_supported`
> 只有 `code`）。

### 1b. 浏览器接入（标准 OIDC 客户端）

接 Grafana / GitLab / ArgoCD 这类客户端时，只需要填三样：
`issuer`（如 `https://sso.example.com`）、`client_id`、`client_secret`。
它们会自己拉 `/.well-known/openid-configuration`，然后：

```
1. 浏览器 GET /auth/authorize?client_id=…&redirect_uri=…&response_type=code&state=…
2. 没有会话 → 302 到 /auth/login?next=<原授权 URL>，用户登录
3. 登录成功 → 302 回第 1 步的 URL（带着新会话 Cookie）
4. 有会话 → 302 到 redirect_uri?code=…&state=…
5. 客户端 `POST /auth/token` 换令牌
6. 客户端 `GET /auth/userinfo` 取档案
```

几个必须知道的点：

- **没有同意页**（自动同意）。本系统是单用户、单租户、内部 RP，同意页只多一次点击。
  接第三方 RP 前必须补，并记录每个用户对每个 client 的 scope 授权。
- **会话 Cookie**：`landc_sso_session`，`HttpOnly` + `SameSite=Lax` + `Path=/`，
  有效期等于 `jwt.accessTokenExpiry`。里面存的就是 `access_token`，所以
  **注销 / 改密后浏览器会话立刻失效**（复用 `ValidateToken` 那一条收口）。
- **`Secure` 按请求判断**：TLS 直连或 `X-Forwarded-Proto: https` 才加。
  反向代理（nginx / traefik）**必须透传这个头**，否则 Cookie 不带 `Secure`，
  降级到 http 就能被截。
- **`redirect_uri` 必须逐字一致**（不做前缀匹配）。未注册时本地回 `400`、**不重定向** ——
  这是开放重定向的防线。
- **本服务不签 `id_token`**：只给 `access_token` / `refresh_token` + `/auth/userinfo`。
  有些客户端强制要求 ID Token（比如 GitLab 的 OIDC 登录），这类接不了，需要另加签发。

### 2. 刷新令牌模式

访问令牌过期时用刷新令牌换新的（同样必须是 JSON）：

```http
POST /auth/token
Content-Type: application/json

{"grant_type":"refresh_token","refresh_token":"<refresh_token>","client_id":"test-client","client_secret":"<secret>"}
```

刷新会**轮换**：返回新的 `access_token` 与 `refresh_token`，旧的 access_token
随即失效（实测：刷新后用旧令牌调 `/auth/userinfo` 得 401）。所以刷新之后
必须把新令牌写回本地，别继续用手里那个。

### 3. 客户端凭证模式（服务间调用）

```http
POST /auth/token
Content-Type: application/json

{"grant_type":"client_credentials","client_id":"test-client","client_secret":"<secret>","scope":"api"}
```

### 4. 验证码登录

> **端点在哪**：SSO **不提供**发验证码接口 —— 它在 LandcUserManager（`POST /api/common/send-verify-code`）。
> SSO 只负责「拿验证码换令牌」。此前本文写的两个以 `user/` 开头的端点（send-verify-code、
> verify-code-login）在代码里都不存在（2026-12-05 用 `check-doc-contract.py` 在 SSO 仓库实跑抓出来的）。

1. **发送验证码**（调 LandcUserManager）：

```http
POST {LUM}/api/common/send-verify-code
Content-Type: application/json

{
  "identifier": "user@example.com",
  "verifyType": "EMAIL",
  "action": "login"
}
```

2. **验证码登录**（调 SSO）：

```http
POST /auth/login
Content-Type: application/json

{
  "identifier": "user@example.com",
  "verifyCode": "123456",
  "verifyType": "EMAIL",
  "authType": "VERIFY_CODE"
}
```

### 5. 第三方登录

这条链路是**两步**：先拿授权 URL，用户跳过去授权，再由回调端点换令牌。
注意 `/auth/third-party-login` 返回的是 `auth_url`，**不是**令牌 —— 它不接收第三方 `code`。

1. **取授权 URL**：

```http
POST /auth/third-party-login
Content-Type: application/json

{
  "provider": "github",
  "redirect_uri": "http://localhost:3000/callback"
}
```

响应：`{"data":{"auth_url":"https://github.com/login/oauth/authorize?...","state":"..."}}`

2. **用户授权后回调**：第三方带 `code` 与 `state` 重定向到
   `GET /auth/callback/:provider`，由 SSO 完成换令牌。`state` 必须原样带回（CSRF 防护）。

### 6. 登出

```http
POST /auth/logout
Content-Type: application/json

{
  "token": "access_token",
  "client_id": "test-client"
}
```

### 7. 按账号撤销令牌（服务间调用）

改密/重置密码之后把该账号名下**所有**令牌作废（`revoked=true`）。调用方是
LandcUserManager，不是终端用户 —— 这个时机用户手里的令牌正在作废，不能拿它鉴权。

```bash
curl -X POST http://127.0.0.1:8080/auth/revoke-user-tokens \
  -H 'X-Service-Key: <与 service_auth.key 一致>' \
  -H 'Content-Type: application/json' \
  -d '{"user_id":42,"reason":"password-changed"}'
# → {"data":{"user_id":42,"revoked":3}}
```

- `service_auth.key` 未配置时该端点**恒 401**（漏配只会更严格），启动不会因此失败。
- 返回值 `revoked` 是**本次新撤销**的条数，第二次调用为 0（幂等）。
- 撤销只写库：`ValidateToken` 每次都以库为准，所以下一次请求就进不来；
  缓存只用于加速拒绝，写缓存失败不影响正确性。
- 为什么需要它：令牌是签发那一刻的快照，改密不会改变签名与过期时间。
  实测过「改密后 `introspect` 仍 active」——不撤就是「改密踢不掉别人」。

## SDK使用

### 1. 初始化SDK

```go
import "github.com/LandcLi/LandcSSO/utility/sdk"

config := &sdk.Config{
    ClientID:     "test-client",
    ClientSecret: "test-secret",
    RedirectURI:  "http://localhost:3000/callback",
    Issuer:       "http://localhost:8080",
    Scope:        "openid profile email",
}

client := sdk.NewClient(config)
```

### 2. 获取授权URL

```go
state := "123456"
authURL := client.GetAuthorizationURL(state)
// 重定向用户到authURL
```

### 3. 交换令牌

```go
code := "authorization_code"
tokenResp, err := client.ExchangeToken(code)
if err != nil {
    // 处理错误
}

accessToken := tokenResp.AccessToken
refreshToken := tokenResp.RefreshToken
```

### 4. 获取用户信息

```go
userInfo, err := client.GetUserInfo(accessToken)
if err != nil {
    // 处理错误
}

fmt.Println("User ID:", userInfo.Sub)
fmt.Println("Username:", userInfo.PreferredUsername)
fmt.Println("Email:", userInfo.Email)
```

### 5. 刷新令牌

```go
newTokenResp, err := client.RefreshToken(refreshToken)
if err != nil {
    // 处理错误
}

newAccessToken := newTokenResp.AccessToken
```

### 6. 第三方登录

```go
req := &sdk.ThirdPartyLoginRequest{
    Provider: "github",
    Code:     "github_authorization_code",
    State:    "123456",
}

tokenResp, err := client.ThirdPartyLogin(req)
if err != nil {
    // 处理错误
}
```

## 配置说明

### 服务器配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| server.port | int | 8080 | 服务端口 |
| server.host | string | "0.0.0.0" | 服务主机 |
| server.mode | string | "debug" | 运行模式（debug/release） |

### 数据库配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| database.driver | string | "mysql" | 数据库驱动 |
| database.host | string | "localhost" | 数据库主机 |
| database.port | int | 3306 | 数据库端口 |
| database.user | string | "root" | 数据库用户名 |
| database.password | string | "root" | 数据库密码 |
| database.dbname | string | "sso" | 数据库名称 |
| database.charset | string | "utf8mb4" | 字符集 |
| database.parseTime | bool | true | 是否解析时间 |
| database.loc | string | "Local" | 时区 |

### 令牌清理配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| token_cleanup.enabled | bool | true | 是否启用过期令牌/授权码后台清理 |
| token_cleanup.interval_seconds | int | 3600 | 清理间隔（秒） |

后台任务在装配（`RegisterToRouter`）时启动，周期物理删除「refresh 已过期」或
「已撤销」的令牌，以及过期授权码，避免 `tokens` / `authorization_codes` 表无限增长。

### Redis配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| redis.host | string | "localhost" | Redis主机 |
| redis.port | int | 6379 | Redis端口 |
| redis.password | string | "" | Redis密码 |
| redis.db | int | 0 | Redis数据库 |
| redis.poolSize | int | 10 | 连接池大小 |

### JWT配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| jwt.secret | string | "your-secret-key" | JWT密钥 |
| jwt.issuer | string | "sso-server" | JWT颁发者 |
| jwt.accessTokenExpiry | int | 1800 | 访问令牌过期时间（秒） |
| jwt.refreshTokenExpiry | int | 86400 | 刷新令牌过期时间（秒） |
| jwt.maxConcurrentSessions | int | 5 | 最大并发会话数 |
| jwt.signingMethod | string | "HS256" | 签名方法（HS256/RS256） |
| jwt.privateKeyPath | string | "" | RSA私钥路径（RS256时使用） |
| jwt.publicKeyPath | string | "" | RSA公钥路径（RS256时使用） |

### 日志配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| log.provider | string | "console" | 日志提供者（console/zap/logrus/std） |
| log.level | string | "info" | 日志级别（debug/info/warn/error） |
| log.format | string | "text" | 日志格式（text/json） |
| log.outputPath | string | "stdout" | 日志输出路径 |

### 邮件配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| mail.host | string | "" | SMTP服务器地址 |
| mail.port | int | 587 | SMTP服务器端口 |
| mail.username | string | "" | SMTP用户名 |
| mail.password | string | "" | SMTP密码 |
| mail.from | string | "" | 发件人邮箱 |
| mail.useSSL | bool | false | 是否使用SSL |

### 短信配置

| 配置项 | 类型 | 默认值 | 描述 |
|-------|------|-------|------|
| sms.provider | string | "" | 短信服务商（aliyun/tencent） |
| sms.apiKey | string | "" | API密钥 |
| sms.secretKey | string | "" | 密钥 |
| sms.signName | string | "" | 短信签名 |
| sms.templates | map[string]string | {} | 短信模板ID | |

## API文档

详细的API文档请查看 [docs/api.md](docs/api.md)。

## 设计文档

详细的设计文档请查看 [docs/design.md](docs/design.md)。

## 测试

运行测试：

```bash
go test ./tests/...
```

## 部署

### 1. 构建

```bash
go build -o sso-server cmd/api/main.go
```

### 2. 运行

```bash
./sso-server --config=config.yml
```

### 3. Docker部署

创建Dockerfile：

```dockerfile
FROM golang:1.24.0-alpine AS builder
WORKDIR /app
COPY . .
RUN go mod tidy && go build -o sso-server cmd/api/main.go

FROM alpine:latest
WORKDIR /app
COPY --from=builder /app/sso-server /app/
COPY --from=builder /app/config.yml /app/
EXPOSE 8080
CMD ["./sso-server", "--config=config.yml"]
```

构建和运行Docker容器：

```bash
docker build -t landc-sso .
docker run -d -p 8080:8080 --name landc-sso landc-sso
```

## 安全建议

1. **使用HTTPS**：在生产环境中，必须使用HTTPS传输
2. **设置强密码**：为JWT密钥、数据库密码等设置强密码
3. **限制访问**：限制管理接口的访问权限
4. **定期更新密钥**：定期更新RSA密钥对
5. **监控异常**：监控异常登录和令牌使用
6. **数据备份**：定期备份数据库和Redis数据

## 许可证

MIT License

## 联系方式

- 项目地址：https://github.com/LandC/LandcSSO
- 问题反馈：https://github.com/LandC/LandcSSO/issues
