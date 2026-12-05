# LandcSSO API 文档

> **本文范围（2026-12-05 按最小功能拆分原则收敛）**
>
> 只写 **LandcSSO 自己注册的端点**：`/auth/*` 下的认证端点（authorize / login / token /
> refresh-token / revoke-token / revoke-user-tokens / logout / introspect / generate-code /
> verify-auth-code / third-party-login / exchange-temp-token，全部 `POST`，只有
> `/auth/userinfo` 与 `/auth/jwks` 是 `GET`）、OIDC 发现
> `GET /.well-known/openid-configuration`、客户端管理 `GET|POST|PUT|DELETE /client/*`、
> 健康检查 `GET /health`。
>
> **三整章已删除**：原第 2 章「用户管理接口」（8 个 `/user/*`）、
> 原第 4 章「审计日志接口」（4 个 `/audit/*`）、原第 5 章「监控接口」（4 个 `/monitor/*`）。
> 删的理由不是「文档写错了」，是**职责越界**——这些功能一个都不属于 SSO：
>
> | 功能 | 归谁 |
> |---|---|
> | 注册、资料、改密、验证码、登录记录 | LandcUserManager（`/api/user/*`） |
> | 审计（操作审计、票据审计） | LandcPermission（`/api/permission/audit/list`、`/api/ticket/audit`） |
> | 系统状态 / 认证指标 / 令牌指标 / 异常事件 | 三个仓库都没有实现 |
>
> 留着这三章的实际后果是骗人：照原第 2 章那个登录接口调用，拿到的是 **401**
> （未匹配路由被鉴权中间件兜底成 401，不是 404），排查的人会往鉴权/权限上找。
>
> 这份范围不是凭印象定的：`tooling/check-doc-contract.py` 把本文每个路径拿去和
> 真实路由双向核对（写了但没实现判红，注册了却没写也判红），删除后基线全绿。

## 1. 认证相关接口

### 1.1 授权端点

- **URL**: `/auth/authorize`
- **方法**: 两种，**同一条路径、两种入站方式，身份来源不同**
  - `POST` —— 后端直调（Bearer 令牌），返回 JSON
  - `GET` —— 浏览器跳转（Cookie 会话），`302` 回 `redirect_uri`，**标准 OIDC 客户端走这条**
- **描述**: 为已登录用户签发一次性授权码

**怎么选**：前端/移动端已有令牌、要拿 code 去做「前端自己管会话」的，用 POST；
接 Grafana / GitLab / ArgoCD / Keycloak 联邦这类标准 RP，用 GET —— 它们只会把
`authorization_endpoint` 交给浏览器。

#### 1.1.1 POST 分支（后端直调）

**鉴权**：**必须**带 `Authorization: Bearer <access_token>`（已登录用户的令牌）。
未带 → 中间件直接 401。

**请求体**（`application/json`；表单编码不会被绑定，会因 `binding:"required"` 直接 400）:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| client_id | string | 是 | 客户端 ID |
| redirect_uri | string | 是 | 重定向 URI，必须与该客户端注册的列表**完全一致** |
| response_type | string | 是 | 固定 `code`，别的值直接拒 |
| state | string | 是 | CSRF 防伪随机串，原样回传（RFC 6749 §10.12） |
| scope | string | 否 | 请求的权限范围 |
| nonce | string | 否 | 防重放值（本服务不签 ID Token，暂不落进令牌） |
| code_challenge | string | 否 | PKCE 代码挑战 |
| code_challenge_method | string | 否 | `S256` 或 `plain` |

**响应**（框架封套，成功码 `10000`）:

```json
{
  "code": 10000,
  "message": "success",
  "data": {
    "redirect_uri": "http://localhost:3000/callback?code=Bz5KYQ0GaL5d3ay1xvMK0XmSxsAJDUiR&state=xyz",
    "code": "Bz5KYQ0GaL5d3ay1xvMK0XmSxsAJDUiR",
    "state": "xyz"
  }
}
```

POST 分支**不会**自己跳转：`redirect_uri` 只是拼好返回，跳不跳由调用方决定。

#### 1.1.2 GET 分支（浏览器 / 标准 RP）

浏览器跳转过去即可，参数走查询串，**不需要也不接受 Bearer**：

```http
GET /auth/authorize?client_id=landc-sso-demo
    &redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback
    &response_type=code&state=xyz&scope=openid
```

三种结局：

| 情形 | 响应 |
|---|---|
| 有会话（Cookie 有效） | `302` 到 `redirect_uri?code=<code>&state=<state>` |
| 无会话 / 会话失效 | `302` 到 `/auth/login?next=<原授权 URL>` |
| 参数错误（`response_type` 非 `code`、缺 `state`） | `302` 到 `redirect_uri?error=...&error_description=...&state=...` |

**两种错误必须分清，这是安全边界**：

- `client_id` 未知、客户端被禁用、`redirect_uri` 未注册 → **本地 `400` HTML，绝不重定向**。
  未经验证的地址若被 302，就是一个开放重定向：攻击者构造
  `?redirect_uri=https://evil.example` 就能把授权码送去别处。
- 上述三项**通过之后**的参数错误 → 按 RFC 6749 §4.1.2.1 重定向回 `redirect_uri` 带 `error`。

**会话从哪来**：`POST /auth/browser-login`（表单提交）成功后在 `landc_sso_session`
Cookie 里写入 `access_token`（`HttpOnly`、`SameSite=Lax`、`Path=/`、有效期 = `jwt.accessTokenExpiry`）。
`Secure` 按请求是否 HTTPS 自动判断（TLS 或 `X-Forwarded-Proto: https`），
**反代部署必须透传这个头**，否则 Cookie 不带 Secure。

由于会话里存的就是 access_token，`ValidateToken` 那一套（签名/过期/撤销/账号状态）
对它同样生效 —— **注销或改密后，浏览器会话立刻失效**，不需要另写一套判断。

**没有同意页**（自动同意）：本系统是单用户、单租户、内部 RP，同意页只多一次点击。
将来接第三方 RP 时必须补上，并记录每个用户对每个 client 的 scope 授权。

**登录页**：`GET /auth/login?next=<站内路径>` 返回一个不引任何外部资源的表单页
（授权页是凭据入口，引 CDN 等于把「谁在什么时候登录」告诉第三方）。
`next` 只接受站内相对路径，绝对 URL / `//host` / `/\host` / 带换行的值一律回落 `/`。

**登出**：`GET /auth/browser-logout` 清本地 Cookie 并回登录页。它**只清本机会话**，
不调服务端注销 —— 浏览器登出不该把其它设备一起踢下线；要作废令牌本身用
`POST /auth/logout`（带 Bearer）。

**真实逻辑**（`internal/controller/auth/browser.go` 的 `BrowserAuthorizeHandler`）:

1. 校验 `client_id` / 客户端状态 / `redirect_uri` 是否注册 —— 失败直接 400，不重定向
2. 校验 `response_type == code`、`state` 非空 —— 失败重定向回 `redirect_uri` 带 `error`
3. 从 Cookie 取会话并 `ValidateToken`；无会话 → 跳登录页（保留完整原 URL 到 `next`）
4. 生成一次性授权码（用一次即作废）
5. `302` 到 `redirect_uri`，带上 `code` 与 `state`

#### 1.1.3 错误响应

| 场景 | 状态码 | 形态 |
|---|---|---|
| 授权码无效 / 已使用 / 已过期 / client 不匹配 / redirect 不匹配 / PKCE 失败 | `400` | `{"code":40000,"message":"授权码不存在",...}` |
| GET 分支的客户端或 `redirect_uri` 非法 | `400` | HTML 错误页（不重定向） |
| GET 分支的参数错误（`response_type` / `state`） | `302` | 回 `redirect_uri`，带 `error=invalid_request` 等 |
| POST 分支的参数校验（`response_type` / `state` / 客户端禁用 / `redirect_uri` 未注册） | `500` ⚠️ | `internal server error`，**原因丢失** |

最后一行是**已知缺口**：那四处仍是普通 `errors.New`，框架把它当未知错误回 500。
与「授权码校验」同类，后者已规范成 400；前者没改，因为再往下就是「框架封套
`{code,message}` vs OAuth 的 `{error,error_description}`」两套错误格式的选择，
不是一处替换能了结的。GET 分支（浏览器）不受影响：它用 400 HTML 与 302 两种形态，
不走封套。

### 1.2 令牌端点

- **URL**: `/auth/token`
- **方法**: POST
- **描述**: 处理OAuth 2.0令牌请求

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| grant_type | string | 是 | 授权类型，支持"authorization_code"、"refresh_token"、"client_credentials"、"password" |
| code | string | 否 | 授权码，当grant_type为"authorization_code"时必填 |
| client_id | string | 否 | 客户端ID |
| client_secret | string | 否 | 客户端密钥 |
| redirect_uri | string | 否 | 重定向URI，当grant_type为"authorization_code"时必填 |
| refresh_token | string | 否 | 刷新令牌，当grant_type为"refresh_token"时必填 |
| username | string | 否 | 用户名，当grant_type为"password"时必填 |
| password | string | 否 | 密码，当grant_type为"password"时必填 |
| scope | string | 否 | 请求的权限范围 |

**响应**:

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "token_type": "Bearer",
  "expires_in": 1800,
  "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "scope": "openid profile email",
  "id_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
}
```

**逻辑**:

1. 验证请求参数
2. 根据grant_type处理不同的授权类型
3. 生成访问令牌和刷新令牌
4. 保存令牌信息到数据库
5. 返回令牌响应

### 1.3 登出端点

- **URL**: `/auth/logout`
- **方法**: POST
- **描述**: 处理用户登出请求

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| token | string | 否 | 访问令牌 |
| client_id | string | 否 | 客户端ID |

**响应**:

```json
{
  "code": 10000,
  "message": "登出成功",
  "data": null
}
```

**逻辑**:

1. 验证令牌（如果提供）
2. 撤销用户的所有令牌
3. 删除用户的会话
4. 通知客户端登出（如果需要）
5. 返回登出成功响应

### 1.4 用户信息端点

- **URL**: `/auth/userinfo`
- **方法**: GET
- **描述**: 获取用户信息

**请求头**:

| 头部名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| Authorization | string | 是 | Bearer {access_token} |

**响应**:

```json
{
  "sub": "1",
  "name": "Admin User",
  "given_name": "Admin",
  "family_name": "User",
  "nickname": "admin",
  "preferred_username": "admin",
  "profile": "https://example.com/profile/admin",
  "picture": "https://example.com/avatar/admin.jpg",
  "website": "https://example.com",
  "email": "admin@example.com",
  "email_verified": true,
  "gender": "male",
  "birthdate": "1990-01-01",
  "zoneinfo": "Asia/Shanghai",
  "locale": "zh-CN",
  "phone_number": "+8613800138000",
  "phone_number_verified": true,
  "address": {
    "formatted": "北京市海淀区",
    "street_address": "中关村大街1号",
    "locality": "北京市",
    "region": "海淀区",
    "postal_code": "100080",
    "country": "中国"
  },
  "updated_at": 1768028111
}
```

**逻辑**:

1. 验证访问令牌
2. 从令牌中提取用户信息
3. 查询用户详细信息
4. 返回用户信息响应

### 1.5 公钥端点

- **URL**: `/auth/jwks`
- **方法**: GET
- **描述**: 获取JWT公钥

**响应**:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "alg": "RS256",
      "use": "sig",
      "kid": "key:1234567890",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

**逻辑**:

1. 获取当前使用的公钥
2. 转换为JWKS格式
3. 返回公钥响应

### 1.6 令牌验证端点

- **URL**: `/auth/introspect`
- **方法**: POST
- **描述**: 验证令牌的有效性

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| token | string | 是 | 要验证的令牌 |
| client_id | string | 否 | 客户端ID |
| client_secret | string | 否 | 客户端密钥 |

**响应**:

```json
{
  "active": true,
  "scope": "openid profile email",
  "client_id": "client1",
  "user_id": "1",
  "username": "admin",
  "token_type": "Bearer",
  "exp": 1768031711,
  "iat": 1768028111,
  "nbf": 1768028111,
  "iss": "https://sso.example.com",
  "sub": "1",
  "aud": "client1"
}
```

**逻辑**:

1. 验证令牌格式
2. 检查令牌是否在黑名单中
3. 验证令牌签名
4. 检查令牌是否过期
5. 返回令牌验证结果

### 1.7 授权码（真实端点，此前漏写）

代码里生成/校验授权码是两个独立端点，不是上面 1.1 那个浏览器跳转端点。

#### 1.7.1 生成授权码

- **URL**: `/auth/generate-code`
- **方法**: POST
- **鉴权**: 需要用户令牌（从 Authorization 头取）

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| client_id | string | 是 | 已注册的客户端 |
| redirect_uri | string | 是 | 必须与客户端登记的一致 |
| scope | string | 否 | 申请的权限范围 |
| state | string | 否 | 原样带回，防 CSRF |
| nonce | string | 否 | 用于 ID Token 防重放 |
| code_challenge | string | 否 | PKCE 挑战 |
| code_challenge_method | string | 否 | `S256` 或 `plain` |

响应：`{"code":"..."}`，授权码一次性使用。

#### 1.7.2 校验授权码

- **URL**: `/auth/verify-auth-code`
- **方法**: POST

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| code | string | 是 | 授权码 |
| client_id | string | 是 | 必须与生成时一致 |
| redirect_uri | string | 是 | 必须与生成时一致 |
| code_verifier | string | 否 | PKCE 原文（生成时用了 challenge 就必须给） |

### 1.8 刷新令牌

- **URL**: `/auth/refresh-token`
- **方法**: POST

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| refresh_token | string | 是 | 刷新令牌 |
| client_id | string | 否 | 公开客户端也需要带上 |
| client_secret | string | 否 | 机密客户端需要 |
| scope | string | 否 | 可选收窄 |

### 1.9 撤销令牌

- **URL**: `/auth/revoke-token`
- **方法**: POST

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| token | string | 是 | 要撤销的令牌 |
| client_id | string | 否 | 令牌所属客户端 |
| client_secret | string | 否 | 机密客户端需要 |

按**单个令牌**撤销。要按账号撤销全部令牌（账号系统注销/改密时用），
见 README 第 7 节的 `/auth/revoke-user-tokens`（服务间调用，带 `X-Service-Key`）。

## 2. 客户端管理接口

### 2.1 客户端列表

- **URL**: `/client/list`
- **方法**: GET
- **描述**: 获取客户端列表

**请求头**:

| 头部名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| Authorization | string | 是 | Bearer {access_token} |

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| page | int | 否 | 页码，默认1 |
| page_size | int | 否 | 每页大小，默认10 |

**响应**:

```json
{
  "code": 10000,
  "message": "获取成功",
  "data": {
    "list": [
      {
        "id": 1,
        "client_id": "client1",
        "client_secret": "secret1",
        "name": "Client 1",
        "redirect_uris": ["https://example.com/callback"],
        "scope": "openid profile email",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_basic",
        "status": 1,
        "created_at": "2026-01-10T12:00:00Z"
      }
    ],
    "total": 1,
    "page": 1,
    "page_size": 10
  }
}
```

**逻辑**:

1. 验证访问令牌
2. 检查用户权限
3. 查询客户端列表
4. 返回客户端列表响应

### 2.2 创建客户端

- **URL**: `/client/create`
- **方法**: POST
- **描述**: 创建新客户端

**请求头**:

| 头部名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| Authorization | string | 是 | Bearer {access_token} |

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| name | string | 是 | 客户端名称 |
| redirect_uris | array | 是 | 重定向URI列表 |
| scope | string | 否 | 权限范围 |
| grant_types | array | 否 | 授权类型列表 |
| response_types | array | 否 | 响应类型列表 |
| token_endpoint_auth_method | string | 否 | 令牌端点认证方法 |

**响应**:

```json
{
  "code": 10000,
  "message": "创建成功",
  "data": {
    "id": 1,
    "client_id": "client1",
    "client_secret": "secret1",
    "name": "Client 1",
    "redirect_uris": ["https://example.com/callback"],
    "scope": "openid profile email",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "client_secret_basic",
    "status": 1,
    "created_at": "2026-01-10T12:00:00Z"
  }
}
```

**逻辑**:

1. 验证访问令牌
2. 检查用户权限
3. 验证请求参数
4. 生成客户端ID和密钥
5. 创建客户端
6. 返回创建成功响应

### 2.3 更新客户端

- **URL**: `/client/update`
- **方法**: PUT
- **描述**: 更新客户端信息

**请求头**:

| 头部名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| Authorization | string | 是 | Bearer {access_token} |

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| id | int | 是 | 客户端ID |
| name | string | 否 | 客户端名称 |
| redirect_uris | array | 否 | 重定向URI列表 |
| scope | string | 否 | 权限范围 |
| grant_types | array | 否 | 授权类型列表 |
| response_types | array | 否 | 响应类型列表 |
| token_endpoint_auth_method | string | 否 | 令牌端点认证方法 |
| status | int | 否 | 状态，1-启用，0-禁用 |

**响应**:

```json
{
  "code": 10000,
  "message": "更新成功",
  "data": {
    "id": 1,
    "client_id": "client1",
    "client_secret": "secret1",
    "name": "Client 1 Updated",
    "redirect_uris": ["https://example.com/callback"],
    "scope": "openid profile email",
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "client_secret_basic",
    "status": 1,
    "created_at": "2026-01-10T12:00:00Z"
  }
}
```

**逻辑**:

1. 验证访问令牌
2. 检查用户权限
3. 验证请求参数
4. 更新客户端信息
5. 返回更新成功响应

### 2.4 删除客户端

- **URL**: `/client/delete`
- **方法**: DELETE
- **描述**: 删除客户端

**请求头**:

| 头部名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| Authorization | string | 是 | Bearer {access_token} |

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| id | int | 是 | 客户端ID |

**响应**:

```json
{
  "code": 10000,
  "message": "删除成功",
  "data": null
}
```

**逻辑**:

1. 验证访问令牌
2. 检查用户权限
3. 验证请求参数
4. 删除客户端
5. 返回删除成功响应

## 3. 健康检查接口

### 3.1 健康检查

- **URL**: `/health`
- **方法**: GET
- **描述**: 健康检查

**响应**:

```json
{
  "status": "ok"
}
```

**逻辑**:

1. 检查服务是否正常运行
2. 返回健康检查响应
