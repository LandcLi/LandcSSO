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
- **方法**: GET
- **描述**: 处理OAuth 2.0授权请求

**请求参数**:

| 参数名 | 类型 | 必填 | 描述 |
|-------|------|------|------|
| client_id | string | 是 | 客户端ID |
| redirect_uri | string | 是 | 重定向URI |
| response_type | string | 是 | 响应类型，固定为"code" |
| scope | string | 否 | 请求的权限范围 |
| state | string | 是 | 客户端生成的随机字符串，用于防止CSRF攻击 |
| nonce | string | 否 | 用于ID Token的防重放攻击 |
| code_challenge | string | 否 | PKCE代码挑战 |
| code_challenge_method | string | 否 | PKCE代码挑战方法，支持"S256"或"plain" |

**响应**:

- 成功: 重定向到redirect_uri，携带code和state参数
- 失败: 重定向到redirect_uri，携带error和error_description参数

**逻辑**:

1. 验证client_id和redirect_uri
2. 检查用户是否已登录
3. 未登录则显示登录页面
4. 已登录则显示授权页面（如果需要）
5. 用户同意授权后，生成授权码
6. 重定向到redirect_uri，携带授权码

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
