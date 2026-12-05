#!/usr/bin/env bash
# LandcSSO 的端到端验证：一条**真链路**，不是 httptest。
#
# 验什么：
#   1. SDK 五个方法对真服务可用（换令牌 / 刷新 / 自省 / 用户信息 / 登出），
#      且登出后令牌真的失效；
#   2. 请求必须是 JSON、响应必须解封套、自省的 sub 必须是数值 ——
#      三处都是「假服务端测不出来」的契约；
#   3. 影子端点 /getjwks 必须 404（框架会按「无请求结构体」的方法名兜底
#      注册 GET /<方法名小写>，Delete 掉方法后它才真正消失）。
#
# 为什么不放在 verify.sh 的默认项里：它要 build + 起真进程 + 插一条夹具用户，
# 约 20s。默认项要快；这一项按需跑，或在改动 SSO 与 SDK 时跑。
#
# 用法：
#   bash tooling/e2e-oidc.sh            # 构建后跑
#   bash tooling/e2e-oidc.sh --no-build # 用现有二进制
#   KEEP=1 bash tooling/e2e-oidc.sh     # 保留临时目录（排查用）
#
# 退出码：0 全过｜1 有失败｜2 环境不满足
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD=1
[ "${1:-}" = "--no-build" ] && BUILD=0

if [ -f "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" ]; then
  set +u
  # shellcheck disable=SC1091
  source "/z/software/conding/project/.workbuddy/skills/local-toolchain/scripts/toolchain-env.sh" >/dev/null 2>&1
  set -u
fi

command -v go >/dev/null 2>&1 || { echo "找不到 go" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "找不到 python3" >&2; exit 2; }
command -v curl >/dev/null 2>&1 || { echo "找不到 curl" >&2; exit 2; }

export GOFLAGS="${GOFLAGS:--mod=mod}"
export GOPROXY="${GOPROXY:-off}"

PORT=$((18100 + RANDOM % 400))
W="$(mktemp -d)"
mkdir -p "$W/data" "$W/logs"
BIN="$W/sso-e2e"
ATTACHED=""

cleanup() {
  [ -n "$ATTACHED" ] && kill "$ATTACHED" 2>/dev/null
  if [ "${KEEP:-0}" = "1" ]; then
    echo "临时目录保留在 $W"
  else
    find "$W" -type f -delete 2>/dev/null
    find "$W" -depth -type d -exec rmdir {} + 2>/dev/null
  fi
}
trap cleanup EXIT

OK=0
BAD=0
GAP=0
pass() { printf '  \033[32m✔\033[0m %s\n' "$1"; OK=$((OK + 1)); }
fail() { printf '  \033[31m✗\033[0m %s\n      %s\n' "$1" "${2:-}"; BAD=$((BAD + 1)); }
gap()  { printf '  \033[33m△\033[0m %s\n      %s\n' "$1" "${2:-}"; GAP=$((GAP + 1)); }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "期望：$2　实际：$3"; fi; }

jget() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)" 2>/dev/null; }

# ---------------------------------------------------------------- 构建

if [ "$BUILD" -eq 1 ]; then
  echo "构建 LandcSSO …"
  ( cd "$ROOT" && go build -o "$BIN" ./cmd/api ) || { echo "构建失败" >&2; exit 2; }
fi
# Windows 上 `-o sso-e2e` 生成的是 sso-e2e.exe
[ -x "$BIN.exe" ] && BIN="$BIN.exe"
[ -x "$BIN" ] || { echo "找不到可执行文件：$BIN（--no-build 需要先构建）" >&2; exit 2; }

# ---------------------------------------------------------------- 配置

# 从 example 派生，只改「会碰到外部世界」的几项。原因见 LandcUserManager 的同名脚本：
# 手写一份最小配置会在 example 加字段后悄悄落后；而 Windows 路径写进 YAML 双引号时
# `\U` 是非法转义，框架解析失败会**静默用默认值**（表现是去连 3306）。
python3 - "$ROOT/config.example.yaml" "$W/config.yaml" "$PORT" "$W" <<'PY'
import sys
src, dst, port, w = sys.argv[1:5]
w = w.replace('\\', '/')
s = open(src, encoding='utf-8').read().replace('\r\n', '\n')

def sub(a, b):
    global s
    assert a in s, f'配置样例里找不到 {a!r}（样例变了，脚本要跟着改）'
    s = s.replace(a, b, 1)

sub('port: 8080', f'port: {port}')
sub('dsn: "data/sso.db"', f'dsn: "{w}/data/sso.db"')
sub('issuer: "http://localhost:8080"', f'issuer: "http://localhost:{port}"')
sub('callback_url: "http://localhost:3000"', f'callback_url: "http://localhost:{port}"')
open(dst, 'w', encoding='utf-8', newline='\n').write(s)
PY

BASE="http://127.0.0.1:$PORT"

# ---------------------------------------------------------------- 起服务

echo "启动 SSO（端口 $PORT）…"
( cd "$W" && exec "$BIN" ) > "$W/logs/sso.log" 2>&1 &
ATTACHED=$!

UP=0
for _ in $(seq 1 40); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$BASE/health")" = "200" ]; then UP=1; break; fi
  sleep 1
done
if [ "$UP" != "1" ]; then
  echo "服务没起来，日志尾部：" >&2
  tail -30 "$W/logs/sso.log" >&2
  exit 2
fi

# ---------------------------------------------------------------- 造夹具用户
#
# 说明：local 模式下 LUM 是**进程内**实现，只挂实现不挂路由 —— 也就是说
# 「注册用户」没有 HTTP 路径。这里直接往同一个 sqlite 插一条，属于夹具，
# 不是产品路径；生产注册走 LandcUserManager。
USER_NAME="e2euser"
USER_PASS="Test1234!"
HASH="$( cd "$ROOT" && go run ./tooling/gen-bcrypt "$USER_PASS" )" || { echo "生成 bcrypt 失败" >&2; exit 2; }
python3 - "$W/data/sso.db" "$USER_NAME" "$USER_PASS" "$HASH" <<'PY'
import sqlite3, sys, datetime
db, name, _pw, pw_hash = sys.argv[1:5]
con = sqlite3.connect(db)
now = datetime.datetime.now().isoformat(sep=' ', timespec='seconds')
con.execute(
    "insert into users(username,email,password,nickname,phone,status,created_at,updated_at) "
    "values(?,?,?,?,?,?,?,?)",
    (name, f'{name}@example.com', pw_hash, 'E2E User', '13800000000', 1, now, now))
con.commit()
PY
UID_ROW="$(python3 - "$W/data/sso.db" "$USER_NAME" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
print(con.execute("select id from users where username=?", (sys.argv[2],)).fetchone()[0])
PY
)"
[ -n "$UID_ROW" ] || { echo "夹具用户没建出来" >&2; exit 2; }

# ---------------------------------------------------------------- 静态契约

echo "检查 OIDC 声明与实际路由…"
DISC="$(curl -s --max-time 5 "$BASE/.well-known/openid-configuration")"
[ -n "$DISC" ] || fail "discovery 拉不到" "$BASE/.well-known/openid-configuration"
for k in token_endpoint jwks_uri userinfo_endpoint introspection_endpoint end_session_endpoint; do
  v="$(echo "$DISC" | jget "d['$k']")"
  if [ -n "$v" ]; then pass "discovery 声明 $k = $v"; else fail "discovery 缺 $k"; fi
done

# /auth/jwks 必须匿名可访问：验签的客户端不带我方令牌
code="$(curl -s -o "$W/logs/jwks.json" -w '%{http_code}' --max-time 5 "$BASE/auth/jwks")"
check "/auth/jwks 匿名可访问" "200" "$code"
# HS256 配置下必须是空 keys 集合（对称算法没有公钥可公开）
if echo "$DISC" | jget "str(d.get('id_token_signing_alg_values_supported'))" | grep -q HS; then
  check "HS256 下 /auth/jwks 返回空 keys" "[]" "$(jget "d['keys']" < "$W/logs/jwks.json")"
fi

# 影子端点：框架会按无请求结构体的方法名兜底注册 GET /<方法名小写>。
# 不带票时中间件先返回 401，所以必须带票才能看到真实的 404。
AT="$(curl -s --max-time 8 -X POST "$BASE/auth/login" -H 'Content-Type: application/json' \
  -d "{\"identifier\":\"$USER_NAME\",\"verifyCode\":\"$USER_PASS\",\"verifyType\":\"USERNAME\",\"authType\":\"PASSWORD\"}" \
  | jget "d['data']['access_token']")"
[ -n "$AT" ] || { echo "登录拿不到令牌，后续无法验" >&2; exit 2; }
check "影子端点 /getjwks 已消失（带票应 404）" "404" \
  "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H "Authorization: Bearer $AT" "$BASE/getjwks")"

# ---------------------------------------------------------------- 授权端点的方法
#
# discovery 声明的 authorization_endpoint 是一个 URL，标准 OIDC 客户端会把它
# 交给浏览器做 302 跳转（GET）。本服务只注册了 POST（前端拿令牌换授权码）。
# 这条**不是**回归，是产品边界 —— 记成 GAP 而不是 FAIL，但要印出来。
GET_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
  -H "Authorization: Bearer $AT" \
  "$BASE/auth/authorize?client_id=landc-sso-demo&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&response_type=code&state=x")"
if [ "$GET_CODE" = "404" ] || [ "$GET_CODE" = "405" ]; then
  gap "GET \${authorization_endpoint} 不可用（$GET_CODE）" \
      "标准 OIDC 客户端（Grafana/GitLab/ArgoCD）拉到 discovery 后会直接跳这里；本服务是 POST + Bearer 语义。接标准 RP 前必须补 GET 路由"
else
  pass "GET authorization_endpoint 可用（$GET_CODE）"
fi

# ---------------------------------------------------------------- SDK 真链路

echo "跑 SDK 端到端（真服务）…"
( cd "$ROOT" && \
  LANDC_SSO_E2E_BASE="$BASE" \
  LANDC_SSO_E2E_USER="$USER_NAME" \
  LANDC_SSO_E2E_PASS="$USER_PASS" \
  LANDC_SSO_E2E_EXPECT_UID="$UID_ROW" \
  go test -tags e2e ./utility/sdk -run 'TestE2E' -count=1 -v ) > "$W/logs/sdk-e2e.log" 2>&1
E2E_RC=$?
grep -E '^(=== RUN|--- PASS|--- FAIL|    e2e_test)' "$W/logs/sdk-e2e.log" | sed 's/^/    /'
if [ "$E2E_RC" -eq 0 ]; then
  pass "SDK 对真服务全链路（换令牌→刷新→自省→用户信息→登出→失效）"
else
  fail "SDK 端到端失败（退出码 $E2E_RC）" "详见 $W/logs/sdk-e2e.log"
  tail -30 "$W/logs/sdk-e2e.log" | sed 's/^/      /' >&2
fi

# ---------------------------------------------------------------- 小结

echo
printf '通过 %d 项，失败 %d 项，已知缺口 %d 项\n' "$OK" "$BAD" "$GAP"
if [ "$BAD" -gt 0 ]; then
  echo "结论：有失败 —— 不要因为「大部分绿」就当通过。"
  [ "${KEEP:-0}" = "1" ] || echo "（排查时可加 KEEP=1 重跑以保留临时目录与日志）"
  exit 1
fi
if [ "$GAP" -gt 0 ]; then
  echo "结论：无失败，但有 $GAP 项已知缺口（上面以 △ 标出）—— 结论不完整，不许写成「全部通过」。"
else
  echo "结论：全部通过。"
fi
