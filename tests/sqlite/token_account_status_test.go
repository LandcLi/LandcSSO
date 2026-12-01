package sqlite_test

import (
	"context"
	"testing"

	framedb "github.com/LandcLi/landc-go/frame/pkg/db"

	"github.com/LandcLi/LandcSSO/service"
)

// 账号状态与已签发令牌的关系。
//
// 历史缺陷（2026-12-01 发现）：ValidateToken 检查了签名、IP、设备指纹、撤销标记、
// 到期时间 —— **唯独没问过「这个账号还在吗」**。于是：
//   - 用户注销（Status=2）后，旧令牌在到期前照样能换票、能读数据；
//   - 管理员禁用（Status=0）一个账号，对已登录的设备等于没发生；
//   - 令牌是一张「签发那一刻的快照」，签出去之后就与账号彻底解绑了。
//
// 这与 token_revocation_test.go 顶部记的那个缺陷同源：都是「令牌看起来有效，
// 但它描述的那个世界已经不存在了」。区别只在于，那一次漏的是令牌自己的状态，
// 这一次漏的是令牌主人的状态。

const (
	testIP = "127.0.0.1"
	testFP = "fp-revoke" // 与 issueToken 里的设备指纹一致
)

// TestDeactivatedAccountTokenRejected 注销后，已签发的令牌必须立刻失效。
//
// 这是「注销即失效」这句话在服务端的唯一落点：用户在 A 设备注销，
// B 设备上的令牌不该还能换到新票。
func TestDeactivatedAccountTokenRejected(t *testing.T) {
	setupSQLiteEnv(t)
	// 需要先把路由装起来：LUM 的表由 serverlib 安装链路建（与生产同一路径），
	// setupSQLiteEnv 只建 SSO 自己的表。
	_ = buildRouter(t)

	ctx := context.Background()
	svc := service.GetAuthService()

	userID := registerActiveUser(t, "deact_holder")
	p := issueToken(t, userID, "deact_holder")

	// 正对照：注销前必须两样都正常。
	// 少了这一段，后面的「失效」无法与「令牌本来就没签出来」区分 ——
	// 只验「不出现」的断言，空结果永远能过。
	if _, err := svc.ValidateToken(ctx, p.access, testIP, testFP); err != nil {
		t.Fatalf("注销前令牌应通过校验，实际失败: %v", err)
	}
	if resp, err := svc.Introspect(ctx, p.access, testIP, testFP); err != nil || !resp.Active {
		t.Fatalf("注销前 introspect 应为 active，实际 resp=%+v err=%v", resp, err)
	}

	// 注销的真实路径在 LandcUserManager（`Deactivate` 服务方法 + 四条后果的测试），
	// 这里不重复调它：SSO 依赖的是 LUM 的**发布版本**，而 Deactivate 还没发版，
	// 从 SSO 这份 go.mod 里根本看不见它。对 SSO 而言唯一相关的事实是
	// 「注销把 Status 写成了 2」，所以这里就构造那个状态。
	// 若将来 LUM 发了版、SSO 也升级了，这段可以换成真调用 —— 但结论不变。
	if err := framedb.GetDB().Model(&userRow{}).
		Where("id = ?", userID).
		Update("status", 2).Error; err != nil {
		t.Fatalf("置为已注销失败: %v", err)
	}

	// 1. 底层校验必须失败
	if _, err := svc.ValidateToken(ctx, p.access, testIP, testFP); err == nil {
		t.Fatal("账号已注销，令牌却仍通过校验（注销形同虚设）")
	}

	// 2. 对外端点必须报 inactive —— 下游服务（LandcPermission）换票走的是这条，
	//    只改 ValidateToken 而不看 introspect，等于没验到真正的那条路。
	resp, err := svc.Introspect(ctx, p.access, testIP, testFP)
	if err != nil {
		t.Fatalf("introspect 返回错误（应返回 active=false）: %v", err)
	}
	if resp.Active {
		t.Fatal("账号已注销，introspect 仍返回 active=true —— 下游会继续用它换票")
	}
}

// TestDisabledAccountTokenRejected 管理员禁用账号后，令牌同样必须失效。
//
// 这条与注销共用同一条判断（Status != 1），但值得单独钉住：
// 禁用的语义是「临时停用、可恢复」，实现者很容易认为「只是标记，不影响登录态」——
// 而一个被停用的账号还留着 30 分钟的通行权，停用就没有意义。
func TestDisabledAccountTokenRejected(t *testing.T) {
	setupSQLiteEnv(t)
	// 需要先把路由装起来：LUM 的表由 serverlib 安装链路建（与生产同一路径），
	// setupSQLiteEnv 只建 SSO 自己的表。
	_ = buildRouter(t)

	ctx := context.Background()
	svc := service.GetAuthService()

	userID := registerActiveUser(t, "disabled_holder")
	p := issueToken(t, userID, "disabled_holder")

	if _, err := svc.ValidateToken(ctx, p.access, testIP, testFP); err != nil {
		t.Fatalf("禁用前令牌应通过校验，实际失败: %v", err)
	}

	// 没有「禁用」端点可调（那是管理端功能），直接改状态字段。
	// 这里刻意用 map 而不是结构体更新：Updates(struct) 会跳过零值，
	// 而 0 正是要写的值 —— 同一类坑在 LUM 的注销上真实发生过。
	if err := framedb.GetDB().Model(&userRow{}).
		Where("id = ?", userID).
		Update("status", 0).Error; err != nil {
		t.Fatalf("置为禁用失败: %v", err)
	}

	if _, err := svc.ValidateToken(ctx, p.access, testIP, testFP); err == nil {
		t.Fatal("账号已被禁用，令牌却仍通过校验")
	}
	if resp, err := svc.Introspect(ctx, p.access, testIP, testFP); err != nil || resp.Active {
		t.Fatalf("账号已被禁用，introspect 仍 active（resp=%+v err=%v）", resp, err)
	}
}

// TestTokenOfMissingAccountRejected 令牌的主人被硬删之后，令牌必须失效。
//
// 场景真实存在：令牌已签发，账号随后被物理删除（运维手工清理、数据迁移遗留）。
// 签名仍然有效、tokens 表里那条记录也还在 —— 只有「取用户档案」这一步会失败。
// 而这一步失败必须按拒绝处理，不能按「查不到就当没事」。
func TestTokenOfMissingAccountRejected(t *testing.T) {
	setupSQLiteEnv(t)
	// 需要先把路由装起来：LUM 的表由 serverlib 安装链路建（与生产同一路径），
	// setupSQLiteEnv 只建 SSO 自己的表。
	_ = buildRouter(t)

	ctx := context.Background()
	svc := service.GetAuthService()

	userID := registerActiveUser(t, "vanishing_user")
	p := issueToken(t, userID, "vanishing_user")

	if _, err := svc.ValidateToken(ctx, p.access, testIP, testFP); err != nil {
		t.Fatalf("删除账号前令牌应通过校验，实际失败: %v", err)
	}

	if err := framedb.GetDB().Exec("DELETE FROM users WHERE id = ?", userID).Error; err != nil {
		t.Fatalf("删除用户失败: %v", err)
	}

	if _, err := svc.ValidateToken(ctx, p.access, testIP, testFP); err == nil {
		t.Fatal("令牌主人已不存在，令牌却仍通过校验")
	}
	if resp, err := svc.Introspect(ctx, p.access, testIP, testFP); err != nil || resp.Active {
		t.Fatalf("令牌主人已不存在，introspect 仍 active（resp=%+v err=%v）", resp, err)
	}
}

// userRow 只用于直接读改 users 表状态，避免 import LUM 的 model 造成字段漂移。
type userRow struct {
	ID     uint `gorm:"primaryKey"`
	Status int
}

func (userRow) TableName() string { return "users" }
