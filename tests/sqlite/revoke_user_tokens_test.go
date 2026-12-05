package sqlite_test

import (
	"context"
	"testing"

	framedb "github.com/LandcLi/landc-go/frame/pkg/db"

	"github.com/LandcLi/LandcSSO/model"
	"github.com/LandcLi/LandcSSO/service"
)

// 按账号撤销令牌（D053）。
//
// 为什么这条链必须有：令牌是签名的那一刻的快照，改密不会改变签名与 exp。
// 2026-12-05 端到端实测过「改密后 introspect 仍然 active」——
// 于是旧令牌还能去换新票，「改密＝把别人踢出去」这个语义落空一半。
//
// 修法不是让 SSO 去猜密码是否变过（那要跨仓库传新字段），而是让保存凭据的一方
// 自己撤自己的：账号系统在改密时调本端点，把这个人名下所有令牌标记撤销。
// 撤销状态本来就在 ValidateToken 的判定里，链路自然闭合。
func TestRevokeUserTokensKillsThatAccountsSessions(t *testing.T) {
	setupSQLiteEnv(t)
	_ = buildRouter(t)

	ctx := context.Background()
	svc := service.GetAuthService()

	aliceID := registerActiveUser(t, "revoke_all_alice")
	bobID := registerActiveUser(t, "revoke_all_bob")

	// 清掉本用例造出来的令牌行。
	//
	// 同包所有用例共用**第一个**用例建的那个 SQLite 库（框架的
	// InitGlobalDBWithConfig 在 globalDB 非 nil 时直接返回、不替换实例），
	// 所以留在这里的「已撤销但未过期」令牌会被 token_cleanup 用例的
	// 「删除条数 == 2」数进去 —— 表现为单跑绿、整包红。
	t.Cleanup(func() {
		framedb.GetDB().Where("user_id IN ?", []uint{aliceID, bobID}).Delete(&model.Token{})
	})
	alice := issueToken(t, aliceID, "revoke_all_alice")
	bob := issueToken(t, bobID, "revoke_all_bob")

	// 正对照：撤销前两枚都必须可用。少了这一段，「撤销后失败」无法与
	// 「令牌本来就没签出来」区分。
	if _, err := svc.ValidateToken(ctx, alice.access, testIP, testFP); err != nil {
		t.Fatalf("撤销前 alice 令牌应通过: %v", err)
	}
	if _, err := svc.ValidateToken(ctx, bob.access, testIP, testFP); err != nil {
		t.Fatalf("撤销前 bob 令牌应通过: %v", err)
	}

	revoked, err := svc.RevokeUserTokens(ctx, aliceID, "password-changed")
	if err != nil {
		t.Fatalf("RevokeUserTokens: %v", err)
	}
	if revoked < 1 {
		t.Errorf("应至少撤销 1 条令牌，实际 %d（返回值是「真的撤到了」的唯一证据）", revoked)
	}

	if _, err := svc.ValidateToken(ctx, alice.access, testIP, testFP); err == nil {
		t.Error("撤销后 alice 的旧令牌仍通过校验：改密没有把旧会话踢下线")
	}
	if intro, err := svc.Introspect(ctx, alice.access, testIP, testFP); err != nil || intro.Active {
		t.Errorf("撤销后 introspect 应为 active=false，实际 resp=%+v err=%v", intro, err)
	}

	// 反向对照：不能把别人的令牌一起撤了（那是拒绝服务面）。
	if _, err := svc.ValidateToken(ctx, bob.access, testIP, testFP); err != nil {
		t.Errorf("bob 的令牌不该受影响: %v", err)
	}

	// 幂等：再撤一次不该报错，且新撤销数为 0。
	again, err := svc.RevokeUserTokens(ctx, aliceID, "password-changed")
	if err != nil {
		t.Fatalf("第二次 RevokeUserTokens: %v", err)
	}
	if again != 0 {
		t.Errorf("第二次应新撤 0 条，实际 %d", again)
	}
}

func TestRevokeUserTokensRejectsZeroUser(t *testing.T) {
	setupSQLiteEnv(t)
	_ = buildRouter(t)

	if _, err := service.GetAuthService().RevokeUserTokens(context.Background(), 0, "x"); err == nil {
		t.Fatal("user_id=0 应报错（否则会变成「撤全库」或静默成功）")
	}
}
