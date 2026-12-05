package sqlite_test

import (
	"context"
	"testing"

	framedb "github.com/LandcLi/landc-go/frame/pkg/db"

	"github.com/LandcLi/LandcSSO/model"
	"github.com/LandcLi/LandcSSO/service"
)

// 临时令牌的兑换路径也必须看账号状态（D053）。
//
// 临时令牌（is_tmp）**不入库**：它只存在 Redis 或只活在 claims 里。
// 于是「按账号撤销令牌」对它是无效的 —— 它成了注销之后仍能换出正式令牌的
// 唯一凭据（TTL 30 分钟）。2026-12-05 之前 ExchangeTempToken 也不查账号状态，
// 这条链因此在「注销」之后仍然通着。
//
// 把检查放在兑换这一步：它是临时令牌变成长期凭据的唯一出口，堵住这里就堵住了路。
func TestExchangeTempTokenRejectedForDeactivatedAccount(t *testing.T) {
	setupSQLiteEnv(t)
	_ = buildRouter(t)

	ctx := context.Background()
	svc := service.GetAuthService()

	username := "temp_exchange_deactivated"
	userID := registerActiveUser(t, username)
	// 正对照那次兑换会在 tokens 表留一行；同包共用一个库，留给后面用例的计数断言会污染。
	t.Cleanup(func() {
		framedb.GetDB().Where("user_id = ?", userID).Delete(&model.Token{})
	})

	// 新设备登录 → 临时令牌。
	tmp, err := svc.Login(ctx, userID, username, false, true, "127.0.0.1", "fp-temp", "temp-test")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !tmp.IsTmp {
		t.Fatal("新设备登录应返回临时令牌（否则本用例验的不是兑换路径）")
	}

	// 正对照：账号活着时兑换必须成功。
	if _, err := svc.ExchangeTempToken(ctx, tmp.AccessToken, "127.0.0.1", "fp-temp", "temp-test"); err != nil {
		t.Fatalf("账号正常时兑换应成功: %v", err)
	}

	// 再造一枚（上一枚已用掉），然后把账号注销。
	tmp2, err := svc.Login(ctx, userID, username, false, true, "127.0.0.1", "fp-temp", "temp-test")
	if err != nil {
		t.Fatalf("Login 第二次: %v", err)
	}
	if err := framedb.GetDB().Model(&userRow{}).Where("id = ?", userID).Update("status", 2).Error; err != nil {
		t.Fatalf("置注销状态: %v", err)
	}

	if _, err := svc.ExchangeTempToken(ctx, tmp2.AccessToken, "127.0.0.1", "fp-temp", "temp-test"); err == nil {
		t.Fatal("注销后临时令牌仍能换正式令牌：这条路径绕过了按账号撤销")
	}
}
