package v1

import "github.com/LandcLi/landc-go/frame/pkg/meta"

// RevokeUserTokensRequest 撤销某个账号名下的全部 SSO 令牌（D053）。
//
// # 什么时候被调用
//
// 账号系统（LandcUserManager）在**改密、重置密码**时调用：那些动作在用户
// 心里的默认语义就是「把别人踢出去」，而令牌是签发那一刻的快照，改密本身
// 不会让它失效（实测过：改密后自省仍 active）。
//
// # 为什么不用用户令牌鉴权
//
// 调用发生在改密流程**之中**：手上那枚令牌正是即将作废的那个，
// 而调用方（账号系统）也不持有该用户的令牌。所以走服务间共享密钥。
// 未配置密钥时恒 401（漏配只会更严格）。
type RevokeUserTokensRequest struct {
	meta.Meta `path:"/auth/revoke-user-tokens" method:"POST"`

	// UserID 是账号 ID（与 LUM users.id 同一套）。
	UserID uint `json:"user_id" binding:"required"`
	// Reason 进日志/响应，便于事后回答「这批令牌为什么全死了」
	// （如 "password-changed" / "password-reset"）。
	Reason string `json:"reason"`
}

// RevokeUserTokensResponse 是撤销结果。
type RevokeUserTokensResponse struct {
	UserID uint `json:"user_id"`
	// Revoked 是本次**新标记**为撤销的令牌条数（已经撤销的不计入）。
	Revoked int64 `json:"revoked"`
}
