// 生成 bcrypt 哈希，仅供 tooling/e2e-oidc.sh 造夹具用户。
//
// 为什么单独放一个程序：本机 python3 没有 bcrypt 模块，而夹具用户的密码
// 必须与 LandcUserManager 存的格式一致（bcrypt），否则「登录失败」会被
// 误读成「SSO 登录坏了」。
//
// 用法：go run ./tooling/gen-bcrypt 'Test1234!'
package main

import (
	"fmt"
	"os"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: go run ./tooling/gen-bcrypt <明文密码>")
		os.Exit(2)
	}
	h, err := bcrypt.GenerateFromPassword([]byte(os.Args[1]), bcrypt.DefaultCost)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(string(h))
}
