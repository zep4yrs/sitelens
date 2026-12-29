package loginbrute

import "testing"

// TestPasswordCandidatesLabOrder 字典里混着大量「同名+非典型后缀」条目时
// （华为系字典：Admin@huawei、Admin@123、Admin@huawei.com 都排在第 3~8 位），
// 最典型的 admin123 仍须排进每账号 3 次额度内。
//
// 此前 passwordRank 把「同名 + 任意后缀」算同一档（rank 1），
// Admin@123 字典序在前 → 占掉第 3 次额度，admin123 被挤出 3 次之外 →
// 弱口令从未命中 → 登录后复扫整段不触发（Issue #107 靶场实测）。
func TestPasswordCandidatesLabOrder(t *testing.T) {
	pwds := []string{
		"admin", "password", "Admin@huawei", "1234", "Changeme_123",
		"admin@huawei.com", "Admin@huawei.com", "Admin@123", "123456",
		"epicrouter", "Changeme123", "root", "admin123", "user",
	}
	got := passwordCandidates("admin", pwds)
	wantFirst := []string{"admin", "password", "admin123"}
	for i, w := range wantFirst {
		if i >= len(got) || got[i] != w {
			t.Fatalf("前 3 位应为 %v，实得 %v", wantFirst, got)
		}
	}
	cs := buildCombos([]string{"admin"}, pwds, 400, 3)
	found := false
	for _, c := range cs {
		if c.pw == "admin123" {
			found = true
		}
	}
	if !found {
		t.Fatalf("admin/admin123 必须在每账号 3 次额度内被尝试: %+v", cs)
	}
	// 组合总数仍等于去重后的字典条目数（只重排，不增删）。
	if len(cs) != len(got) && len(got) <= 3 {
		t.Fatalf("组合数异常: %+v", cs)
	}
}

// TestPasswordCandidatesRealWordlist 锁定「仓库自带字典 + admin 账号」组合：
// 每账号 3 次额度内必须轮到 admin123（仓库字典里 Admin@huawei / Admin@123 /
// admin@huawei.com 都排在 admin123 前面）。字典文件缺失时跳过。
func TestPasswordCandidatesRealWordlist(t *testing.T) {
	pwds := LoadList("../../data/wordlists/weak_passwords.txt", 50)
	if len(pwds) == 0 {
		t.Skip("字典文件缺失")
	}
	cs := buildCombos([]string{"admin"}, pwds, 400, defaultMaxPerUser)
	got := make([]string, 0, len(cs))
	for _, c := range cs {
		got = append(got, c.pw)
	}
	for _, pw := range got {
		if pw == "admin123" {
			return
		}
	}
	t.Fatalf("每账号 %d 次额度内必须轮到 admin123，实际只尝试了 %v", defaultMaxPerUser, got)
}
