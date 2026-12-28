//go:build race

package engine

// raceBuild 在 -race 构建下为真（build tag race 由 go test -race 注入）。
// 用于跳过对墙钟敏感的验收测试：race 插桩会成倍放大单次扫描耗时，
// 计时类断言在竞态构建下失去计量意义（与 internal/server 同口径）。
const raceBuild = true
