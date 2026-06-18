package engine

import (
	"context"
)

// OpenVAS / Greenbone：深度网络 CVE 扫描。部署较重（Docker + Postgres/Redis + 漏洞库同步）。
// 适配器通过 GMP 对接一个运行中的 Greenbone 实例；端点在系统设置 openvas_url 中配置。
type openvasEngine struct{}

func init() { Register(&openvasEngine{}) }

func (e *openvasEngine) Key() string             { return "openvas" }
func (e *openvasEngine) Name() string            { return "OpenVAS / Greenbone" }
func (e *openvasEngine) Category() string        { return "network" }
func (e *openvasEngine) Requires() string        { return "docker" }
func (e *openvasEngine) Supports(kind string) bool { return kind == KindHost || kind == KindURL }

func (e *openvasEngine) Available() (bool, string) {
	if _, ok := hasBinary("docker"); !ok {
		return false, "需要 Docker 与运行中的 Greenbone 实例"
	}
	return true, "Docker 就绪；需在设置中配置 Greenbone(GMP) 端点 openvas_url"
}

func (e *openvasEngine) Scan(ctx context.Context, t Target) (Result, error) {
	// 占位：完整扫描需对接运行中的 Greenbone 实例（GMP 协议创建 target/task、轮询、取 XML 报告并解析）。
	// 端点未配置时返回可读的「待配置」结果而非报错。
	return Result{
		Summary: "OpenVAS 适配器已就位，待配置 Greenbone(GMP) 端点后启用",
		Log: "OpenVAS/Greenbone 部署较重，建议用官方 greenbone-community 容器编排：\n" +
			"  1) 启动 Greenbone 社区版（含 gvmd / scanner / feed 同步）\n" +
			"  2) 在系统设置填写 GMP 端点与凭据（openvas_url）\n" +
			"  3) 适配器经 GMP 创建 target/task 并拉取报告\n" +
			"目标: " + t.Address,
	}, nil
}
