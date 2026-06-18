package engine

import (
	"context"
	"fmt"
)

// Vuls：对远程 Linux 服务器的 SSH 无代理 OS 漏扫（OVAL/NVD）。
// Vuls 为 Linux 栈，本平台通过 Docker 运行；需预先准备 config.toml 与漏洞库。
// 适配器已就位：检测到 Docker 即视为可用，扫描需完成 Vuls 侧配置后启用。
type vulsEngine struct{}

func init() { Register(&vulsEngine{}) }

func (e *vulsEngine) Key() string             { return "vuls" }
func (e *vulsEngine) Name() string            { return "Vuls" }
func (e *vulsEngine) Category() string        { return "host" }
func (e *vulsEngine) Requires() string        { return "docker" }
func (e *vulsEngine) Supports(kind string) bool { return kind == KindHost }

func (e *vulsEngine) Available() (bool, string) {
	if _, ok := hasBinary("docker"); !ok {
		return false, "需要 Docker（Vuls 为 Linux 栈，经容器运行）"
	}
	return true, "Docker 就绪；扫描前需提供 Vuls 配置（config.toml + 漏洞库）"
}

func (e *vulsEngine) Scan(ctx context.Context, t Target) (Result, error) {
	if _, ok := hasBinary("docker"); !ok {
		return Result{}, fmt.Errorf("Vuls 需要 Docker")
	}
	// 占位：完整 Vuls 扫描需挂载已配置的 config.toml 与漏洞库目录，
	// 例如：docker run --rm -v $PWD:/vuls -v $PWD/.cache:/root/.cache vuls/vuls scan -config=/vuls/config.toml
	// 在 Vuls 侧配置完成前，返回可读的「待配置」结果而非报错。
	return Result{
		Summary: "Vuls 适配器已就位，待完成 Vuls 侧配置（SSH 目标 config.toml + 漏洞库同步）后启用",
		Log: "Vuls 通过 Docker 运行，需先准备：\n" +
			"  1) config.toml（目标主机 SSH 连接信息）\n" +
			"  2) 漏洞库（go-cve-dictionary / goval-dictionary 同步）\n" +
			"目标: " + t.Address,
	}, nil
}
