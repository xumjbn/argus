package engine

import (
	"context"
	"os/exec"
	"sort"
	"strings"
)

// 严重程度常量（归一化后的统一取值）
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
	SevUnknown  = "unknown"
)

// 目标类型
const (
	KindHost       = "host"       // 远程主机 / 服务器（IP 或主机名）
	KindImage      = "image"      // 容器镜像引用
	KindFilesystem = "filesystem" // 本地路径 / 代码仓库
	KindK8s        = "k8s"        // Kubernetes 集群
	KindURL        = "url"        // Web / 网络服务
)

// Target 传给引擎的扫描目标（与持久化模型解耦）
type Target struct {
	Kind        string
	Address     string
	KubeContext string
	Kubeconfig  string // 可选：自定义 kubeconfig 路径

	// Trivy 深度配置（其它引擎忽略）
	Scanners      []string // vuln,misconfig,secret,license
	Severities    []string // CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN（空=全部）
	IgnoreUnfixed bool
}

// Finding 引擎产出的归一化发现
type Finding struct {
	Severity         string
	CVSSScore        float64
	CVSSVector       string
	Class            string // vuln | misconfig | secret | license
	Title            string
	Identifier       string // CVE / 规则 ID
	Package          string
	InstalledVersion string
	FixedVersion     string
	Location         string
	Description      string
	Fix              string
	Reference        string
}

// Result 单引擎一次扫描的结果
type Result struct {
	Findings []Finding
	Log      string
	Summary  string
}

// Engine 可插拔扫描引擎适配器
type Engine interface {
	Key() string             // 唯一标识，如 "trivy"
	Name() string            // 展示名
	Category() string        // host | k8s | network
	Requires() string        // 运行所需外部依赖，如 "" / "docker"
	Supports(kind string) bool
	Available() (bool, string) // 是否可用 + 版本/原因
	Scan(ctx context.Context, t Target) (Result, error)
}

// ── 注册表 ────────────────────────────────────────────────
var registry = map[string]Engine{}

// Register 由各适配器在 init() 中调用
func Register(e Engine) { registry[e.Key()] = e }

// Get 按 key 取引擎
func Get(key string) (Engine, bool) {
	e, ok := registry[key]
	return e, ok
}

// All 返回按 key 排序的全部已注册引擎
func All() []Engine {
	out := make([]Engine, 0, len(registry))
	for _, e := range registry {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// ── 通用辅助 ──────────────────────────────────────────────

// hasBinary 检测可执行文件是否在 PATH 中，返回路径
func hasBinary(name string) (string, bool) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", false
	}
	return p, true
}

// normalizeSeverity 把各扫描器的严重程度文案归一化
func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit":
		return SevCritical
	case "high":
		return SevHigh
	case "medium", "moderate", "warning", "warn":
		return SevMedium
	case "low", "minor":
		return SevLow
	case "info", "informational", "information", "unknown", "negligible", "none", "note", "pass":
		if s == "" {
			return SevUnknown
		}
		if strings.EqualFold(s, "unknown") {
			return SevUnknown
		}
		return SevInfo
	default:
		if s == "" {
			return SevUnknown
		}
		return SevInfo
	}
}

// firstLine 截取多行文本的第一行（用于摘要）
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
