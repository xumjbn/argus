package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Kubescape：ARMO/CNCF 的 Kubernetes 安全合规扫描（NSA / CIS / MITRE 框架）。
type kubescapeEngine struct{}

func init() { Register(&kubescapeEngine{}) }

func (e *kubescapeEngine) Key() string             { return "kubescape" }
func (e *kubescapeEngine) Name() string            { return "Kubescape" }
func (e *kubescapeEngine) Category() string        { return "k8s" }
func (e *kubescapeEngine) Requires() string        { return "" }
func (e *kubescapeEngine) Supports(kind string) bool { return kind == KindK8s }

func (e *kubescapeEngine) Available() (bool, string) {
	bin, ok := hasBinary("kubescape")
	if !ok {
		return false, "未找到 kubescape，可执行文件需在 PATH 中"
	}
	out, _ := exec.Command(bin, "version").CombinedOutput()
	v := firstLine(strings.TrimSpace(string(out)))
	if v == "" {
		v = "kubescape"
	}
	return true, v
}

type ksControl struct {
	Name             string  `json:"name"`
	ScoreFactor      float64 `json:"scoreFactor"`
	ResourceCounters struct {
		FailedResources int `json:"failedResources"`
	} `json:"ResourceCounters"`
}

type ksReport struct {
	SummaryDetails struct {
		Controls map[string]ksControl `json:"controls"`
	} `json:"summaryDetails"`
}

func (e *kubescapeEngine) Scan(ctx context.Context, t Target) (Result, error) {
	bin, ok := hasBinary("kubescape")
	if !ok {
		return Result{}, fmt.Errorf("kubescape 不可用")
	}
	tmp, err := os.CreateTemp("", "argus-ks-*.json")
	if err != nil {
		return Result{}, err
	}
	tmp.Close()
	defer os.Remove(tmp.Name())

	args := []string{"scan", "framework", "nsa", "--format", "json", "--output", tmp.Name()}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = os.Environ()
	if t.Kubeconfig != "" {
		cmd.Env = append(cmd.Env, "KUBECONFIG="+t.Kubeconfig)
	}
	stderr, _ := cmd.CombinedOutput()
	_ = cmd // kubescape 在有失败项时退出码非 0，按输出文件判断

	data, rerr := os.ReadFile(tmp.Name())
	if rerr != nil || len(strings.TrimSpace(string(data))) == 0 {
		return Result{Log: string(stderr), Summary: "kubescape 未产出结果"},
			fmt.Errorf("kubescape 未生成报告: %s", firstLine(string(stderr)))
	}

	var rep ksReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return Result{Log: string(stderr), Summary: "kubescape 输出解析失败"}, err
	}
	var findings []Finding
	for id, c := range rep.SummaryDetails.Controls {
		if c.ResourceCounters.FailedResources <= 0 {
			continue
		}
		findings = append(findings, Finding{
			Severity:    ksSeverity(c.ScoreFactor),
			Title:       c.Name,
			Identifier:  id,
			Location:    fmt.Sprintf("%d 个资源不合规", c.ResourceCounters.FailedResources),
			Description: fmt.Sprintf("NSA 框架控制项 %s 未通过", id),
		})
	}
	return Result{
		Findings: findings,
		Log:      "$ kubescape " + strings.Join(args, " ") + "\n" + string(stderr),
		Summary:  fmt.Sprintf("Kubescape 失败控制项 %d 个", len(findings)),
	}, nil
}

func ksSeverity(score float64) string {
	switch {
	case score >= 8:
		return SevCritical
	case score >= 6:
		return SevHigh
	case score >= 4:
		return SevMedium
	default:
		return SevLow
	}
}
