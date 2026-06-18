package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// kube-bench：Aqua 的 CIS Kubernetes Benchmark 节点基线检查。
type kubeBenchEngine struct{}

func init() { Register(&kubeBenchEngine{}) }

func (e *kubeBenchEngine) Key() string             { return "kube-bench" }
func (e *kubeBenchEngine) Name() string            { return "kube-bench" }
func (e *kubeBenchEngine) Category() string        { return "k8s" }
func (e *kubeBenchEngine) Requires() string        { return "" }
func (e *kubeBenchEngine) Supports(kind string) bool { return kind == KindK8s }

func (e *kubeBenchEngine) Available() (bool, string) {
	if _, ok := hasBinary("kube-bench"); !ok {
		return false, "未找到 kube-bench（通常在集群节点上运行）"
	}
	return true, "kube-bench"
}

type kbReport struct {
	Controls []struct {
		Tests []struct {
			Results []struct {
				TestNumber  string `json:"test_number"`
				TestDesc    string `json:"test_desc"`
				Status      string `json:"status"` // PASS | FAIL | WARN | INFO
				Remediation string `json:"remediation"`
			} `json:"results"`
		} `json:"tests"`
	} `json:"Controls"`
}

func (e *kubeBenchEngine) Scan(ctx context.Context, t Target) (Result, error) {
	bin, ok := hasBinary("kube-bench")
	if !ok {
		return Result{}, fmt.Errorf("kube-bench 不可用")
	}
	cmd := exec.CommandContext(ctx, bin, "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = os.Environ()
	_ = cmd.Run()

	data := stdout.Bytes()
	if len(bytes.TrimSpace(data)) == 0 {
		return Result{Log: stderr.String(), Summary: "kube-bench 未产出结果"},
			fmt.Errorf("kube-bench 无输出: %s", firstLine(stderr.String()))
	}
	var rep kbReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return Result{Log: stderr.String(), Summary: "kube-bench 输出解析失败"}, err
	}
	var findings []Finding
	for _, c := range rep.Controls {
		for _, tst := range c.Tests {
			for _, r := range tst.Results {
				sev := ""
				switch strings.ToUpper(r.Status) {
				case "FAIL":
					sev = SevHigh
				case "WARN":
					sev = SevLow
				default:
					continue // PASS / INFO 跳过
				}
				findings = append(findings, Finding{
					Severity:   sev,
					Title:      fallback(r.TestDesc, r.TestNumber),
					Identifier: r.TestNumber,
					Fix:        r.Remediation,
				})
			}
		}
	}
	return Result{
		Findings: findings,
		Log:      "$ kube-bench --json\n" + stderr.String(),
		Summary:  fmt.Sprintf("kube-bench 不合规项 %d 个", len(findings)),
	}, nil
}
