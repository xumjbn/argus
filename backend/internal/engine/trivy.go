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

// Trivy：深度集成的核心引擎——镜像 / 文件系统 / Kubernetes。
// 支持按档案配置：扫描器集合(vuln/misconfig/secret/license)、严重度筛选、仅可修复。
type trivyEngine struct{}

func init() { Register(&trivyEngine{}) }

func (e *trivyEngine) Key() string      { return "trivy" }
func (e *trivyEngine) Name() string     { return "Trivy" }
func (e *trivyEngine) Category() string { return "host" }
func (e *trivyEngine) Requires() string { return "" }

func (e *trivyEngine) Supports(kind string) bool {
	switch kind {
	case KindImage, KindFilesystem, KindK8s:
		return true
	}
	return false
}

func (e *trivyEngine) Available() (bool, string) {
	bin, ok := hasBinary("trivy")
	if !ok {
		return false, "未找到 trivy，可执行文件需在 PATH 中"
	}
	out, err := exec.Command(bin, "--version").Output()
	if err != nil {
		return true, "trivy"
	}
	return true, firstLine(strings.TrimSpace(string(out)))
}

func (e *trivyEngine) Scan(ctx context.Context, t Target) (Result, error) {
	bin, ok := hasBinary("trivy")
	if !ok {
		return Result{}, fmt.Errorf("trivy 不可用")
	}

	scanners := t.Scanners
	if len(scanners) == 0 {
		scanners = []string{"vuln"}
	}

	var args []string
	switch t.Kind {
	case KindImage:
		args = []string{"image"}
	case KindFilesystem:
		args = []string{"fs"}
	case KindK8s:
		args = []string{"k8s", "--report", "all"}
	default:
		return Result{}, fmt.Errorf("trivy 不支持目标类型 %q", t.Kind)
	}
	args = append(args, "--quiet", "--format", "json", "--scanners", strings.Join(scanners, ","))
	if len(t.Severities) > 0 {
		args = append(args, "--severity", strings.Join(t.Severities, ","))
	}
	if t.IgnoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}
	if t.Kind == KindK8s {
		if t.KubeContext != "" {
			args = append(args, "--context", t.KubeContext)
		}
		if t.Address != "" && t.Address != "cluster" {
			args = append(args, "--namespace", t.Address)
		}
	} else {
		args = append(args, t.Address)
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = os.Environ()
	if t.Kubeconfig != "" {
		cmd.Env = append(cmd.Env, "KUBECONFIG="+t.Kubeconfig)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	out := stdout.Bytes()
	logLine := "$ trivy " + strings.Join(args, " ") + "\n" + stderr.String()
	if len(bytes.TrimSpace(out)) == 0 {
		if runErr != nil {
			return Result{}, fmt.Errorf("trivy 执行失败: %v: %s", runErr, firstLine(stderr.String()))
		}
		return Result{Summary: "trivy 未产出结果", Log: logLine}, nil
	}

	findings, perr := parseTrivy(out)
	if perr != nil {
		return Result{Log: logLine, Summary: "trivy 输出解析失败"}, perr
	}
	return Result{Findings: findings, Log: logLine, Summary: fmt.Sprintf("Trivy 发现 %d 项", len(findings))}, nil
}

// ── Trivy JSON 解析（兼容 image/fs 顶层 Results 与 k8s 的 Resources[].Results） ──

type trivyVuln struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
	Description      string `json:"Description"`
	PrimaryURL       string `json:"PrimaryURL"`
	CVSS             map[string]struct {
		V3Score  float64 `json:"V3Score"`
		V3Vector string  `json:"V3Vector"`
	} `json:"CVSS"`
}

// bestCVSS 从多来源 CVSS 中取分（优先 nvd，否则取最高分）
func bestCVSS(m map[string]struct {
	V3Score  float64 `json:"V3Score"`
	V3Vector string  `json:"V3Vector"`
}) (float64, string) {
	if v, ok := m["nvd"]; ok && v.V3Score > 0 {
		return v.V3Score, v.V3Vector
	}
	var score float64
	var vec string
	for _, v := range m {
		if v.V3Score > score {
			score, vec = v.V3Score, v.V3Vector
		}
	}
	return score, vec
}

type trivyMisconf struct {
	ID          string `json:"ID"`
	Title       string `json:"Title"`
	Description string `json:"Description"`
	Severity    string `json:"Severity"`
	Resolution  string `json:"Resolution"`
	PrimaryURL  string `json:"PrimaryURL"`
}

type trivySecret struct {
	RuleID    string `json:"RuleID"`
	Title     string `json:"Title"`
	Severity  string `json:"Severity"`
	StartLine int    `json:"StartLine"`
}

type trivyResult struct {
	Target            string         `json:"Target"`
	Class             string         `json:"Class"`
	Vulnerabilities   []trivyVuln    `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconf `json:"Misconfigurations"`
	Secrets           []trivySecret  `json:"Secrets"`
}

type trivyResource struct {
	Namespace string        `json:"Namespace"`
	Kind      string        `json:"Kind"`
	Name      string        `json:"Name"`
	Results   []trivyResult `json:"Results"`
}

type trivyReport struct {
	Results   []trivyResult   `json:"Results"`
	Resources []trivyResource `json:"Resources"`
}

func parseTrivy(data []byte) ([]Finding, error) {
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	var findings []Finding

	collect := func(loc string, r trivyResult) {
		where := strings.TrimSpace(strings.TrimSpace(loc + " " + r.Target))
		for _, v := range r.Vulnerabilities {
			fix := ""
			if v.FixedVersion != "" {
				fix = "升级至 " + v.FixedVersion
			}
			cvssScore, cvssVec := bestCVSS(v.CVSS)
			findings = append(findings, Finding{
				Severity:         normalizeSeverity(v.Severity),
				CVSSScore:        cvssScore,
				CVSSVector:       cvssVec,
				Class:            "vuln",
				Title:            fallback(v.Title, v.VulnerabilityID),
				Identifier:       v.VulnerabilityID,
				Package:          v.PkgName,
				InstalledVersion: v.InstalledVersion,
				FixedVersion:     v.FixedVersion,
				Location:         where,
				Description:      v.Description,
				Fix:              fix,
				Reference:        v.PrimaryURL,
			})
		}
		for _, m := range r.Misconfigurations {
			findings = append(findings, Finding{
				Severity:    normalizeSeverity(m.Severity),
				Class:       "misconfig",
				Title:       fallback(m.Title, m.ID),
				Identifier:  m.ID,
				Location:    where,
				Description: m.Description,
				Fix:         m.Resolution,
				Reference:   m.PrimaryURL,
			})
		}
		for _, s := range r.Secrets {
			findings = append(findings, Finding{
				Severity:   normalizeSeverity(s.Severity),
				Class:      "secret",
				Title:      fallback(s.Title, s.RuleID),
				Identifier: s.RuleID,
				Location:   fmt.Sprintf("%s:%d", where, s.StartLine),
			})
		}
	}

	for _, r := range rep.Results {
		collect("", r)
	}
	for _, res := range rep.Resources {
		loc := strings.TrimSpace(res.Namespace + "/" + res.Kind + "/" + res.Name)
		for _, r := range res.Results {
			collect(loc, r)
		}
	}
	return findings, nil
}

func fallback(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
