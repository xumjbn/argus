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

// Trivy：Aqua Security 的全能扫描器——镜像 / 文件系统 / Kubernetes。
// 单二进制、JSON 输出，覆盖 OS 包 CVE、配置错误与密钥泄露。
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

	var args []string
	switch t.Kind {
	case KindImage:
		args = []string{"image", "--quiet", "--scanners", "vuln,misconfig,secret", "--format", "json", t.Address}
	case KindFilesystem:
		args = []string{"fs", "--quiet", "--scanners", "vuln,misconfig,secret", "--format", "json", t.Address}
	case KindK8s:
		args = []string{"k8s", "--quiet", "--format", "json", "--report", "all"}
		if t.KubeContext != "" {
			args = append(args, "--context", t.KubeContext)
		}
		if t.Address != "" && t.Address != "cluster" {
			args = append(args, "--namespace", t.Address)
		}
	default:
		return Result{}, fmt.Errorf("trivy 不支持目标类型 %q", t.Kind)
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
	if len(bytes.TrimSpace(out)) == 0 {
		if runErr != nil {
			return Result{}, fmt.Errorf("trivy 执行失败: %v: %s", runErr, firstLine(stderr.String()))
		}
		return Result{Summary: "trivy 未产出结果", Log: stderr.String()}, nil
	}

	findings, perr := parseTrivy(out)
	log := fmt.Sprintf("$ trivy %s\n%s", strings.Join(args, " "), stderr.String())
	if perr != nil {
		return Result{Log: log, Summary: "trivy 输出解析失败"}, perr
	}
	return Result{
		Findings: findings,
		Log:      log,
		Summary:  fmt.Sprintf("Trivy 发现 %d 项", len(findings)),
	}, nil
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
	Target           string         `json:"Target"`
	Class            string         `json:"Class"`
	Vulnerabilities  []trivyVuln    `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconf `json:"Misconfigurations"`
	Secrets          []trivySecret  `json:"Secrets"`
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
		where := r.Target
		if loc != "" {
			where = loc + " " + r.Target
		}
		for _, v := range r.Vulnerabilities {
			fix := v.FixedVersion
			if fix != "" {
				fix = "升级至 " + fix
			}
			findings = append(findings, Finding{
				Severity:    normalizeSeverity(v.Severity),
				Title:       fallback(v.Title, v.VulnerabilityID),
				Identifier:  v.VulnerabilityID,
				Package:     strings.TrimSpace(v.PkgName + "@" + v.InstalledVersion),
				Location:    strings.TrimSpace(where),
				Description: v.Description,
				Fix:         fix,
				Reference:   v.PrimaryURL,
			})
		}
		for _, m := range r.Misconfigurations {
			findings = append(findings, Finding{
				Severity:    normalizeSeverity(m.Severity),
				Title:       fallback(m.Title, m.ID),
				Identifier:  m.ID,
				Location:    strings.TrimSpace(where),
				Description: m.Description,
				Fix:         m.Resolution,
				Reference:   m.PrimaryURL,
			})
		}
		for _, s := range r.Secrets {
			findings = append(findings, Finding{
				Severity:   normalizeSeverity(s.Severity),
				Title:      fallback(s.Title, s.RuleID),
				Identifier: s.RuleID,
				Location:   fmt.Sprintf("%s:%d", strings.TrimSpace(where), s.StartLine),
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
