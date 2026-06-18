package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// Nuclei：ProjectDiscovery 的基于模板的网络/Web 漏洞扫描器。
type nucleiEngine struct{}

func init() { Register(&nucleiEngine{}) }

func (e *nucleiEngine) Key() string      { return "nuclei" }
func (e *nucleiEngine) Name() string     { return "Nuclei" }
func (e *nucleiEngine) Category() string { return "network" }
func (e *nucleiEngine) Requires() string { return "" }

func (e *nucleiEngine) Supports(kind string) bool { return kind == KindURL || kind == KindHost }

func (e *nucleiEngine) Available() (bool, string) {
	bin, ok := hasBinary("nuclei")
	if !ok {
		return false, "未找到 nuclei，可执行文件需在 PATH 中"
	}
	out, _ := exec.Command(bin, "-version").CombinedOutput()
	v := firstLine(strings.TrimSpace(string(out)))
	if v == "" {
		v = "nuclei"
	}
	return true, v
}

type nucleiLine struct {
	TemplateID string `json:"template-id"`
	MatchedAt  string `json:"matched-at"`
	Host       string `json:"host"`
	Info       struct {
		Name        string          `json:"name"`
		Severity    string          `json:"severity"`
		Description string          `json:"description"`
		Reference   json.RawMessage `json:"reference"`
	} `json:"info"`
}

func (e *nucleiEngine) Scan(ctx context.Context, t Target) (Result, error) {
	bin, ok := hasBinary("nuclei")
	if !ok {
		return Result{}, fmt.Errorf("nuclei 不可用")
	}
	cmd := exec.CommandContext(ctx, bin, "-silent", "-jsonl", "-u", t.Address)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	_ = cmd.Run() // nuclei 即使无结果也可能返回非 0，按输出判断

	var findings []Finding
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var n nucleiLine
		if json.Unmarshal([]byte(line), &n) != nil {
			continue
		}
		findings = append(findings, Finding{
			Severity:    normalizeSeverity(n.Info.Severity),
			Title:       fallback(n.Info.Name, n.TemplateID),
			Identifier:  n.TemplateID,
			Location:    fallback(n.MatchedAt, n.Host),
			Description: n.Info.Description,
			Reference:   parseNucleiRef(n.Info.Reference),
		})
	}
	return Result{
		Findings: findings,
		Log:      "$ nuclei -silent -jsonl -u " + t.Address + "\n" + stderr.String(),
		Summary:  fmt.Sprintf("Nuclei 命中 %d 项", len(findings)),
	}, nil
}

// reference 字段可能是字符串或字符串数组
func parseNucleiRef(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var arr []string
	if json.Unmarshal(raw, &arr) == nil {
		return strings.Join(arr, " ")
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}
