package intel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"argus/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// 威胁情报富化：CISA KEV（是否在野利用）+ FIRST EPSS（利用概率）。
// KEV 整表缓存；EPSS 按 CVE 批量查 API 并缓存 24h。两者都是小流量、可离线缓存。

var httpClient = &http.Client{Timeout: 30 * time.Second}

const (
	kevURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevMirror = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
	epssAPI   = "https://api.first.org/data/v1/epss?pretty=false&cve="
)

// Intel 单个 CVE 的情报
type Intel struct {
	IsKEV      bool
	Score      float64 // EPSS 0-1
	Percentile float64 // EPSS 百分位 0-1
}

func fetch(u string) ([]byte, error) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36")
	req.Header.Set("Accept", "application/json,*/*")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

type kevDoc struct {
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		DateAdded         string `json:"dateAdded"`
		VulnerabilityName string `json:"vulnerabilityName"`
	} `json:"vulnerabilities"`
}

// kevFilePath 受限网络下的本地 KEV 文件兜底路径（设置 kev_file，默认 kev.json）
func kevFilePath(db *gorm.DB) string {
	var s model.Setting
	if db.First(&s, "key = ?", "kev_file").Error == nil && s.Value != "" {
		return s.Value
	}
	return "kev.json"
}

// RefreshKEV 拉取并缓存 CISA KEV 目录：先在线（cisa.gov / 镜像），失败则回退本地文件。返回条目数
func RefreshKEV(db *gorm.DB) (int, error) {
	data, err := fetch(kevURL)
	if err != nil {
		data, err = fetch(kevMirror)
	}
	if err != nil {
		// 离线/受限网络兜底：从本地 KEV 文件加载（手动下载放置）
		if b, ferr := os.ReadFile(kevFilePath(db)); ferr == nil && len(b) > 0 {
			data, err = b, nil
		} else {
			return 0, err
		}
	}
	var doc kevDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, err
	}
	now := time.Now()
	rows := make([]model.KEVEntry, 0, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		if v.CVEID == "" {
			continue
		}
		rows = append(rows, model.KEVEntry{CVEID: strings.ToUpper(v.CVEID), DateAdded: v.DateAdded, Name: v.VulnerabilityName, FetchedAt: now})
	}
	if len(rows) > 0 {
		db.Clauses(clause.OnConflict{UpdateAll: true}).CreateInBatches(rows, 500)
	}
	return len(rows), nil
}

func KEVCount(db *gorm.DB) int64 {
	var n int64
	db.Model(&model.KEVEntry{}).Count(&n)
	return n
}

type epssPair struct{ S, P float64 }

func fetchEPSS(cves []string) (map[string]epssPair, error) {
	out := map[string]epssPair{}
	if len(cves) == 0 {
		return out, nil
	}
	data, err := fetch(epssAPI + url.QueryEscape(strings.Join(cves, ",")))
	if err != nil {
		return out, err
	}
	var doc struct {
		Data []struct {
			CVE        string `json:"cve"`
			EPSS       string `json:"epss"`
			Percentile string `json:"percentile"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return out, err
	}
	for _, d := range doc.Data {
		s, _ := strconv.ParseFloat(d.EPSS, 64)
		p, _ := strconv.ParseFloat(d.Percentile, 64)
		out[strings.ToUpper(d.CVE)] = epssPair{s, p}
	}
	return out, nil
}

// Enrich 返回这批 CVE 的 KEV/EPSS 情报。EPSS 缓存 24h，缺失/过期的批量补取。
func Enrich(db *gorm.DB, cves []string) map[string]Intel {
	res := map[string]Intel{}
	set := map[string]bool{}
	uniq := []string{}
	for _, c := range cves {
		c = strings.ToUpper(strings.TrimSpace(c))
		if strings.HasPrefix(c, "CVE-") && !set[c] {
			set[c] = true
			uniq = append(uniq, c)
			res[c] = Intel{}
		}
	}
	if len(uniq) == 0 {
		return res
	}

	var kev []model.KEVEntry
	db.Where("cve_id IN ?", uniq).Find(&kev)
	for _, k := range kev {
		e := res[k.CVEID]
		e.IsKEV = true
		res[k.CVEID] = e
	}

	var cached []model.EPSSEntry
	db.Where("cve_id IN ?", uniq).Find(&cached)
	cmap := map[string]model.EPSSEntry{}
	for _, e := range cached {
		cmap[e.CVEID] = e
	}
	now := time.Now()
	var stale []string
	for _, c := range uniq {
		if e, ok := cmap[c]; ok && now.Sub(e.FetchedAt) < 24*time.Hour {
			r := res[c]
			r.Score, r.Percentile = e.Score, e.Percentile
			res[c] = r
		} else {
			stale = append(stale, c)
		}
	}
	for i := 0; i < len(stale); i += 80 {
		end := i + 80
		if end > len(stale) {
			end = len(stale)
		}
		got, err := fetchEPSS(stale[i:end])
		if err != nil {
			continue
		}
		batch := make([]model.EPSSEntry, 0, len(got))
		for c, v := range got {
			batch = append(batch, model.EPSSEntry{CVEID: c, Score: v.S, Percentile: v.P, FetchedAt: now})
			r := res[c]
			r.Score, r.Percentile = v.S, v.P
			res[c] = r
		}
		if len(batch) > 0 {
			db.Clauses(clause.OnConflict{UpdateAll: true}).Create(&batch)
		}
	}
	return res
}
