package handler

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"argus/internal/engine"
	"argus/internal/intel"
	"argus/internal/model"
	"argus/internal/store"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// computePriority 合成可解释的优先级分（0-1000）。
// 非 KEV 落在 0-700；KEV（在野利用）落在 700-1000，恒高于非 KEV。
func computePriority(cvss, epssPct float64, isKev, fixable bool, firstSeen time.Time) float64 {
	age := time.Since(firstSeen).Hours() / 24
	if age < 0 {
		age = 0
	}
	if age > 180 {
		age = 180
	}
	base := cvss/10*0.45 + epssPct*0.35 // CVSS 占 0.45，EPSS 百分位占 0.35
	if fixable {
		base += 0.05
	}
	base += age / 180 * 0.15 // 老化占 0.15
	p := base * 700
	if isKev {
		p = 700 + base*300
	}
	if p > 1000 {
		p = 1000
	}
	return float64(int(p + 0.5))
}

type JSONResponse struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

func ok(c *gin.Context, data interface{})           { c.JSON(http.StatusOK, JSONResponse{200, "success", data}) }
func fail(c *gin.Context, code int, msg string)      { c.JSON(http.StatusOK, JSONResponse{code, msg, nil}) }

func splitCSV(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func fingerprint(eng, class, identifier, pkg, location string) string {
	h := sha1.Sum([]byte(eng + "|" + class + "|" + identifier + "|" + pkg + "|" + location))
	return hex.EncodeToString(h[:])
}

// ── 引擎 ──────────────────────────────────────────────────

func GetEngines(c *gin.Context) {
	var out []gin.H
	for _, e := range engine.All() {
		avail, detail := e.Available()
		kinds := []string{}
		for _, k := range []string{engine.KindHost, engine.KindImage, engine.KindFilesystem, engine.KindK8s, engine.KindURL} {
			if e.Supports(k) {
				kinds = append(kinds, k)
			}
		}
		out = append(out, gin.H{"key": e.Key(), "name": e.Name(), "category": e.Category(),
			"requires": e.Requires(), "available": avail, "detail": detail, "supports": kinds})
	}
	ok(c, out)
}

// ── 扫描档案 ──────────────────────────────────────────────

func ListProfiles(c *gin.Context) {
	var ps []model.ScanProfile
	store.GlobalDB.Order("builtin desc, id asc").Find(&ps)
	ok(c, ps)
}

func CreateProfile(c *gin.Context) {
	var p model.ScanProfile
	if err := c.ShouldBindJSON(&p); err != nil {
		fail(c, 400, err.Error())
		return
	}
	if p.Name == "" {
		fail(c, 400, "档案名称不能为空")
		return
	}
	p.Builtin = false
	if err := store.GlobalDB.Create(&p).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, p)
}

func UpdateProfile(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var p model.ScanProfile
	if err := store.GlobalDB.First(&p, id).Error; err != nil {
		fail(c, 404, "档案不存在")
		return
	}
	if p.Builtin {
		fail(c, 400, "内置档案不可修改，请另存为新档案")
		return
	}
	if err := c.ShouldBindJSON(&p); err != nil {
		fail(c, 400, err.Error())
		return
	}
	store.GlobalDB.Save(&p)
	ok(c, p)
}

func DeleteProfile(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var p model.ScanProfile
	if store.GlobalDB.First(&p, id).Error == nil && p.Builtin {
		fail(c, 400, "内置档案不可删除")
		return
	}
	store.GlobalDB.Delete(&model.ScanProfile{}, id)
	ok(c, nil)
}

// ── 目标 ──────────────────────────────────────────────────

func ListTargets(c *gin.Context) {
	var ts []model.Target
	store.GlobalDB.Order("id desc").Find(&ts)
	ok(c, ts)
}

func CreateTarget(c *gin.Context) {
	var t model.Target
	if err := c.ShouldBindJSON(&t); err != nil {
		fail(c, 400, err.Error())
		return
	}
	if t.Name == "" || t.Kind == "" {
		fail(c, 400, "名称、类型不能为空")
		return
	}
	if t.Address == "" && t.Kind != "k8s" {
		fail(c, 400, "该类型的目标地址不能为空")
		return
	}
	if err := store.GlobalDB.Create(&t).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, t)
}

func UpdateTarget(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var t model.Target
	if err := store.GlobalDB.First(&t, id).Error; err != nil {
		fail(c, 404, "目标不存在")
		return
	}
	if err := c.ShouldBindJSON(&t); err != nil {
		fail(c, 400, err.Error())
		return
	}
	store.GlobalDB.Save(&t)
	ok(c, t)
}

func DeleteTarget(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	store.GlobalDB.Delete(&model.Target{}, id)
	store.GlobalDB.Where("target_id = ?", id).Delete(&model.Finding{})
	ok(c, nil)
}

// ── 扫描作业 ──────────────────────────────────────────────

func ListScans(c *gin.Context) {
	var js []model.ScanJob
	q := store.GlobalDB.Order("id desc").Limit(200)
	if t := c.Query("target_id"); t != "" {
		q = q.Where("target_id = ?", t)
	}
	q.Find(&js)
	ok(c, js)
}

func GetScan(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var j model.ScanJob
	if err := store.GlobalDB.First(&j, id).Error; err != nil {
		fail(c, 404, "作业不存在")
		return
	}
	ok(c, j)
}

type scanConfig struct {
	Scanners      []string `json:"scanners"`
	Severities    []string `json:"severities"`
	IgnoreUnfixed bool     `json:"ignore_unfixed"`
}

type createScanReq struct {
	TargetID      uint     `json:"target_id"`
	ProfileID     *uint    `json:"profile_id"`
	Scanners      []string `json:"scanners"`
	Severities    []string `json:"severities"`
	IgnoreUnfixed *bool    `json:"ignore_unfixed"`
}

func CreateScan(c *gin.Context) {
	db := store.GlobalDB
	var req createScanReq
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, 400, err.Error())
		return
	}
	var target model.Target
	if err := db.First(&target, req.TargetID).Error; err != nil {
		fail(c, 404, "目标不存在")
		return
	}

	// 解析配置：档案为基线，请求字段可覆盖
	cfg := scanConfig{Scanners: []string{"vuln"}}
	var profileName string
	var profileID *uint
	if req.ProfileID != nil {
		var p model.ScanProfile
		if db.First(&p, *req.ProfileID).Error == nil {
			profileName, profileID = p.Name, req.ProfileID
			cfg.Scanners = splitCSV(p.Scanners)
			cfg.Severities = splitCSV(p.Severities)
			cfg.IgnoreUnfixed = p.IgnoreUnfixed
		}
	}
	if len(req.Scanners) > 0 {
		cfg.Scanners = req.Scanners
	}
	if req.Severities != nil {
		cfg.Severities = req.Severities
	}
	if req.IgnoreUnfixed != nil {
		cfg.IgnoreUnfixed = *req.IgnoreUnfixed
	}
	if len(cfg.Scanners) == 0 {
		cfg.Scanners = []string{"vuln"}
	}

	if eng, found := engine.Get("trivy"); found {
		if avail, detail := eng.Available(); !avail {
			fail(c, 400, "Trivy 不可用："+detail)
			return
		}
	}
	if !kindSupported(target.Kind) {
		fail(c, 400, "Trivy 不支持该目标类型（镜像/文件系统/k8s）")
		return
	}

	cfgJSON, _ := json.Marshal(cfg)
	job := model.ScanJob{
		TargetID: target.ID, TargetName: target.Name, TargetKind: target.Kind, Address: target.Address,
		Engine: "trivy", ProfileID: profileID, ProfileName: profileName, ConfigJSON: string(cfgJSON), Status: "pending",
	}
	if err := db.Create(&job).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	go runScan(db, job.ID, target, cfg)
	ok(c, job)
}

// kindSupported 限定 Trivy 支持的目标类型
func kindSupported(kind string) bool {
	switch kind {
	case engine.KindImage, engine.KindFilesystem, engine.KindK8s:
		return true
	}
	return false
}

func runScan(db *gorm.DB, jobID uint, target model.Target, cfg scanConfig) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Argus: scan %d PANIC: %v", jobID, r)
			now := time.Now()
			db.Model(&model.ScanJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{
				"status": "failed", "finished_at": &now, "summary": fmt.Sprintf("扫描内部错误并中止: %v", r)})
		}
	}()

	start := time.Now()
	db.Model(&model.ScanJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{"status": "running", "started_at": &start})

	et := engine.Target{
		Kind: target.Kind, Address: target.Address, KubeContext: target.KubeContext,
		Scanners: cfg.Scanners, Severities: cfg.Severities, IgnoreUnfixed: cfg.IgnoreUnfixed,
	}
	if kc := getSetting(db, "kubeconfig"); kc != "" {
		et.Kubeconfig = kc
	}

	eng, _ := engine.Get("trivy")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	res, err := runOne(ctx, eng, et)
	cancel()
	now := time.Now()
	if err != nil {
		db.Model(&model.ScanJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{
			"status": "failed", "finished_at": &now, "summary": "扫描失败: " + err.Error(), "log": res.Log})
		return
	}

	// ── 去重 / 跟踪 / 分诊保留 ──
	var existing []model.Finding
	db.Where("target_id = ?", target.ID).Find(&existing)
	byFP := map[string]*model.Finding{}
	for i := range existing {
		byFP[existing[i].Fingerprint] = &existing[i]
	}

	// 威胁情报富化（KEV/EPSS）：收集本次 CVE 一次性查询
	cveList := []string{}
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Identifier, "CVE-") {
			cveList = append(cveList, f.Identifier)
		}
	}
	intelMap := intel.Enrich(db, cveList)

	seen := map[string]bool{}
	newCount := 0
	cnt := map[string]int{}     // severity
	classCnt := map[string]int{} // class
	fixable := 0
	total := 0

	for _, f := range res.Findings {
		fp := fingerprint(eng.Key(), f.Class, f.Identifier, f.Package, f.Location)
		if seen[fp] {
			continue
		}
		seen[fp] = true
		total++
		cnt[f.Severity]++
		classCnt[f.Class]++
		isFixable := f.FixedVersion != ""
		if isFixable {
			fixable++
		}
		pkgLabel := f.Package
		if f.InstalledVersion != "" {
			pkgLabel = f.Package + "@" + f.InstalledVersion
		}
		it := intelMap[strings.ToUpper(f.Identifier)]

		if ex, found := byFP[fp]; found {
			ex.Severity = f.Severity
			ex.CVSSScore = f.CVSSScore
			ex.CVSSVector = f.CVSSVector
			ex.IsKEV = it.IsKEV
			ex.EPSSScore = it.Score
			ex.EPSSPercentile = it.Percentile
			ex.Priority = computePriority(f.CVSSScore, it.Percentile, it.IsKEV, isFixable, ex.FirstSeen)
			ex.Title = f.Title
			ex.Package = pkgLabel
			ex.InstalledVersion = f.InstalledVersion
			ex.FixedVersion = f.FixedVersion
			ex.Fixable = isFixable
			ex.Description = f.Description
			ex.Fix = f.Fix
			ex.Reference = f.Reference
			ex.LastSeen = now
			ex.LastJobID = jobID
			ex.TimesSeen++
			if ex.Status == model.StatusFixed { // 之前判定已修复，又出现 → 重新打开
				ex.Status = model.StatusOpen
				ex.ResolvedAt = nil
				newCount++
			}
			db.Save(ex)
		} else {
			db.Create(&model.Finding{
				TargetID: target.ID, Fingerprint: fp, Engine: eng.Key(), Class: f.Class, Severity: f.Severity,
				CVSSScore: f.CVSSScore, CVSSVector: f.CVSSVector,
				IsKEV: it.IsKEV, EPSSScore: it.Score, EPSSPercentile: it.Percentile,
				Priority: computePriority(f.CVSSScore, it.Percentile, it.IsKEV, isFixable, now),
				Title: f.Title, Identifier: f.Identifier, Package: pkgLabel, InstalledVersion: f.InstalledVersion,
				FixedVersion: f.FixedVersion, Fixable: isFixable, Location: f.Location, Description: f.Description,
				Fix: f.Fix, Reference: f.Reference, Status: model.StatusOpen, TimesSeen: 1,
				FirstSeen: now, LastSeen: now, LastJobID: jobID,
			})
			newCount++
		}
	}

	// 自动判定已修复：之前 open、本次未再出现 → fixed。
	// 但仅在「本次扫描覆盖到的范围内」判定，避免窄档案（如只扫密钥/只扫高危）误把范围外的漏洞标成已修复。
	scannedClasses := map[string]bool{}
	for _, s := range cfg.Scanners {
		scannedClasses[s] = true // scanner key 与 class 同名：vuln/misconfig/secret/license
	}
	sevSet := map[string]bool{}
	for _, s := range cfg.Severities {
		sevSet[strings.ToLower(s)] = true
	}
	resolvedCount := 0
	for _, ex := range existing {
		if seen[ex.Fingerprint] || ex.Status != model.StatusOpen {
			continue
		}
		if !scannedClasses[ex.Class] {
			continue // 本次未扫该类别
		}
		if len(sevSet) > 0 && !sevSet[ex.Severity] {
			continue // 本次未覆盖该严重度
		}
		db.Model(&model.Finding{}).Where("id = ?", ex.ID).Updates(map[string]interface{}{"status": model.StatusFixed, "resolved_at": &now})
		resolvedCount++
	}

	summary := fmt.Sprintf("完成：%d 项（严重 %d / 高 %d / 中 %d / 低 %d）｜可修复 %d ｜本次新增 %d ｜已修复 %d ｜耗时 %.0fs",
		total, cnt[engine.SevCritical], cnt[engine.SevHigh], cnt[engine.SevMedium], cnt[engine.SevLow],
		fixable, newCount, resolvedCount, now.Sub(start).Seconds())
	db.Model(&model.ScanJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{
		"status": "completed", "finished_at": &now, "summary": summary, "log": res.Log,
		"total": total, "critical": cnt[engine.SevCritical], "high": cnt[engine.SevHigh],
		"medium": cnt[engine.SevMedium], "low": cnt[engine.SevLow], "info": cnt[engine.SevInfo],
		"vuln_count": classCnt["vuln"], "misconfig_count": classCnt["misconfig"], "secret_count": classCnt["secret"],
		"fixable_count": fixable, "new_count": newCount, "resolved_count": resolvedCount,
	})
	log.Printf("Argus: scan %d done — %s", jobID, summary)
}

func runOne(ctx context.Context, e engine.Engine, t engine.Target) (res engine.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("引擎 panic: %v", r)
		}
	}()
	return e.Scan(ctx, t)
}

// RunProfileScan 供定时调度器调用：用指定档案（nil 则默认仅 vuln）对目标发起一次扫描
func RunProfileScan(db *gorm.DB, target model.Target, profileID *uint) (uint, error) {
	cfg := scanConfig{Scanners: []string{"vuln"}}
	var profileName string
	var pid *uint
	if profileID != nil {
		var p model.ScanProfile
		if db.First(&p, *profileID).Error == nil {
			profileName, pid = p.Name, profileID
			cfg.Scanners = splitCSV(p.Scanners)
			cfg.Severities = splitCSV(p.Severities)
			cfg.IgnoreUnfixed = p.IgnoreUnfixed
		}
	}
	if len(cfg.Scanners) == 0 {
		cfg.Scanners = []string{"vuln"}
	}
	if !kindSupported(target.Kind) {
		return 0, fmt.Errorf("不支持的目标类型")
	}
	if eng, found := engine.Get("trivy"); found {
		if avail, _ := eng.Available(); !avail {
			return 0, fmt.Errorf("trivy 不可用")
		}
	}
	cfgJSON, _ := json.Marshal(cfg)
	job := model.ScanJob{TargetID: target.ID, TargetName: target.Name, TargetKind: target.Kind, Address: target.Address,
		Engine: "trivy", ProfileID: pid, ProfileName: profileName, ConfigJSON: string(cfgJSON), Status: "pending"}
	if err := db.Create(&job).Error; err != nil {
		return 0, err
	}
	go runScan(db, job.ID, target, cfg)
	return job.ID, nil
}

// GetScanDelta 返回某次扫描相对上次的变化：本次新增 / 本次判定已修复
func GetScanDelta(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var job model.ScanJob
	if err := store.GlobalDB.First(&job, id).Error; err != nil {
		fail(c, 404, "作业不存在")
		return
	}
	newF, resF := []model.Finding{}, []model.Finding{}
	if job.StartedAt != nil {
		store.GlobalDB.Where("target_id = ? AND last_job_id = ? AND first_seen >= ?", job.TargetID, id, job.StartedAt).
			Order("cvss_score desc").Find(&newF)
		end := job.FinishedAt
		if end == nil {
			now := time.Now()
			end = &now
		}
		store.GlobalDB.Where("target_id = ? AND resolved_at >= ? AND resolved_at <= ?", job.TargetID, job.StartedAt, end).
			Find(&resF)
	}
	ok(c, gin.H{"new": newF, "resolved": resF})
}

// ── 发现（被跟踪实体）+ 分诊 ──────────────────────────────

func ListFindings(c *gin.Context) {
	order := "priority desc, cvss_score desc, id desc" // 默认按合成优先级
	if c.Query("sort") == "severity" {
		order = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, cvss_score desc, id desc"
	}
	q := store.GlobalDB.Model(&model.Finding{}).Order(order)
	for _, f := range []string{"target_id", "status", "severity", "class", "engine"} {
		if v := c.Query(f); v != "" {
			q = q.Where(f+" = ?", v)
		}
	}
	if v := c.Query("fixable"); v != "" {
		q = q.Where("fixable = ?", v == "true" || v == "1")
	}
	if c.Query("kev") == "true" {
		q = q.Where("is_kev = ?", true)
	}
	if v := c.Query("q"); v != "" {
		q = q.Where("title LIKE ? OR identifier LIKE ? OR package LIKE ?", "%"+v+"%", "%"+v+"%", "%"+v+"%")
	}
	var fs []model.Finding
	q.Limit(2000).Find(&fs)
	ok(c, fs)
}

// RefreshIntel 刷新 KEV 目录并对全部发现重算 KEV/EPSS/优先级
func RefreshIntel(c *gin.Context) {
	db := store.GlobalDB
	kevN, kerr := intel.RefreshKEV(db)

	var all []model.Finding
	db.Find(&all)
	cves := []string{}
	for _, f := range all {
		if strings.HasPrefix(f.Identifier, "CVE-") {
			cves = append(cves, f.Identifier)
		}
	}
	im := intel.Enrich(db, cves)
	updated := 0
	for _, f := range all {
		it := im[strings.ToUpper(f.Identifier)]
		pr := computePriority(f.CVSSScore, it.Percentile, it.IsKEV, f.Fixable, f.FirstSeen)
		db.Model(&model.Finding{}).Where("id = ?", f.ID).Updates(map[string]interface{}{
			"is_kev": it.IsKEV, "epss_score": it.Score, "epss_percentile": it.Percentile, "priority": pr})
		updated++
	}
	msg := fmt.Sprintf("KEV 目录 %d 条，已对 %d 条发现重算情报与优先级", kevN, updated)
	if kerr != nil {
		msg = fmt.Sprintf("KEV 刷新失败(%v)，但已用现有缓存对 %d 条发现重算 EPSS/优先级", kerr, updated)
	}
	ok(c, gin.H{"kev_total": intel.KEVCount(db), "findings_updated": updated, "message": msg})
}

// 版本号粗比较（按数字段），用于推荐"升到哪个版本"
func splitVer(s string) []int {
	out := []int{}
	cur := ""
	for _, r := range s {
		if r >= '0' && r <= '9' {
			cur += string(r)
		} else if cur != "" {
			n, _ := strconv.Atoi(cur)
			out = append(out, n)
			cur = ""
		}
	}
	if cur != "" {
		n, _ := strconv.Atoi(cur)
		out = append(out, n)
	}
	return out
}

func compareVer(a, b string) int {
	as, bs := splitVer(a), splitVer(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		x, y := 0, 0
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}

// GetRemediations 修复推进：把 open 且可修复的漏洞按包聚合 ——「升级 X 一次修 N 个 CVE」
func GetRemediations(c *gin.Context) {
	db := store.GlobalDB
	q := db.Where("status = ? AND fixable = ? AND class = ?", model.StatusOpen, true, "vuln")
	if t := c.Query("target_id"); t != "" {
		q = q.Where("target_id = ?", t)
	}
	var fs []model.Finding
	q.Find(&fs)

	var tlist []model.Target
	db.Find(&tlist)
	tname := map[uint]string{}
	for _, t := range tlist {
		tname[t.ID] = t.Name
	}
	sevRank := map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0}

	type rem struct {
		Package     string   `json:"package"`
		Recommended string   `json:"recommended_version"`
		Fixes       int      `json:"fixes"`
		MaxSeverity string   `json:"max_severity"`
		MaxPriority float64  `json:"max_priority"`
		HasKEV      bool     `json:"has_kev"`
		Targets     []string `json:"targets"`
		CVEs        []string `json:"cves"`
	}
	groups := map[string]*rem{}
	tset := map[string]map[string]bool{}
	cset := map[string]map[string]bool{}
	for _, f := range fs {
		name := f.Package
		if i := strings.LastIndex(name, "@"); i > 0 {
			name = name[:i]
		}
		g := groups[name]
		if g == nil {
			g = &rem{Package: name}
			groups[name] = g
			tset[name] = map[string]bool{}
			cset[name] = map[string]bool{}
		}
		if compareVer(f.FixedVersion, g.Recommended) > 0 {
			g.Recommended = f.FixedVersion
		}
		if sevRank[f.Severity] > sevRank[g.MaxSeverity] {
			g.MaxSeverity = f.Severity
		}
		if f.Priority > g.MaxPriority {
			g.MaxPriority = f.Priority
		}
		if f.IsKEV {
			g.HasKEV = true
		}
		tset[name][tname[f.TargetID]] = true
		cset[name][f.Identifier] = true
	}
	out := []rem{}
	for name, g := range groups {
		for t := range tset[name] {
			if t != "" {
				g.Targets = append(g.Targets, t)
			}
		}
		for cv := range cset[name] {
			g.CVEs = append(g.CVEs, cv)
		}
		g.Fixes = len(g.CVEs)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HasKEV != out[j].HasKEV {
			return out[i].HasKEV
		}
		if out[i].Fixes != out[j].Fixes {
			return out[i].Fixes > out[j].Fixes
		}
		return out[i].MaxPriority > out[j].MaxPriority
	})
	ok(c, out)
}

type triageReq struct {
	Status string `json:"status"`
	Note   string `json:"note"`
	Until  string `json:"until"` // 接受风险到期日（YYYY-MM-DD），可空
}

func TriageFinding(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var req triageReq
	if err := c.ShouldBindJSON(&req); err != nil {
		fail(c, 400, err.Error())
		return
	}
	switch req.Status {
	case model.StatusOpen, model.StatusFalsePositive, model.StatusAccepted, model.StatusFixed:
	default:
		fail(c, 400, "无效的状态")
		return
	}
	var f model.Finding
	if err := store.GlobalDB.First(&f, id).Error; err != nil {
		fail(c, 404, "发现项不存在")
		return
	}
	f.Status = req.Status
	f.Note = req.Note
	if req.Status != model.StatusFixed {
		f.ResolvedAt = nil
	}
	f.AcceptedUntil = nil
	if req.Status == model.StatusAccepted && req.Until != "" {
		if t, err := time.Parse("2006-01-02", req.Until); err == nil {
			f.AcceptedUntil = &t
		} else if t, err := time.Parse(time.RFC3339, req.Until); err == nil {
			f.AcceptedUntil = &t
		}
	}
	store.GlobalDB.Save(&f)
	ok(c, f)
}

// ExportTrivyignore 把某目标被标记为「误报」的漏洞导出为 .trivyignore，供 CI 抑制
func ExportTrivyignore(c *gin.Context) {
	tid := c.Query("target_id")
	var fs []model.Finding
	q := store.GlobalDB.Where("status = ?", model.StatusFalsePositive)
	if tid != "" {
		q = q.Where("target_id = ?", tid)
	}
	q.Find(&fs)

	var b strings.Builder
	b.WriteString("# Generated by Argus — false-positive findings\n")
	for _, f := range fs {
		if f.Identifier == "" {
			continue
		}
		note := f.Note
		if note == "" {
			note = f.Title
		}
		fmt.Fprintf(&b, "# %s (%s) — %s\n%s\n", f.Title, f.Package, note, f.Identifier)
	}
	c.Header("Content-Disposition", "attachment; filename=.trivyignore")
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(b.String()))
}

// ── 仪表盘 ────────────────────────────────────────────────

func round1(x float64) float64 { return float64(int(x*10+0.5)) / 10 }

func GetStats(c *gin.Context) {
	db := store.GlobalDB
	var targets, jobs, running int64
	db.Model(&model.Target{}).Count(&targets)
	db.Model(&model.ScanJob{}).Count(&jobs)
	db.Model(&model.ScanJob{}).Where("status = ?", "running").Count(&running)

	status := map[string]int64{}
	for _, s := range []string{model.StatusOpen, model.StatusFalsePositive, model.StatusAccepted, model.StatusFixed} {
		var n int64
		db.Model(&model.Finding{}).Where("status = ?", s).Count(&n)
		status[s] = n
	}

	// 一次性拉取 open 发现，聚合严重度/类别/可修复/风险评分/Top 资产
	var open []model.Finding
	db.Where("status = ?", model.StatusOpen).Find(&open)

	severity := map[string]int64{}
	for _, s := range []string{engine.SevCritical, engine.SevHigh, engine.SevMedium, engine.SevLow, engine.SevInfo, engine.SevUnknown} {
		severity[s] = 0
	}
	class := map[string]int64{"vuln": 0, "misconfig": 0, "secret": 0}
	weight := map[string]float64{engine.SevCritical: 10, engine.SevHigh: 5, engine.SevMedium: 2, engine.SevLow: 0.5, engine.SevInfo: 0.1, engine.SevUnknown: 0.5}

	type agg struct {
		Crit, High, Med, Low int
		Risk, MaxCVSS        float64
	}
	sla := map[string]int{
		"critical": atoiDefault(getSetting(db, "sla_critical"), 7),
		"high":     atoiDefault(getSetting(db, "sla_high"), 30),
		"medium":   atoiDefault(getSetting(db, "sla_medium"), 90),
		"low":      atoiDefault(getSetting(db, "sla_low"), 180),
	}
	now := time.Now()

	per := map[uint]*agg{}
	var fixableOpen, kevOpen, overdueOpen int64
	penalty := 0.0
	for _, f := range open {
		severity[f.Severity]++
		if _, has := class[f.Class]; has {
			class[f.Class]++
		}
		if f.Fixable {
			fixableOpen++
		}
		if f.IsKEV {
			kevOpen++
		}
		if d, has := sla[f.Severity]; has && d > 0 && now.Sub(f.FirstSeen).Hours()/24 > float64(d) {
			overdueOpen++
		}
		w := weight[f.Severity]
		if w == 0 {
			w = 0.5
		}
		if f.CVSSScore > 0 {
			w *= 1 + f.CVSSScore/10.0
		}
		penalty += w
		a := per[f.TargetID]
		if a == nil {
			a = &agg{}
			per[f.TargetID] = a
		}
		switch f.Severity {
		case engine.SevCritical:
			a.Crit++
		case engine.SevHigh:
			a.High++
		case engine.SevMedium:
			a.Med++
		case engine.SevLow:
			a.Low++
		}
		a.Risk += w
		if f.CVSSScore > a.MaxCVSS {
			a.MaxCVSS = f.CVSSScore
		}
	}
	posture := int(100.0*100.0/(100.0+penalty) + 0.5) // 平滑衰减：无漏洞=100，越多越低

	var tlist []model.Target
	db.Find(&tlist)
	tname := map[uint]string{}
	for _, t := range tlist {
		tname[t.ID] = t.Name
	}
	type topT struct {
		TargetID uint    `json:"target_id"`
		Name     string  `json:"name"`
		Critical int     `json:"critical"`
		High     int     `json:"high"`
		Medium   int     `json:"medium"`
		Low      int     `json:"low"`
		Risk     float64 `json:"risk"`
		MaxCVSS  float64 `json:"max_cvss"`
	}
	tops := []topT{}
	for id, a := range per {
		tops = append(tops, topT{id, tname[id], a.Crit, a.High, a.Med, a.Low, round1(a.Risk), a.MaxCVSS})
	}
	sort.Slice(tops, func(i, j int) bool { return tops[i].Risk > tops[j].Risk })
	if len(tops) > 6 {
		tops = tops[:6]
	}

	// 趋势：最近 12 次已完成作业（按时间升序）
	var recent []model.ScanJob
	db.Where("status = ?", "completed").Order("id desc").Limit(12).Find(&recent)
	trend := []gin.H{}
	for i := len(recent) - 1; i >= 0; i-- {
		j := recent[i]
		trend = append(trend, gin.H{"at": j.FinishedAt, "total": j.Total, "critical": j.Critical, "high": j.High, "target": j.TargetName})
	}

	ok(c, gin.H{"targets": targets, "jobs": jobs, "running": running,
		"status": status, "severity": severity, "class": class,
		"open_total": status[model.StatusOpen], "fixable_open": fixableOpen, "kev_open": kevOpen, "overdue_open": overdueOpen,
		"posture": posture, "top_targets": tops, "trend": trend, "sla": sla})
}

// ── 设置 ──────────────────────────────────────────────────

func GetSettings(c *gin.Context) {
	var ss []model.Setting
	store.GlobalDB.Find(&ss)
	m := map[string]string{}
	for _, s := range ss {
		m[s.Key] = s.Value
	}
	ok(c, m)
}

func UpdateSettings(c *gin.Context) {
	var payload map[string]string
	if err := c.ShouldBindJSON(&payload); err != nil {
		fail(c, 400, "参数格式错误")
		return
	}
	now := time.Now()
	for k, v := range payload {
		var ex model.Setting
		if store.GlobalDB.First(&ex, "key = ?", k).Error == nil {
			store.GlobalDB.Model(&ex).Updates(map[string]interface{}{"value": v, "updated_at": now})
		} else {
			store.GlobalDB.Create(&model.Setting{Key: k, Value: v, UpdatedAt: now})
		}
	}
	ok(c, gin.H{"updated": len(payload)})
}

func getSetting(db *gorm.DB, key string) string {
	var s model.Setting
	if db.First(&s, "key = ?", key).Error == nil {
		return s.Value
	}
	return ""
}

func atoiDefault(s string, d int) int {
	if n, e := strconv.Atoi(strings.TrimSpace(s)); e == nil {
		return n
	}
	return d
}
