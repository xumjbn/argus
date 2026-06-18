package handler

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"argus/internal/engine"
	"argus/internal/model"
	"argus/internal/store"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ── 统一响应 ──────────────────────────────────────────────

type JSONResponse struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

func ok(c *gin.Context, data interface{}) {
	c.JSON(http.StatusOK, JSONResponse{Code: 200, Message: "success", Data: data})
}
func fail(c *gin.Context, code int, msg string) {
	c.JSON(http.StatusOK, JSONResponse{Code: code, Message: msg})
}

// ── 引擎 ──────────────────────────────────────────────────

// GetEngines 列出全部引擎及其可用性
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
		out = append(out, gin.H{
			"key": e.Key(), "name": e.Name(), "category": e.Category(),
			"requires": e.Requires(), "available": avail, "detail": detail, "supports": kinds,
		})
	}
	ok(c, out)
}

// ── 目标 ──────────────────────────────────────────────────

func ListTargets(c *gin.Context) {
	db := store.GlobalDB
	var ts []model.Target
	if err := db.Order("id desc").Find(&ts).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, ts)
}

func CreateTarget(c *gin.Context) {
	db := store.GlobalDB
	var t model.Target
	if err := c.ShouldBindJSON(&t); err != nil {
		fail(c, 400, err.Error())
		return
	}
	if t.Name == "" || t.Kind == "" {
		fail(c, 400, "名称、类型不能为空")
		return
	}
	// k8s 目标地址可留空（表示整集群）；其余类型地址必填
	if t.Address == "" && t.Kind != "k8s" {
		fail(c, 400, "该类型的目标地址不能为空")
		return
	}
	if err := db.Create(&t).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, t)
}

func UpdateTarget(c *gin.Context) {
	db := store.GlobalDB
	id, _ := strconv.Atoi(c.Param("id"))
	var t model.Target
	if err := db.First(&t, id).Error; err != nil {
		fail(c, 404, "目标不存在")
		return
	}
	if err := c.ShouldBindJSON(&t); err != nil {
		fail(c, 400, err.Error())
		return
	}
	if err := db.Save(&t).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, t)
}

func DeleteTarget(c *gin.Context) {
	db := store.GlobalDB
	id, _ := strconv.Atoi(c.Param("id"))
	if err := db.Delete(&model.Target{}, id).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, nil)
}

// ── 扫描作业 ──────────────────────────────────────────────

func ListScans(c *gin.Context) {
	db := store.GlobalDB
	var js []model.ScanJob
	if err := db.Order("id desc").Limit(200).Find(&js).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, js)
}

func GetScan(c *gin.Context) {
	db := store.GlobalDB
	id, _ := strconv.Atoi(c.Param("id"))
	var j model.ScanJob
	if err := db.First(&j, id).Error; err != nil {
		fail(c, 404, "作业不存在")
		return
	}
	ok(c, j)
}

func GetScanFindings(c *gin.Context) {
	db := store.GlobalDB
	id, _ := strconv.Atoi(c.Param("id"))
	var fs []model.Finding
	if err := db.Where("job_id = ?", id).Order("id asc").Find(&fs).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, fs)
}

type createScanReq struct {
	TargetID uint     `json:"target_id"`
	Engines  []string `json:"engines"`
}

// CreateScan 创建并异步启动一次扫描作业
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

	// 未指定引擎时，自动选择「可用且支持该目标类型」的引擎
	keys := req.Engines
	if len(keys) == 0 {
		for _, e := range engine.All() {
			if avail, _ := e.Available(); avail && e.Supports(target.Kind) {
				keys = append(keys, e.Key())
			}
		}
	}
	if len(keys) == 0 {
		fail(c, 400, "没有可用于该目标类型的引擎")
		return
	}

	job := model.ScanJob{
		TargetID: target.ID, TargetName: target.Name, TargetKind: target.Kind,
		Address: target.Address, Engines: strings.Join(keys, ","), Status: "pending",
	}
	if err := db.Create(&job).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	go runScan(db, job.ID, target, keys)
	ok(c, job)
}

// runScan 后台执行：依次调用各引擎，归一化入库并更新作业状态
func runScan(db *gorm.DB, jobID uint, target model.Target, keys []string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Argus: scan job %d PANIC: %v", jobID, r)
			now := time.Now()
			db.Model(&model.ScanJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{
				"status": "failed", "finished_at": &now,
				"summary": fmt.Sprintf("扫描内部错误并已中止: %v", r),
			})
		}
	}()

	start := time.Now()
	db.Model(&model.ScanJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{
		"status": "running", "started_at": &start,
	})

	et := engine.Target{Kind: target.Kind, Address: target.Address, KubeContext: target.KubeContext}
	if kc := getSetting(db, "kubeconfig"); kc != "" {
		et.Kubeconfig = kc
	}

	var logBuf strings.Builder
	counts := map[string]int{}
	total := 0

	for _, key := range keys {
		e, found := engine.Get(key)
		if !found {
			logBuf.WriteString("跳过未知引擎: " + key + "\n")
			continue
		}
		if avail, detail := e.Available(); !avail {
			logBuf.WriteString(fmt.Sprintf("[%s] 不可用：%s\n", e.Name(), detail))
			continue
		}
		if !e.Supports(target.Kind) {
			logBuf.WriteString(fmt.Sprintf("[%s] 不支持目标类型 %s，跳过\n", e.Name(), target.Kind))
			continue
		}

		logBuf.WriteString(fmt.Sprintf("\n===== %s =====\n", e.Name()))
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		res, err := runOne(ctx, e, et)
		cancel()
		if err != nil {
			logBuf.WriteString(fmt.Sprintf("[%s] 执行出错: %v\n", e.Name(), err))
			continue
		}
		logBuf.WriteString(res.Log + "\n" + res.Summary + "\n")

		for _, f := range res.Findings {
			sev := f.Severity
			if sev == "" {
				sev = engine.SevUnknown
			}
			db.Create(&model.Finding{
				JobID: jobID, TargetID: target.ID, Engine: e.Key(), Severity: sev,
				Title: f.Title, Identifier: f.Identifier, Package: f.Package, Location: f.Location,
				Description: f.Description, Fix: f.Fix, Reference: f.Reference, CreatedAt: time.Now(),
			})
			counts[sev]++
			total++
		}
	}

	now := time.Now()
	summary := fmt.Sprintf("完成：共 %d 项（严重 %d / 高 %d / 中 %d / 低 %d / 信息 %d），耗时 %.0fs",
		total, counts[engine.SevCritical], counts[engine.SevHigh], counts[engine.SevMedium],
		counts[engine.SevLow], counts[engine.SevInfo], now.Sub(start).Seconds())
	db.Model(&model.ScanJob{}).Where("id = ?", jobID).Updates(map[string]interface{}{
		"status": "completed", "finished_at": &now, "summary": summary, "log": logBuf.String(),
		"total": total, "critical": counts[engine.SevCritical], "high": counts[engine.SevHigh],
		"medium": counts[engine.SevMedium], "low": counts[engine.SevLow], "info": counts[engine.SevInfo],
	})
	log.Printf("Argus: scan job %d done — %s", jobID, summary)
}

// runOne 单引擎执行 + panic 隔离，避免单个引擎崩溃影响整轮
func runOne(ctx context.Context, e engine.Engine, t engine.Target) (res engine.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("引擎 panic: %v", r)
		}
	}()
	return e.Scan(ctx, t)
}

// ── 发现 ──────────────────────────────────────────────────

func ListFindings(c *gin.Context) {
	db := store.GlobalDB
	q := db.Model(&model.Finding{}).Order("id desc")
	if s := c.Query("severity"); s != "" {
		q = q.Where("severity = ?", s)
	}
	if e := c.Query("engine"); e != "" {
		q = q.Where("engine = ?", e)
	}
	if t := c.Query("target_id"); t != "" {
		q = q.Where("target_id = ?", t)
	}
	if j := c.Query("job_id"); j != "" {
		q = q.Where("job_id = ?", j)
	}
	var fs []model.Finding
	if err := q.Limit(1000).Find(&fs).Error; err != nil {
		fail(c, 500, err.Error())
		return
	}
	ok(c, fs)
}

// ── 仪表盘 ────────────────────────────────────────────────

func GetStats(c *gin.Context) {
	db := store.GlobalDB
	var targets, jobs, running int64
	db.Model(&model.Target{}).Count(&targets)
	db.Model(&model.ScanJob{}).Count(&jobs)
	db.Model(&model.ScanJob{}).Where("status = ?", "running").Count(&running)

	sev := map[string]int64{}
	for _, s := range []string{engine.SevCritical, engine.SevHigh, engine.SevMedium, engine.SevLow, engine.SevInfo, engine.SevUnknown} {
		var n int64
		db.Model(&model.Finding{}).Where("severity = ?", s).Count(&n)
		sev[s] = n
	}
	var totalFindings int64
	db.Model(&model.Finding{}).Count(&totalFindings)

	enginesAvail := 0
	for _, e := range engine.All() {
		if a, _ := e.Available(); a {
			enginesAvail++
		}
	}

	ok(c, gin.H{
		"targets": targets, "jobs": jobs, "running": running,
		"findings": totalFindings, "severity": sev,
		"engines_total": len(engine.All()), "engines_available": enginesAvail,
	})
}

// ── 设置 ──────────────────────────────────────────────────

func GetSettings(c *gin.Context) {
	db := store.GlobalDB
	var ss []model.Setting
	db.Find(&ss)
	m := map[string]string{}
	for _, s := range ss {
		m[s.Key] = s.Value
	}
	ok(c, m)
}

func UpdateSettings(c *gin.Context) {
	db := store.GlobalDB
	var payload map[string]string
	if err := c.ShouldBindJSON(&payload); err != nil {
		fail(c, 400, "参数格式错误")
		return
	}
	now := time.Now()
	for k, v := range payload {
		var ex model.Setting
		if db.First(&ex, "key = ?", k).Error == nil {
			db.Model(&ex).Updates(map[string]interface{}{"value": v, "updated_at": now})
		} else {
			db.Create(&model.Setting{Key: k, Value: v, UpdatedAt: now})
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
