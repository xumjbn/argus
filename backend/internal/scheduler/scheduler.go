package scheduler

import (
	"log"
	"strconv"
	"strings"
	"time"

	"argus/internal/handler"
	"argus/internal/model"
	"gorm.io/gorm"
)

// 轻量自包含调度器：每 30s 轮询带计划的目标，到点触发一次 Trivy 扫描。
// schedule 语法： "" 手动 | "@every 24h" 固定间隔 | "daily:HH:MM" 每日定时。

var (
	db     *gorm.DB
	stopCh chan struct{}
)

const tickInterval = 30 * time.Second

func Start(database *gorm.DB) {
	db = database
	stopCh = make(chan struct{})
	go loop()
	log.Printf("Scheduler: started (poll %v)", tickInterval)
}

func loop() {
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			tick(now)
		}
	}
}

func tick(now time.Time) {
	// 到期的「接受风险」自动回到待处理
	db.Model(&model.Finding{}).
		Where("status = ? AND accepted_until IS NOT NULL AND accepted_until < ?", model.StatusAccepted, now).
		Updates(map[string]interface{}{"status": model.StatusOpen, "accepted_until": nil})

	var targets []model.Target
	if err := db.Where("schedule <> '' AND schedule IS NOT NULL").Find(&targets).Error; err != nil {
		return
	}
	for i := range targets {
		tg := targets[i]
		if !due(tg, now) {
			continue
		}
		var n int64
		db.Model(&model.ScanJob{}).Where("target_id = ? AND status IN ?", tg.ID, []string{"running", "pending"}).Count(&n)
		if n > 0 {
			continue // 已有进行中的作业
		}
		pid := tg.ScheduleProfileID
		if pid == nil {
			pid = tg.DefaultProfileID
		}
		log.Printf("Scheduler: triggering target %d (%s) by %q", tg.ID, tg.Name, tg.Schedule)
		if _, err := handler.RunProfileScan(db, tg, pid); err != nil {
			log.Printf("Scheduler: target %d failed: %v", tg.ID, err)
			continue
		}
		now2 := now
		db.Model(&model.Target{}).Where("id = ?", tg.ID).Updates(map[string]interface{}{
			"last_run_at": &now2, "next_run_at": computeNext(tg.Schedule, now)})
	}
}

func due(tg model.Target, now time.Time) bool {
	sched := strings.TrimSpace(tg.Schedule)
	if tg.LastRunAt == nil { // 首次见到：登记基准，本轮不触发（避免重启即扫描）
		db.Model(&model.Target{}).Where("id = ?", tg.ID).Updates(map[string]interface{}{
			"last_run_at": &now, "next_run_at": computeNext(sched, now)})
		return false
	}
	switch {
	case strings.HasPrefix(sched, "@every "):
		d, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(sched, "@every ")))
		if err != nil || d < time.Minute {
			return false
		}
		return now.Sub(*tg.LastRunAt) >= d
	case strings.HasPrefix(sched, "daily:"):
		hh, mm, okp := parseHHMM(strings.TrimPrefix(sched, "daily:"))
		if !okp {
			return false
		}
		if now.Hour() == hh && now.Minute() == mm {
			return now.Sub(*tg.LastRunAt) >= 90*time.Second
		}
		return false
	}
	return false
}

func computeNext(sched string, now time.Time) *time.Time {
	sched = strings.TrimSpace(sched)
	switch {
	case strings.HasPrefix(sched, "@every "):
		if d, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(sched, "@every "))); err == nil {
			n := now.Add(d)
			return &n
		}
	case strings.HasPrefix(sched, "daily:"):
		if hh, mm, okp := parseHHMM(strings.TrimPrefix(sched, "daily:")); okp {
			n := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, now.Location())
			if !n.After(now) {
				n = n.Add(24 * time.Hour)
			}
			return &n
		}
	}
	return nil
}

func parseHHMM(s string) (int, int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	hh, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	mm, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if e1 != nil || e2 != nil {
		return 0, 0, false
	}
	return hh, mm, true
}
