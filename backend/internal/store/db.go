package store

import (
	"log"

	"argus/internal/model"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var GlobalDB *gorm.DB

func InitDB() *gorm.DB {
	dbPath := "argus.db?_pragma=busy_timeout(5000)"
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Warn),
	})
	if err != nil {
		log.Fatalf("failed to connect database: %v", err)
	}

	if err := db.AutoMigrate(
		&model.Target{},
		&model.ScanProfile{},
		&model.ScanJob{},
		&model.Finding{},
		&model.Setting{},
		&model.KEVEntry{},
		&model.EPSSEntry{},
	); err != nil {
		log.Fatalf("failed to migrate database: %v", err)
	}

	GlobalDB = db
	seedSettings(db)
	seedProfiles(db)
	return db
}

func seedSettings(db *gorm.DB) {
	defaults := map[string]string{
		"kubeconfig":          "",
		"openvas_url":         "",
		"trivy_db_repository": "public.ecr.aws/aquasecurity/trivy-db",
		// 修复 SLA（天）：按严重度的处置期限，超期即「逾期」
		"sla_critical": "7",
		"sla_high":     "30",
		"sla_medium":   "90",
		"sla_low":      "180",
	}
	for k, v := range defaults {
		var n int64
		db.Model(&model.Setting{}).Where("key = ?", k).Count(&n)
		if n == 0 {
			db.Create(&model.Setting{Key: k, Value: v})
		}
	}
}

// seedProfiles 写入内置扫描档案（决定「扫哪些漏洞」）
func seedProfiles(db *gorm.DB) {
	presets := []model.ScanProfile{
		{Name: "高危可修复", Description: "只报有修复版本的高危/严重漏洞——优先修复清单", Scanners: "vuln", Severities: "CRITICAL,HIGH", IgnoreUnfixed: true, Builtin: true},
		{Name: "全量漏洞", Description: "所有严重度的依赖/系统 CVE", Scanners: "vuln", Severities: "", IgnoreUnfixed: false, Builtin: true},
		{Name: "配置合规", Description: "IaC / 配置错误检查（misconfig）", Scanners: "misconfig", Severities: "", IgnoreUnfixed: false, Builtin: true},
		{Name: "密钥审计", Description: "硬编码密钥 / 凭据泄露扫描", Scanners: "secret", Severities: "", IgnoreUnfixed: false, Builtin: true},
		{Name: "全面扫描", Description: "漏洞 + 配置 + 密钥 全开", Scanners: "vuln,misconfig,secret", Severities: "", IgnoreUnfixed: false, Builtin: true},
	}
	for _, p := range presets {
		var n int64
		db.Model(&model.ScanProfile{}).Where("name = ?", p.Name).Count(&n)
		if n == 0 {
			db.Create(&p)
		}
	}
}
