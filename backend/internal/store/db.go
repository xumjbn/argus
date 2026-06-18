package store

import (
	"log"

	"argus/internal/model"
	"github.com/glebarez/sqlite" // 纯 Go SQLite 驱动（无需 cgo / gcc）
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
		&model.ScanJob{},
		&model.Finding{},
		&model.Setting{},
	); err != nil {
		log.Fatalf("failed to migrate database: %v", err)
	}

	GlobalDB = db
	seedDefaults(db)
	return db
}

func seedDefaults(db *gorm.DB) {
	defaults := map[string]string{
		"kubeconfig":     "", // 留空使用默认 ~/.kube/config
		"max_concurrent": "2",
		"openvas_url":    "", // Greenbone GVMD/GMP 端点（留空表示未配置）
		// Trivy 漏洞库镜像：默认 ghcr.io 在部分网络被墙，改用 AWS ECR 公共镜像（可在设置中改回或换源）
		"trivy_db_repository": "public.ecr.aws/aquasecurity/trivy-db",
	}
	for k, v := range defaults {
		var n int64
		db.Model(&model.Setting{}).Where("key = ?", k).Count(&n)
		if n == 0 {
			db.Create(&model.Setting{Key: k, Value: v})
		}
	}
}
