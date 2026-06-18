package main

import (
	"log"
	"os"
	"strings"

	"argus/internal/handler"
	"argus/internal/intel"
	"argus/internal/model"
	"argus/internal/scheduler"
	"argus/internal/store"
	"github.com/gin-gonic/gin"
)

func cors() gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")
		if origin == "" {
			origin = "*"
		}
		c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
		c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Cache-Control, X-Requested-With")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, DELETE")
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	}
}

// applyTrivyDBMirror 把设置里的 Trivy 漏洞库镜像注入进程环境（规避 ghcr.io 被墙）
func applyTrivyDBMirror() {
	var s model.Setting
	if err := store.GlobalDB.First(&s, "key = ?", "trivy_db_repository").Error; err != nil || s.Value == "" {
		return
	}
	if os.Getenv("TRIVY_DB_REPOSITORY") == "" {
		os.Setenv("TRIVY_DB_REPOSITORY", s.Value)
	}
	if os.Getenv("TRIVY_JAVA_DB_REPOSITORY") == "" {
		os.Setenv("TRIVY_JAVA_DB_REPOSITORY", strings.ReplaceAll(s.Value, "trivy-db", "trivy-java-db"))
	}
}

func main() {
	store.InitDB()
	applyTrivyDBMirror()
	scheduler.Start(store.GlobalDB)

	// 后台预热 CISA KEV 目录（首次为空时拉取，不阻塞启动）
	go func() {
		if intel.KEVCount(store.GlobalDB) == 0 {
			if n, err := intel.RefreshKEV(store.GlobalDB); err == nil {
				log.Printf("Intel: KEV catalog loaded (%d entries)", n)
			} else {
				log.Printf("Intel: KEV load failed: %v", err)
			}
		}
	}()

	r := gin.Default()
	r.Use(cors())

	api := r.Group("/api")
	{
		api.GET("/dashboard/stats", handler.GetStats)
		api.GET("/engines", handler.GetEngines)

		api.GET("/profiles", handler.ListProfiles)
		api.POST("/profiles", handler.CreateProfile)
		api.PUT("/profiles/:id", handler.UpdateProfile)
		api.DELETE("/profiles/:id", handler.DeleteProfile)

		api.GET("/targets", handler.ListTargets)
		api.POST("/targets", handler.CreateTarget)
		api.PUT("/targets/:id", handler.UpdateTarget)
		api.DELETE("/targets/:id", handler.DeleteTarget)

		api.GET("/scans", handler.ListScans)
		api.POST("/scans", handler.CreateScan)
		api.GET("/scans/:id", handler.GetScan)
		api.GET("/scans/:id/delta", handler.GetScanDelta)

		api.GET("/findings", handler.ListFindings)
		api.GET("/findings/trivyignore", handler.ExportTrivyignore)
		api.POST("/findings/:id/triage", handler.TriageFinding)
		api.GET("/remediations", handler.GetRemediations)
		api.POST("/intel/refresh", handler.RefreshIntel)

		api.GET("/settings", handler.GetSettings)
		api.PUT("/settings", handler.UpdateSettings)
	}

	log.Println("Argus · 百眼 — 漏洞扫描编排平台")
	log.Println("Argus backend running on http://localhost:8090")
	if err := r.Run("127.0.0.1:8090"); err != nil {
		log.Fatalf("failed to run server: %v", err)
	}
}
