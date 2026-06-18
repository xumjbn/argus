package main

import (
	"log"
	"os"
	"strings"

	"argus/internal/handler"
	"argus/internal/model"
	"argus/internal/store"
	"github.com/gin-gonic/gin"
)

// applyTrivyDBMirror 把「设置」里的 Trivy 漏洞库镜像注入进程环境，
// 使后端启动后无需手动设 env，trivy 子进程即用可达镜像（规避 ghcr.io 被墙）。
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

func main() {
	store.InitDB()
	applyTrivyDBMirror()

	r := gin.Default()
	r.Use(cors())

	api := r.Group("/api")
	{
		api.GET("/dashboard/stats", handler.GetStats)
		api.GET("/engines", handler.GetEngines)

		api.GET("/targets", handler.ListTargets)
		api.POST("/targets", handler.CreateTarget)
		api.PUT("/targets/:id", handler.UpdateTarget)
		api.DELETE("/targets/:id", handler.DeleteTarget)

		api.GET("/scans", handler.ListScans)
		api.POST("/scans", handler.CreateScan)
		api.GET("/scans/:id", handler.GetScan)
		api.GET("/scans/:id/findings", handler.GetScanFindings)

		api.GET("/findings", handler.ListFindings)

		api.GET("/settings", handler.GetSettings)
		api.PUT("/settings", handler.UpdateSettings)
	}

	log.Println("Argus · 百眼 — 漏洞扫描编排平台")
	log.Println("Argus backend running on http://localhost:8090")
	if err := r.Run("127.0.0.1:8090"); err != nil {
		log.Fatalf("failed to run server: %v", err)
	}
}
