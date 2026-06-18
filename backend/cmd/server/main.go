package main

import (
	"log"

	"argus/internal/handler"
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

func main() {
	store.InitDB()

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
