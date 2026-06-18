package model

import "time"

// Target 扫描目标：主机 / 镜像 / 文件系统 / Kubernetes 集群 / URL
type Target struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	Name        string    `gorm:"size:120;not null" json:"name"`
	Kind        string    `gorm:"size:20;not null;index" json:"kind"` // host | image | filesystem | k8s | url
	Address     string    `gorm:"size:255;not null" json:"address"`   // IP/主机、镜像引用、路径、kube context 或 URL
	KubeContext string    `gorm:"size:120" json:"kube_context"`       // k8s：kubeconfig 上下文（留空用当前）
	Description string    `gorm:"type:text" json:"description"`
	Tags        string    `gorm:"type:text" json:"tags"` // JSON 字符串数组
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ScanJob 一次扫描作业（一个目标 × 一组引擎）
type ScanJob struct {
	ID         uint       `gorm:"primaryKey" json:"id"`
	TargetID   uint       `gorm:"index" json:"target_id"`
	TargetName string     `gorm:"size:120" json:"target_name"`
	TargetKind string     `gorm:"size:20" json:"target_kind"`
	Address    string     `gorm:"size:255" json:"address"`
	Engines    string     `gorm:"size:255" json:"engines"`         // 逗号分隔的引擎 key
	Status     string     `gorm:"size:20;index" json:"status"`     // pending | running | completed | failed
	Summary    string     `gorm:"type:text" json:"summary"`
	Log        string     `gorm:"type:text" json:"log"`
	Total      int        `json:"total"`
	Critical   int        `json:"critical"`
	High       int        `json:"high"`
	Medium     int        `json:"medium"`
	Low        int        `json:"low"`
	Info       int        `json:"info"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Finding 归一化后的单条漏洞 / 配置发现
type Finding struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	JobID       uint      `gorm:"index" json:"job_id"`
	TargetID    uint      `gorm:"index" json:"target_id"`
	Engine      string    `gorm:"size:30;index" json:"engine"`
	Severity    string    `gorm:"size:20;index" json:"severity"` // critical|high|medium|low|info|unknown
	Title       string    `gorm:"size:400" json:"title"`
	Identifier  string    `gorm:"size:120;index" json:"identifier"` // CVE / 规则 ID
	Package     string    `gorm:"size:200" json:"package"`          // 受影响包/资源 名称@版本
	Location    string    `gorm:"size:400" json:"location"`         // 路径 / 资源 / URL
	Description string    `gorm:"type:text" json:"description"`
	Fix         string    `gorm:"type:text" json:"fix"`       // 修复版本 / 处置建议
	Reference   string    `gorm:"type:text" json:"reference"` // 参考链接
	CreatedAt   time.Time `json:"created_at"`
}

// Setting 系统配置项（key-value）
type Setting struct {
	Key       string    `gorm:"primaryKey;size:100" json:"key"`
	Value     string    `gorm:"type:text" json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}
