package model

import "time"

// Target 扫描目标：主机 / 镜像 / 文件系统 / Kubernetes 集群 / URL
type Target struct {
	ID                uint       `gorm:"primaryKey" json:"id"`
	Name              string     `gorm:"size:120;not null" json:"name"`
	Kind              string     `gorm:"size:20;not null;index" json:"kind"` // host | image | filesystem | k8s | url
	Address           string     `gorm:"size:255" json:"address"`
	KubeContext       string     `gorm:"size:120" json:"kube_context"`
	DefaultProfileID  *uint      `json:"default_profile_id"`
	Schedule          string     `gorm:"size:50" json:"schedule"` // ""（手动） | "@every 24h" | "daily:HH:MM"
	ScheduleProfileID *uint      `json:"schedule_profile_id"`     // 定时扫描使用的档案（空则用 default）
	LastRunAt         *time.Time `json:"last_run_at"`
	NextRunAt         *time.Time `json:"next_run_at"`
	Description       string     `gorm:"type:text" json:"description"`
	Tags              string     `gorm:"type:text" json:"tags"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// ScanProfile 扫描档案：决定「扫哪些漏洞」——Trivy 的扫描器集合、严重度筛选、是否只看可修复
type ScanProfile struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	Name          string    `gorm:"size:120;not null" json:"name"`
	Description   string    `gorm:"type:text" json:"description"`
	Scanners      string    `gorm:"size:120" json:"scanners"`   // csv: vuln,misconfig,secret,license
	Severities    string    `gorm:"size:120" json:"severities"` // csv: CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN（空=全部）
	IgnoreUnfixed bool      `json:"ignore_unfixed"`             // 仅报告有修复版本的漏洞
	Builtin       bool      `json:"builtin"`                    // 内置预设（不可删）
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ScanJob 一次扫描运行（目标 × Trivy × 档案配置）
type ScanJob struct {
	ID          uint       `gorm:"primaryKey" json:"id"`
	TargetID    uint       `gorm:"index" json:"target_id"`
	TargetName  string     `gorm:"size:120" json:"target_name"`
	TargetKind  string     `gorm:"size:20" json:"target_kind"`
	Address     string     `gorm:"size:255" json:"address"`
	Engine      string     `gorm:"size:30" json:"engine"`
	ProfileID   *uint      `json:"profile_id"`
	ProfileName string     `gorm:"size:120" json:"profile_name"`
	ConfigJSON  string     `gorm:"type:text" json:"config_json"` // 本次解析后的配置快照
	Status      string     `gorm:"size:20;index" json:"status"`  // pending | running | completed | failed
	Summary     string     `gorm:"type:text" json:"summary"`
	Log         string     `gorm:"type:text" json:"log"`
	Total       int        `json:"total"`
	Critical    int        `json:"critical"`
	High        int        `json:"high"`
	Medium      int        `json:"medium"`
	Low         int        `json:"low"`
	Info        int        `json:"info"`
	VulnCount      int     `json:"vuln_count"`
	MisconfigCount int     `json:"misconfig_count"`
	SecretCount    int     `json:"secret_count"`
	FixableCount   int     `json:"fixable_count"`
	NewCount       int     `json:"new_count"`      // 本次相对上次新增
	ResolvedCount  int     `json:"resolved_count"` // 本次自动判定已修复/消失
	StartedAt   *time.Time `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

// Finding 被跟踪的漏洞实体（按 目标 + 指纹 唯一；跨扫描去重、保留分诊状态）
type Finding struct {
	ID               uint       `gorm:"primaryKey" json:"id"`
	TargetID         uint       `gorm:"uniqueIndex:idx_target_fp,priority:1;index" json:"target_id"`
	Fingerprint      string     `gorm:"uniqueIndex:idx_target_fp,priority:2;size:64" json:"fingerprint"`
	Engine           string     `gorm:"size:30" json:"engine"`
	Class            string     `gorm:"size:20;index" json:"class"` // vuln | misconfig | secret | license
	Severity         string     `gorm:"size:20;index" json:"severity"`
	CVSSScore        float64    `gorm:"index" json:"cvss_score"`
	CVSSVector       string     `gorm:"size:120" json:"cvss_vector"`
	IsKEV            bool       `gorm:"index" json:"is_kev"`           // CISA 已知在野利用
	EPSSScore        float64    `json:"epss_score"`                    // 利用概率 0-1
	EPSSPercentile   float64    `json:"epss_percentile"`               // 百分位 0-1
	Priority         float64    `gorm:"index" json:"priority"`         // 合成优先级 0-1000
	Title            string     `gorm:"size:400" json:"title"`
	Identifier       string     `gorm:"size:120;index" json:"identifier"`
	Package          string     `gorm:"size:200" json:"package"`
	InstalledVersion string     `gorm:"size:80" json:"installed_version"`
	FixedVersion     string     `gorm:"size:80" json:"fixed_version"`
	Fixable          bool       `gorm:"index" json:"fixable"`
	Location         string     `gorm:"size:400" json:"location"`
	Description      string     `gorm:"type:text" json:"description"`
	Fix              string     `gorm:"type:text" json:"fix"`
	Reference        string     `gorm:"type:text" json:"reference"`
	Status           string     `gorm:"size:20;index" json:"status"` // open | false_positive | accepted | fixed
	Note             string     `gorm:"type:text" json:"note"`
	AcceptedUntil    *time.Time `json:"accepted_until"` // 接受风险到期时间（到期自动回到 open）
	TimesSeen        int        `json:"times_seen"`
	FirstSeen        time.Time  `json:"first_seen"`
	LastSeen         time.Time  `json:"last_seen"`
	LastJobID        uint       `json:"last_job_id"`
	ResolvedAt       *time.Time `json:"resolved_at"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// 分诊状态常量
const (
	StatusOpen          = "open"
	StatusFalsePositive = "false_positive"
	StatusAccepted      = "accepted"
	StatusFixed         = "fixed"
)

// Setting 系统配置项（key-value）
type Setting struct {
	Key       string    `gorm:"primaryKey;size:100" json:"key"`
	Value     string    `gorm:"type:text" json:"value"`
	UpdatedAt time.Time `json:"updated_at"`
}

// KEVEntry CISA 已知被利用漏洞目录缓存
type KEVEntry struct {
	CVEID     string    `gorm:"primaryKey;size:40" json:"cve_id"`
	DateAdded string    `gorm:"size:20" json:"date_added"`
	Name      string    `gorm:"size:300" json:"name"`
	FetchedAt time.Time `json:"fetched_at"`
}

// EPSSEntry FIRST EPSS 利用概率缓存
type EPSSEntry struct {
	CVEID      string    `gorm:"primaryKey;size:40" json:"cve_id"`
	Score      float64   `json:"score"`
	Percentile float64   `json:"percentile"`
	FetchedAt  time.Time `json:"fetched_at"`
}
