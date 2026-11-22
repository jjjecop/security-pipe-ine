export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
export type Severity = (typeof SEVERITIES)[number]

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'วิกฤต',
  high: 'สูง',
  medium: 'ปานกลาง',
  low: 'ต่ำ',
  info: 'ข้อมูล',
}

export type Project = {
  id: number
  name: string
  repo_url: string | null
  target_url: string | null
  open_findings: number
}

export type LastScan = {
  id: number
  status: string
  triggered_by: string
  created_at: string | null
}

export type Summary = {
  project: string
  open_total: number
  by_severity: Record<Severity, number>
  by_tool: Record<string, number>
  last_scan: LastScan | null
  risk_level: Exclude<Severity, 'info'> | 'none'
  unique_issues: number
  fixable: number
  new_since_last_scan: number | null
  by_owasp: Record<string, number>
}

export type TrendPoint = {
  scan_job_id: number
  created_at: string | null
  total_open: number
  by_severity: Record<Severity, number>
}

export type FindingLocation =
  | { type: 'code'; code: { file_path: string; line_start: number | null } }
  | {
      type: 'dependency'
      dependency: { package_name: string; installed_version: string; fixed_version: string | null }
    }
  | {
      type: 'container_image'
      container_image: {
        image_ref: string
        os_package: string
        installed_version: string
        fixed_version: string | null
      }
    }
  | {
      type: 'http_endpoint'
      http_endpoint: { method: string; url: string; parameter: string | null; attack_evidence?: string | null }
    }

export type Finding = {
  id: number
  title: string
  tool: string
  rule_id: string | null
  severity: Severity
  risk_score: number | null
  epss_score: number | null
  cwe_id: string | null
  location: FindingLocation
}

export type FindingPage = {
  total: number
  limit: number
  offset: number
  items: Finding[]
}

// ช่องโหว่ชนิดเดียวกันที่พบหลายตำแหน่ง รวมเป็นแถวเดียว
export type FindingGroup = {
  key: string
  id: number
  title: string
  rule_id: string | null
  severity: Severity
  risk_score: number | null
  epss_score: number | null
  cwe_id: string | null
  owasp_category: string | null
  tools: string[]
  count: number
  fixable_count: number
  location: FindingLocation
}

export type FindingGroupPage = {
  total: number
  total_findings: number
  limit: number
  offset: number
  items: FindingGroup[]
}

export type FixAction = { text: string; code: string | null }

export type UpgradeStep = {
  headline: string
  where: string | null
  actions: FixAction[]
  package: string
  installed: string | null
  fixed: string
  in_image: boolean
  command: string | null
  major_change: boolean
  major_from: number | null
  major_to: number | null
}

// วิธีแก้ที่สร้างจากข้อมูลของเครื่องมือสแกน (fix_advice.py ฝั่ง backend)
export type FixAdvice = {
  info_only: boolean
  upgrades: UpgradeStep[]
  upgrade_count: number
  no_fix_packages: string[]
  no_fix_count: number
  // วิธีแก้ด้วยโค้ดหรือการตั้งค่า (ไม่ใช่การอัปเกรด) จากกฎใน fix_rules.py
  code_fixes: { key: string; title: string; actions: FixAction[] }[]
  // บรรทัดโค้ดจริงตรงจุดที่ Semgrep เจอ
  snippets: { file: string; lines: { line: number; code: string }[] }[]
  tool_advice: string | null
  general_advice: string | null
  general_label: string
  notes: string[]
}

export type FindingCard = {
  category: 'code' | 'web' | 'library' | 'image'
  what: { description: string | null; cwe: string | null; id: string | null }
  where: string[]
  places: string[]
  place_count: number
  snippets: { file: string; lines: { line: number; code: string }[] }[]
  evidence: string | null
  workarounds: { source: string; url: string | null; title?: string; text?: string; code?: string | null; steps?: FixAction[] }[]
  notes: { source: string; url: string; text: string }[]
  none_text: string
  updates: { headline: string; warn: string | null; actions: FixAction[] }[]
  update_notes: string[]
  references: { label: string; url: string }[]
}

export type FindingDetail = {
  id: number
  title: string
  description: string | null
  tool: string
  rule_id: string | null
  severity: Severity
  confidence: string | null
  risk_score: number | null
  cvss_score: number | null
  epss_score: number | null
  cwe_id: string | null
  cwe_name: string | null
  owasp_category: string | null
  first_seen: string | null
  last_seen: string | null
  fix: FixAdvice
  card: FindingCard
  location_count: number
  locations: { id: number; tool: string; severity: Severity; location: FindingLocation; fixable: boolean }[]
}

export type ScanJobSummary = {
  id: number
  status: string
  triggered_by: string
  requested_scans: string[]
  created_at: string | null
  has_report: boolean
}

// มีทั้งไอคอนและคำ ไม่ใช้สีอย่างเดียวในการบอกสถานะ
export const STATUS_LABELS: Record<string, string> = {
  queued: '⏳ รอคิว',
  running: '⟳ กำลังสแกน',
  completed: '✓ เสร็จ',
  partial: '⚠ เสร็จบางส่วน',
  failed: '✕ ล้มเหลว',
}

export const SCAN_TYPES = ['sast', 'dependency', 'container', 'dast'] as const
export type ScanType = (typeof SCAN_TYPES)[number]

export type ScanRun = {
  tool: string
  status: string
  started_at: string | null
  finished_at: string | null
  error_message: string | null
}

export type ScanJobDetail = {
  id: number
  status: string
  requested_scans: string[]
  created_at: string | null
  runs: ScanRun[]
}