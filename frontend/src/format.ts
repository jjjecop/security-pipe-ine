import type { FindingLocation } from './types'

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

export function formatDate(value: string | null): string {
  if (value === null) return '-'
  // API เก็บเวลาเป็น UTC แต่ไม่มี Z ต่อท้าย ต้องเติมเองก่อนแปลงเป็นเวลาไทย
  return new Date(value + 'Z').toLocaleString('th-TH')
}

export function formatPercent(value: number | null): string {
  return value === null ? '-' : `${(value * 100).toFixed(1)}%`
}

export function describeLocation(location: FindingLocation): string {
  switch (location.type) {
    case 'code': {
      const c = location.code
      return c.line_start ? `${c.file_path}:${c.line_start}` : c.file_path
    }
    case 'dependency': {
      const d = location.dependency
      return `${d.package_name} ${d.installed_version}`
    }
    case 'container_image': {
      const c = location.container_image
      return `${c.os_package} ${c.installed_version} (${c.image_ref})`
    }
    case 'http_endpoint': {
      const h = location.http_endpoint
      return `${h.method} ${h.url}${h.parameter ? ` [${h.parameter}]` : ''}`
    }
    default:
      return ''
  }
}

// เวอร์ชันที่แก้ช่องโหว่แล้ว มีเฉพาะไลบรารีและแพ็กเกจใน Docker image
export function fixedVersion(location: FindingLocation): string | null {
  if (location.type === 'dependency') return location.dependency.fixed_version || null
  if (location.type === 'container_image') return location.container_image.fixed_version || null
  return null
}

// ฐานข้อมูลเก็บ CWE หลายรูปแบบ (79, CWE-79) แสดงเป็น CWE-79 เสมอ ถ้าไม่มีเลขที่ใช้ได้คืน null
export function cweNumber(cweId: string | null): number | null {
  if (!cweId) return null
  const match = /(\d+)\s*$/.exec(cweId.trim())
  const value = match ? Number(match[1]) : 0
  return value > 0 ? value : null
}

export type Reference = { label: string; url: string }

// ลิงก์อ้างอิงสร้างจากรหัสที่มีรูปแบบตายตัวเท่านั้น ไม่ใช้ URL ที่มาจากผลสแกนโดยตรง
export function referenceLinks(tool: string, ruleId: string | null, cweId: string | null): Reference[] {
  const links: Reference[] = []
  if (ruleId && /^CVE-\d{4}-\d+$/.test(ruleId)) {
    links.push({ label: `${ruleId} (NVD)`, url: `https://nvd.nist.gov/vuln/detail/${ruleId}` })
  } else if (ruleId && /^GHSA(-[0-9a-z]{4}){3}$/.test(ruleId)) {
    links.push({ label: `${ruleId} (GitHub Advisory)`, url: `https://github.com/advisories/${ruleId}` })
  } else if (ruleId && tool === 'zap' && /^\d+$/.test(ruleId)) {
    links.push({ label: `คำอธิบายจาก ZAP (${ruleId})`, url: `https://www.zaproxy.org/docs/alerts/${ruleId}/` })
  }
  const cwe = cweNumber(cweId)
  if (cwe !== null) {
    links.push({ label: `CWE-${cwe} (MITRE)`, url: `https://cwe.mitre.org/data/definitions/${cwe}.html` })
  }
  return links
}
