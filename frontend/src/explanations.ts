import type { Severity } from './types'

// คำอธิบายภาษาคนสำหรับผู้อ่านที่ไม่ใช่สายความปลอดภัย ใช้ร่วมกันทั้งการ์ด ตาราง และหน้ารายละเอียด
export const SEVERITY_INFO: Record<Severity, { meaning: string; action: string }> = {
  critical: { meaning: 'โจมตีได้ง่ายและเสียหายรุนแรง เช่น ยึดระบบหรือขโมยข้อมูลทั้งหมด', action: 'แก้ทันที' },
  high: { meaning: 'เสียหายมากถ้าถูกโจมตี แต่อาจต้องมีเงื่อนไขบางอย่าง', action: 'แก้โดยเร็ว' },
  medium: { meaning: 'โจมตีได้ในบางสถานการณ์ หรือผลกระทบจำกัด', action: 'วางแผนแก้' },
  low: { meaning: 'ผลกระทบน้อย มักเป็นการตั้งค่าที่ควรปรับให้รัดกุมขึ้น', action: 'แก้เมื่อมีโอกาส' },
  info: { meaning: 'ข้อสังเกตจากเครื่องมือ ไม่ใช่ช่องโหว่', action: 'ไม่ต้องแก้' },
}

export type RiskLevel = Exclude<Severity, 'info'> | 'none'

export const RISK_LEVEL_INFO: Record<RiskLevel, { title: string; advice: string }> = {
  critical: {
    title: 'ความเสี่ยงระดับวิกฤต',
    advice: 'ควรแก้ช่องโหว่ระดับวิกฤตให้หมดก่อนนำระบบขึ้นใช้งานจริง',
  },
  high: { title: 'ความเสี่ยงระดับสูง', advice: 'ควรแก้ช่องโหว่ระดับสูงโดยเร็ว' },
  medium: { title: 'ความเสี่ยงระดับปานกลาง', advice: 'ไม่มีเรื่องเร่งด่วน ควรวางแผนแก้ช่องโหว่ระดับปานกลาง' },
  low: { title: 'ความเสี่ยงระดับต่ำ', advice: 'เหลือเฉพาะช่องโหว่ระดับต่ำ แก้เมื่อมีโอกาส' },
  none: {
    title: 'ไม่พบช่องโหว่ที่ต้องแก้',
    advice: 'เครื่องมือตรวจไม่พบช่องโหว่ที่เปิดอยู่ ผลนี้ไม่ได้รับประกันว่าระบบปลอดภัยทั้งหมด',
  },
}

export const TOOL_INFO: Record<string, { label: string; checks: string }> = {
  semgrep: { label: 'ซอร์สโค้ด', checks: 'ตรวจโค้ดที่ทีมเขียนเอง หารูปแบบที่ไม่ปลอดภัย (SAST)' },
  'trivy-dep': { label: 'ไลบรารีที่ใช้', checks: 'ตรวจไลบรารีภายนอกที่โปรเจกต์ติดตั้ง ว่ามีช่องโหว่ที่ประกาศแล้วหรือไม่' },
  'trivy-container': { label: 'Docker image', checks: 'ตรวจแพ็กเกจของระบบปฏิบัติการใน Docker image' },
  zap: { label: 'เว็บที่รันอยู่', checks: 'ทดสอบเว็บที่เปิดใช้งานจริงจากภายนอก เหมือนที่ผู้โจมตีเห็น (DAST)' },
}

export function toolLabel(tool: string): string {
  return TOOL_INFO[tool] ? `${TOOL_INFO[tool].label} (${tool})` : tool
}

export const TERMS: { term: string; meaning: string }[] = [
  {
    term: 'คะแนนความเสี่ยง (risk)',
    meaning:
      'คะแนน 0-10 ที่ระบบคำนวณจากระดับความรุนแรง คะแนน CVSS และ EPSS ใช้จัดลำดับว่าควรแก้รายการไหนก่อน ยิ่งสูงยิ่งควรแก้ก่อน',
  },
  {
    term: 'EPSS',
    meaning:
      'โอกาสที่ช่องโหว่นี้จะถูกนำไปโจมตีจริงภายใน 30 วัน คิดจากสถิติการโจมตีทั่วโลก มีเฉพาะช่องโหว่ที่มีรหัส CVE',
  },
  { term: 'CVSS', meaning: 'คะแนนมาตรฐานสากล 0-10 ที่บอกความร้ายแรงของช่องโหว่ถ้าถูกโจมตีสำเร็จ' },
  { term: 'CVE', meaning: 'รหัสประจำตัวของช่องโหว่ที่ถูกประกาศต่อสาธารณะ เช่น CVE-2024-12345' },
  { term: 'CWE', meaning: 'รหัสของ "ชนิด" ข้อผิดพลาดที่ทำให้เกิดช่องโหว่ เช่น CWE-79 คือ Cross-site Scripting' },
  { term: 'OWASP Top 10', meaning: 'การจัดกลุ่มความเสี่ยงของเว็บแอปที่พบบ่อยที่สุด 10 หมวด โดยองค์กร OWASP' },
]
