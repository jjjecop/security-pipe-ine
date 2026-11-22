import { RISK_LEVEL_INFO } from './explanations'
import { SEVERITY_LABELS } from './types'
import type { Summary, TrendPoint } from './types'

type Props = {
  summary: Summary
  trend: TrendPoint[] | null
}

function Overview({ summary, trend }: Props) {
  const level = summary.risk_level
  const info = RISK_LEVEL_INFO[level]
  const worstCount = level === 'none' ? 0 : summary.by_severity[level]
  const actionable = summary.open_total - summary.by_severity.info

  // เทียบกับรอบก่อนได้เฉพาะเมื่อจุดล่าสุดของกราฟเป็นการสแกนรอบล่าสุดจริง
  let change: number | null = null
  if (trend && trend.length >= 2 && trend[trend.length - 1].scan_job_id === summary.last_scan?.id) {
    change = trend[trend.length - 1].total_open - trend[trend.length - 2].total_open
  }

  return (
    <section className={`overview severity-${level}`} aria-label="สรุปภาพรวม">
      <div className="overview-main">
        <span className="overview-eyebrow">สรุปภาพรวมของ {summary.project}</span>
        <h3>{info.title}</h3>
        <p>
          {level !== 'none' && (
            <>
              พบช่องโหว่ระดับ{SEVERITY_LABELS[level]} <strong>{worstCount}</strong> รายการ จากช่องโหว่ที่ต้องจัดการทั้งหมด{' '}
              <strong>{actionable}</strong> รายการ{' '}
            </>
          )}
          {info.advice}
        </p>
      </div>
      <dl className="overview-stats">
        <div>
          <dt>ชนิดช่องโหว่ที่ไม่ซ้ำกัน</dt>
          <dd>{summary.unique_issues}</dd>
          <span className="muted">จาก {summary.open_total} ตำแหน่งที่พบ</span>
        </div>
        <div>
          <dt>แก้ได้ด้วยการอัปเกรด</dt>
          <dd>{summary.fixable}</dd>
          <span className="muted">มีเวอร์ชันที่แก้ไขแล้ว</span>
        </div>
        <div>
          <dt>พบใหม่ในการสแกนล่าสุด</dt>
          <dd>{summary.new_since_last_scan ?? '-'}</dd>
          <span className="muted">
            {change === null
              ? 'ยังไม่มีรอบก่อนให้เทียบ'
              : change === 0
                ? 'จำนวนรวมเท่ากับรอบก่อน'
                : `รวม${change > 0 ? 'เพิ่มขึ้น' : 'ลดลง'} ${Math.abs(change)} จากรอบก่อน`}
          </span>
        </div>
      </dl>
    </section>
  )
}

export default Overview
