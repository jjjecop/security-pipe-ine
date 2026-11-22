import { useEffect, useState } from 'react'
import { apiFetch } from './api'
import FindingsTable from './FindingsTable'
import { errorMessage, formatDate } from './format'
import Glossary from './Glossary'
import { SEVERITY_INFO } from './explanations'
import Overview from './Overview'
import OwaspChart from './OwaspChart'
import ToolChart from './ToolChart'
import TrendChart from './TrendChart'
import { SEVERITIES, SEVERITY_LABELS, STATUS_LABELS } from './types'
import type { Project, Summary, TrendPoint } from './types'

function Dashboard() {
  const [projects, setProjects] = useState<Project[] | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [summary, setSummary] = useState<Summary | null>(null)
  const [trend, setTrend] = useState<{ project: string; points: TrendPoint[] } | null>(null)
  const [severity, setSeverity] = useState('')
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    apiFetch<Project[]>('/projects')
      .then((list) => {
        setProjects(list)
        if (list.length > 0) setSelected(list[0].name)
      })
      .catch((err) => setError(errorMessage(err)))
  }, [])

  useEffect(() => {
    if (selected === null) return
    // ถ้าสลับโปรเจกต์เร็ว ๆ คำตอบเก่าอาจมาถึงทีหลัง ต้องทิ้งคำตอบนั้น
    let ignore = false
    const base = `/projects/${encodeURIComponent(selected)}`
    apiFetch<Summary>(`${base}/summary`)
      .then((data) => {
        if (ignore) return
        if (data.risk_level === undefined) {
          // API ที่รันอยู่ยังเป็นโค้ดเก่า (ยังไม่ได้ restart) บอกให้ชัดแทนที่จะปล่อยให้หน้าขาว
          setError('API ที่รันอยู่เป็นเวอร์ชันเก่า กรุณาปิดแล้วเปิด API ใหม่ (รัน restart_demo.bat)')
          return
        }
        setSummary(data)
      })
      .catch((err) => {
        if (!ignore) setError(errorMessage(err))
      })
    // กราฟแนวโน้มเป็นข้อมูลเสริม ถ้าโหลดไม่ได้ให้หน้าที่เหลือยังใช้ได้
    apiFetch<TrendPoint[]>(`${base}/trend`)
      .then((points) => {
        if (!ignore) setTrend({ project: selected, points })
      })
      .catch(() => {
        if (!ignore) setTrend({ project: selected, points: [] })
      })
    return () => {
      ignore = true
    }
  }, [selected])

  if (error) return <p className="error">โหลดข้อมูลไม่ได้: {error}</p>
  if (projects === null) return <p className="muted">กำลังโหลดโปรเจกต์...</p>
  if (projects.length === 0) return <p className="muted">ยังไม่มีโปรเจกต์ ให้รันสแกนก่อน</p>

  const points = trend !== null && trend.project === selected ? trend.points : null

  function showSeverity(value: string) {
    setSeverity(value)
    document.getElementById('findings')?.scrollIntoView({ behavior: 'smooth' })
  }

  return (
    <>
      <div className="toolbar">
        <h2>Dashboard</h2>
        {selected !== null && points !== null && points.length > 0 && (
          <a
            className="button-link"
            href={`/api/projects/${encodeURIComponent(selected)}/report?inline=true`}
            target="_blank"
            rel="noopener noreferrer"
          >
            เปิดรายงาน PDF ล่าสุด
          </a>
        )}
        <label>
          โปรเจกต์
          <select
            value={selected ?? ''}
            onChange={(e) => {
              setSelected(e.target.value)
              setSeverity('')
            }}
          >
            {projects.map((p) => (
              <option key={p.id} value={p.name}>
                {p.name} ({p.open_findings})
              </option>
            ))}
          </select>
        </label>
      </div>

      {summary === null || summary.project !== selected ? (
        <p className="muted">กำลังโหลดสรุป...</p>
      ) : (
        <>
          <Overview summary={summary} trend={points} />

          <div className="cards">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                className={`card severity-${s}${severity === s ? ' selected' : ''}`}
                aria-pressed={severity === s}
                title="กดเพื่อดูเฉพาะระดับนี้ในรายการด้านล่าง"
                onClick={() => showSeverity(severity === s ? '' : s)}
              >
                <span className="card-label">{SEVERITY_LABELS[s]}</span>
                <span className="card-value">{summary.by_severity[s]}</span>
                <span className="card-action">{SEVERITY_INFO[s].action}</span>
                <span className="card-meaning">{SEVERITY_INFO[s].meaning}</span>
              </button>
            ))}
          </div>
          <p className="muted">
            ช่องโหว่ที่ยังเปิดอยู่ {summary.open_total} รายการ ·{' '}
            {summary.last_scan
              ? `สแกนล่าสุด #${summary.last_scan.id} (${STATUS_LABELS[summary.last_scan.status] ?? summary.last_scan.status}) โดย ${summary.last_scan.triggered_by} เมื่อ ${formatDate(summary.last_scan.created_at)}`
              : 'ยังไม่เคยสแกน'}
          </p>

          <Glossary />

          <div className="charts">
            {points !== null && <TrendChart trend={points} />}
            <ToolChart byTool={summary.by_tool} />
          </div>
          <OwaspChart byOwasp={summary.by_owasp} />

          <FindingsTable
            key={summary.project}
            project={summary.project}
            tools={Object.keys(summary.by_tool)}
            severity={severity}
            onSeverityChange={setSeverity}
          />
        </>
      )}
    </>
  )
}

export default Dashboard
