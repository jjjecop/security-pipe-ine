import { useEffect, useState } from 'react'
import { apiFetch } from './api'
import FindingDetail from './FindingDetail'
import { cweNumber, describeLocation, fixedVersion, formatPercent } from './format'
import { TOOL_INFO, toolLabel } from './explanations'
import { SEVERITIES, SEVERITY_LABELS } from './types'
import type { FindingGroupPage, FindingLocation, FindingPage, Severity } from './types'

const PAGE_SIZE = 20

type Props = {
  project: string
  tools: string[]
  severity: string
  onSeverityChange: (severity: string) => void
}

// แถวในตาราง ใช้รูปเดียวกันทั้งแบบรวมกลุ่มและแบบแยกทุกตำแหน่ง
type Row = {
  id: number
  title: string
  severity: Severity
  risk_score: number | null
  epss_score: number | null
  cwe_id: string | null
  tools: string[]
  count: number
  fixableCount: number
  location: FindingLocation
}

type Result = { key: string; total: number; totalFindings: number; rows: Row[] }

function fixText(row: Row): string {
  const version = fixedVersion(row.location)
  if (row.count === 1 && version) return `อัปเกรดเป็น ${version}`
  if (row.fixableCount > 0) return `อัปเกรดได้ ${row.fixableCount} จาก ${row.count} ตำแหน่ง`
  if (row.severity === 'info') return 'ไม่ต้องแก้'
  if (row.location.type === 'dependency' || row.location.type === 'container_image') return 'ยังไม่มีเวอร์ชันแก้ไข'
  return 'ดูวิธีแก้ในรายละเอียด'
}

function FindingsTable({ project, tools, severity, onSeverityChange }: Props) {
  const [search, setSearch] = useState('')
  const [q, setQ] = useState('')
  const [tool, setTool] = useState('')
  const [grouped, setGrouped] = useState(true)
  const [page, setPage] = useState(0)
  const [result, setResult] = useState<Result | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [openId, setOpenId] = useState<number | null>(null)

  // debounce: รอให้หยุดพิมพ์ 300ms ก่อนค่อยค้นหา ไม่ยิง API ทุกครั้งที่กดแป้น
  useEffect(() => {
    const timer = setTimeout(() => {
      setQ(search.trim())
      setPage(0)
    }, 300)
    return () => clearTimeout(timer)
  }, [search])

  const filters = new URLSearchParams()
  if (q) filters.set('q', q)
  if (severity) filters.set('severity', severity)
  if (tool) filters.set('tool', tool)
  const params = new URLSearchParams(filters)
  params.set('limit', String(PAGE_SIZE))
  params.set('offset', String(page * PAGE_SIZE))
  const base = `/projects/${encodeURIComponent(project)}`
  const requestKey = `${base}/${grouped ? 'finding-groups' : 'findings'}?${params}`

  useEffect(() => {
    let ignore = false
    const request: Promise<Result> = grouped
      ? apiFetch<FindingGroupPage>(requestKey).then((data) => ({
          key: requestKey,
          total: data.total,
          totalFindings: data.total_findings,
          rows: data.items.map((g) => ({ ...g, fixableCount: g.fixable_count })),
        }))
      : apiFetch<FindingPage>(requestKey).then((data) => ({
          key: requestKey,
          total: data.total,
          totalFindings: data.total,
          rows: data.items.map((f) => ({
            ...f,
            tools: [f.tool],
            count: 1,
            fixableCount: fixedVersion(f.location) ? 1 : 0,
          })),
        }))
    request
      .then((data) => {
        if (ignore) return
        setResult(data)
        setError(null)
      })
      .catch((err) => {
        if (!ignore) setError(err instanceof Error ? err.message : String(err))
      })
    return () => {
      ignore = true
    }
  }, [requestKey, grouped])

  const loading = result?.key !== requestKey
  const totalPages = result ? Math.max(1, Math.ceil(result.total / PAGE_SIZE)) : 1

  return (
    <section className="panel" id="findings">
      <div className="panel-head">
        <h3>รายการช่องโหว่ เรียงจากเสี่ยงมากที่สุด</h3>
        <a className="button-link" href={`/api${base}/findings/export?${filters}`}>
          ดาวน์โหลด CSV
        </a>
      </div>
      <div className="filters">
        <input
          type="search"
          placeholder="ค้นหาชื่อ, CVE, CWE, ไฟล์ หรือ URL"
          aria-label="ค้นหา"
          maxLength={100}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="ความรุนแรง"
          value={severity}
          onChange={(e) => {
            onSeverityChange(e.target.value)
            setPage(0)
          }}
        >
          <option value="">ทุกความรุนแรง</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {SEVERITY_LABELS[s]}
            </option>
          ))}
        </select>
        <select
          aria-label="ส่วนที่ตรวจ"
          value={tool}
          onChange={(e) => {
            setTool(e.target.value)
            setPage(0)
          }}
        >
          <option value="">ทุกส่วนที่ตรวจ</option>
          {tools.map((t) => (
            <option key={t} value={t}>
              {toolLabel(t)}
            </option>
          ))}
        </select>
        <label className="check">
          <input
            type="checkbox"
            checked={grouped}
            onChange={(e) => {
              setGrouped(e.target.checked)
              setPage(0)
            }}
          />
          รวมช่องโหว่ชนิดเดียวกัน
        </label>
      </div>

      {error && <p className="error">โหลดรายการไม่ได้: {error}</p>}
      {!result && !error && <p className="muted">กำลังโหลด...</p>}

      {result && (
        <>
          <div className={loading ? 'table-wrap loading' : 'table-wrap'}>
            <table className="findings">
              <thead>
                <tr>
                  <th className="num">
                    <abbr title="คะแนนความเสี่ยง 0-10 คำนวณจากความรุนแรง CVSS และ EPSS ยิ่งสูงยิ่งควรแก้ก่อน">ความเสี่ยง</abbr>
                  </th>
                  <th>ความรุนแรง</th>
                  <th>ช่องโหว่</th>
                  <th>การแก้ไข</th>
                  <th className="num">
                    <abbr title="โอกาสที่ช่องโหว่นี้จะถูกนำไปโจมตีจริงภายใน 30 วัน มีเฉพาะช่องโหว่ที่มีรหัส CVE">EPSS</abbr>
                  </th>
                  <th>ตรวจโดย</th>
                  <th>
                    <abbr title="รหัสชนิดของข้อผิดพลาดที่ทำให้เกิดช่องโหว่">CWE</abbr>
                  </th>
                </tr>
              </thead>
              <tbody>
                {result.rows.map((row) => {
                  const cwe = cweNumber(row.cwe_id)
                  return (
                    <tr key={row.id}>
                      <td className="num">{row.risk_score === null ? '-' : row.risk_score.toFixed(1)}</td>
                      <td>
                        <span className={`badge severity-${row.severity}`}>{SEVERITY_LABELS[row.severity]}</span>
                      </td>
                      <td>
                        <button className="link" onClick={() => setOpenId(row.id)}>
                          {row.title}
                        </button>
                        <div className="muted location">
                          {row.count > 1 ? `พบ ${row.count} ตำแหน่ง เช่น ` : ''}
                          {describeLocation(row.location)}
                        </div>
                      </td>
                      <td className="fix">{fixText(row)}</td>
                      <td className="num">{formatPercent(row.epss_score)}</td>
                      <td>{row.tools.map((t) => TOOL_INFO[t]?.label ?? t).join(', ')}</td>
                      <td>{cwe === null ? <span className="muted">ไม่มี</span> : `CWE-${cwe}`}</td>
                    </tr>
                  )
                })}
                {result.rows.length === 0 && (
                  <tr>
                    <td colSpan={7} className="muted">
                      ไม่พบช่องโหว่ที่ตรงกับเงื่อนไข
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          <div className="pager">
            <span className="muted">
              {grouped
                ? `${result.total} ชนิด จาก ${result.totalFindings} ตำแหน่งที่พบ`
                : `ทั้งหมด ${result.total} รายการ`}
            </span>
            <button className="secondary" aria-label="หน้าก่อน" disabled={page === 0} onClick={() => setPage(page - 1)}>
              ◀
            </button>
            <span>
              หน้า {page + 1} / {totalPages}
            </span>
            <button
              className="secondary"
              aria-label="หน้าถัดไป"
              disabled={page + 1 >= totalPages}
              onClick={() => setPage(page + 1)}
            >
              ▶
            </button>
          </div>
        </>
      )}

      {openId !== null && <FindingDetail key={openId} findingId={openId} onClose={() => setOpenId(null)} />}
    </section>
  )
}

export default FindingsTable
