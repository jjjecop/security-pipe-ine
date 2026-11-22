import { useEffect, useRef, useState } from 'react'
import { apiFetch } from './api'
import { ReferenceSection, UpdateSection, WhereSection, WorkaroundSection } from './CardSections'
import { cweNumber, describeLocation, errorMessage, fixedVersion, formatDate, formatPercent, referenceLinks } from './format'
import { SEVERITY_INFO, toolLabel } from './explanations'
import { SEVERITY_LABELS } from './types'
import type { FindingDetail as Detail } from './types'

type Props = {
  findingId: number
  onClose: () => void
}

function FindingDetail({ findingId, onClose }: Props) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const [detail, setDetail] = useState<Detail | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    // showModal ทำให้กด Esc ปิดได้ และกันไม่ให้ Tab หลุดไปหลังกล่อง
    const dialog = dialogRef.current
    if (dialog && !dialog.open) dialog.showModal()
  }, [])

  useEffect(() => {
    let ignore = false
    apiFetch<Detail>(`/findings/${findingId}`)
      .then((data) => {
        if (!ignore) setDetail(data)
      })
      .catch((err) => {
        if (!ignore) setError(errorMessage(err))
      })
    return () => {
      ignore = true
    }
  }, [findingId])

  const links = detail ? referenceLinks(detail.tool, detail.rule_id, detail.cwe_id) : []
  const cwe = detail ? cweNumber(detail.cwe_id) : null

  return (
    <dialog
      ref={dialogRef}
      className="detail"
      aria-labelledby="detail-title"
      onClose={onClose}
      onClick={(event) => {
        // คลิกที่พื้นหลังนอกกล่อง = ปิด
        if (event.target === dialogRef.current) dialogRef.current?.close()
      }}
    >
      <div className="detail-body">
        <button className="secondary detail-close" onClick={() => dialogRef.current?.close()}>
          ปิด
        </button>
        {error && <p className="error">โหลดรายละเอียดไม่ได้: {error}</p>}
        {!detail && !error && <p className="muted">กำลังโหลด...</p>}
        {detail && (
          <>
            <h3 id="detail-title">{detail.title}</h3>
            <p className="detail-severity">
              <span className={`badge severity-${detail.severity}`}>{SEVERITY_LABELS[detail.severity]}</span>{' '}
              {SEVERITY_INFO[detail.severity].meaning} · <strong>{SEVERITY_INFO[detail.severity].action}</strong>
            </p>

            <dl className="detail-scores">
              <div>
                <dt>คะแนนความเสี่ยง</dt>
                <dd>{detail.risk_score === null ? '-' : `${detail.risk_score.toFixed(1)} / 10`}</dd>
              </div>
              <div>
                <dt>CVSS (ความร้ายแรง)</dt>
                <dd>{detail.cvss_score === null ? 'ไม่มี' : `${detail.cvss_score.toFixed(1)} / 10`}</dd>
              </div>
              <div>
                <dt>EPSS (โอกาสถูกโจมตีใน 30 วัน)</dt>
                <dd>{detail.epss_score === null ? 'ไม่มี' : formatPercent(detail.epss_score)}</dd>
              </div>
              <div>
                <dt>ตรวจพบโดย</dt>
                <dd>{toolLabel(detail.tool)}</dd>
              </div>
            </dl>

            <h4>ช่องโหว่นี้คืออะไร</h4>
            <p className="pre-wrap">{detail.description || 'เครื่องมือไม่ได้ให้คำอธิบายสำหรับรายการนี้'}</p>
            <p className="muted">
              {cwe !== null && (
                <>
                  ชนิดข้อผิดพลาด: CWE-{cwe}
                  {detail.cwe_name ? ` ${detail.cwe_name}` : ''}
                  {detail.owasp_category ? ' · ' : ''}
                </>
              )}
              {detail.owasp_category && <>หมวด OWASP: {detail.owasp_category}</>}
            </p>

            <h4>เกิดที่ไหน ({detail.location_count} ตำแหน่ง)</h4>
            <WhereSection card={detail.card} />
            <ul className="detail-locations">
              {detail.locations.map((item) => (
                <li key={item.id}>
                  {describeLocation(item.location)}
                  {fixedVersion(item.location) && <span className="muted"> → {fixedVersion(item.location)}</span>}
                </li>
              ))}
            </ul>
            {detail.location_count > detail.locations.length && (
              <p className="muted">แสดง {detail.locations.length} ตำแหน่งแรก จากทั้งหมด {detail.location_count}</p>
            )}

            <h4>แก้อย่างไรนอกจากอัปเดต</h4>
            <WorkaroundSection card={detail.card} />

            {detail.card.updates.length > 0 && (
              <>
                <h4>ถ้าจะอัปเดต</h4>
                <UpdateSection card={detail.card} />
              </>
            )}

            <h4>อ้างอิง</h4>
            {detail.card.references.length > 0 ? (
              <ReferenceSection card={detail.card} />
            ) : (
              <ul>
                {links.map((link) => (
                  <li key={link.url}>
                    <a href={link.url} target="_blank" rel="noopener noreferrer">
                      {link.label}
                    </a>
                  </li>
                ))}
              </ul>
            )}
            <p className="muted">
              พบครั้งแรก {formatDate(detail.first_seen)} · พบล่าสุด {formatDate(detail.last_seen)}
              {detail.rule_id ? ` · รหัสกฎ ${detail.rule_id}` : ''}
            </p>
          </>
        )}
      </div>
    </dialog>
  )
}

export default FindingDetail
