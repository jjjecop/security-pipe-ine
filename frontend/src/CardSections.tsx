import type { FixAction, FindingCard } from './types'

// แสดงหัวข้อ "เกิดที่ไหน / แก้อย่างไรนอกจากอัปเดต / ถ้าจะอัปเดต / อ้างอิง" แบบเดียวกับรายงาน PDF
function Steps({ items }: { items: FixAction[] }) {
  return (
    <>
      {items.map((a, index) => (
        <div key={index} className="fix-action">
          <div>
            {items.length > 1 && <strong>{index + 1}. </strong>}
            {a.text}
          </div>
          {a.code && <code className="fix-command">{a.code}</code>}
        </div>
      ))}
    </>
  )
}

export function WhereSection({ card }: { card: FindingCard }) {
  return (
    <>
      {card.where.map((line) => (
        <p key={line} className="fix-where">
          {line}
        </p>
      ))}
      {card.snippets.map((snippet, index) => (
        <code key={index} className="fix-command">
          {snippet.lines.map((l) => `${snippet.file}:${l.line}  ${l.code.trim()}`).join('\n')}
        </code>
      ))}
      {card.evidence && <p className="muted">หลักฐานที่ ZAP พบ: {card.evidence}</p>}
    </>
  )
}

export function WorkaroundSection({ card }: { card: FindingCard }) {
  return (
    <>
      {card.workarounds.map((w, index) => (
        <div key={index} className="fix-rule">
          <p className="fix-label">{w.source}</p>
          {w.title && <strong>{w.title}</strong>}
          {w.text && <p className="pre-wrap">{w.text}</p>}
          {w.code && <code className="fix-command">{w.code}</code>}
          {w.steps && <Steps items={w.steps} />}
          {w.url && (
            <p className="muted">
              ที่มา:{' '}
              <a href={w.url} target="_blank" rel="noopener noreferrer">
                {w.url}
              </a>
            </p>
          )}
        </div>
      ))}
      {card.workarounds.length === 0 && <p className="muted">{card.none_text}</p>}
      {card.notes.map((n, index) => (
        <p key={index} className="fix-note">
          <strong>ข้อสังเกตจาก {n.source}:</strong> {n.text}
        </p>
      ))}
    </>
  )
}

export function UpdateSection({ card }: { card: FindingCard }) {
  return (
    <>
      {card.updates.map((u, index) => (
        <div key={index} className="fix-rule">
          <strong>{u.headline}</strong>
          {u.warn && <div className="fix-warn">{u.warn}</div>}
          <Steps items={u.actions} />
        </div>
      ))}
      {card.update_notes.map((note) => (
        <p key={note} className="fix-note">
          {note}
        </p>
      ))}
    </>
  )
}

export function ReferenceSection({ card }: { card: FindingCard }) {
  return (
    <ul>
      {card.references.map((r) => (
        <li key={r.url}>
          <a href={r.url} target="_blank" rel="noopener noreferrer">
            {r.label}
          </a>
        </li>
      ))}
    </ul>
  )
}
