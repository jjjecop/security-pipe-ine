import { SEVERITY_INFO, TERMS } from './explanations'
import { SEVERITIES, SEVERITY_LABELS } from './types'

function Glossary() {
  return (
    <details className="panel glossary">
      <summary>วิธีอ่านรายงานนี้ และความหมายของคำศัพท์</summary>
      <h4>ระดับความรุนแรง</h4>
      <table className="findings">
        <thead>
          <tr>
            <th>ระดับ</th>
            <th>หมายความว่า</th>
            <th>ควรทำอย่างไร</th>
          </tr>
        </thead>
        <tbody>
          {SEVERITIES.map((severity) => (
            <tr key={severity}>
              <td>
                <span className={`badge severity-${severity}`}>{SEVERITY_LABELS[severity]}</span>
              </td>
              <td>{SEVERITY_INFO[severity].meaning}</td>
              <td>{SEVERITY_INFO[severity].action}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h4>คำศัพท์</h4>
      <dl className="terms">
        {TERMS.map((item) => (
          <div key={item.term}>
            <dt>{item.term}</dt>
            <dd>{item.meaning}</dd>
          </div>
        ))}
      </dl>
    </details>
  )
}

export default Glossary
