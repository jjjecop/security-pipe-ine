import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { formatDate } from './format'
import type { TrendPoint } from './types'

type Props = {
  trend: TrendPoint[]
}

function TrendChart({ trend }: Props) {
  if (trend.length < 2) {
    return (
      <section className="panel">
        <h3>แนวโน้มจำนวนช่องโหว่</h3>
        <p className="muted">ต้องมีการสแกนที่สร้างรายงานอย่างน้อย 2 รอบจึงจะแสดงแนวโน้มได้</p>
      </section>
    )
  }

  const data = trend.map((point) => ({
    scan: `#${point.scan_job_id}`,
    when: formatDate(point.created_at),
    total: point.total_open,
    urgent: point.by_severity.critical + point.by_severity.high,
  }))

  return (
    <section className="panel">
      <h3>แนวโน้มจำนวนช่องโหว่ในแต่ละรอบสแกน</h3>
      <ResponsiveContainer width="100%" height={260}>
        <LineChart data={data} margin={{ top: 8, right: 24, bottom: 0, left: 0 }}>
          <CartesianGrid vertical={false} stroke="#e5e7eb" />
          <XAxis dataKey="scan" tickLine={false} axisLine={{ stroke: '#d1d5db' }} tick={{ fill: '#6b7280', fontSize: 12 }} />
          <YAxis allowDecimals={false} axisLine={false} tickLine={false} width={44} tick={{ fill: '#6b7280', fontSize: 12 }} />
          <Tooltip labelFormatter={(label, items) => `สแกน ${label} · ${items?.[0]?.payload?.when ?? ''}`} />
          <Legend verticalAlign="top" align="left" height={32} iconType="plainline" />
          <Line type="monotone" dataKey="total" name="ช่องโหว่ที่เปิดอยู่ทั้งหมด" stroke="#1d4ed8" strokeWidth={2} dot={{ r: 3 }} />
          <Line type="monotone" dataKey="urgent" name="ระดับวิกฤตและสูง" stroke="#b91c1c" strokeWidth={2} dot={{ r: 3 }} />
        </LineChart>
      </ResponsiveContainer>
      <p className="muted note">
        เส้นที่ลดลงแปลว่าแก้ช่องโหว่ได้มากกว่าที่พบใหม่ จำนวนในแต่ละจุดคือช่องโหว่ที่ยังเปิดอยู่เมื่อการสแกนรอบนั้นเสร็จ
      </p>
    </section>
  )
}

export default TrendChart
