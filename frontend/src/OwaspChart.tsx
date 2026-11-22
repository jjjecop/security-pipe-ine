import { Bar, BarChart, CartesianGrid, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

type Props = {
  byOwasp: Record<string, number>
}

function OwaspChart({ byOwasp }: Props) {
  const data = Object.entries(byOwasp).map(([category, count]) => ({ category, count }))
  if (data.length === 0) return null

  return (
    <section className="panel">
      <h3>ช่องโหว่แยกตามหมวด OWASP Top 10</h3>
      <ResponsiveContainer width="100%" height={data.length * 36 + 40}>
        <BarChart data={data} layout="vertical" margin={{ top: 0, right: 48, bottom: 0, left: 8 }}>
          <CartesianGrid horizontal={false} stroke="#e5e7eb" />
          <XAxis
            type="number"
            allowDecimals={false}
            axisLine={false}
            tickLine={false}
            tick={{ fill: '#6b7280', fontSize: 12 }}
          />
          <YAxis
            type="category"
            dataKey="category"
            width={250}
            axisLine={false}
            tickLine={false}
            tick={{ fill: '#374151', fontSize: 12 }}
          />
          <Tooltip cursor={{ fill: '#f3f4f6' }} formatter={(value) => [`${value} รายการ`, 'จำนวน']} />
          <Bar dataKey="count" fill="#1d4ed8" radius={[0, 4, 4, 0]} barSize={18}>
            <LabelList dataKey="count" position="right" fill="#374151" fontSize={12} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <p className="muted note">
        นับเฉพาะช่องโหว่ระดับต่ำขึ้นไป "ไม่ระบุหมวด" คือรายการที่ยังไม่มีข้อมูลจับคู่กับ OWASP Top 10 ส่วนใหญ่เป็นช่องโหว่ของไลบรารีและ
        Docker image
      </p>
    </section>
  )
}

export default OwaspChart
