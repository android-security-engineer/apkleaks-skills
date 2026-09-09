import { useEffect, useRef, useState, useCallback } from 'react'
import {
  Layout, Menu, Upload, Button, Card, Tag, Table, Alert,
  Typography, Space, Statistic, message, Empty, Badge,
  Tooltip, Select, notification
} from 'antd'
import {
  BugOutlined, UploadOutlined, ScanOutlined, UnorderedListOutlined,
  ApiOutlined, CheckCircleOutlined,
  CloseCircleOutlined, DownloadOutlined, ClearOutlined
} from '@ant-design/icons'

const { Header, Sider, Content } = Layout
const { Title, Text, Paragraph } = Typography

const API = `http://${window.location.hostname}:7788`
const WS_URL = `ws://${window.location.hostname}:7788/ws`

// ── Types ─────────────────────────────────────────────────────────────────────
interface UIState {
  page: string
  upload: null | { file_id: string; filename: string; size: number; path: string }
  scan_job: null | string
  results: null | Record<string, unknown>
  toast: null | { message: string; type: string }
}

interface ScanResult {
  ok: boolean
  data?: {
    findings?: Finding[]
    has_critical?: boolean
    summary?: Record<string, unknown>
  }
}

interface Finding {
  category: string
  severity: string
  matches: string[]
  file?: string
}

const severityColor: Record<string, string> = {
  critical: 'red', high: 'orange', medium: 'gold', low: 'blue', info: 'default'
}

// ── WebSocket hook ────────────────────────────────────────────────────────────
function useWebSocket(url: string, onEvent: (evt: Record<string, unknown>) => void) {
  const ws = useRef<WebSocket | null>(null)
  const [connected, setConnected] = useState(false)
  const onEventRef = useRef(onEvent)
  onEventRef.current = onEvent

  useEffect(() => {
    let retry: ReturnType<typeof setTimeout>
    function connect() {
      try {
        const sock = new WebSocket(url)
        ws.current = sock
        sock.onopen = () => setConnected(true)
        sock.onclose = () => {
          setConnected(false)
          retry = setTimeout(connect, 3000)
        }
        sock.onerror = () => { sock.close() }
        sock.onmessage = (e) => {
          try { onEventRef.current(JSON.parse(e.data)) } catch {}
        }
      } catch { retry = setTimeout(connect, 3000) }
    }
    connect()
    return () => { clearTimeout(retry); ws.current?.close() }
  }, [url])

  return connected
}

// ── API helpers ───────────────────────────────────────────────────────────────
async function apiGet(path: string) {
  const r = await fetch(`${API}${path}`)
  return r.json()
}
async function apiPost(path: string, body: Record<string, unknown>) {
  const r = await fetch(`${API}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  return r.json()
}

// ── Scan Page ─────────────────────────────────────────────────────────────────
function ScanPage({ uiState, onRefresh }: { uiState: UIState; onRefresh: () => void }) {
  const [severity, setSeverity] = useState<string | undefined>(undefined)
  const [scanning, setScanning] = useState(false)
  const [uploadLoading, setUploadLoading] = useState(false)

  const handleUpload = async (file: File) => {
    setUploadLoading(true)
    const fd = new FormData()
    fd.append('file', file)
    try {
      const r = await fetch(`${API}/api/upload`, { method: 'POST', body: fd })
      const d = await r.json()
      if (d.ok) {
        await apiPost('/api/ui/upload', { file_id: d.data.file_id, navigate_to_scan: true })
        onRefresh()
      } else {
        message.error(d.error || 'Upload failed')
      }
    } finally {
      setUploadLoading(false)
    }
    return false // prevent antd auto-upload
  }

  const handleScan = async () => {
    setScanning(true)
    const body: Record<string, unknown> = { action: 'scan', params: {} }
    if (severity) (body.params as Record<string, string>).severity = severity
    try {
      await apiPost('/api/ui/trigger', body)
    } finally {
      setScanning(false)
    }
  }

  const handleClear = async () => {
    await apiPost('/api/ui/trigger', { action: 'clear' })
    onRefresh()
  }

  const handleExport = async (fmt: string) => {
    if (!uiState.results) return
    const data = JSON.stringify(uiState.results, null, 2)
    const blob = new Blob([data], { type: 'application/json' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `apkleaks-results.${fmt}`
    a.click()
  }

  const results = uiState.results as ScanResult | null
  const findings: Finding[] = results?.data?.findings || []

  const columns = [
    { title: 'Category', dataIndex: 'category', key: 'cat',
      render: (v: string) => <Text strong>{v}</Text> },
    { title: 'Severity', dataIndex: 'severity', key: 'sev',
      render: (v: string) => <Tag color={severityColor[v] || 'default'}>{v?.toUpperCase()}</Tag> },
    { title: 'Matches', dataIndex: 'matches', key: 'matches',
      render: (ms: string[]) => (
        <Space direction="vertical" size={2}>
          {(ms || []).slice(0, 3).map((m, i) => (
            <Text key={i} code style={{ fontSize: 11, wordBreak: 'break-all' }}>{m.slice(0, 120)}</Text>
          ))}
          {ms?.length > 3 && <Text type="secondary">+{ms.length - 3} more</Text>}
        </Space>
      )},
  ]

  return (
    <Space direction="vertical" size={24} style={{ width: '100%' }}>
      <Card title="Upload APK">
        <Upload.Dragger
          accept=".apk"
          beforeUpload={handleUpload}
          showUploadList={false}
          disabled={uploadLoading}
        >
          <p className="ant-upload-drag-icon"><UploadOutlined /></p>
          <p className="ant-upload-text">
            {uiState.upload ? `Selected: ${uiState.upload.filename}` : 'Click or drag APK file here'}
          </p>
          {uiState.upload && (
            <p className="ant-upload-hint">
              Size: {(uiState.upload.size / 1024).toFixed(1)} KB
            </p>
          )}
        </Upload.Dragger>
      </Card>

      <Card title="Scan Options">
        <Space wrap>
          <Select
            placeholder="Min severity (default: all)"
            allowClear
            style={{ width: 200 }}
            value={severity}
            onChange={setSeverity}
            options={[
              { value: 'critical', label: 'Critical only' },
              { value: 'high', label: 'High and above' },
              { value: 'medium', label: 'Medium and above' },
              { value: 'low', label: 'Low and above' },
              { value: 'info', label: 'All findings' },
            ]}
          />
          <Button
            type="primary"
            icon={<ScanOutlined />}
            loading={scanning}
            disabled={!uiState.upload}
            onClick={handleScan}
          >
            Start Scan
          </Button>
          <Button icon={<ClearOutlined />} onClick={handleClear}>Clear</Button>
          {findings.length > 0 && (
            <Button icon={<DownloadOutlined />} onClick={() => handleExport('json')}>
              Export JSON
            </Button>
          )}
        </Space>
      </Card>

      {results?.data?.has_critical && (
        <Alert type="error" showIcon message="Critical findings detected — immediate action required" />
      )}

      {findings.length > 0 && (
        <Card title={`Findings (${findings.length})`}>
          <Table
            dataSource={findings}
            columns={columns}
            rowKey={(r, i) => `${r.category}-${i}`}
            size="small"
            pagination={{ pageSize: 20 }}
          />
        </Card>
      )}

      {results && findings.length === 0 && results.ok && (
        <Empty description="No findings matching the selected severity" />
      )}
    </Space>
  )
}

// ── Patterns Page ─────────────────────────────────────────────────────────────
function PatternsPage() {
  const [patterns, setPatterns] = useState<Record<string, string>[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    apiGet('/api/patterns').then(d => {
      if (d.ok && d.data?.patterns) {
        const rows = Object.entries(d.data.patterns as Record<string, string>).map(
          ([name, regex]) => ({ name, regex })
        )
        setPatterns(rows)
      }
      setLoading(false)
    })
  }, [])

  const columns = [
    { title: 'Pattern Name', dataIndex: 'name', key: 'name',
      render: (v: string) => <Text strong>{v}</Text> },
    { title: 'Regex', dataIndex: 'regex', key: 'regex',
      render: (v: string) => <Text code style={{ fontSize: 11 }}>{v}</Text> },
  ]

  return (
    <Card title={`Detection Patterns (${patterns.length})`} loading={loading}>
      <Table dataSource={patterns} columns={columns} rowKey="name" size="small" pagination={{ pageSize: 30 }} />
    </Card>
  )
}

// ── Home Page ─────────────────────────────────────────────────────────────────
function HomePage() {
  const [version, setVersion] = useState('—')
  const [check, setCheck] = useState<Record<string, unknown> | null>(null)

  useEffect(() => {
    apiGet('/api/version').then(d => d.data?.version && setVersion(d.data.version))
    apiGet('/api/check').then(d => setCheck(d))
  }, [])

  return (
    <Space direction="vertical" size={24} style={{ width: '100%' }}>
      <Card>
        <Space size={40}>
          <Statistic title="Version" value={version} prefix={<BugOutlined />} />
          {check && (
            <Statistic
              title="Prerequisites"
              value={check.ok ? 'Ready' : 'Missing'}
              valueStyle={{ color: check.ok ? '#3f8600' : '#cf1322' }}
              prefix={check.ok ? <CheckCircleOutlined /> : <CloseCircleOutlined />}
            />
          )}
        </Space>
      </Card>
      <Card title="API Modes">
        <Space direction="vertical">
          <div>
            <Tag color="blue">Headless API</Tag>
            <Text type="secondary"> — Agent calls <Text code>/api/*</Text> directly, no UI involved</Text>
          </div>
          <div>
            <Tag color="purple">GUI-control API</Tag>
            <Text type="secondary"> — Agent drives the frontend via <Text code>/api/ui/*</Text> + WebSocket</Text>
          </div>
          <div>
            <Tag color="cyan">WebSocket</Tag>
            <Text type="secondary"> — Real-time scan progress at <Text code>{WS_URL}</Text></Text>
          </div>
        </Space>
      </Card>
      <Card title="Quick Start (Agent)">
        <Paragraph>
          <Text strong>Headless:</Text>
          <Text code style={{ display: 'block', marginTop: 4 }}>
            POST /api/upload  →  POST /api/scan (file_id)  →  GET /api/jobs/&lt;job_id&gt;
          </Text>
        </Paragraph>
        <Paragraph>
          <Text strong>GUI control:</Text>
          <Text code style={{ display: 'block', marginTop: 4 }}>
            POST /api/ui/upload  →  POST /api/ui/trigger (scan)  →  ws:// events
          </Text>
        </Paragraph>
        <Paragraph>
          <Text strong>Docs:</Text>{' '}
          <a href={`${API}/docs`} target="_blank" rel="noreferrer">{API}/docs</a>
        </Paragraph>
      </Card>
    </Space>
  )
}

// ── Main App ──────────────────────────────────────────────────────────────────
export default function App() {
  const [uiState, setUiState] = useState<UIState>({
    page: 'home', upload: null, scan_job: null, results: null, toast: null,
  })
  const [msgApi, contextHolder] = message.useMessage()
  const [notifApi, notifHolder] = notification.useNotification()

  const handleWsEvent = useCallback((evt: Record<string, unknown>) => {
    const event = evt.event as string
    const data = evt.data as Record<string, unknown>

    if (event === 'state') {
      setUiState(data as unknown as UIState)
    } else if (event === 'navigate') {
      setUiState(s => ({ ...s, page: data.page as string }))
    } else if (event === 'file_selected') {
      setUiState(s => ({ ...s, upload: data.info as UIState['upload'], page: 'scan' }))
    } else if (event === 'scan_started') {
      msgApi.loading({ content: 'Scanning APK…', key: 'scan', duration: 0 })
    } else if (event === 'scan_done') {
      msgApi.destroy('scan')
      setUiState(s => ({ ...s, results: data.result as Record<string, unknown> }))
      const res = data.result as ScanResult
      if (res?.ok) {
        const cnt = res.data?.findings?.length || 0
        if (res.data?.has_critical) {
          notifApi.error({ message: 'Critical findings!', description: `${cnt} findings, at least one critical.` })
        } else {
          notifApi.success({ message: 'Scan complete', description: `${cnt} findings.` })
        }
      }
    } else if (event === 'cleared') {
      setUiState(s => ({ ...s, upload: null, results: null, scan_job: null }))
    } else if (event === 'toast') {
      const { message: msg, type } = data as { message: string; type: string }
      const fns = msgApi as unknown as Record<string, (s: string) => void>
      const fn = fns[type] || msgApi.info
      fn(msg)
    }
  }, [msgApi, notifApi])

  const connected = useWebSocket(WS_URL, handleWsEvent)

  const refreshState = useCallback(async () => {
    const d = await apiGet('/api/ui/state')
    if (d.ok) setUiState(d.data)
  }, [])

  const navItems = [
    { key: 'home', icon: <ApiOutlined />, label: 'Home' },
    { key: 'scan', icon: <ScanOutlined />, label: 'Scan' },
    { key: 'patterns', icon: <UnorderedListOutlined />, label: 'Patterns' },
  ]

  const pageContent = () => {
    switch (uiState.page) {
      case 'scan': return <ScanPage uiState={uiState} onRefresh={refreshState} />
      case 'patterns': return <PatternsPage />
      default: return <HomePage />
    }
  }

  return (
    <Layout style={{ minHeight: '100vh', background: '#0f172a' }}>
      {contextHolder}
      {notifHolder}
      <Header style={{
        background: '#1e293b', display: 'flex', alignItems: 'center',
        justifyContent: 'space-between', padding: '0 24px',
        borderBottom: '1px solid #334155',
      }}>
        <Space>
          <BugOutlined style={{ color: '#818cf8', fontSize: 22 }} />
          <Text style={{ color: '#fff', fontSize: '1.1rem', fontWeight: 700 }}>APKLeaks</Text>
          <Text style={{ color: '#64748b' }}>Security Scanner</Text>
        </Space>
        <Space>
          <Tooltip title={connected ? 'WebSocket connected' : 'Reconnecting…'}>
            <Badge
              status={connected ? 'processing' : 'error'}
              text={<Text style={{ color: connected ? '#86efac' : '#fca5a5', fontSize: 12 }}>
                {connected ? 'Live' : 'Offline'}
              </Text>}
            />
          </Tooltip>
        </Space>
      </Header>

      <Layout>
        <Sider width={180} style={{ background: '#1e293b', borderRight: '1px solid #334155' }}>
          <Menu
            theme="dark"
            mode="inline"
            selectedKeys={[uiState.page]}
            style={{ background: 'transparent', borderRight: 'none', marginTop: 8 }}
            items={navItems}
            onClick={({ key }) => {
              apiPost('/api/ui/navigate', { page: key })
            }}
          />
        </Sider>

        <Content style={{ padding: 24, maxWidth: 1100, margin: '0 auto', width: '100%' }}>
          {pageContent()}
        </Content>
      </Layout>
    </Layout>
  )
}
