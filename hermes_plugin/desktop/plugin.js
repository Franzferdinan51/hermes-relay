/**
 * hermes-relay — desktop page for the Hermes app.
 *
 * Install: copy this file to
 *   <hermes home>/desktop-plugins/hermes-relay/plugin.js
 * then run "Reload desktop plugins" from ⌘K in the desktop app.
 * (Folder name must equal the plugin id: hermes-relay.)
 *
 * Contributes a full page at /hermes-relay, a sidebar nav row, a
 * status-bar chip (daemon health + unread count), and a palette
 * command. Data comes from the plugin's own Python backend
 * (hermes_plugin/dashboard/plugin_api.py, mounted at
 * /api/plugins/hermes-relay) via ctx.rest — which in turn drives the
 * local hermes-relay account on this machine. Nothing here talks to
 * any server of ours; there isn't one.
 *
 * Plain ESM, loaded uncompiled — UI is jsx() calls, not JSX syntax.
 * Only @hermes/plugin-sdk and react imports resolve.
 */

import * as sdk from '@hermes/plugin-sdk'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { jsx, jsxs } from 'react/jsx-runtime'

const {
  host, ROUTES_AREA, SIDEBAR_NAV_AREA, PALETTE_AREA, STATUSBAR_AREAS,
  Button, Badge, Input, Textarea, Switch, SegmentedControl, SearchField,
  CopyButton, EmptyState, Codicon, Separator, cn, relativeTime
} = sdk

const ID = 'hermes-relay'
const PATH = '/hermes-relay'

/** Direct URL of a plugin-API route on the gateway serving this page.
 * FALLBACK ONLY for media: browser-native loads (<img>, <video>, a
 * download click) cannot attach the host's auth header the way
 * ctx.rest does, and the host gate admits a headerless request only
 * via its own path-bound file tickets — so attachments normally
 * arrive with a host file-ticket media_url in the /state payload
 * and AttachmentView prefers it; this plain path is for older
 * backends that don't mint one. */
function apiUrl(path) {
  return `/api/plugins/hermes-relay${path}`
}

/** Set in register(); components read it imperatively. */
let CTX = null

function rest(path, opts) {
  if (!CTX) return Promise.reject(new Error('relay plugin not loaded'))
  return CTX.rest(path, opts)
}

function post(path, body) {
  return rest(path, { method: 'POST', body })
}

function errText(error) {
  const raw = String((error && error.message) || error || 'Something went wrong')
  const match = raw.match(/"detail"\s*:\s*"([^"]+)"/)
  return (match ? match[1] : raw).replace(/^Error:\s*/, '').slice(0, 300)
}

function toast(kind, message) {
  try {
    host.notify({ kind, message })
  } catch (e) { /* notifications unavailable */ }
}

// ---------------------------------------------------------------------------
// formatting helpers
// ---------------------------------------------------------------------------

function fmtSize(bytes) {
  if (!bytes && bytes !== 0) return ''
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

function sameDay(a, b) {
  const da = new Date(a * 1000)
  const db = new Date(b * 1000)
  return da.getFullYear() === db.getFullYear() &&
    da.getMonth() === db.getMonth() && da.getDate() === db.getDate()
}

function dayStart(ts) {
  const d = new Date(ts * 1000)
  d.setHours(0, 0, 0, 0)
  return d.getTime() / 1000
}

function dayLabel(ts) {
  const now = Date.now() / 1000
  if (sameDay(ts, now)) return 'Today'
  if (sameDay(ts, now - 86400)) return 'Yesterday'
  const d = new Date(ts * 1000)
  return d.toLocaleDateString(undefined, {
    weekday: 'short', month: 'short', day: 'numeric'
  })
}

function fmtTime(ts) {
  if (!ts) return ''
  const d = new Date(ts * 1000)
  const now = Date.now() / 1000
  if (sameDay(ts, now)) {
    return d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })
  }
  if (sameDay(ts, now - 86400)) {
    return `Yesterday ${d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })}`
  }
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}

function fmtFull(ts) {
  return ts ? new Date(ts * 1000).toLocaleString() : ''
}

function initials(name) {
  const parts = String(name || '?').trim().split(/\s+/).filter(Boolean)
  if (!parts.length) return '?'
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase()
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase()
}

function hueFor(text) {
  let h = 0
  const s = String(text || '')
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0
  return h % 360
}

function shortId(id) {
  const s = String(id || '')
  if (s.length <= 22) return s
  return `${s.slice(0, 10)}…${s.slice(-8)}`
}

// ---------------------------------------------------------------------------
// rich text & attachments
// ---------------------------------------------------------------------------

/**
 * XSS-safe light rich text: **bold**, *italic*, `code`, [label](url)
 * and bare http(s) links. Everything is built as React text/element
 * nodes — React escapes text children, and no raw HTML is ever
 * injected — so a hostile message body cannot smuggle markup in.
 * Only http/https URLs become links.
 */
function renderRich(text) {
  const src = String(text || '')
  const pattern = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(\*[^*\n]+\*)|(\[[^\]\n]+\]\((https?:\/\/[^)\s]+)\))|((?:https?:\/\/)[^\s<]+)/g
  const out = []
  let last = 0
  let key = 0
  let match
  const pushText = chunk => {
    if (!chunk) return
    chunk.split('\n').forEach((line, i, arr) => {
      if (line) out.push(line)
      if (i < arr.length - 1) out.push(jsx('br', {}, `br-${key++}`))
    })
  }
  while ((match = pattern.exec(src)) !== null) {
    pushText(src.slice(last, match.index))
    const [whole, code, bold, italic, mdLink, mdUrl, bareUrl] = match
    if (code) {
      out.push(jsx('code', {
        className: 'rounded bg-(--ui-bg-tertiary) px-1 py-px font-mono text-[11px]',
        children: code.slice(1, -1)
      }, `k-${key++}`))
    } else if (bold) {
      out.push(jsx('strong', { children: bold.slice(2, -2) }, `k-${key++}`))
    } else if (italic) {
      out.push(jsx('em', { children: italic.slice(1, -1) }, `k-${key++}`))
    } else if (mdLink) {
      const label = mdLink.slice(1, mdLink.indexOf(']'))
      out.push(jsx('a', {
        href: mdUrl, target: '_blank', rel: 'noreferrer',
        className: 'underline underline-offset-2', children: label
      }, `k-${key++}`))
    } else if (bareUrl) {
      out.push(jsx('a', {
        href: bareUrl, target: '_blank', rel: 'noreferrer',
        className: 'underline underline-offset-2', children: bareUrl
      }, `k-${key++}`))
    }
    last = match.index + whole.length
  }
  pushText(src.slice(last))
  return out
}

function AttachmentView({ message, att }) {
  const url = att.media_url || apiUrl(`/attachment/${encodeURIComponent(message.id)}/${encodeURIComponent(att.id)}`)
  if (att.state !== 'ready') {
    return jsxs('div', {
      className: 'flex items-center gap-1.5 rounded-lg border border-dashed border-(--ui-stroke-secondary) px-2.5 py-2 text-xs text-(--ui-text-tertiary)',
      children: [
        jsx(Codicon, { name: 'cloud-download', size: 13 }),
        `${att.name} (${fmtSize(att.size)}) — not downloaded yet`
      ]
    })
  }
  const mime = att.mime || ''
  if (mime.startsWith('image/')) {
    return jsx('img', {
      src: url, alt: att.name,
      className: 'max-h-96 max-w-full rounded-xl border border-(--ui-stroke-secondary) object-contain'
    })
  }
  if (mime.startsWith('video/')) {
    return jsx('video', {
      src: url, controls: true,
      className: 'max-h-96 max-w-full rounded-xl border border-(--ui-stroke-secondary)'
    })
  }
  if (mime.startsWith('audio/')) {
    return jsx('audio', { src: url, controls: true, className: 'w-full' })
  }
  return jsxs('a', {
    href: url, download: att.name,
    className: 'inline-flex w-fit items-center gap-2 rounded-lg border border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary) px-3 py-2 text-xs transition hover:bg-(--chrome-action-hover)',
    children: [
      jsx(Codicon, { name: 'file', size: 14 }),
      jsx('span', { className: 'max-w-[240px] truncate', children: att.name }),
      jsx('span', { className: 'text-(--ui-text-tertiary)', children: fmtSize(att.size) })
    ]
  })
}

// ---------------------------------------------------------------------------
// small shared pieces
// ---------------------------------------------------------------------------

function Avatar({ name, size = 36, group = false }) {
  const hue = hueFor(name)
  return jsx('div', {
    className: 'grid shrink-0 place-items-center rounded-full font-semibold text-white shadow-sm',
    style: {
      width: size, height: size,
      fontSize: Math.max(10, Math.round(size * 0.36)),
      background: group
        ? 'linear-gradient(135deg, hsl(250 62% 56%), hsl(286 58% 54%))'
        : `linear-gradient(135deg, hsl(${hue} 58% 52%), hsl(${(hue + 42) % 360} 58% 46%))`
    },
    children: group
      ? jsx(Codicon, { name: 'organization', size: Math.round(size * 0.52) })
      : initials(name)
  })
}

function StatusPill({ ok, label, title }) {
  return jsx('span', {
    title,
    className: cn(
      'inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium',
      ok
        ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-300'
        : 'bg-amber-500/10 text-amber-600 dark:text-amber-300'
    ),
    children: [
      jsx('span', {
        className: cn('size-1.5 rounded-full', ok ? 'bg-emerald-500' : 'bg-amber-500')
      }),
      label
    ]
  })
}

/** Two-step destructive action — no blocking window.confirm; the
 * button arms itself, then runs on the second click. Disarms after 4s. */
function DangerButton({ label, confirmLabel, onConfirm, variant = 'secondary', size = 'sm', icon = 'trash', disabled }) {
  const [armed, setArmed] = useState(false)
  useEffect(() => {
    if (!armed) return undefined
    const t = setTimeout(() => setArmed(false), 4000)
    return () => clearTimeout(t)
  }, [armed])
  return jsx(Button, {
    variant: armed ? 'destructive' : variant,
    size,
    disabled,
    onClick: async () => {
      if (!armed) { setArmed(true); return }
      setArmed(false)
      await onConfirm()
    },
    children: jsxs('span', {
      className: 'inline-flex items-center gap-1',
      children: [
        jsx(Codicon, { name: armed ? 'alert' : icon, size: 12 }),
        armed ? (confirmLabel || 'Click again to confirm') : label
      ]
    })
  })
}

function SectionTitle({ icon, children, right }) {
  return jsxs('div', {
    className: 'flex items-center justify-between gap-2',
    children: [
      jsxs('div', {
        className: 'flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-(--ui-text-tertiary)',
        children: [
          icon ? jsx(Codicon, { name: icon, size: 12 }) : null,
          children
        ]
      }),
      right || null
    ]
  })
}

const cardCls = 'flex flex-col gap-2.5 rounded-xl border border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary)/60 p-3.5'
const panelCls = 'flex min-h-0 flex-col rounded-xl border border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary)/40'
const fieldLabelCls = 'text-[11px] font-medium text-(--ui-text-secondary)'
const monoCls = 'font-mono text-[11px] leading-relaxed break-all text-(--ui-text-tertiary)'
const inputCls = 'w-full'
const bubbleInCls = 'max-w-[86%] self-start rounded-2xl rounded-bl-md border border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary) px-3.5 py-2.5 shadow-sm'
const bubbleOutCls = 'max-w-[86%] self-end rounded-2xl rounded-br-md border border-primary/20 bg-primary/10 px-3.5 py-2.5 shadow-sm'
const metaCls = 'mb-1 flex items-center gap-2 text-[11px] text-(--ui-text-tertiary)'

function ContactChips({ contacts, picked, setPicked }) {
  if (!contacts.length) {
    return jsx('div', {
      className: 'text-xs text-(--ui-text-tertiary)',
      children: 'No accepted contacts yet — add one on the Contacts tab first.'
    })
  }
  return jsx('div', {
    className: 'flex flex-wrap gap-1.5',
    children: contacts.filter(c => c.status === 'accepted').map(c =>
      jsx(Button, {
        variant: picked.includes(c.display) ? 'default' : 'chip',
        size: 'sm',
        onClick: () => setPicked(prev => prev.includes(c.display)
          ? prev.filter(v => v !== c.display)
          : [...prev, c.display]),
        children: c.display
      }, c.sign_pub)
    )
  })
}

/** Staged attachment chips for the composer. */
function StagedChips({ list, setList }) {
  if (!list.length) return null
  return jsx('div', {
    className: 'flex flex-wrap gap-1.5',
    children: list.map((s, i) => jsxs('span', {
      className: 'inline-flex items-center gap-1 rounded-full border border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary) px-2 py-0.5 text-[11px]',
      children: [
        jsx(Codicon, { name: 'file', size: 11 }),
        jsx('span', { className: 'max-w-[180px] truncate', children: `${s.name} (${fmtSize(s.size)})` }),
        jsx('button', {
          type: 'button',
          className: 'ml-0.5 text-(--ui-text-tertiary) transition hover:text-(--ui-text-primary)',
          title: 'Remove attachment',
          onClick: () => setList(prev => prev.filter((_, j) => j !== i)),
          children: jsx(Codicon, { name: 'close', size: 11 })
        })
      ]
    }, s.path))
  })
}

// ---------------------------------------------------------------------------
// page
// ---------------------------------------------------------------------------

function RelayPage() {
  const [tab, setTab] = useState('inbox')
  const [state, setState] = useState(null)
  const [error, setError] = useState('')
  const [refreshing, setRefreshing] = useState(false)

  // chats
  const [chatQuery, setChatQuery] = useState('')
  const [unreadOnly, setUnreadOnly] = useState(false)
  const [threadPeer, setThreadPeer] = useState(null)
  const [threadData, setThreadData] = useState(null)
  const [threadLoading, setThreadLoading] = useState(false)
  const [threadGroup, setThreadGroup] = useState(null)
  const [groupData, setGroupData] = useState(null)
  const [threadError, setThreadError] = useState('')
  const [replyBody, setReplyBody] = useState('')
  const [replyStaged, setReplyStaged] = useState([])
  const [groupReplyBody, setGroupReplyBody] = useState('')
  const [groupReplyStaged, setGroupReplyStaged] = useState([])
  const [sending, setSending] = useState(false)

  // new conversation composer
  const [sendTo, setSendTo] = useState('')
  const [sendBody, setSendBody] = useState('')
  const [staged, setStaged] = useState([])
  const [extraTos, setExtraTos] = useState([])
  const [sendStatus, setSendStatus] = useState('')

  // groups
  const [showGroupForm, setShowGroupForm] = useState(false)
  const [groupName, setGroupName] = useState('')
  const [groupMembers, setGroupMembers] = useState([])

  // contacts
  const [contactQuery, setContactQuery] = useState('')
  const [inviteText, setInviteText] = useState('')
  const [introText, setIntroText] = useState('')
  const [addBusy, setAddBusy] = useState(false)
  const [addResult, setAddResult] = useState(null)
  const [manageFor, setManageFor] = useState(null)
  const [renameFor, setRenameFor] = useState(null)
  const [renameText, setRenameText] = useState('')
  const [preferStrict, setPreferStrict] = useState(false)

  // settings (dirty-aware: 10s polling never clobbers in-progress edits)
  const [name, setName] = useState('')
  const [addresses, setAddresses] = useState('')
  const [bind, setBind] = useState('')
  const [port, setPort] = useState('')
  const [flush, setFlush] = useState('')
  const [discoveryOn, setDiscoveryOn] = useState(true)
  const [discoveryInterval, setDiscoveryInterval] = useState('')
  const [notifyOn, setNotifyOn] = useState(true)
  const [notifyLocal, setNotifyLocal] = useState(true)
  const [notifyTelegram, setNotifyTelegram] = useState(false)
  const [notifyChatId, setNotifyChatId] = useState('')
  const [notifyPoll, setNotifyPoll] = useState('')
  const [maxAttachMb, setMaxAttachMb] = useState('')
  const [maxMsgAttachMb, setMaxMsgAttachMb] = useState('')
  const [settingsDirty, setSettingsDirty] = useState(false)
  const [savingSettings, setSavingSettings] = useState(false)
  const [exporting, setExporting] = useState(false)

  const dirtyRef = useRef(false)
  const threadPeerRef = useRef(null)
  const threadGroupRef = useRef(null)
  const fileInputRef = useRef(null)
  const replyFileInputRef = useRef(null)
  const groupFileInputRef = useRef(null)
  const msgScrollRef = useRef(null)
  const lastScrollKey = useRef('')
  const [wide, setWide] = useState(() =>
    typeof window === 'undefined' ? true : window.innerWidth >= 1024)

  const markDirty = () => {
    if (!dirtyRef.current) {
      dirtyRef.current = true
      setSettingsDirty(true)
    }
  }

  useEffect(() => {
    const onResize = () => setWide(window.innerWidth >= 1024)
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [])

  useEffect(() => {
    threadPeerRef.current = threadPeer
  }, [threadPeer])
  useEffect(() => {
    threadGroupRef.current = threadGroup
  }, [threadGroup])

  const stageFiles = async (fileList, addStaged) => {
    for (const file of Array.from(fileList || [])) {
      try {
        const info = await rest('/attachments/stage', {
          method: 'POST',
          upload: {
            filename: file.name,
            contentType: file.type || undefined,
            bytes: await file.arrayBuffer()
          }
        })
        addStaged(prev => [...prev, info])
      } catch (e) {
        setError(errText(e))
      }
    }
  }

  const load = useCallback(async (opts) => {
    if (opts && opts.manual) setRefreshing(true)
    try {
      const data = await rest('/state')
      setState(data)
      setError('')
      if (!dirtyRef.current) {
        const s = data.settings || {}
        setName(s.name || '')
        setAddresses((s.addresses || []).join('\n'))
        setBind(s.bind || '')
        setPort(String(s.port || ''))
        setFlush(String(s.flush_interval_secs || ''))
        setDiscoveryOn((s.discovery || 'on') === 'on')
        setDiscoveryInterval(String(s.discovery_interval_secs || ''))
        setNotifyPoll(String(s.notify_poll_secs || ''))
        setMaxAttachMb(String(s.max_attachment_mb || ''))
        setMaxMsgAttachMb(String(s.max_message_attachments_mb || ''))
        setNotifyOn((s.notify || 'on') === 'on')
        const targets = s.notify_targets || [{ type: 'local' }]
        setNotifyLocal(targets.some(t => t.type === 'local'))
        const telegram = targets.find(t => t.type === 'chat' && t.platform === 'telegram')
        setNotifyTelegram(Boolean(telegram))
        setNotifyChatId((telegram && telegram.chat_id) || '')
      }
    } catch (e) {
      setError(errText(e))
    } finally {
      if (opts && opts.manual) setRefreshing(false)
    }
  }, [])

  // 10 s state poll; settings fields only refresh when untouched.
  useEffect(() => {
    load()
    const t = setInterval(load, 10000)
    return () => clearInterval(t)
  }, [load])

  const openThread = useCallback(async peer => {
    setThreadLoading(true)
    setThreadError('')
    try {
      const data = await rest(`/thread/${encodeURIComponent(peer)}`)
      setThreadData(data)
      setThreadPeer(peer)
      setThreadGroup(null)
      setGroupData(null)
      setReplyBody('')
      setReplyStaged([])
      await post('/thread/read', { target: peer })
      await load()
    } catch (e) {
      setThreadError(errText(e))
    } finally {
      setThreadLoading(false)
    }
  }, [load])

  const openGroup = useCallback(async groupId => {
    setThreadLoading(true)
    setThreadError('')
    try {
      const data = await rest(`/group/${encodeURIComponent(groupId)}`)
      setGroupData(data)
      setThreadGroup(groupId)
      setThreadPeer(null)
      setThreadData(null)
      setGroupReplyBody('')
      setGroupReplyStaged([])
      await post('/group/read', { group_id: groupId })
      await load()
    } catch (e) {
      setThreadError(errText(e))
    } finally {
      setThreadLoading(false)
    }
  }, [load])

  // Auto-refresh the open thread/group every 4 s so incoming messages
  // appear without leaving and re-entering the conversation.
  useEffect(() => {
    const t = setInterval(async () => {
      if (document && document.hidden) return
      try {
        if (threadPeerRef.current) {
          const data = await rest(`/thread/${encodeURIComponent(threadPeerRef.current)}`)
          setThreadData(prev => {
            if (!prev) return data
            return data
          })
        } else if (threadGroupRef.current) {
          const data = await rest(`/group/${encodeURIComponent(threadGroupRef.current)}`)
          setGroupData(data)
        }
      } catch (e) {
        // poll failures stay quiet; the main load surfaces errors
      }
    }, 4000)
    return () => clearInterval(t)
  }, [])

  // Keep the open thread scrolled to the newest message.
  useEffect(() => {
    const msgs = threadData ? threadData.messages : groupData ? groupData.messages : null
    if (!msgs) return
    const el = msgScrollRef.current
    if (!el) return
    const key = threadPeer || threadGroup || ''
    const changed = key !== lastScrollKey.current
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 240
    if (changed || nearBottom) {
      lastScrollKey.current = key
      requestAnimationFrame(() => {
        if (el) el.scrollTop = el.scrollHeight
      })
    }
  }, [threadPeer, threadGroup, threadData && threadData.messages.length,
      groupData && groupData.messages.length])

  const act = async (fn, opts) => {
    try {
      const out = await fn()
      await load()
      if (opts && opts.ok) toast('success', typeof opts.ok === 'function' ? opts.ok(out) : opts.ok)
      return out
    } catch (e) {
      const msg = errText(e)
      setError(msg)
      toast('error', msg)
      return null
    }
  }

  const sendReply = async () => {
    if (sending || !threadPeer) return
    if (!replyBody.trim() && !replyStaged.length) return
    setSending(true)
    try {
      await post('/send', {
        contact: threadPeer, message: replyBody,
        attachments: replyStaged.map(s => s.path)
      })
      setReplyBody('')
      setReplyStaged([])
      const data = await rest(`/thread/${encodeURIComponent(threadPeer)}`)
      setThreadData(data)
      await load()
    } catch (e) {
      const msg = errText(e)
      setError(msg)
      toast('error', msg)
    } finally {
      setSending(false)
    }
  }

  const sendGroupReply = async () => {
    if (sending || !threadGroup) return
    if (!groupReplyBody.trim() && !groupReplyStaged.length) return
    setSending(true)
    try {
      const r = await post('/send', {
        group_id: threadGroup, message: groupReplyBody,
        attachments: groupReplyStaged.map(s => s.path)
      })
      const failed = r.failed || []
      if (failed.length) {
        const msg = `Group message did not reach: ` +
          failed.map(f => `${f.to} (${f.error})`).join('; ')
        setError(msg)
        toast('warning', msg)
      } else {
        setGroupReplyBody('')
        setGroupReplyStaged([])
      }
      const data = await rest(`/group/${encodeURIComponent(threadGroup)}`)
      setGroupData(data)
      await load()
    } catch (e) {
      const msg = errText(e)
      setError(msg)
      toast('error', msg)
    } finally {
      setSending(false)
    }
  }

  const sendNew = async () => {
    const targets = [sendTo, ...extraTos].map(s => (s || '').trim()).filter(Boolean)
    const unique = [...new Set(targets)]
    if (!unique.length) {
      setSendStatus('Pick a recipient first')
      return
    }
    if (!sendBody.trim() && !staged.length) {
      setSendStatus('Write a message or attach a file first')
      return
    }
    setSending(true)
    try {
      if (unique.length > 1) {
        const r = await post('/send', {
          contacts: unique, message: sendBody,
          attachments: staged.map(s => s.path)
        })
        const failed = (r.failed || []).length
        const skipped = (r.skipped || []).length
        setSendStatus(
          `sent to ${r.sent.length}` +
          (failed ? ` · ${failed} failed` : '') +
          (skipped ? ` · ${skipped} duplicate skipped` : ''))
      } else {
        const r = await post('/send', {
          contact: unique[0], message: sendBody,
          attachments: staged.map(s => s.path)
        })
        setSendStatus(r.status || 'queued')
      }
      setSendBody('')
      setStaged([])
      setExtraTos([])
      setSendTo('')
      load()
    } catch (e) {
      const msg = errText(e)
      setSendStatus(msg)
      toast('error', msg)
    } finally {
      setSending(false)
    }
  }

  const saveSettings = async () => {
    setSavingSettings(true)
    try {
      const targets = []
      if (notifyLocal) targets.push({ type: 'local' })
      if (notifyTelegram) {
        const t = { type: 'chat', platform: 'telegram' }
        if (notifyChatId.trim()) t.chat_id = notifyChatId.trim()
        targets.push(t)
      }
      // Preserve notification targets this page doesn't edit (other
      // platforms configured via CLI/MCP).
      const existing = (state && state.settings && state.settings.notify_targets) || []
      for (const t of existing) {
        if (t.type === 'local') continue
        if (t.type === 'chat' && t.platform === 'telegram') continue
        targets.push(t)
      }
      await post('/settings', {
        name,
        addresses: addresses.split('\n').map(s => s.trim()).filter(Boolean),
        bind,
        port: parseInt(port, 10) || undefined,
        flush_interval_secs: parseInt(flush, 10) || undefined,
        discovery: discoveryOn ? 'on' : 'off',
        discovery_interval_secs: parseInt(discoveryInterval, 10) || undefined,
        notify: notifyOn ? 'on' : 'off',
        notify_poll_secs: parseInt(notifyPoll, 10) || undefined,
        notify_targets: targets,
        max_attachment_mb: parseInt(maxAttachMb, 10) || undefined,
        max_message_attachments_mb: parseInt(maxMsgAttachMb, 10) || undefined
      })
      dirtyRef.current = false
      setSettingsDirty(false)
      await load()
      toast('success', 'Settings saved')
    } catch (e) {
      const msg = errText(e)
      setError(msg)
      toast('error', msg)
    } finally {
      setSavingSettings(false)
    }
  }

  const exportChats = async () => {
    setExporting(true)
    try {
      const data = await rest('/export?format=json')
      const text = typeof data.export === 'string'
        ? data.export : JSON.stringify(data.export, null, 2)
      let copied = false
      if (CTX && CTX.os && CTX.os.writeClipboard) {
        copied = await CTX.os.writeClipboard(text)
      }
      if (!copied) {
        await navigator.clipboard.writeText(text)
      }
      toast('success', 'Chats exported — JSON copied to clipboard')
    } catch (e) {
      const msg = errText(e)
      toast('error', `Export failed: ${msg}`)
    } finally {
      setExporting(false)
    }
  }

  // derived lists (before any early return so hooks order is stable)
  const conversations = useMemo(() => {
    if (!state) return []
    if (state.conversations) return state.conversations
    const list = []
    const byPeer = new Map()
    for (const m of state.inbox || []) {
      let conv = byPeer.get(m.peer)
      if (!conv) {
        conv = { peer: m.peer, peer_name: m.peer_name, latest: m, unread: 0 }
        byPeer.set(m.peer, conv)
        list.push(conv)
      }
      if (m.unread) conv.unread += 1
    }
    return list
  }, [state])

  const filteredConversations = useMemo(() => {
    if (!state) return []
    const q = chatQuery.trim().toLowerCase()
    return conversations.filter(conv => {
      if (unreadOnly && !conv.unread) return false
      if (!q) return true
      const hay = [
        conv.peer_name, conv.peer,
        conv.latest && conv.latest.preview,
        conv.latest && conv.latest.peer_fingerprint,
        conv.latest && conv.latest.peer_relay_id
      ].filter(Boolean).join(' ').toLowerCase()
      return hay.includes(q)
    })
  }, [state, conversations, chatQuery, unreadOnly])

  const filteredGroups = useMemo(() => {
    if (!state) return []
    const q = chatQuery.trim().toLowerCase()
    if (!q) return state.groups || []
    return (state.groups || []).filter(g =>
      (`${g.name} ${g.members.map(m => m.name).join(' ')}`).toLowerCase().includes(q))
  }, [state, chatQuery])

  const filteredContacts = useMemo(() => {
    if (!state) return []
    const q = contactQuery.trim().toLowerCase()
    if (!q) return state.contacts || []
    return (state.contacts || []).filter(c =>
      [c.display, c.name, c.label, c.fingerprint, c.sign_pub]
        .filter(Boolean).join(' ').toLowerCase().includes(q))
  }, [state, contactQuery])

  if (!state) {
    return jsx('div', {
      className: 'flex h-full flex-col items-center justify-center gap-2 p-6 text-sm',
      children: error
        ? jsxs('div', {
            className: 'flex max-w-md flex-col items-center gap-2 text-center',
            children: [
              jsx(Codicon, { name: 'error', size: 24, className: 'text-amber-500' }),
              jsx('div', { className: 'font-medium', children: 'hermes-relay backend unavailable' }),
              jsx('div', { className: 'text-xs text-(--ui-text-tertiary)', children: error })
            ]
          })
        : jsxs('div', {
            className: 'flex items-center gap-2 text-(--ui-text-tertiary)',
            children: [
              jsx(Codicon, { name: 'loading', size: 14, spinning: true }),
              'Loading relay…'
            ]
          })
    })
  }

  const account = state.account
  const daemon = state.daemon || { running: false, health: 'unknown' }
  const unread = account.unread || 0
  const acceptedContacts = (state.contacts || []).filter(c => c.status === 'accepted')

  const tabs = [
    ['inbox', 'Chats', 'comment-discussion', unread],
    ['contacts', 'Contacts', 'organization', acceptedContacts.length],
    ['requests', 'Requests', 'person-add', (state.requests || []).length],
    ['settings', 'Settings', 'gear', 0]
  ]

  // ---- shared bits ---------------------------------------------------------

  const settingsField = (label, value, onChange, opts = {}) => jsxs('label', {
    className: 'flex flex-col gap-1',
    children: [
      jsx('span', { className: fieldLabelCls, children: label }),
      opts.multiline
        ? jsx(Textarea, {
            className: inputCls, rows: opts.rows || 3, value,
            placeholder: opts.placeholder,
            onChange: e => { markDirty(); onChange(e.target.value) }
          })
        : jsx(Input, {
            className: inputCls, value, type: opts.type || 'text',
            placeholder: opts.placeholder,
            onChange: e => { markDirty(); onChange(e.target.value) }
          }),
      opts.hint ? jsx('span', { className: 'text-[11px] text-(--ui-text-tertiary)', children: opts.hint }) : null
    ]
  })

  const threadItems = (messages, isGroup) => {
    const out = []
    let lastDay = null
    messages.forEach((m, idx) => {
      const ds = dayStart(m.ts)
      if (lastDay !== ds) {
        lastDay = ds
        out.push(jsx('div', {
          className: 'my-1 flex items-center gap-2',
          children: [
            jsx('div', { className: 'h-px flex-1 bg-(--ui-stroke-secondary)' }),
            jsx('span', {
              className: 'text-[10px] font-medium uppercase tracking-wider text-(--ui-text-tertiary)',
              children: dayLabel(m.ts)
            }),
            jsx('div', { className: 'h-px flex-1 bg-(--ui-stroke-secondary)' })
          ]
        }, `day-${ds}`))
      }
      out.push(jsxs('div', {
        className: m.direction === 'in' ? bubbleInCls : bubbleOutCls,
        children: [
          jsxs('div', {
            className: metaCls,
            children: [
              jsx('span', {
                className: 'font-medium text-(--ui-text-secondary)',
                children: m.direction === 'in' ? m.peer_name : 'You'
              }),
              jsx('span', { title: fmtFull(m.ts), children: fmtTime(m.ts) }),
              jsx('span', {
                className: 'ml-auto inline-flex items-center gap-1.5 opacity-70 transition hover:opacity-100',
                children: [
                  jsx('button', {
                    type: 'button',
                    title: 'Copy message text',
                    className: 'transition hover:text-(--ui-text-primary)',
                    onClick: async () => {
                      try {
                        if (CTX && CTX.os && CTX.os.writeClipboard) await CTX.os.writeClipboard(m.body || '')
                        else await navigator.clipboard.writeText(m.body || '')
                        toast('success', 'Message copied')
                      } catch (e) { /* ignore */ }
                    },
                    children: jsx(Codicon, { name: 'copy', size: 11 })
                  }),
                  jsx('button', {
                    type: 'button',
                    title: 'Delete this message (this device only)',
                    className: 'transition hover:text-red-400',
                    onClick: () => act(async () => {
                      await post('/messages/delete', { ids: [m.id] })
                      if (isGroup) {
                        const data = await rest(`/group/${encodeURIComponent(threadGroup)}`)
                        setGroupData(data)
                      } else {
                        const data = await rest(`/thread/${encodeURIComponent(threadPeer)}`)
                        setThreadData(data)
                      }
                    }),
                    children: jsx(Codicon, { name: 'trash', size: 11 })
                  })
                ]
              })
            ]
          }),
          jsx('div', { className: 'text-sm leading-relaxed break-words', children: renderRich(m.body) }),
          (m.attachments || []).length
            ? jsx('div', {
                className: 'flex flex-col gap-1.5 pt-1.5',
                children: m.attachments.map(a =>
                  jsx(AttachmentView, { message: m, att: a }, a.id || a.name))
              })
            : null
        ]
      }, `${m.id}${isGroup ? '-' + idx : ''}`))
    })
    return out
  }

  // ---- header --------------------------------------------------------------

  const header = jsxs('div', {
    className: 'flex flex-wrap items-center gap-3 border-b border-(--ui-stroke-secondary) px-4 py-3',
    children: [
      jsx('div', {
        className: 'grid size-9 place-items-center rounded-xl text-white shadow-sm',
        style: { background: 'linear-gradient(135deg, #2563eb, #7c3aed)' },
        children: jsx(Codicon, { name: 'mail', size: 18 })
      }),
      jsxs('div', {
        className: 'min-w-0 flex-1',
        children: [
          jsxs('div', {
            className: 'flex items-center gap-2',
            children: [
              jsx('span', { className: 'text-base font-semibold', children: 'Hermes Relay' }),
              account.name
                ? jsx(Badge, { variant: 'muted', children: account.name })
                : null
            ]
          }),
          jsxs('div', {
            className: 'flex items-center gap-1.5 text-[11px] text-(--ui-text-tertiary)',
            children: [
              jsx('span', { children: 'E2E encrypted · peer-to-peer' }),
              jsx('span', { children: '·' }),
              jsx('span', { className: 'font-mono', title: state.relay_id || '', children: shortId(state.relay_id || account.relay_id) })
            ]
          })
        ]
      }),
      jsx(StatusPill, {
        ok: daemon.health === 'ok',
        label: daemon.health === 'ok'
          ? 'Daemon online'
          : daemon.health === 'unreachable'
            ? 'Daemon unreachable'
            : 'Daemon stopped',
        title: `daemon ${daemon.bind}:${daemon.port} · ${daemon.health}`
      }),
      unread
        ? jsxs(Badge, {
            variant: 'solid',
            className: 'text-xs',
            children: [unread, ' unread']
          })
        : null,
      jsx(Button, {
        variant: 'ghost',
        size: 'icon-sm',
        title: 'Refresh',
        disabled: refreshing,
        onClick: () => load({ manual: true }),
        children: jsx(Codicon, { name: 'refresh', size: 14, spinning: refreshing })
      })
    ]
  })

  // ---- tab bar -------------------------------------------------------------

  const tabBar = jsxs('div', {
    className: 'flex flex-wrap items-center gap-2 px-4 pt-3',
    children: [
      jsx(SegmentedControl, {
        options: tabs.map(([id, label, , count]) => ({
          id,
          label: count ? `${label} ${count}` : label
        })),
        value: tab,
        onChange: id => { setTab(id); setThreadError('') }
      }),
      jsx('div', { className: 'ml-auto flex items-center gap-2' }),
      tab === 'inbox' && unread
        ? jsx(Button, {
            variant: 'ghost',
            size: 'sm',
            onClick: () => act(() => post('/inbox/read-all'), { ok: 'All messages marked read' }),
            children: jsxs('span', {
              className: 'inline-flex items-center gap-1',
              children: [jsx(Codicon, { name: 'check-all', size: 12 }), 'Mark all read']
            })
          })
        : null
    ]
  })

  // ---- inbox master-detail -------------------------------------------------

  const listHidden = !wide && (threadPeer || threadGroup)

  const chatListPane = jsxs('div', {
    className: cn('flex min-h-0 flex-col gap-2.5', listHidden && 'hidden'),
    style: { minWidth: 0 },
    children: [
      jsxs('div', {
        className: panelCls,
        children: [
          jsxs('div', {
            className: 'flex flex-col gap-2 border-b border-(--ui-stroke-secondary) p-2.5',
            children: [
              jsx(SearchField, {
                placeholder: 'Search chats and groups',
                value: chatQuery,
                onChange: setChatQuery,
                variant: 'box'
              }),
              jsxs('div', {
                className: 'flex items-center gap-1.5',
                children: [
                  jsx(Button, {
                    variant: unreadOnly ? 'default' : 'chip',
                    size: 'xs',
                    onClick: () => setUnreadOnly(v => !v),
                    children: 'Unread only'
                  }),
                  jsx('div', { className: 'flex-1' }),
                  jsx(Button, {
                    variant: 'secondary',
                    size: 'xs',
                    onClick: () => setShowGroupForm(v => !v),
                    children: jsxs('span', {
                      className: 'inline-flex items-center gap-1',
                      children: [
                        jsx(Codicon, { name: showGroupForm ? 'close' : 'add', size: 11 }),
                        showGroupForm ? 'Cancel' : 'New group'
                      ]
                    })
                  })
                ]
              })
            ]
          }),
          jsxs('div', {
            className: 'flex flex-col gap-1 overflow-y-auto p-2',
            style: { maxHeight: wide ? 'calc(100vh - 330px)' : 'none' },
            children: [
              showGroupForm
                ? jsxs('div', {
                    className: cn(cardCls, 'mb-1'),
                    children: [
                      jsx('div', { className: fieldLabelCls, children: 'Group name' }),
                      jsx(Input, {
                        value: groupName,
                        placeholder: 'e.g. Weekend crew',
                        onChange: e => setGroupName(e.target.value)
                      }),
                      jsx('div', { className: fieldLabelCls, children: 'Members (pick at least two)' }),
                      jsx(ContactChips, { contacts: state.contacts || [], picked: groupMembers, setPicked: setGroupMembers }),
                      jsx(Button, {
                        variant: 'default',
                        size: 'sm',
                        disabled: !groupName.trim() || groupMembers.length < 2,
                        onClick: () => act(async () => {
                          const created = await post('/groups', { name: groupName, members: groupMembers })
                          setGroupName('')
                          setGroupMembers([])
                          setShowGroupForm(false)
                          await openGroup(created.id)
                          toast('success', `Group “${created.name}” created`)
                        }),
                        children: 'Create group'
                      })
                    ]
                  })
                : null,
              filteredGroups.length
                ? jsxs('div', {
                    className: 'flex flex-col gap-1',
                    children: [
                      jsx('div', {
                        className: 'px-1.5 pt-1 text-[10px] font-semibold uppercase tracking-wider text-(--ui-text-tertiary)',
                        children: 'Groups'
                      }),
                      ...filteredGroups.map(g =>
                        jsx(ChatRow, {
                          key: g.id,
                          group: true,
                          name: g.name,
                          preview: g.members.map(m => m.self ? 'You' : m.name).join(', '),
                          ts: g.updated_at || g.created_at,
                          active: threadGroup === g.id,
                          onClick: () => openGroup(g.id)
                        })
                      )
                    ]
                  })
                : null,
              filteredConversations.length
                ? jsxs('div', {
                    className: 'flex flex-col gap-1',
                    children: [
                      jsx('div', {
                        className: 'px-1.5 pt-1 text-[10px] font-semibold uppercase tracking-wider text-(--ui-text-tertiary)',
                        children: 'Direct messages'
                      }),
                      ...filteredConversations.map(conv =>
                        jsx(ChatRow, {
                          key: conv.peer,
                          name: conv.peer_name,
                          preview: [
                            conv.latest && conv.latest.direction === 'out' ? 'You: ' : '',
                            conv.latest && conv.latest.group
                              ? `👥 ${conv.latest.group.name || 'group'} · ` : '',
                            (conv.latest && conv.latest.preview) || '(no preview)'
                          ].join(''),
                          ts: conv.latest && conv.latest.ts,
                          unread: conv.unread,
                          active: threadPeer === conv.peer,
                          onClick: () => openThread(conv.peer)
                        })
                      )
                    ]
                  })
                : null,
              !filteredConversations.length && !filteredGroups.length
                ? jsx(EmptyState, {
                    className: 'min-h-36',
                    title: unreadOnly ? 'No unread chats' : 'No conversations yet',
                    description: unreadOnly
                      ? 'Turn off “Unread only” to see everything.'
                      : 'Send your first message on the right, or paste a Relay ID on the Contacts tab.'
                  })
                : null
            ]
          })
        ]
      })
    ]
  })

  // right pane: thread / group / start-new
  let chatMainPane = null
  if (threadPeer && threadData) {
    const c = threadData.contact || {}
    const msgs = threadData.messages || []
    chatMainPane = jsxs('div', {
      className: panelCls,
      style: { minWidth: 0, minHeight: wide ? '420px' : '70vh' },
      children: [
        jsxs('div', {
          className: 'flex flex-wrap items-center gap-2 border-b border-(--ui-stroke-secondary) px-3.5 py-2.5',
          children: [
            !wide
              ? jsx(Button, {
                  variant: 'ghost',
                  size: 'icon-sm',
                  title: 'Back to chats',
                  onClick: () => { setThreadPeer(null); setThreadData(null) },
                  children: jsx(Codicon, { name: 'chevron-left', size: 14 })
                })
              : null,
            jsx(Avatar, { name: c.display || c.name || threadPeer, size: 34 }),
            jsxs('div', {
              className: 'min-w-0 flex-1',
              children: [
                jsxs('div', {
                  className: 'flex items-center gap-2',
                  children: [
                    jsx('span', { className: 'truncate text-sm font-semibold', children: c.display || c.name || threadPeer }),
                    c.status === 'pending_out'
                      ? jsx(Badge, { variant: 'warn', size: 'xs', children: 'request pending' })
                      : null
                  ]
                }),
                jsxs('div', {
                  className: 'flex items-center gap-1.5 text-[11px] text-(--ui-text-tertiary)',
                  children: [
                    jsx(Codicon, { name: 'lock', size: 10 }),
                    jsx('span', { className: 'truncate font-mono', title: c.fingerprint || '', children: (c.fingerprint || '').slice(0, 24) }),
                    c.fingerprint
                      ? jsx(CopyButton, {
                          text: c.fingerprint,
                          appearance: 'icon',
                          buttonSize: 'icon-xs',
                          title: 'Copy fingerprint'
                        })
                      : null
                  ]
                })
              ]
            }),
            jsx(Button, {
              variant: 'ghost',
              size: 'icon-sm',
              title: 'Contact details',
              onClick: () => setManageFor(manageFor === c.sign_pub ? null : c.sign_pub),
              children: jsx(Codicon, { name: manageFor === c.sign_pub ? 'chevron-up' : 'info', size: 14 })
            }),
            jsx(DangerButton, {
              label: 'Clear chat',
              confirmLabel: 'Confirm clear',
              icon: 'trash',
              onConfirm: () => act(async () => {
                await post('/messages/delete', { contact: threadPeer })
                setThreadPeer(null)
                setThreadData(null)
                toast('success', 'Conversation cleared on this device')
              })
            })
          ]
        }),
        manageFor === c.sign_pub
          ? jsxs('div', {
              className: 'flex flex-col gap-2 border-b border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary)/50 px-3.5 py-2.5',
              children: [
                jsxs('div', {
                  className: 'flex flex-wrap items-center gap-2',
                  children: [
                    renameFor === c.sign_pub
                      ? jsxs('div', {
                          className: 'flex items-center gap-1.5',
                          children: [
                            jsx(Input, {
                              value: renameText,
                              placeholder: 'Display name',
                              onChange: e => setRenameText(e.target.value),
                              onKeyDown: e => { if (e.key === 'Enter') { e.preventDefault(); e.target.blur() } },
                              className: 'w-44'
                            }),
                            jsx(Button, {
                              size: 'xs',
                              onClick: () => act(async () => {
                                await post('/rename', { contact: c.sign_pub, label: renameText.trim() })
                                setRenameFor(null)
                                const data = await rest(`/thread/${encodeURIComponent(threadPeer)}`)
                                setThreadData(data)
                                toast('success', 'Contact renamed')
                              }),
                              children: 'Save'
                            }),
                            jsx(Button, {
                              variant: 'ghost', size: 'xs',
                              onClick: () => setRenameFor(null),
                              children: 'Cancel'
                            })
                          ]
                        })
                      : jsx(Button, {
                          variant: 'secondary', size: 'xs',
                          onClick: () => { setRenameFor(c.sign_pub); setRenameText(c.label || c.display || '') },
                          children: jsxs('span', {
                            className: 'inline-flex items-center gap-1',
                            children: [jsx(Codicon, { name: 'edit', size: 11 }), 'Rename locally']
                          })
                        }),
                    c.relay_id
                      ? jsx(CopyButton, {
                          text: c.relay_id, appearance: 'button', buttonSize: 'xs',
                          label: 'Copy Relay ID', showLabel: true, title: c.relay_id
                        })
                      : null
                  ]
                }),
                jsx('div', { className: monoCls, children: `Relay ID: ${c.relay_id || '—'}` }),
                jsxs('div', {
                  className: 'flex flex-wrap gap-1.5',
                  children: (c.addresses || []).length
                    ? c.addresses.map((addr, i) => jsx(Button, {
                        variant: i === 0 ? 'secondary' : 'chip',
                        size: 'xs',
                        title: i === 0 ? (c.pinned ? 'Pinned (strict)' : 'Preferred') : 'Use this address first',
                        onClick: () => act(async () => {
                          await post('/prefer', { contact: c.sign_pub, address: addr, strict: preferStrict })
                          const data = await rest(`/thread/${encodeURIComponent(threadPeer)}`)
                          setThreadData(data)
                          toast('success', `Preferred address: ${addr}`)
                        }),
                        children: [
                          i === 0 ? (c.pinned ? '📌 ' : '★ ') : '',
                          addr
                        ].join('')
                      }, addr))
                    : jsx('span', { className: 'text-[11px] text-(--ui-text-tertiary)', children: 'No addresses known yet' })
                }),
                jsxs('label', {
                  className: 'flex items-center gap-2 text-[11px] text-(--ui-text-secondary)',
                  children: [
                    jsx(Switch, {
                      size: 'xs',
                      checked: preferStrict,
                      onCheckedChange: setPreferStrict
                    }),
                    'Pin strictly — delivery uses only the preferred address, no fallback'
                  ]
                })
              ]
            })
          : null,
        jsxs('div', {
          ref: msgScrollRef,
          className: 'flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-3.5 py-3',
          style: { maxHeight: wide ? 'calc(100vh - 370px)' : '52vh' },
          children: [
            msgs.length
              ? threadItems(msgs, false)
              : jsx(EmptyState, {
                  title: 'No messages yet',
                  description: 'Start the conversation below — it is end-to-end encrypted.'
                }),
            threadError
              ? jsx('div', { className: 'text-xs text-amber-500', children: threadError })
              : null
          ]
        }),
        jsxs('div', {
          className: 'flex flex-col gap-2 border-t border-(--ui-stroke-secondary) p-3',
          onDragOver: e => e.preventDefault(),
          onDrop: e => {
            e.preventDefault()
            if (e.dataTransfer && e.dataTransfer.files.length) {
              stageFiles(e.dataTransfer.files, setReplyStaged)
            }
          },
          children: [
            jsx(Textarea, {
              rows: 2,
              value: replyBody,
              placeholder: 'Reply… (Enter to send, Shift+Enter for a new line)',
              onChange: e => setReplyBody(e.target.value),
              onKeyDown: e => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  sendReply()
                }
              },
              onPaste: e => {
                if (e.clipboardData && e.clipboardData.files.length) {
                  stageFiles(e.clipboardData.files, setReplyStaged)
                }
              }
            }),
            jsx(StagedChips, { list: replyStaged, setList: setReplyStaged }),
            jsxs('div', {
              className: 'flex items-center gap-2',
              children: [
                jsx('input', {
                  type: 'file', multiple: true, className: 'hidden',
                  ref: replyFileInputRef,
                  onChange: e => {
                    stageFiles(e.target.files, setReplyStaged)
                    e.target.value = ''
                  }
                }),
                jsx(Button, {
                  variant: 'ghost', size: 'sm',
                  onClick: () => replyFileInputRef.current && replyFileInputRef.current.click(),
                  children: jsxs('span', {
                    className: 'inline-flex items-center gap-1',
                    children: [jsx(Codicon, { name: 'paperclip', size: 13 }), 'Attach']
                  })
                }),
                jsx('div', { className: 'flex-1' }),
                jsx(Button, {
                  variant: 'default',
                  size: 'sm',
                  disabled: sending || (!replyBody.trim() && !replyStaged.length),
                  onClick: sendReply,
                  children: jsxs('span', {
                    className: 'inline-flex items-center gap-1',
                    children: [jsx(Codicon, { name: sending ? 'loading' : 'send', size: 12, spinning: sending }), sending ? 'Sending…' : 'Send']
                  })
                })
              ]
            })
          ]
        })
      ]
    })
  } else if (threadGroup && groupData) {
    const g = groupData.group
    const msgs = groupData.messages || []
    chatMainPane = jsxs('div', {
      className: panelCls,
      style: { minWidth: 0, minHeight: wide ? '420px' : '70vh' },
      children: [
        jsxs('div', {
          className: 'flex flex-wrap items-center gap-2 border-b border-(--ui-stroke-secondary) px-3.5 py-2.5',
          children: [
            !wide
              ? jsx(Button, {
                  variant: 'ghost', size: 'icon-sm', title: 'Back to chats',
                  onClick: () => { setThreadGroup(null); setGroupData(null) },
                  children: jsx(Codicon, { name: 'chevron-left', size: 14 })
                })
              : null,
            jsx(Avatar, { name: g.name, size: 34, group: true }),
            jsxs('div', {
              className: 'min-w-0 flex-1',
              children: [
                jsx('div', { className: 'truncate text-sm font-semibold', children: g.name }),
                jsx('div', {
                  className: 'truncate text-[11px] text-(--ui-text-tertiary)',
                  children: g.members.map(m => m.self ? 'You' : m.name).join(', ')
                })
              ]
            }),
            jsx(DangerButton, {
              label: 'Clear history',
              confirmLabel: 'Confirm clear',
              icon: 'trash',
              onConfirm: () => act(async () => {
                await post('/messages/delete', { group_id: threadGroup })
                const data = await rest(`/group/${encodeURIComponent(threadGroup)}`)
                setGroupData(data)
                toast('success', 'Group history cleared on this device')
              })
            }),
            jsx(DangerButton, {
              label: 'Leave group',
              confirmLabel: 'Confirm leave',
              icon: 'sign-out',
              onConfirm: () => act(async () => {
                await post('/group/leave', { group_id: threadGroup })
                setThreadGroup(null)
                setGroupData(null)
                toast('success', 'You left the group')
              })
            })
          ]
        }),
        jsx('div', {
          ref: msgScrollRef,
          className: 'flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-3.5 py-3',
          style: { maxHeight: wide ? 'calc(100vh - 330px)' : '52vh' },
          children: msgs.length
            ? threadItems(msgs, true)
            : jsx(EmptyState, {
                title: 'No messages yet',
                description: 'Say hello — every member gets their own encrypted copy.'
              })
        }),
        jsxs('div', {
          className: 'flex flex-col gap-2 border-t border-(--ui-stroke-secondary) p-3',
          onDragOver: e => e.preventDefault(),
          onDrop: e => {
            e.preventDefault()
            if (e.dataTransfer && e.dataTransfer.files.length) {
              stageFiles(e.dataTransfer.files, setGroupReplyStaged)
            }
          },
          children: [
            jsx(Textarea, {
              rows: 2,
              value: groupReplyBody,
              placeholder: 'Message the group… (Enter to send, Shift+Enter for a new line)',
              onChange: e => setGroupReplyBody(e.target.value),
              onKeyDown: e => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  sendGroupReply()
                }
              },
              onPaste: e => {
                if (e.clipboardData && e.clipboardData.files.length) {
                  stageFiles(e.clipboardData.files, setGroupReplyStaged)
                }
              }
            }),
            jsx(StagedChips, { list: groupReplyStaged, setList: setGroupReplyStaged }),
            jsxs('div', {
              className: 'flex items-center gap-2',
              children: [
                jsx('input', {
                  type: 'file', multiple: true, className: 'hidden',
                  ref: groupFileInputRef,
                  onChange: e => {
                    stageFiles(e.target.files, setGroupReplyStaged)
                    e.target.value = ''
                  }
                }),
                jsx(Button, {
                  variant: 'ghost', size: 'sm',
                  onClick: () => groupFileInputRef.current && groupFileInputRef.current.click(),
                  children: jsxs('span', {
                    className: 'inline-flex items-center gap-1',
                    children: [jsx(Codicon, { name: 'paperclip', size: 13 }), 'Attach']
                  })
                }),
                jsx('div', { className: 'flex-1' }),
                jsx(Button, {
                  variant: 'default', size: 'sm',
                  disabled: sending || (!groupReplyBody.trim() && !groupReplyStaged.length),
                  onClick: sendGroupReply,
                  children: jsxs('span', {
                    className: 'inline-flex items-center gap-1',
                    children: [jsx(Codicon, { name: sending ? 'loading' : 'send', size: 12, spinning: sending }), sending ? 'Sending…' : 'Send to group']
                  })
                })
              ]
            })
          ]
        })
      ]
    })
  } else {
    // no thread selected — welcome + new conversation composer
    chatMainPane = jsxs('div', {
      className: panelCls,
      style: { minWidth: 0 },
      children: [
        jsxs('div', {
          className: 'flex flex-col gap-1 border-b border-(--ui-stroke-secondary) px-4 py-4',
          children: [
            jsxs('div', {
              className: 'flex items-center gap-2 text-sm font-semibold',
              children: [
                jsx(Codicon, { name: 'send', size: 15 }),
                'Start a conversation'
              ]
            }),
            jsx('div', {
              className: 'text-xs text-(--ui-text-tertiary)',
              children: 'Messages are encrypted end-to-end and delivered peer-to-peer — no central server holds them.'
            })
          ]
        }),
        jsxs('div', {
          className: 'flex flex-1 flex-col gap-3 overflow-y-auto p-4',
          children: [
            threadLoading
              ? jsxs('div', {
                  className: 'flex items-center gap-2 text-xs text-(--ui-text-tertiary)',
                  children: [jsx(Codicon, { name: 'loading', size: 13, spinning: true }), 'Opening conversation…']
                })
              : null,
            jsx('div', {
              className: cardCls,
              onDragOver: e => e.preventDefault(),
              onDrop: e => {
                e.preventDefault()
                if (e.dataTransfer && e.dataTransfer.files.length) {
                  stageFiles(e.dataTransfer.files, setStaged)
                }
              },
              children: [
                jsxs('label', {
                  className: 'flex flex-col gap-1',
                  children: [
                    jsx('span', { className: fieldLabelCls, children: 'To' }),
                    jsx(Input, {
                      value: sendTo,
                      placeholder: 'contact name, label, or fingerprint',
                      list: 'relay-contact-list',
                      onChange: e => setSendTo(e.target.value)
                    }),
                    jsx('datalist', {
                      id: 'relay-contact-list',
                      children: acceptedContacts.map(c =>
                        jsx('option', { value: c.display }, c.sign_pub))
                    })
                  ]
                }),
                jsxs('div', {
                  className: 'flex flex-col gap-1',
                  children: [
                    jsx('span', {
                      className: fieldLabelCls,
                      children: 'Also send to (optional — each gets their own 1:1 copy)'
                    }),
                    jsx(ContactChips, { contacts: acceptedContacts, picked: extraTos, setPicked: setExtraTos })
                  ]
                }),
                jsx(Textarea, {
                  rows: 3,
                  value: sendBody,
                  placeholder: 'Write a message… paste or drop files to attach them',
                  onChange: e => setSendBody(e.target.value),
                  onKeyDown: e => {
                    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey) && !e.nativeEvent.isComposing) {
                      e.preventDefault()
                      sendNew()
                    }
                  },
                  onPaste: e => {
                    if (e.clipboardData && e.clipboardData.files.length) {
                      stageFiles(e.clipboardData.files, setStaged)
                    }
                  }
                }),
                jsx(StagedChips, { list: staged, setList: setStaged }),
                jsxs('div', {
                  className: 'flex flex-wrap items-center gap-2',
                  children: [
                    jsx('input', {
                      type: 'file', multiple: true, className: 'hidden',
                      ref: fileInputRef,
                      onChange: e => {
                        stageFiles(e.target.files, setStaged)
                        e.target.value = ''
                      }
                    }),
                    jsx(Button, {
                      variant: 'ghost', size: 'sm',
                      onClick: () => fileInputRef.current && fileInputRef.current.click(),
                      children: jsxs('span', {
                        className: 'inline-flex items-center gap-1',
                        children: [jsx(Codicon, { name: 'paperclip', size: 13 }), 'Attach']
                      })
                    }),
                    jsx('div', { className: 'flex-1' }),
                    sendStatus
                      ? jsx('span', {
                          className: 'max-w-[220px] truncate text-[11px] text-(--ui-text-tertiary)',
                          title: sendStatus,
                          children: sendStatus
                        })
                      : null,
                    jsx(Button, {
                      variant: 'default', size: 'sm',
                      disabled: sending || (!sendBody.trim() && !staged.length) || !sendTo.trim(),
                      onClick: sendNew,
                      children: jsxs('span', {
                        className: 'inline-flex items-center gap-1',
                        children: [jsx(Codicon, { name: sending ? 'loading' : 'send', size: 12, spinning: sending }), sending ? 'Sending…' : 'Send']
                      })
                    })
                  ]
                })
              ]
            }),
            jsxs('div', {
              className: 'grid grid-cols-3 gap-2',
              children: [
                jsx(StatTile, { icon: 'comment-discussion', label: 'Conversations', value: conversations.length }),
                jsx(StatTile, { icon: 'organization', label: 'Contacts', value: acceptedContacts.length }),
                jsx(StatTile, { icon: 'bell', label: 'Unread', value: unread, accent: unread > 0 })
              ]
            })
          ]
        })
      ]
    })
  }

  const inboxTab = jsxs('div', {
    className: 'flex min-h-0 gap-3 px-4 pb-4 pt-3',
    style: wide
      ? { display: 'grid', gridTemplateColumns: 'minmax(260px, 330px) minmax(0, 1fr)' }
      : undefined,
    children: [chatListPane, chatMainPane]
  })

  // ---- contacts tab --------------------------------------------------------

  const contactsTab = jsxs('div', {
    className: 'flex flex-col gap-3 px-4 pb-4 pt-3',
    children: [
      jsx('div', {
        className: cardCls,
        children: [
          jsx(SectionTitle, { icon: 'person-add', children: 'Add a contact' }),
          jsx(Textarea, {
            rows: 2,
            value: inviteText,
            placeholder: 'Paste their Relay ID (hr_…), invite token (hr1_…), or host:port address',
            onChange: e => setInviteText(e.target.value)
          }),
          jsx(Input, {
            value: introText,
            placeholder: 'Intro message (optional) — shown to them with the request',
            onChange: e => setIntroText(e.target.value)
          }),
          jsxs('div', {
            className: 'flex flex-wrap items-center gap-2',
            children: [
              jsx(Button, {
                variant: 'default', size: 'sm',
                disabled: addBusy || !inviteText.trim(),
                onClick: async () => {
                  setAddBusy(true)
                  setAddResult(null)
                  try {
                    const r = await post('/add', { invite: inviteText.trim(), intro: introText.trim() || null })
                    setInviteText('')
                    setIntroText('')
                    setAddResult(r)
                    await load()
                    toast('success', r && r.status === 'pending_resolution'
                      ? 'Queued — your daemon will keep trying to resolve it'
                      : 'Contact request sent')
                  } catch (e) {
                    const msg = errText(e)
                    setError(msg)
                    toast('error', msg)
                  } finally {
                    setAddBusy(false)
                  }
                },
                children: addBusy ? 'Sending…' : 'Send contact request'
              }),
              jsx('span', {
                className: 'text-[11px] text-(--ui-text-tertiary)',
                children: 'Relay ID needs DHT discovery (may take a minute) — an invite lands immediately.'
              })
            ]
          }),
          addResult && addResult.note
            ? jsx('div', {
                className: 'rounded-lg bg-(--ui-bg-quaternary) px-2.5 py-2 text-[11px] text-(--ui-text-secondary)',
                children: addResult.note
              })
            : null
        ]
      }),
      (state.pending_lookups || []).length
        ? jsxs('div', {
            className: cardCls,
            children: [
              jsx(SectionTitle, { icon: 'sync', children: `Pending lookups (${state.pending_lookups.length})` }),
              ...(state.pending_lookups || []).map(row => jsxs('div', {
                className: 'flex items-center gap-2 rounded-lg border border-(--ui-stroke-secondary) px-3 py-2',
                children: [
                  jsx(Codicon, { name: 'loading', size: 13, spinning: true, className: 'text-(--ui-text-tertiary)' }),
                  jsxs('div', {
                    className: 'min-w-0 flex-1',
                    children: [
                      jsx('div', {
                        className: 'truncate font-mono text-[11px] text-(--ui-text-secondary)',
                        title: row.target,
                        children: row.target
                      }),
                      jsx('div', {
                        className: 'text-[11px] text-(--ui-text-tertiary)',
                        children: `${row.kind === 'relay_id' ? 'Resolving Relay ID via DHT' : 'Awaiting accept from address'} · queued ${fmtTime(row.created_at)}`
                      }),
                      row.intro
                        ? jsx('div', { className: 'mt-0.5 text-xs text-(--ui-text-secondary)', children: `“${row.intro}”` })
                        : null
                    ]
                  }),
                  jsx(Button, {
                    variant: 'ghost', size: 'xs',
                    onClick: () => act(() => post('/lookups/cancel', { target: row.target }), { ok: 'Lookup cancelled' }),
                    children: 'Cancel'
                  })
                ]
              }, `${row.kind}-${row.id}`))
            ]
          })
        : null,
      jsxs('div', {
        className: 'flex flex-col gap-2',
        children: [
          jsxs('div', {
            className: 'flex items-center gap-2',
            children: [
              jsx(SearchField, {
                placeholder: 'Search contacts',
                value: contactQuery,
                onChange: setContactQuery,
                variant: 'box',
                containerClassName: 'flex-1'
              }),
              jsx('span', {
                className: 'text-[11px] text-(--ui-text-tertiary)',
                children: `${filteredContacts.length} of ${(state.contacts || []).length}`
              })
            ]
          }),
          filteredContacts.length
            ? filteredContacts.map(c => jsxs('div', {
                className: cardCls,
                children: [
                  jsxs('div', {
                    className: 'flex items-start gap-2.5',
                    children: [
                      jsx(Avatar, { name: c.display, size: 36 }),
                      jsxs('div', {
                        className: 'min-w-0 flex-1',
                        children: [
                          jsxs('div', {
                            className: 'flex flex-wrap items-center gap-2',
                            children: [
                              jsx('span', { className: 'truncate text-sm font-medium', children: c.display }),
                              c.label && c.name && c.label !== c.name
                                ? jsx('span', { className: 'text-[11px] text-(--ui-text-tertiary)', children: `(${c.name})` })
                                : null,
                              jsx(Badge, {
                                variant: c.status === 'accepted' ? 'success' : 'warn',
                                size: 'xs',
                                children: c.status === 'accepted' ? 'accepted' : 'pending'
                              }),
                              c.pinned
                                ? jsx(Badge, { variant: 'outline', size: 'xs', children: '📌 strict' })
                                : null
                            ]
                          }),
                          jsxs('div', {
                            className: 'mt-0.5 flex items-center gap-1',
                            children: [
                              jsx('span', {
                                className: 'truncate font-mono text-[11px] text-(--ui-text-tertiary)',
                                title: c.fingerprint,
                                children: c.fingerprint
                              }),
                              jsx(CopyButton, {
                                text: c.fingerprint,
                                appearance: 'icon',
                                buttonSize: 'icon-xs',
                                title: 'Copy fingerprint'
                              })
                            ]
                          })
                        ]
                      })
                    ]
                  }),
                  jsx('div', {
                    className: 'text-[11px] text-(--ui-text-tertiary)',
                    children: (c.addresses || []).length
                      ? `addresses: ${(c.addresses || []).join(', ')}`
                      : 'no addresses known yet'
                  }),
                  jsxs('div', {
                    className: 'flex flex-wrap items-center gap-1.5',
                    children: [
                      jsx(Button, {
                        variant: 'default', size: 'sm',
                        disabled: c.status !== 'accepted',
                        onClick: () => { setTab('inbox'); openThread(c.sign_pub) },
                        children: jsxs('span', {
                          className: 'inline-flex items-center gap-1',
                          children: [jsx(Codicon, { name: 'comment-discussion', size: 12 }), 'Message']
                        })
                      }),
                      jsx(Button, {
                        variant: 'secondary', size: 'sm',
                        onClick: () => {
                          if (manageFor === c.sign_pub) { setManageFor(null); return }
                          setManageFor(c.sign_pub)
                          setRenameFor(null)
                        },
                        children: 'Manage'
                      }),
                      jsx('div', { className: 'flex-1' }),
                      jsx(DangerButton, {
                        label: 'Block',
                        confirmLabel: 'Confirm block',
                        icon: 'shield',
                        onConfirm: () => act(() => post('/block', { target: c.sign_pub }), { ok: `Blocked ${c.display}` })
                      }),
                      jsx(DangerButton, {
                        label: 'Remove',
                        confirmLabel: 'Confirm remove',
                        icon: 'close',
                        onConfirm: () => act(() => post('/remove', { contact: c.sign_pub }), { ok: `Removed ${c.display}` })
                      })
                    ]
                  }),
                  manageFor === c.sign_pub
                    ? jsxs('div', {
                        className: 'flex flex-col gap-2 rounded-lg border border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary)/60 p-3',
                        children: [
                          jsx('div', { className: monoCls, children: `Relay ID: ${c.relay_id || '—'}` }),
                          jsxs('div', {
                            className: 'flex flex-wrap items-center gap-1.5',
                            children: [
                              jsx('span', { className: fieldLabelCls, children: 'Try order:' }),
                              ...(c.addresses || []).map((addr, i) => jsx(Button, {
                                variant: i === 0 ? 'secondary' : 'chip',
                                size: 'xs',
                                onClick: () => act(async () => {
                                  await post('/prefer', { contact: c.sign_pub, address: addr, strict: preferStrict })
                                  toast('success', `Preferred address: ${addr}`)
                                }),
                                children: `${i === 0 ? '★ ' : ''}${addr}`
                              }, addr))
                            ]
                          }),
                          jsxs('label', {
                            className: 'flex items-center gap-2 text-[11px] text-(--ui-text-secondary)',
                            children: [
                              jsx(Switch, { size: 'xs', checked: preferStrict, onCheckedChange: setPreferStrict }),
                              'Strict pin (no fallback to other addresses)'
                            ]
                          }),
                          renameFor === c.sign_pub
                            ? jsxs('div', {
                                className: 'flex items-center gap-1.5',
                                children: [
                                  jsx(Input, {
                                    value: renameText,
                                    placeholder: 'Local display name',
                                    onChange: e => setRenameText(e.target.value),
                                    className: 'w-56'
                                  }),
                                  jsx(Button, {
                                    size: 'xs',
                                    onClick: () => act(async () => {
                                      await post('/rename', { contact: c.sign_pub, label: renameText.trim() })
                                      setRenameFor(null)
                                      toast('success', 'Contact renamed')
                                    }),
                                    children: 'Save'
                                  }),
                                  jsx(Button, {
                                    variant: 'ghost', size: 'xs',
                                    onClick: () => setRenameFor(null),
                                    children: 'Cancel'
                                  })
                                ]
                              })
                            : jsx(Button, {
                                variant: 'secondary', size: 'xs',
                                onClick: () => { setRenameFor(c.sign_pub); setRenameText(c.label || c.display || '') },
                                children: jsxs('span', {
                                  className: 'inline-flex items-center gap-1',
                                  children: [jsx(Codicon, { name: 'edit', size: 11 }), 'Rename locally']
                                })
                              }),
                          c.status === 'pending_out'
                            ? jsx(Button, {
                                variant: 'secondary', size: 'xs',
                                onClick: () => act(() => post('/resend', { contact: c.sign_pub }), {
                                  ok: (r) => r && r.request_sent ? 'Request re-sent' : 'Request queued for retry'
                                }),
                                children: 'Resend request'
                              })
                            : null
                        ]
                      })
                    : null
                ]
              }, c.sign_pub))
            : jsx(EmptyState, {
                title: contactQuery ? 'No matching contacts' : 'No contacts yet',
                description: contactQuery ? 'Try a different name or fingerprint.' : 'Paste a Relay ID or invite token above to send a request.'
              })
        ]
      }),
      jsxs('div', {
        className: cardCls,
        children: [
          jsx(SectionTitle, { icon: 'shield', children: `Blocked (${(state.blocked || []).length})` }),
          (state.blocked || []).length
            ? (state.blocked || []).map(b => jsxs('div', {
                className: 'flex items-center gap-2 rounded-lg border border-(--ui-stroke-secondary) px-3 py-2',
                children: [
                  jsx('span', { className: 'truncate text-xs', children: b.display || b.name || b.sign_pub }),
                  jsx('span', {
                    className: 'truncate font-mono text-[10px] text-(--ui-text-tertiary)',
                    children: b.fingerprint || ''
                  }),
                  jsx('div', { className: 'flex-1' }),
                  jsx(Button, {
                    variant: 'secondary', size: 'xs',
                    onClick: () => act(() => post('/unblock', { target: b.sign_pub }), { ok: 'Unblocked — a fresh invite is still needed' }),
                    children: 'Unblock'
                  })
                ]
              }, b.sign_pub))
            : jsx('div', { className: 'text-xs text-(--ui-text-tertiary)', children: 'Nobody is blocked.' })
        ]
      })
    ]
  })

  // ---- requests tab --------------------------------------------------------

  const requestsTab = (state.requests || []).length
    ? jsxs('div', {
        className: 'flex flex-col gap-2.5 px-4 pb-4 pt-3',
        children: (state.requests || []).map(r => jsxs('div', {
          className: cardCls,
          children: [
            jsxs('div', {
              className: 'flex items-start gap-2.5',
              children: [
                jsx(Avatar, { name: r.display, size: 36 }),
                jsxs('div', {
                  className: 'min-w-0 flex-1',
                  children: [
                    jsxs('div', {
                      className: 'flex flex-wrap items-center gap-2',
                      children: [
                        jsx('span', { className: 'truncate text-sm font-medium', children: r.display }),
                        jsx(Badge, { variant: 'warn', size: 'xs', children: 'wants to connect' })
                      ]
                    }),
                    jsx('div', {
                      className: 'mt-0.5 truncate font-mono text-[11px] text-(--ui-text-tertiary)',
                      title: r.fingerprint,
                      children: r.fingerprint
                    }),
                    r.relay_id
                      ? jsxs('div', {
                          className: 'mt-0.5 flex items-center gap-1',
                          children: [
                            jsx('span', { className: 'truncate font-mono text-[11px] text-(--ui-text-tertiary)', title: r.relay_id, children: r.relay_id }),
                            jsx(CopyButton, { text: r.relay_id, appearance: 'icon', buttonSize: 'icon-xs', title: 'Copy Relay ID' })
                          ]
                        })
                      : null
                  ]
                }),
                jsx('span', {
                  className: 'shrink-0 text-[11px] text-(--ui-text-tertiary)',
                  title: fmtFull(r.created_at),
                  children: r.created_at ? relativeTime(r.created_at * 1000) : ''
                })
              ]
            }),
            r.intro
              ? jsx('div', {
                  className: 'rounded-lg border-l-2 border-primary/50 bg-(--ui-bg-quaternary) px-3 py-2 text-sm text-(--ui-text-secondary)',
                  children: `“${r.intro}”`
                })
              : null,
            (r.addresses || []).length
              ? jsx('div', { className: 'text-[11px] text-(--ui-text-tertiary)', children: `addresses: ${r.addresses.join(', ')}` })
              : null,
            jsxs('div', {
              className: 'flex flex-wrap items-center gap-1.5',
              children: [
                jsx(Button, {
                  variant: 'default', size: 'sm',
                  onClick: () => act(() => post('/accept', { id: r.id }), { ok: `Accepted ${r.display}` }),
                  children: jsxs('span', {
                    className: 'inline-flex items-center gap-1',
                    children: [jsx(Codicon, { name: 'check', size: 12 }), 'Accept']
                  })
                }),
                jsx(Button, {
                  variant: 'secondary', size: 'sm',
                  onClick: () => act(() => post('/decline', { id: r.id }), { ok: 'Request declined' }),
                  children: 'Decline'
                }),
                jsx('div', { className: 'flex-1' }),
                jsx(DangerButton, {
                  label: 'Block',
                  confirmLabel: 'Confirm block',
                  icon: 'shield',
                  onConfirm: () => act(() => post('/block', { target: r.sign_pub }), { ok: 'Blocked' })
                })
              ]
            })
          ]
        }, r.id))
      })
    : jsxs('div', {
        className: 'px-4 pb-4 pt-3',
        children: [jsx(EmptyState, {
          title: 'No pending requests',
          description: 'Share your Relay ID or invite from Settings so people can request you.'
        })]
      })

  // ---- settings tab --------------------------------------------------------

  const settingsTab = jsxs('div', {
    className: 'flex flex-col gap-3 px-4 pb-4 pt-3',
    children: [
      jsxs('div', {
        className: 'grid gap-3',
        style: wide ? { gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)' } : undefined,
        children: [
          jsxs('div', {
            className: cardCls,
            children: [
              jsx(SectionTitle, { icon: 'key', children: 'My Relay ID' }),
              jsx('div', { className: monoCls, children: state.relay_id || account.relay_id || '' }),
              jsxs('div', {
                className: 'flex flex-wrap items-center gap-2',
                children: [
                  jsx(CopyButton, {
                    text: state.relay_id || account.relay_id || '',
                    appearance: 'button', buttonSize: 'sm', showLabel: true, label: 'Copy Relay ID'
                  }),
                  jsx('span', {
                    className: 'text-[11px] text-(--ui-text-tertiary)',
                    children: 'People add you by this ID — no IP changes hands.'
                  })
                ]
              })
            ]
          }),
          jsxs('div', {
            className: cardCls,
            children: [
              jsx(SectionTitle, { icon: 'link', children: 'My invite (fallback)' }),
              jsx('div', { className: monoCls, children: state.invite }),
              jsxs('div', {
                className: 'flex flex-wrap items-center gap-2',
                children: [
                  jsx(CopyButton, {
                    text: state.invite || '',
                    appearance: 'button', buttonSize: 'sm', showLabel: true, label: 'Copy invite'
                  }),
                  jsx('span', {
                    className: 'text-[11px] text-(--ui-text-tertiary)',
                    children: 'Works without DHT discovery — lands immediately.'
                  })
                ]
              })
            ]
          })
        ]
      }),
      jsxs('div', {
        className: 'grid gap-3',
        style: wide ? { gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)' } : undefined,
        children: [
          jsxs('div', {
            className: cardCls,
            children: [
              jsxs('div', {
                className: 'flex items-center justify-between gap-2',
                children: [
                  jsx(SectionTitle, { icon: 'gear', children: 'Profile & daemon' }),
                  settingsDirty
                    ? jsx(Badge, { variant: 'warn', size: 'xs', children: 'unsaved changes' })
                    : null
                ]
              }),
              settingsField('Display name', name, setName, { placeholder: 'Your name as others see it' }),
              settingsField('Advertised addresses — one per line, in try-order', addresses, setAddresses, {
                multiline: true, rows: 3,
                hint: 'Only these go into your invite and DHT record.'
              }),
              jsxs('div', {
                className: 'grid gap-3',
                style: { gridTemplateColumns: 'minmax(0, 1.4fr) minmax(0, 1fr)' },
                children: [
                  settingsField('Daemon bind', bind, setBind, { placeholder: '127.0.0.1' }),
                  settingsField('Daemon port', port, setPort, { placeholder: '8799' })
                ]
              }),
              jsxs('div', {
                className: 'grid gap-3',
                style: { gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)' },
                children: [
                  settingsField('Retry interval (s)', flush, setFlush, { hint: 'Store-and-forward cadence.' }),
                  settingsField('Discovery refresh (s)', discoveryInterval, setDiscoveryInterval, { hint: 'Endpoint record refresh.' })
                ]
              }),
              jsxs('label', {
                className: 'flex items-center gap-2.5',
                children: [
                  jsx(Switch, {
                    checked: discoveryOn,
                    onCheckedChange: v => { markDirty(); setDiscoveryOn(v) }
                  }),
                  jsxs('div', {
                    className: 'flex flex-col',
                    children: [
                      jsx('span', { className: 'text-xs font-medium', children: 'DHT discovery' }),
                      jsx('span', { className: 'text-[11px] text-(--ui-text-tertiary)', children: 'Publish a signed endpoint record so people can add you by Relay ID. Off = invite-only.' })
                    ]
                  })
                ]
              })
            ]
          }),
          jsxs('div', {
            className: cardCls,
            children: [
              jsx(SectionTitle, { icon: 'bell', children: 'Notifications & limits' }),
              jsxs('label', {
                className: 'flex items-center gap-2.5',
                children: [
                  jsx(Switch, { checked: notifyOn, onCheckedChange: v => { markDirty(); setNotifyOn(v) } }),
                  jsx('span', { className: 'text-xs', children: 'Arrival notifications — Hermes tells me when a message lands' })
                ]
              }),
              jsxs('div', {
                className: 'flex flex-col gap-1.5 rounded-lg border border-(--ui-stroke-secondary) p-2.5',
                style: { opacity: notifyOn ? 1 : 0.5 },
                children: [
                  jsxs('label', {
                    className: 'flex items-center gap-2.5',
                    children: [
                      jsx(Switch, {
                        size: 'xs', checked: notifyLocal,
                        onCheckedChange: v => { markDirty(); setNotifyLocal(v) }
                      }),
                      jsx('span', { className: 'text-xs', children: 'Hermes app session (desktop / mobile)' })
                    ]
                  }),
                  jsxs('label', {
                    className: 'flex items-center gap-2.5',
                    children: [
                      jsx(Switch, {
                        size: 'xs', checked: notifyTelegram,
                        onCheckedChange: v => { markDirty(); setNotifyTelegram(v) }
                      }),
                      jsx('span', { className: 'text-xs', children: 'Telegram (my DM with my agent)' })
                    ]
                  }),
                  notifyTelegram
                    ? jsx(Input, {
                        value: notifyChatId,
                        placeholder: 'Telegram chat id (optional — blank uses your Hermes home channel)',
                        onChange: e => { markDirty(); setNotifyChatId(e.target.value) }
                      })
                    : null
                ]
              }),
              settingsField('Notify poll interval (s)', notifyPoll, setNotifyPoll),
              jsxs('div', {
                className: 'grid gap-3',
                style: { gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)' },
                children: [
                  settingsField('Max file size (MB)', maxAttachMb, setMaxAttachMb),
                  settingsField('Max per message (MB)', maxMsgAttachMb, setMaxMsgAttachMb)
                ]
              }),
              jsx('div', {
                className: 'text-[11px] text-(--ui-text-tertiary)',
                children: 'Needs allow_gateway_injection: true for hermes-relay in your Hermes profile config. A Telegram chat must be messaged once before alerts can land.'
              })
            ]
          })
        ]
      }),
      jsxs('div', {
        className: 'flex flex-wrap items-center gap-2',
        children: [
          jsx(Button, {
            variant: 'default', size: 'sm',
            disabled: !settingsDirty || savingSettings,
            onClick: saveSettings,
            children: jsxs('span', {
              className: 'inline-flex items-center gap-1',
              children: [
                jsx(Codicon, { name: savingSettings ? 'loading' : 'save', size: 12, spinning: savingSettings }),
                savingSettings ? 'Saving…' : 'Save settings'
              ]
            })
          }),
          settingsDirty
            ? jsx(Button, {
                variant: 'ghost', size: 'xs',
                onClick: async () => {
                  dirtyRef.current = false
                  setSettingsDirty(false)
                  await load()
                },
                children: 'Discard changes'
              })
            : null,
          jsx('span', {
            className: 'text-[11px] text-(--ui-text-tertiary)',
            children: 'Bind/port changes need a daemon restart (hermes-relay daemon stop && hermes-relay daemon start).'
          })
        ]
      }),
      jsxs('div', {
        className: 'grid gap-3',
        style: wide ? { gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)' } : undefined,
        children: [
          jsxs('div', {
            className: cardCls,
            children: [
              jsx(SectionTitle, { icon: 'export', children: 'Export' }),
              jsx('div', {
                className: 'text-xs text-(--ui-text-secondary)',
                children: 'Copy every chat and account fact as JSON to your clipboard (plaintext — handle with care).'
              }),
              jsx(Button, {
                variant: 'secondary', size: 'sm',
                disabled: exporting,
                onClick: exportChats,
                children: jsxs('span', {
                  className: 'inline-flex items-center gap-1',
                  children: [
                    jsx(Codicon, { name: exporting ? 'loading' : 'copy', size: 12, spinning: exporting }),
                    exporting ? 'Exporting…' : 'Copy chats JSON'
                  ]
                })
              })
            ]
          }),
          jsxs('div', {
            className: 'flex flex-col gap-2.5 rounded-xl border border-red-500/30 bg-red-500/[0.04] p-3.5',
            children: [
              jsx(SectionTitle, { icon: 'warning', children: 'Danger zone' }),
              jsx('div', {
                className: 'text-xs text-(--ui-text-secondary)',
                children: 'Delete the whole account: keys, contacts, and messages are wiped from this machine. Unrecoverable without a backup.'
              }),
              jsx(DangerButton, {
                label: 'Delete account…',
                confirmLabel: 'Click again to permanently delete',
                icon: 'trash',
                onConfirm: async () => {
                  try {
                    await post('/delete', { confirm: true })
                    setState(null)
                    setThreadPeer(null)
                    setThreadData(null)
                    setThreadGroup(null)
                    setGroupData(null)
                    setError('Account deleted. Run `hermes-relay init` in a terminal to create a new one.')
                    toast('success', 'Relay account deleted')
                  } catch (e) {
                    const msg = errText(e)
                    setError(msg)
                    toast('error', msg)
                  }
                }
              })
            ]
          })
        ]
      })
    ]
  })

  // ---- assemble ------------------------------------------------------------

  return jsxs('div', {
    className: 'flex h-full flex-col overflow-hidden text-sm',
    children: [
      header,
      tabBar,
      error
        ? jsxs('div', {
            className: 'mx-4 mt-2 flex items-center gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-500 dark:text-red-300',
            children: [
              jsx(Codicon, { name: 'warning', size: 13 }),
              jsx('span', { className: 'min-w-0 flex-1 break-words', children: error }),
              jsx('button', {
                type: 'button', className: 'shrink-0 opacity-70 hover:opacity-100',
                title: 'Dismiss', onClick: () => setError(''),
                children: jsx(Codicon, { name: 'close', size: 12 })
              })
            ]
          })
        : null,
      jsxs('div', {
        className: 'min-h-0 flex-1 overflow-y-auto',
        children: [
          tab === 'inbox' && inboxTab,
          tab === 'contacts' && contactsTab,
          tab === 'requests' && requestsTab,
          tab === 'settings' && settingsTab
        ]
      })
    ]
  })
}

// ---------------------------------------------------------------------------
// shared chat list row & stat tile components
// ---------------------------------------------------------------------------

function ChatRow({ name, preview, ts, unread, active, onClick, group }) {
  return jsxs('button', {
    type: 'button',
    onClick,
    className: cn(
      'flex w-full items-center gap-2.5 rounded-xl border px-2.5 py-2 text-left transition',
      active
        ? 'border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary) shadow-sm'
        : 'border-transparent hover:bg-(--chrome-action-hover)'
    ),
    children: [
      jsx(Avatar, { name, size: 34, group }),
      jsxs('div', {
        className: 'min-w-0 flex-1',
        children: [
          jsxs('div', {
            className: 'flex items-baseline gap-2',
            children: [
              jsx('span', {
                className: cn('min-w-0 flex-1 truncate text-[13px]', unread ? 'font-semibold' : 'font-medium'),
                children: name
              }),
              ts
                ? jsx('span', {
                    className: 'shrink-0 text-[10px] text-(--ui-text-tertiary)',
                    title: fmtFull(ts),
                    children: fmtTime(ts)
                  })
                : null
            ]
          }),
          jsxs('div', {
            className: 'flex items-center gap-1.5',
            children: [
              jsx('span', {
                className: cn(
                  'min-w-0 flex-1 truncate text-[11px]',
                  unread ? 'text-(--ui-text-secondary)' : 'text-(--ui-text-tertiary)'
                ),
                children: preview || 'No messages yet'
              }),
              unread
                ? jsx(Badge, { variant: 'solid', size: 'xs', children: unread })
                : null
            ]
          })
        ]
      })
    ]
  })
}

function StatTile({ icon, label, value, accent }) {
  return jsxs('div', {
    className: 'flex flex-col gap-0.5 rounded-xl border border-(--ui-stroke-secondary) bg-(--ui-bg-tertiary)/50 px-3 py-2.5',
    children: [
      jsxs('div', {
        className: 'flex items-center gap-1.5 text-[11px] text-(--ui-text-tertiary)',
        children: [jsx(Codicon, { name: icon, size: 12 }), label]
      }),
      jsx('div', {
        className: cn('text-lg font-semibold tabular-nums', accent && 'text-primary'),
        children: value
      })
    ]
  })
}

// ---------------------------------------------------------------------------
// status-bar chip (unread + daemon at a glance, click to open Relay)
// ---------------------------------------------------------------------------

function RelayStatusChip() {
  const [snap, setSnap] = useState(null)
  useEffect(() => {
    let alive = true
    const tick = async () => {
      if (!CTX || (document && document.hidden)) return
      try {
        const data = await rest('/state')
        if (alive) {
          setSnap({
            unread: (data.account && data.account.unread) || 0,
            health: (data.daemon && data.daemon.health) || 'unknown',
            requests: (data.requests || []).length,
            pq: (data.account && data.account.pq_backend) || null
          })
        }
      } catch (e) { /* backend down: leave the chip muted */ }
    }
    tick()
    const t = setInterval(tick, 20000)
    return () => { alive = false; clearInterval(t) }
  }, [])
  const ok = snap && snap.health === 'ok'
  const pqMissing = snap && !snap.pq
  return jsxs('button', {
    type: 'button',
    title: snap
      ? `Hermes Relay — daemon ${snap.health}${snap.unread ? `, ${snap.unread} unread` : ''}${snap.requests ? `, ${snap.requests} request(s)` : ''}${pqMissing ? ' — WARNING: no post-quantum backend in the serving Python env (messages cannot be decrypted)' : ''}`
      : 'Hermes Relay',
    onClick: () => host.navigate(PATH),
    className: 'inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[0.6875rem] text-(--ui-text-tertiary) transition hover:bg-(--chrome-action-hover) hover:text-(--ui-text-primary)',
    children: [
      jsx('span', {
        className: cn('size-1.5 rounded-full', !snap ? 'bg-(--ui-text-quaternary)' : pqMissing ? 'bg-red-500' : ok ? 'bg-emerald-500' : 'bg-amber-500')
      }),
      jsx('span', { children: 'Relay' }),
      pqMissing
        ? jsx('span', {
            className: 'font-semibold text-red-500',
            children: 'no PQ backend'
          })
        : null,
      snap && snap.unread
        ? jsx('span', {
            className: 'rounded-full bg-primary px-1.5 py-px text-[10px] font-semibold leading-none text-primary-foreground',
            children: snap.unread
          })
        : null
    ]
  })
}

// ---------------------------------------------------------------------------
// registration
// ---------------------------------------------------------------------------

export default {
  id: ID,
  name: 'Hermes Relay',
  register(ctx) {
    CTX = ctx
    const nav = { id: 'nav', area: SIDEBAR_NAV_AREA, data: { path: PATH, label: 'Relay', codicon: 'mail' } }
    const page = { id: 'page', area: ROUTES_AREA, data: { path: PATH }, render: () => jsx(RelayPage, {}) }
    const palette = {
      id: 'open',
      area: PALETTE_AREA,
      data: {
        id: 'hermes-relay.open',
        label: 'Open Hermes Relay',
        keywords: ['relay', 'relay messaging', 'message agent', 'contacts'],
        run: () => host.navigate(PATH)
      }
    }
    const chip = {
      id: 'status',
      area: STATUSBAR_AREAS.right,
      order: 140,
      render: () => jsx(RelayStatusChip, {})
    }
    try {
      if (typeof ctx.registerMany === 'function') {
        ctx.registerMany([page, nav, palette, chip])
      } else {
        ctx.register(page)
        ctx.register(nav)
        ctx.register(palette)
        ctx.register(chip)
      }
    } catch (e) {
      console.error('hermes-relay: registration failed', e)
    }
  }
}
