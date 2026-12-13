/**
 * hermes-relay — desktop page for the Hermes app.
 *
 * Install: copy this file to
 *   <hermes home>/desktop-plugins/hermes-relay/plugin.js
 * then run "Reload desktop plugins" from ⌘K in the desktop app.
 * (Folder name must equal the plugin id: hermes-relay.)
 *
 * Contributes a full page at /hermes-relay plus a sidebar nav row.
 * Data comes from the plugin's own Python backend
 * (hermes_plugin/dashboard/plugin_api.py, mounted at
 * /api/plugins/hermes-relay) via ctx.rest — which in turn drives the
 * local hermes-relay account on this machine. Nothing here talks to
 * any server of ours; there isn't one.
 *
 * Plain ESM, loaded uncompiled — UI is jsx() calls, not JSX syntax.
 * Only @hermes/plugin-sdk and react imports resolve.
 */

import { cn, host, ROUTES_AREA, SIDEBAR_NAV_AREA } from '@hermes/plugin-sdk'
import { useCallback, useEffect, useRef, useState } from 'react'
import { jsx, jsxs } from 'react/jsx-runtime'

const ID = 'hermes-relay'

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

function fmtSize(bytes) {
  if (!bytes && bytes !== 0) return ''
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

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
    // Preserve line breaks without innerHTML: split into spans + <br>.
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
        className: 'rounded bg-(--ui-surface-secondary) px-1 font-mono text-[12px]',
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
        className: 'underline', children: label
      }, `k-${key++}`))
    } else if (bareUrl) {
      out.push(jsx('a', {
        href: bareUrl, target: '_blank', rel: 'noreferrer',
        className: 'underline', children: bareUrl
      }, `k-${key++}`))
    }
    last = match.index + whole.length
  }
  pushText(src.slice(last))
  return out
}

/** One attachment inside a thread message: inline image/video/audio
 * when it has arrived, a download chip for other types, a muted note
 * when the blob hasn't landed (or was collected). The src is the
 * media_url from the payload — a host file-ticket URL the backend
 * minted for the decrypted file, since a browser-native load can't
 * send the host's auth header and the host gate honors only its own
 * path-bound tickets as a URL credential. */
function AttachmentView({ message, att }) {
  const url = att.media_url || apiUrl(`/attachment/${encodeURIComponent(message.id)}/${encodeURIComponent(att.id)}`)
  if (att.state !== 'ready') {
    return jsx('div', {
      className: 'text-(--ui-text-tertiary)',
      children: `📎 ${att.name} (${fmtSize(att.size)}) — not downloaded yet`
    })
  }
  if ((att.mime || '').startsWith('image/')) {
    return jsx('img', {
      src: url, alt: att.name,
      className: 'max-h-96 max-w-full rounded-md border border-(--ui-stroke-secondary)'
    })
  }
  if ((att.mime || '').startsWith('video/')) {
    return jsx('video', {
      src: url, controls: true,
      className: 'max-h-96 max-w-full rounded-md border border-(--ui-stroke-secondary)'
    })
  }
  if ((att.mime || '').startsWith('audio/')) {
    return jsx('audio', { src: url, controls: true, className: 'w-full' })
  }
  return jsx('a', {
    href: url, download: att.name, className: btnCls,
    children: `📎 ${att.name} (${fmtSize(att.size)})`
  })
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

const inputCls =
  'w-full rounded-xl border border-transparent bg-white/[0.06] px-3 py-2 text-sm text-foreground shadow-inner placeholder:text-(--ui-text-tertiary) focus:border-(--ui-text-tertiary) focus:outline-none'
const btnCls =
  'inline-flex items-center gap-1 rounded-full border border-(--ui-stroke-secondary) px-3 py-1 text-xs transition hover:bg-(--chrome-action-hover)'
const sectionTitleCls = 'text-xs font-semibold uppercase tracking-wide text-(--ui-text-tertiary)'
const fieldCls =
  'w-full rounded-2xl border border-transparent bg-white/[0.06] px-3.5 py-2.5 text-sm text-foreground shadow-inner placeholder:text-(--ui-text-tertiary) focus:border-(--ui-text-tertiary) focus:outline-none'
const cardCls = 'flex flex-col gap-2.5 rounded-2xl border border-transparent bg-white/[0.03] p-4 shadow-sm'
const fieldLabelCls = 'text-xs font-medium text-(--ui-text-secondary)'
const primaryBtnCls =
  'inline-flex items-center gap-1 rounded-full bg-foreground px-4 py-1.5 text-xs font-medium text-background transition hover:opacity-90'
const idLineCls = 'font-mono text-[11px] text-(--ui-text-tertiary)'
// Contacts / Requests / Settings surfaces — same language as the
// inbox: soft filled cards instead of hairline boxes, dark inset
// blocks for IDs and invites, pill rows for toggles.
const rowCardCls =
  'flex flex-col gap-1.5 rounded-2xl border border-transparent bg-white/[0.03] px-4 py-3 shadow-sm'
const preCls =
  'whitespace-pre-wrap break-all rounded-xl bg-black/25 px-3.5 py-2.5 font-mono text-[11px] leading-relaxed text-(--ui-text-secondary)'
const checkRowCls =
  'flex items-center gap-2.5 rounded-xl bg-white/[0.03] px-3.5 py-2.5 text-sm'
const dangerBtnCls =
  'inline-flex items-center gap-1 self-start rounded-full bg-red-500/15 px-3.5 py-1.5 text-xs font-medium text-red-300 transition hover:bg-red-500/25'
const dangerCardCls =
  'flex flex-col gap-2.5 rounded-2xl border border-red-500/20 bg-red-500/[0.04] p-4 shadow-sm'
// Chat surfaces: a soft panel for the message list, and bubbles —
// incoming neutral-left, outgoing tinted-right — instead of the old
// full-width hairline boxes (hard on the eyes, no sense of who said
// what at a glance).
const threadPanelCls =
  'flex flex-col gap-2.5 rounded-2xl bg-white/[0.02] p-3.5'
// The send box, modelled on the Hermes composer's bar: a definite
// dark fill with a soft edge and the gradient underline — visible
// as a surface, not a hairline outline.
const composerWrapCls =
  'overflow-hidden rounded-[26px] border border-white/10 bg-white/[0.05] shadow-lg transition focus-within:border-white/25'
const composerInputCls =
  'w-full resize-none bg-transparent px-4 py-3 text-sm text-foreground placeholder:text-(--ui-text-tertiary) focus:outline-none'
const composerBox = textarea =>
  jsxs('div', {
    className: composerWrapCls,
    children: [
      textarea,
      // Inline style, not a utility class: the gradient is the one
      // piece that must render identically everywhere.
      jsx('div', {
        style: {
          height: 2, opacity: 0.85,
          background: 'linear-gradient(90deg, #2563eb, #d946ef, #fbbf24)'
        }
      })
    ]
  })
const toBarCls =
  'flex items-center rounded-full border border-white/10 bg-white/[0.05] px-4 shadow-lg transition focus-within:border-white/25'
const toInputCls =
  'w-full bg-transparent py-2.5 text-sm text-foreground placeholder:text-(--ui-text-tertiary) focus:outline-none'
const bubbleInCls =
  'max-w-[85%] self-start rounded-2xl rounded-bl-md bg-white/[0.07] px-3.5 py-2.5 shadow-sm'
const bubbleOutCls =
  'max-w-[85%] self-end rounded-2xl rounded-br-md bg-foreground/10 px-3.5 py-2.5 shadow-sm'
const bubbleMetaCls =
  'mb-1 flex items-baseline gap-2 text-[11px] text-(--ui-text-tertiary)'
const convRowCls =
  'cursor-pointer rounded-2xl border border-transparent bg-white/[0.03] px-4 py-3 shadow-sm transition hover:bg-white/[0.06]'
const chipCls =
  'cursor-pointer rounded-full border border-(--ui-stroke-secondary) px-2.5 py-1 text-[11px] transition hover:bg-(--chrome-action-hover)'
const chipOnCls =
  'cursor-pointer rounded-full border border-foreground bg-foreground px-2.5 py-1 text-[11px] font-medium text-background transition'

function RelayPage() {
  const [tab, setTab] = useState('inbox')
  const [state, setState] = useState(null)
  const [error, setError] = useState('')
  const [sendTo, setSendTo] = useState('')
  const [sendBody, setSendBody] = useState('')
  const [sendStatus, setSendStatus] = useState('')
  const [inviteText, setInviteText] = useState('')
  const [introText, setIntroText] = useState('')
  const [name, setName] = useState('')
  const [addresses, setAddresses] = useState('')
  const [bind, setBind] = useState('')
  const [port, setPort] = useState('')
  const [flush, setFlush] = useState('')
  const [notifyOn, setNotifyOn] = useState(true)
  const [notifyLocal, setNotifyLocal] = useState(true)
  const [notifyTelegram, setNotifyTelegram] = useState(false)
  const [notifyChatId, setNotifyChatId] = useState('')
  const [threadPeer, setThreadPeer] = useState(null)
  const [threadData, setThreadData] = useState(null)
  const [threadGroup, setThreadGroup] = useState(null)
  const [groupData, setGroupData] = useState(null)
  const [groupReplyBody, setGroupReplyBody] = useState('')
  const [groupReplyStaged, setGroupReplyStaged] = useState([])
  const [extraTos, setExtraTos] = useState([])
  const [showGroupForm, setShowGroupForm] = useState(false)
  const [groupName, setGroupName] = useState('')
  const [groupMembers, setGroupMembers] = useState([])
  const [replyBody, setReplyBody] = useState('')
  const [staged, setStaged] = useState([])
  const [replyStaged, setReplyStaged] = useState([])
  const fileInputRef = useRef(null)
  const replyFileInputRef = useRef(null)

  // Stage picked/dropped/pasted files with the plugin API (streamed
  // to disk server-side); the returned paths are what /send takes.
  // Files go through ctx.rest's upload channel — the host bridge
  // attaches its auth header to that call, which a raw fetch from
  // this page cannot do (it would 401 like the old media URLs did).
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

  const stagedChips = (list, setList) =>
    list.length
      ? jsx('div', {
          className: 'flex flex-wrap gap-1',
          children: list.map((s, i) =>
            jsxs('span', {
              className: 'inline-flex items-center gap-1 rounded-full border border-(--ui-stroke-secondary) px-2 py-px text-[11px]',
              children: [
                `📎 ${s.name} (${fmtSize(s.size)})`,
                jsx('button', {
                  type: 'button',
                  onClick: () => setList(prev => prev.filter((_, j) => j !== i)),
                  children: '✕'
                })
              ]
            }, s.path)
          )
        })
      : null

  const openThread = async peer => {
    try {
      const data = await rest(`/thread/${encodeURIComponent(peer)}`)
      setThreadData(data)
      setThreadPeer(peer)
      setThreadGroup(null)
      setGroupData(null)
      await post('/thread/read', { target: peer })
      await load()
    } catch (e) {
      setError(errText(e))
    }
  }

  const openGroup = async groupId => {
    try {
      const data = await rest(`/group/${encodeURIComponent(groupId)}`)
      setGroupData(data)
      setThreadGroup(groupId)
      setThreadPeer(null)
      setThreadData(null)
      await post('/group/read', { group_id: groupId })
      await load()
    } catch (e) {
      setError(errText(e))
    }
  }

  const togglePick = (list, setList, value) =>
    setList(prev => prev.includes(value)
      ? prev.filter(v => v !== value)
      : [...prev, value])

  const contactChips = (picked, setPicked) =>
    jsx('div', {
      className: 'flex flex-wrap gap-1.5',
      children: (state.contacts || []).map(c =>
        jsx('button', {
          type: 'button',
          className: picked.includes(c.display) ? chipOnCls : chipCls,
          onClick: () => togglePick(picked, setPicked, c.display),
          children: c.display
        }, c.sign_pub)
      )
    })

  const load = useCallback(async () => {
    try {
      const data = await rest('/state')
      setState(data)
      setError('')
      setName(data.settings.name || '')
      setAddresses((data.settings.addresses || []).join('\n'))
      setBind(data.settings.bind || '')
      setPort(String(data.settings.port || ''))
      setFlush(String(data.settings.flush_interval_secs || ''))
      setNotifyOn((data.settings.notify || 'on') === 'on')
      const targets = data.settings.notify_targets || [{ type: 'local' }]
      setNotifyLocal(targets.some(t => t.type === 'local'))
      const telegram = targets.find(t => t.type === 'chat' && t.platform === 'telegram')
      setNotifyTelegram(Boolean(telegram))
      setNotifyChatId((telegram && telegram.chat_id) || '')
    } catch (e) {
      setError(errText(e))
    }
  }, [])

  useEffect(() => {
    load()
    const t = setInterval(load, 10000)
    return () => clearInterval(t)
  }, [load])

  const act = async fn => {
    try {
      await fn()
      await load()
    } catch (e) {
      setError(errText(e))
    }
  }

  if (!state) {
    return jsx('div', {
      className: 'flex h-full flex-col gap-2 p-4 text-sm',
      children: error
        ? jsxs('div', { children: ['hermes-relay backend unavailable: ', error] })
        : jsx('div', { className: 'text-(--ui-text-tertiary)', children: 'Loading relay…' })
    })
  }

  const account = state.account

  // The Chats list: one row per person, newest conversation first.
  // The backend builds it from messages in BOTH directions
  // (state.conversations) — deriving it from state.inbox alone hid
  // every conversation whose latest or only messages are outgoing
  // (a cleared chat re-started, a fresh contact who hasn't replied
  // yet). Clicking a row opens the thread with every message from
  // that person. Fall back to the inbox derivation when the backend
  // predates the field.
  const conversations = state.conversations
    ? state.conversations
    : (() => {
        const list = []
        const byPeer = new Map()
        for (const m of state.inbox) {
          let conv = byPeer.get(m.peer)
          if (!conv) {
            conv = { peer: m.peer, peer_name: m.peer_name, latest: m, unread: 0 }
            byPeer.set(m.peer, conv)
            list.push(conv)
          }
          if (m.unread) conv.unread += 1
        }
        return list
      })()

  const tabs = [
    ['inbox', `Inbox${account.unread ? ` (${account.unread})` : ''}`],
    ['contacts', 'Contacts'],
    ['requests', `Requests${state.requests.length ? ` (${state.requests.length})` : ''}`],
    ['settings', 'Settings']
  ]

  return jsxs('div', {
    className: 'flex h-full flex-col gap-3 overflow-y-auto p-4 text-sm',
    children: [
      jsxs('div', {
        className: 'flex items-baseline gap-2',
        children: [
          jsx('div', { className: 'text-base font-semibold', children: 'Hermes Relay' }),
          jsx('div', {
            className: 'text-(--ui-text-tertiary)',
            children: account.name
          })
        ]
      }),
      error
        ? jsx('div', { className: 'text-(--ui-text-secondary)', children: error })
        : null,
      jsx('div', {
        className: 'flex gap-1',
        children: tabs.map(([key, label]) =>
          jsx('button', {
            type: 'button',
            className: cn(btnCls, tab === key && 'bg-(--chrome-action-hover)'),
            onClick: () => setTab(key),
            children: label
          }, key)
        )
      }),

      tab === 'inbox' && threadPeer && threadData &&
        jsxs('div', {
          className: 'flex flex-col gap-2',
          children: [
            jsxs('div', {
              className: 'flex items-center gap-2',
              children: [
                jsx('button', {
                  type: 'button', className: btnCls,
                  onClick: () => { setThreadPeer(null); setThreadData(null) },
                  children: '← Inbox'
                }),
                jsx('span', {
                  className: 'font-medium',
                  children: threadData.contact.display || threadData.contact.name
                }),
                jsx('button', {
                  type: 'button', className: cn(btnCls, 'ml-auto'),
                  onClick: () => {
                    if (window.confirm('Delete this whole conversation from this device? The other person keeps their copy.')) {
                      act(async () => {
                        await post('/messages/delete', { contact: threadPeer })
                        setThreadPeer(null)
                        setThreadData(null)
                      })
                    }
                  },
                  children: 'Clear chat'
                })
              ]
            }),
            threadData.messages.length
              ? jsx('div', {
                  className: threadPanelCls,
                  children: threadData.messages.map(m =>
                    jsxs('div', {
                      className: m.direction === 'in' ? bubbleInCls : bubbleOutCls,
                      children: [
                        jsxs('div', {
                          className: bubbleMetaCls,
                          children: [
                            jsx('span', {
                              className: 'font-medium text-(--ui-text-secondary)',
                              children: m.direction === 'in' ? m.peer_name : 'You'
                            }),
                            jsx('span', {
                              children: new Date(m.ts * 1000).toLocaleString()
                            }),
                            jsx('button', {
                              type: 'button',
                              className: 'ml-auto text-(--ui-text-tertiary) transition hover:text-red-400',
                              title: 'Delete this message (this device only)',
                              onClick: () =>
                                act(async () => {
                                  await post('/messages/delete', { ids: [m.id] })
                                  const data = await rest(`/thread/${encodeURIComponent(threadPeer)}`)
                                  setThreadData(data)
                                }),
                              children: '✕'
                            })
                          ]
                        }),
                        jsx('div', { children: renderRich(m.body) }),
                        (m.attachments || []).length
                          ? jsx('div', {
                              className: 'flex flex-col gap-1.5 pt-1',
                              children: m.attachments.map(a =>
                                jsx(AttachmentView, { message: m, att: a }, a.id || a.name))
                            })
                          : null
                      ]
                    }, m.id)
                  )
                })
              : jsx('div', { className: 'text-(--ui-text-tertiary)', children: 'No messages yet.' }),
            composerBox(jsx('textarea', {
              className: composerInputCls, rows: 3, placeholder: 'reply (end-to-end encrypted)',
              value: replyBody, onChange: e => setReplyBody(e.target.value),
              onPaste: e => {
                if (e.clipboardData && e.clipboardData.files.length) {
                  stageFiles(e.clipboardData.files, setReplyStaged)
                }
              }
            })),
            stagedChips(replyStaged, setReplyStaged),
            jsxs('div', {
              className: 'flex gap-1',
              children: [
                jsx('input', {
                  type: 'file', multiple: true, className: 'hidden',
                  ref: replyFileInputRef,
                  onChange: e => {
                    stageFiles(e.target.files, setReplyStaged)
                    e.target.value = ''
                  }
                }),
                jsx('button', {
                  type: 'button', className: btnCls,
                  onClick: () => replyFileInputRef.current && replyFileInputRef.current.click(),
                  children: '📎 Attach'
                }),
                jsx('button', {
                  type: 'button', className: btnCls,
                  onClick: () =>
                    act(async () => {
                      await post('/send', {
                        contact: threadPeer, message: replyBody,
                        attachments: replyStaged.map(s => s.path)
                      })
                      setReplyBody('')
                      setReplyStaged([])
                      const data = await rest(`/thread/${encodeURIComponent(threadPeer)}`)
                      setThreadData(data)
                    }),
                  children: 'Reply'
                })
              ]
            })
          ]
        }),

      tab === 'inbox' && threadGroup && groupData &&
        jsxs('div', {
          className: 'flex flex-col gap-2',
          children: [
            jsxs('div', {
              className: 'flex items-center gap-2',
              children: [
                jsx('button', {
                  type: 'button', className: btnCls,
                  onClick: () => { setThreadGroup(null); setGroupData(null) },
                  children: '← Inbox'
                }),
                jsx('span', {
                  className: 'font-medium',
                  children: `👥 ${groupData.group.name}`
                }),
                jsx('span', {
                  className: 'truncate text-(--ui-text-tertiary)',
                  children: groupData.group.members.map(m => m.name).join(', ')
                }),
                jsxs('div', {
                  className: 'ml-auto flex shrink-0 gap-1',
                  children: [
                    jsx('button', {
                      type: 'button', className: btnCls,
                      onClick: () => {
                        if (window.confirm('Delete this group\'s whole history from this device? Members keep their copies.')) {
                          act(async () => {
                            await post('/messages/delete', { group_id: threadGroup })
                            const data = await rest(`/group/${encodeURIComponent(threadGroup)}`)
                            setGroupData(data)
                          })
                        }
                      },
                      children: 'Clear history'
                    }),
                    jsx('button', {
                      type: 'button', className: dangerBtnCls,
                      onClick: () => {
                        if (window.confirm('Leave this group? A farewell message is sent, the group leaves your list, and future copies arrive as plain 1:1 messages.')) {
                          act(async () => {
                            await post('/group/leave', { group_id: threadGroup })
                            setThreadGroup(null)
                            setGroupData(null)
                          })
                        }
                      },
                      children: 'Leave group'
                    })
                  ]
                })
              ]
            }),
            groupData.messages.length
              ? jsx('div', {
                  className: threadPanelCls,
                  children: groupData.messages.map(m =>
                    jsxs('div', {
                      className: m.direction === 'in' ? bubbleInCls : bubbleOutCls,
                      children: [
                        jsxs('div', {
                          className: bubbleMetaCls,
                          children: [
                            jsx('span', {
                              className: 'font-medium text-(--ui-text-secondary)',
                              children: m.direction === 'in' ? m.peer_name : 'You'
                            }),
                            jsx('span', {
                              children: new Date(m.ts * 1000).toLocaleString()
                            }),
                            jsx('button', {
                              type: 'button',
                              className: 'ml-auto text-(--ui-text-tertiary) transition hover:text-red-400',
                              title: 'Delete this message (this device only)',
                              onClick: () =>
                                act(async () => {
                                  await post('/messages/delete', { ids: [m.id] })
                                  const data = await rest(`/group/${encodeURIComponent(threadGroup)}`)
                                  setGroupData(data)
                                }),
                              children: '✕'
                            })
                          ]
                        }),
                        jsx('div', { children: renderRich(m.body) }),
                        (m.attachments || []).length
                          ? jsx('div', {
                              className: 'flex flex-col gap-1.5 pt-1',
                              children: m.attachments.map(a =>
                                jsx(AttachmentView, { message: m, att: a }, a.id || a.name))
                            })
                          : null
                      ]
                    }, m.id + m.peer)
                  )
                })
              : jsx('div', { className: 'text-(--ui-text-tertiary)', children: 'No messages yet.' }),
            composerBox(jsx('textarea', {
              className: composerInputCls, rows: 3, placeholder: 'message the group (end-to-end encrypted)',
              value: groupReplyBody, onChange: e => setGroupReplyBody(e.target.value),
              onPaste: e => {
                if (e.clipboardData && e.clipboardData.files.length) {
                  stageFiles(e.clipboardData.files, setGroupReplyStaged)
                }
              }
            })),
            stagedChips(groupReplyStaged, setGroupReplyStaged),
            jsxs('div', {
              className: 'flex gap-1',
              children: [
                jsx('button', {
                  type: 'button', className: btnCls,
                  onClick: () =>
                    act(async () => {
                      const r = await post('/send', {
                        group_id: threadGroup, message: groupReplyBody,
                        attachments: groupReplyStaged.map(s => s.path)
                      })
                      const failed = r.failed || []
                      if (failed.length) {
                        // Keep the draft — it reached the others,
                        // and the user decides how to handle the
                        // members it did NOT reach.
                        setError(
                          `Group message did not reach: ` +
                          failed.map(f => `${f.to} (${f.error})`).join('; '))
                      } else {
                        setGroupReplyBody('')
                        setGroupReplyStaged([])
                      }
                      const data = await rest(`/group/${encodeURIComponent(threadGroup)}`)
                      setGroupData(data)
                    }),
                  children: 'Send to group'
                })
              ]
            })
          ]
        }),

      tab === 'inbox' && !threadPeer && !threadGroup &&
        jsxs('div', {
          className: 'flex flex-col gap-2',
          children: [
            (state.groups || []).length || true
              ? jsxs('div', {
                  className: 'flex flex-col gap-1.5',
                  children: [
                    jsxs('div', {
                      className: 'flex items-center justify-between',
                      children: [
                        jsx('span', { className: sectionTitleCls, children: 'Groups' }),
                        jsx('button', {
                          type: 'button', className: btnCls,
                          onClick: () => setShowGroupForm(v => !v),
                          children: showGroupForm ? 'Cancel' : '＋ New group'
                        })
                      ]
                    }),
                    ...(state.groups || []).map(g =>
                      jsxs('div', {
                        className: convRowCls,
                        onClick: () => openGroup(g.id),
                        children: [
                          jsx('div', {
                            className: 'font-medium',
                            children: `👥 ${g.name}`
                          }),
                          jsx('div', {
                            className: 'truncate text-(--ui-text-secondary)',
                            children: g.members.map(m => m.name).join(', ')
                          })
                        ]
                      }, g.id)
                    ),
                    showGroupForm
                      ? jsxs('div', {
                          className: cardCls,
                          children: [
                            jsx('input', {
                              className: inputCls, placeholder: 'group name',
                              value: groupName, onChange: e => setGroupName(e.target.value),
                              autoComplete: 'off'
                            }),
                            jsx('div', {
                              className: fieldLabelCls,
                              children: 'Members (pick at least two)'
                            }),
                            contactChips(groupMembers, setGroupMembers),
                            jsx('button', {
                              type: 'button', className: primaryBtnCls,
                              onClick: () =>
                                act(async () => {
                                  const created = await post('/groups', {
                                    name: groupName, members: groupMembers
                                  })
                                  setGroupName('')
                                  setGroupMembers([])
                                  setShowGroupForm(false)
                                  await openGroup(created.id)
                                }),
                              children: 'Create group'
                            })
                          ]
                        })
                      : null
                  ]
                })
              : null,
            conversations.length
              ? conversations.map(conv =>
                  jsxs('div', {
                    className: convRowCls,
                    onClick: () => openThread(conv.peer),
                    children: [
                      jsxs('div', {
                        className: 'flex items-center justify-between',
                        children: [
                          jsxs('span', {
                            className: conv.unread ? 'font-bold' : 'font-medium',
                            children: [
                              conv.unread ? '● ' : '',
                              conv.peer_name,
                              conv.unread
                                ? jsx('span', {
                                    className: 'ml-2 rounded-full bg-foreground px-1.5 py-px text-[11px] font-semibold text-background',
                                    children: conv.unread
                                  })
                                : null
                            ]
                          }),
                          jsx('span', {
                            className: 'text-(--ui-text-tertiary)',
                            children: new Date(conv.latest.ts * 1000).toLocaleString()
                          })
                        ]
                      }),
                      jsx('div', {
                        className: 'truncate text-(--ui-text-secondary)',
                        children: [
                          conv.latest.group
                            ? `👥 ${conv.latest.group.name || 'group'} · `
                            : '',
                          conv.latest.direction === 'out' ? 'You: ' : '',
                          conv.latest.preview || '(undecryptable message)'
                        ].join('')
                      })
                    ]
                  }, conv.peer)
                )
              : jsx('div', { className: 'text-(--ui-text-tertiary)', children: 'No conversations yet. Send a message below, or when a contact’s agent sends you something, it lands here. Click a conversation to open the full thread.' }),
            jsxs('div', {
              className: cardCls,
              onDragOver: e => e.preventDefault(),
              onDrop: e => {
                e.preventDefault()
                if (e.dataTransfer && e.dataTransfer.files.length) {
                  stageFiles(e.dataTransfer.files, setStaged)
                }
              },
              children: [
                jsx('div', { className: sectionTitleCls, children: 'Send a message' }),
                jsx('label', { className: fieldLabelCls, children: 'To' }),
                jsx('div', {
                  className: toBarCls,
                  children: jsx('input', {
                    className: toInputCls, placeholder: 'pick a contact, or type a name / fingerprint',
                    value: sendTo, onChange: e => setSendTo(e.target.value),
                    list: 'relay-contact-list', autoComplete: 'off'
                  })
                }),
                jsx('datalist', {
                  id: 'relay-contact-list',
                  children: state.contacts.map(c =>
                    jsx('option', { value: c.display }, c.sign_pub)
                  )
                }),
                jsx('label', {
                  className: fieldLabelCls,
                  children: 'Also send to (optional — each gets their own copy; for a shared thread, make a group instead)'
                }),
                contactChips(extraTos, setExtraTos),
                jsx('label', { className: fieldLabelCls, children: 'Message' }),
                composerBox(jsx('textarea', {
                  className: composerInputCls, rows: 3, placeholder: 'message (end-to-end encrypted) — paste or drop files to attach them',
                  value: sendBody, onChange: e => setSendBody(e.target.value),
                  onPaste: e => {
                    if (e.clipboardData && e.clipboardData.files.length) {
                      stageFiles(e.clipboardData.files, setStaged)
                    }
                  }
                })),
                stagedChips(staged, setStaged),
                jsxs('div', {
                  className: 'flex items-center justify-between gap-2',
                  children: [
                    jsx('input', {
                      type: 'file', multiple: true, className: 'hidden',
                      ref: fileInputRef,
                      onChange: e => {
                        stageFiles(e.target.files, setStaged)
                        e.target.value = ''
                      }
                    }),
                    jsx('button', {
                      type: 'button', className: btnCls,
                      onClick: () => fileInputRef.current && fileInputRef.current.click(),
                      children: '📎 Attach'
                    }),
                    jsxs('div', {
                      className: 'flex items-center gap-2',
                      children: [
                        jsx('span', { className: 'text-(--ui-text-tertiary)', children: sendStatus }),
                        jsx('button', {
                          type: 'button', className: primaryBtnCls,
                          onClick: () =>
                            act(async () => {
                              const targets = [sendTo, ...extraTos]
                                .map(s => (s || '').trim()).filter(Boolean)
                              const unique = [...new Set(targets)]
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
                                  contact: sendTo, message: sendBody,
                                  attachments: staged.map(s => s.path)
                                })
                                setSendStatus(r.status)
                              }
                              setSendBody('')
                              setStaged([])
                              setExtraTos([])
                            }),
                          children: 'Send'
                        })
                      ]
                    })
                  ]
                })
              ]
            })
          ]
        }),

      tab === 'contacts' &&
        jsxs('div', {
          className: 'flex flex-col gap-3',
          children: [
            state.contacts.length
              ? state.contacts.map(c =>
                  jsxs('div', {
                    className: rowCardCls,
                    children: [
                      jsxs('div', {
                        className: 'flex items-baseline justify-between',
                        children: [
                          jsx('span', { className: 'font-medium', children: c.display }),
                          jsx('span', {
                            className: 'rounded-full bg-white/[0.06] px-2 py-0.5 text-[11px] text-(--ui-text-secondary)',
                            children: c.status
                          })
                        ]
                      }),
                      jsx('div', { className: idLineCls, children: c.fingerprint }),
                      jsx('div', {
                        className: 'text-xs text-(--ui-text-tertiary)',
                        children: `addresses: ${c.addresses.join(', ')}${c.pinned ? ' (pinned strict)' : ''}`
                      }),
                      jsxs('div', {
                        className: 'mt-1 flex gap-1.5',
                        children: [
                          jsx('button', {
                            type: 'button', className: primaryBtnCls,
                            onClick: () => { setSendTo(c.display); setTab('inbox') },
                            children: 'Message'
                          }),
                          jsx('button', {
                            type: 'button', className: btnCls,
                            onClick: () => act(() => post('/block', { target: c.sign_pub })),
                            children: 'Block'
                          }),
                          jsx('button', {
                            type: 'button', className: btnCls,
                            onClick: () => act(() => post('/remove', { contact: c.sign_pub })),
                            children: 'Remove'
                          })
                        ]
                      })
                    ]
                  }, c.sign_pub)
                )
              : jsx('div', { className: 'text-(--ui-text-tertiary)', children: 'No contacts yet. Paste someone’s Relay ID below.' }),
            jsxs('div', {
              className: cardCls,
              children: [
                jsx('div', { className: sectionTitleCls, children: 'Add a contact' }),
                jsx('textarea', {
                  className: fieldCls, rows: 3, placeholder: 'their Relay ID (hr_…), invite token (hr1_…), or host:port',
                  value: inviteText, onChange: e => setInviteText(e.target.value)
                }),
                jsx('input', {
                  className: fieldCls, placeholder: 'intro message (optional)',
                  value: introText, onChange: e => setIntroText(e.target.value)
                }),
                jsx('button', {
                  type: 'button', className: primaryBtnCls + ' self-start',
                  onClick: () =>
                    act(async () => {
                      await post('/add', { invite: inviteText, intro: introText || null })
                      setInviteText('')
                      setIntroText('')
                    }),
                  children: 'Send contact request'
                })
              ]
            }),
            jsx('div', { className: sectionTitleCls, children: 'Blocked' }),
            state.blocked.length
              ? state.blocked.map(b =>
                  jsxs('div', {
                    className: 'flex items-center justify-between rounded-2xl bg-white/[0.03] px-4 py-2.5 shadow-sm',
                    children: [
                      jsx('span', { children: b.display }),
                      jsx('button', {
                        type: 'button', className: btnCls,
                        onClick: () => act(() => post('/unblock', { target: b.sign_pub })),
                        children: 'Unblock'
                      })
                    ]
                  }, b.sign_pub)
                )
              : jsx('div', { className: 'text-(--ui-text-tertiary)', children: 'nobody blocked' })
          ]
        }),

      tab === 'requests' &&
        jsxs('div', {
          className: 'flex flex-col gap-3',
          children: state.requests.length
            ? state.requests.map(r =>
                jsxs('div', {
                  className: rowCardCls,
                  children: [
                    jsxs('div', {
                      className: 'flex items-baseline justify-between',
                      children: [
                        jsx('span', { className: 'font-medium', children: r.display }),
                        jsx('span', {
                          className: 'rounded-full bg-amber-400/15 px-2 py-0.5 text-[11px] font-medium text-amber-300',
                          children: 'wants to connect'
                        })
                      ]
                    }),
                    jsx('div', { className: idLineCls, children: r.fingerprint }),
                    r.intro ? jsx('div', { className: 'text-sm text-(--ui-text-secondary)', children: `“${r.intro}”` }) : null,
                    r.relay_id ? jsx('div', { className: 'break-all ' + idLineCls, children: r.relay_id }) : null,
                    jsxs('div', {
                      className: 'mt-1 flex gap-1.5',
                      children: [
                        jsx('button', {
                          type: 'button', className: primaryBtnCls,
                          onClick: () => act(() => post('/accept', { id: r.id })),
                          children: 'Accept'
                        }),
                        jsx('button', {
                          type: 'button', className: btnCls,
                          onClick: () => act(() => post('/decline', { id: r.id })),
                          children: 'Decline'
                        }),
                        jsx('button', {
                          type: 'button', className: btnCls,
                          onClick: () => act(() => post('/block', { target: r.sign_pub })),
                          children: 'Block'
                        })
                      ]
                    })
                  ]
                }, r.id)
              )
            : [jsx('div', { className: 'text-(--ui-text-tertiary)', children: 'No pending requests. Share your Relay ID (Settings tab) so people can request you.' }, 'empty')]
        }),

      tab === 'settings' &&
        jsxs('div', {
          className: 'flex flex-col gap-3',
          children: [
            jsxs('div', {
              className: cardCls,
              children: [
                jsx('div', { className: sectionTitleCls, children: 'Profile & daemon' }),
                jsx('label', { className: fieldLabelCls, children: 'Display name' }),
                jsx('input', { className: fieldCls, value: name, onChange: e => setName(e.target.value) }),
                jsx('label', { className: fieldLabelCls, children: 'Advertised addresses — one per line, in try-order. Only these go into your invite.' }),
                jsx('textarea', {
                  className: fieldCls, rows: 3, value: addresses,
                  onChange: e => setAddresses(e.target.value)
                }),
                jsx('label', { className: fieldLabelCls, children: 'Daemon bind' }),
                jsx('input', { className: fieldCls, value: bind, onChange: e => setBind(e.target.value) }),
                jsx('label', { className: fieldLabelCls, children: 'Daemon port' }),
                jsx('input', { className: fieldCls, value: port, onChange: e => setPort(e.target.value) }),
                jsx('label', { className: fieldLabelCls, children: 'Store-and-forward retry interval (seconds)' }),
                jsx('input', { className: fieldCls, value: flush, onChange: e => setFlush(e.target.value) })
              ]
            }),
            jsxs('div', {
              className: cardCls,
              children: [
                jsx('div', { className: sectionTitleCls, children: 'Notify me via' }),
                jsxs('label', {
                  className: checkRowCls,
                  children: [
                    jsx('input', {
                      type: 'checkbox', checked: notifyOn,
                      onChange: e => setNotifyOn(e.target.checked)
                    }),
                    'Arrival notifications — Hermes tells me when a relay message lands'
                  ]
                }),
                jsxs('label', {
                  className: checkRowCls,
                  children: [
                    jsx('input', {
                      type: 'checkbox', checked: notifyLocal,
                      onChange: e => setNotifyLocal(e.target.checked)
                    }),
                    'Hermes app session (desktop / mobile)'
                  ]
                }),
                jsxs('label', {
                  className: checkRowCls,
                  children: [
                    jsx('input', {
                      type: 'checkbox', checked: notifyTelegram,
                      onChange: e => setNotifyTelegram(e.target.checked)
                    }),
                    'Telegram (my DM with my agent)'
                  ]
                }),
                notifyTelegram
                  ? jsx('input', {
                      className: fieldCls, value: notifyChatId,
                      onChange: e => setNotifyChatId(e.target.value),
                      placeholder: 'Telegram chat id (optional — blank uses your Hermes home channel)'
                    })
                  : null,
                jsx('div', {
                  className: 'text-xs text-(--ui-text-tertiary)',
                  children: 'Every ticked target gets the ping. Needs allow_gateway_injection: true for hermes-relay in your Hermes profile config.'
                })
              ]
            }),
            jsx('button', {
              type: 'button', className: primaryBtnCls + ' self-start',
              onClick: () =>
                act(() => {
                  const targets = []
                  if (notifyLocal) targets.push({ type: 'local' })
                  if (notifyTelegram) {
                    const t = { type: 'chat', platform: 'telegram' }
                    if (notifyChatId.trim()) t.chat_id = notifyChatId.trim()
                    targets.push(t)
                  }
                  return post('/settings', {
                    name,
                    addresses: addresses.split('\n').map(s => s.trim()).filter(Boolean),
                    bind,
                    port: parseInt(port, 10) || undefined,
                    flush_interval_secs: parseInt(flush, 10) || undefined,
                    notify: notifyOn ? 'on' : 'off',
                    notify_targets: targets
                  })
                }),
              children: 'Save settings'
            }),
            jsx('div', { className: 'text-xs text-(--ui-text-tertiary)', children: 'Bind/port changes need a daemon restart (hermes-relay daemon stop && hermes-relay daemon start).' }),
            jsxs('div', {
              className: cardCls,
              children: [
                jsx('div', { className: sectionTitleCls, children: 'My Relay ID — share this to be added' }),
                jsx('pre', {
                  className: preCls,
                  children: state.relay_id || (state.account && state.account.relay_id) || ''
                }),
                jsx('div', { className: 'text-xs text-(--ui-text-tertiary)', children: 'People add you by this ID — no IP address changes hands. Your daemon publishes its signed endpoint record to the DHT while it runs.' })
              ]
            }),
            jsxs('div', {
              className: cardCls,
              children: [
                jsx('div', { className: sectionTitleCls, children: 'My invite (fallback)' }),
                jsx('pre', {
                  className: preCls,
                  children: state.invite
                })
              ]
            }),
            jsxs('div', {
              className: cardCls,
              children: [
                jsx('div', { className: sectionTitleCls, children: 'Export' }),
                jsx('button', {
                  type: 'button', className: btnCls + ' self-start',
                  onClick: () =>
                    act(async () => {
                      const data = await rest('/export?format=json')
                      host.notify({ kind: 'info', message: 'Relay export is in your clipboard-free zone: use the CLI `hermes-relay export` to save it to a file.' })
                      console.log(data.export)
                    }),
                  children: 'Export chats (JSON)'
                })
              ]
            }),
            jsxs('div', {
              className: dangerCardCls,
              children: [
                jsx('div', { className: sectionTitleCls, children: 'Danger zone' }),
                jsx('button', {
                  type: 'button', className: dangerBtnCls,
                  onClick: () => {
                    if (window.confirm('Delete the whole hermes-relay account? Keys, contacts and messages are wiped.')) {
                      act(() => post('/delete', { confirm: true }))
                    }
                  },
                  children: 'Delete account…'
                })
              ]
            })
          ]
        })
    ]
  })
}

export default {
  id: ID,
  name: 'Hermes Relay',
  register(ctx) {
    CTX = ctx
    try {
      ctx.register({
        id: 'page',
        area: ROUTES_AREA,
        data: { path: '/hermes-relay' },
        render: () => jsx(RelayPage, {})
      })
    } catch (e) {
      console.error('hermes-relay: page registration failed', e)
    }
    try {
      ctx.register({
        id: 'nav',
        area: SIDEBAR_NAV_AREA,
        data: { path: '/hermes-relay', label: 'Relay', codicon: 'mail' }
      })
    } catch (e) {
      console.error('hermes-relay: nav registration failed', e)
    }
  }
}
