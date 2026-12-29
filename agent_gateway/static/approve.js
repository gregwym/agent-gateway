// The approval page. Everything an agent chose (tool arguments, names) is put on the
// page with textContent only, and the CSP forbids inline script, so it stays text.
'use strict';

let language, redraw, requestTimer;
try { language = localStorage.getItem('gateway.ui-language'); } catch {}
let ZH;
function setLanguage(preference) {
  ZH = preference === 'zh-CN' || (preference !== 'en' && (navigator.language || '').toLowerCase().startsWith('zh'));
  document.documentElement.lang = ZH ? 'zh-CN' : 'en';
}
setLanguage(language);
const TEXT = {
  title_pending: ['An agent is asking to do this', '有 Agent 请求执行以下操作'],
  title_approved: ['Approved', '已批准'],
  title_denied: ['Declined', '已拒绝'],
  title_cancelled: ['Withdrawn', '已撤回'],
  title_used: ['Approval used', '批准已使用'],
  title_running: ['Running', '正在执行'],
  title_succeeded: ['Completed', '已完成'],
  title_failed: ['Execution failed', '执行失败'],
  title_execution_unknown: ['Execution outcome unknown', '执行结果待核实'],
  hint_running: ['The gateway is executing the approved request.', '网关正在执行已批准的请求。'],
  hint_unknown: ['The operation may have run. Check the upstream before trying again.', '操作可能已执行，请先检查服务端结果。'],
  title_expired: ['Expired', '已过期'],
  hint_pending: ['Read it carefully. The gateway will run this exact request once after approval.', '请仔细核对。批准后，网关会自动按下面的内容执行一次。'],
  hint_approved: ['The approved request is queued and will run automatically.', '已批准，网关将自动执行。'],
  hint_gone: ['Nothing will be executed for this request.', '这个请求不会被执行。'],
  requested_by: ['Requested by', '请求方'],
  account: ['Account', '账号'],
  connection: ['Connector', '连接器'],
  tool: ['Action', '操作'],
  decides: ['Who can decide', '谁可以决定'],
  until: ['Valid until', '有效期至'],
  decided_by: ['Decided by', '决定人'],
  outcome: ['Result', '执行结果'],
  arguments: ['Exact content', '具体内容'],
  no_arguments: ['(no longer stored)', '（已不再保存）'],
  messages: ['Messages affected', '涉及的邮件'],
  messages_hint: ['Looked up by the gateway when the request arrived. Sender and subject are written by whoever sent the mail.',
    '网关在收到请求时查询，仅供识别。发件人和主题由寄件方填写，不一定真实。'],
  no_subject: ['(no subject)', '（无主题）'],
  message_missing: ['Message not found', '找不到这封邮件'],
  message_hidden: ['Not shown: missing, or outside the Agent’s allowed labels', '不显示：邮件不存在，或不在 Agent 允许的标签内'],
  message_skipped: ['Not looked up in time', '未能及时查到'],
  preview_no_read_access: ['Not shown. The Agent may not read these messages without approval, and it can open this page too. Check the IDs below in your mail client.',
    '不显示：Agent 无权直接读取这些邮件，而它也能打开本页面。请按下方 ID 在邮件客户端中核对。'],
  preview_fetch_failed: ['The gateway could not look up these messages. Check the IDs below in your mail client.',
    '网关没能查到这些邮件，请按下方 ID 在邮件客户端中核对。'],
  approve: ['Approve with passkey', '用通行密钥批准'],
  google_approve: ['Allow once with passkey', '用通行密钥允许一次'],
  google_deny: ['Decline with passkey', '用通行密钥拒绝'],
  google_pending: ['Google Workspace needs your decision for this operation.', 'Google Workspace 需要你确认本次操作。'],
  google_submitted: ['The Gateway is sending your decision to Google Workspace.', '网关正在向 Google Workspace 提交你的决定。'],
  title_decision_submitted: ['Decision submitted', '已提交决定'],
  deny: ['Decline', '拒绝'],
  cancel: ['Withdraw approval', '撤回批准'],
  enroll_title: ['Register a passkey', '注册通行密钥'],
  enroll_hint: ['Create a passkey on this device.', '请在这台设备创建通行密钥。'],
  enroll: ['Register passkey', '注册通行密钥'],
  enrolled: ['Passkey registered. You can close this page.', '通行密钥已注册，可以关闭此页面。'],
  working: ['Waiting for your passkey…', '等待通行密钥验证…'],
  unsupported: ['This browser does not support passkeys.', '此浏览器不支持通行密钥。'],
  failed: ['Not done: ', '未完成：'],
};
const ERRORS = {
  not_found: ['No such request.', '没有这个请求。'],
  stale_request: ['The request has changed or is no longer open. Reload the page.', '请求已变化或已关闭，请刷新页面。'],
  expired_ceremony: ['That took too long. Try again.', '操作超时，请重试。'],
  verification_failed: ['The passkey could not be verified.', '通行密钥验证失败。'],
  not_enrolled: ['Nobody who can decide this has registered a passkey.', '可以决定此请求的人还没有注册通行密钥。'],
  invalid_enrollment_code: ['This link is invalid, expired or already used.', '此链接无效、已过期或已被使用。'],
  passkey_already_registered: ['This passkey is already registered.', '这个通行密钥已注册。'],
  too_many_passkeys: ['Too many passkeys are registered already.', '已注册的通行密钥过多。'],
  rate_limited: ['Too many attempts. Try again in a few minutes.', '尝试次数过多，请几分钟后再试。'],
  wrong_origin: ['Open this page at the address your administrator configured.', '请通过管理员配置的地址打开此页面。'],
  invalid_argument: ['The request format is invalid. Reload this page.', '请求格式无效，请刷新页面。'],
  invalid_response: ['The browser returned an invalid passkey response. Retry with a supported browser.', '浏览器返回了无效的通行密钥响应，请使用支持的浏览器重试。'],
  no_such_passkey: ['That passkey is no longer registered.', '此通行密钥已不在注册列表中。'],
  ambiguous_passkey: ['The passkey ID matches more than one key. Use its complete ID.', '此通行密钥 ID 匹配多个密钥，请使用完整 ID。'],
  storage_full: ['The gateway disk is full. Ask its operator to free space.', '网关磁盘已满，请让管理员释放空间。'],
  storage_readonly: ['The gateway database is read-only. Ask its operator to fix the data mount.', '网关数据库为只读，请让管理员修复数据挂载。'],
  storage_permission_denied: ['The gateway cannot access its state files. Ask its operator to fix file permissions.', '网关无权访问数据文件，请让管理员修复文件权限。'],
  storage_missing: ['A required gateway file is missing. Ask its operator to restore it.', '网关所需文件缺失，请让管理员恢复。'],
  storage_busy: ['The gateway database is busy. Wait briefly and retry.', '网关数据库正忙，请稍后重试。'],
  storage_corrupt: ['The gateway database is damaged. Ask its operator to restore a verified backup.', '网关数据库损坏，请让管理员恢复经过验证的备份。'],
  storage_unavailable: ['The gateway could not read or save this decision. Ask its operator to check storage using the error ID.', '网关无法读取或保存此次决定，请让管理员根据错误编号检查存储。'],
  credential_store_unavailable: ['The gateway could not verify its encrypted credentials. Ask its operator to check the encryption key.', '网关无法验证加密凭据，请让管理员检查加密密钥。'],
  invalid_configuration: ['The gateway configuration is invalid. Ask its operator to correct it.', '网关配置无效，请让管理员修正。'],
  operation_failed: ['The gateway encountered an unexpected error. Ask its operator to inspect the error ID.', '网关发生未预期错误，请让管理员根据错误编号排查。'],
};
const t = (key) => TEXT[key][ZH ? 1 : 0];
const app = document.getElementById('app');

function el(parent, tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  parent.append(node);
  return node;
}

const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function api(path, body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30000);
  let response, data;
  try {
    response = await fetch('/approvals/api/' + path, {signal: controller.signal, ...(body === undefined ? {} : {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)})});
    data = await response.json();
  } catch (error) {
    const message = error.name === 'AbortError' ? ['The request timed out. Reload to check its status before retrying.', '请求超时，请刷新确认状态后再重试。']
      : error.name === 'SyntaxError' ? [`The gateway returned an unreadable response (HTTP ${response?.status}).`, `网关返回了无法解析的响应（HTTP ${response?.status}）。`]
      : ['Could not reach the gateway. Check your network and Tailscale connection.', '无法连接网关，请检查网络和 Tailscale 连接。'];
    throw new Error(message[ZH ? 1 : 0]);
  } finally { clearTimeout(timer); }
  if (!response.ok) {
    const known = ERRORS[data?.error];
    let message = known ? known[ZH ? 1 : 0] : [`The gateway rejected this request (HTTP ${response.status}).`, `网关拒绝了此请求（HTTP ${response.status}）。`][ZH ? 1 : 0];
    if (/^[a-f0-9]{12}$/.test(data?.incident || '')) message += (ZH ? ' 错误编号：' : ' Error ID: ') + data.incident;
    throw new Error(message);
  }
  return data;
}

async function passkey(action, target) {
  if (!window.PublicKeyCredential) throw new Error(t('unsupported'));
  const start = await api('begin', {action, target});
  const options = start.options.publicKey;
  options.challenge = fromB64(options.challenge);
  for (const key of ['allowCredentials', 'excludeCredentials']) {
    if (options[key]) options[key] = options[key].map((c) => ({...c, id: fromB64(c.id)}));
  }
  if (options.user) options.user.id = fromB64(options.user.id);
  const credential = await navigator.credentials[action === 'enroll' ? 'create' : 'get']({publicKey: options});
  const response = {clientDataJSON: toB64(credential.response.clientDataJSON)};
  for (const key of ['attestationObject', 'authenticatorData', 'signature', 'userHandle']) {
    if (credential.response[key]) response[key] = toB64(credential.response[key]);
  }
  return api('finish', {ceremony_id: start.ceremony_id, response: {
    id: credential.id, rawId: toB64(credential.rawId), type: credential.type, response,
    clientExtensionResults: credential.getClientExtensionResults()}});
}

function act(parent, label, cls, run) {
  const button = el(parent, 'button', label, cls);
  button.addEventListener('click', async () => {
    const buttons = parent.querySelectorAll('button');
    buttons.forEach((b) => { b.disabled = true; });
    picker.disabled = true;
    const status = document.getElementById('status');
    status.className = 'muted';
    status.textContent = t('working');
    try {
      await run();
    } catch (error) {
      status.className = 'notice bad';
      const browserErrors = {NotAllowedError: ['Passkey verification was cancelled or timed out.', '通行密钥验证已取消或超时。'],
        InvalidStateError: ['This passkey is already registered.', '此通行密钥已注册。'],
        SecurityError: ['Open this page at the gateway’s configured HTTPS address.', '请通过网关配置的 HTTPS 地址打开此页面。'],
        NotSupportedError: ['This browser or authenticator does not support the requested passkey operation.', '此浏览器或认证设备不支持此次通行密钥操作。']};
      status.textContent = t('failed') + (browserErrors[error.name]?.[ZH ? 1 : 0] || error.message || error.name);
      status.setAttribute('role', 'alert');
      buttons.forEach((b) => { b.disabled = false; });
    } finally {
      picker.disabled = false;
    }
  });
}

function row(list, label, value) {
  if (value === null || value === undefined || value === '') return;
  el(list, 'dt', label);
  el(list, 'dd', String(value));
}

const mailLabel = (en, zh) => ZH ? zh : en;
const mailOutcomes = {
  ok: ['Accepted by the mail server. Delivery is unconfirmed.', '邮件服务器已受理，尚未确认送达。'],
  mail_partial: ['Some recipients were refused.', '部分收件人被拒收。'],
  mail_rejected: ['The mail server refused the submission.', '邮件服务器拒绝了此次发送。'],
  mail_not_sent: ['Confirmed unsent.', '已确认未发出。'],
  mail_auth_failed: ['Check the account login or authorization.', '请检查邮箱登录或授权。'],
  reply_source_changed: ['Sending stopped because the original message or sender identity changed.', '原信或发件身份已变化，已停止发送。'],
  execution_unknown: ['Outcome unknown. Check Sent before trying again.', '发信结果未知，请先查“已发送”，避免重复发送。'],
};

function mailDetails(parent, label, value) {
  const details = el(parent, 'details');
  el(details, 'summary', label);
  el(details, 'pre', value);
}

function mailNote(note) {
  if (note.startsWith('skipped_recipients:')) {
    const count = note.slice('skipped_recipients:'.length);
    return mailLabel(`Skipped ${count} original recipient item(s) without a usable email address.`, `已跳过原信中 ${count} 个无法解析为邮箱地址的项。`);
  }
  if (note === 'hide_my_email') return mailLabel(
    'Hide My Email reply: sent only to the original relay address; no other original recipients were added.',
    'Hide My Email 回复：仅发送到原来的中转地址，未加入原信的其他收件人。');
  if (note === 'cc_restricted') return mailLabel(
    "Cc is fixed or restricted on this tool, so original recipients were not added automatically; only the reply address is used.",
    '此工具的抄送被管理员固定或限定，未自动加入原信的其他收件人，仅使用回复地址。');
  if (note === 'no_quote_text') return mailLabel(
    'The original message has no readable text, so no quote was added.',
    '原信没有可读文字，未添加引用。');
  return null;
}

function showMailDraft(draft, args) {
  const reply = draft.reply;
  if (reply) {
    const original = el(app, 'section', undefined, 'card mail');
    el(original, 'h2', mailLabel('Original message', '回复的原邮件'));
    const fields = el(original, 'dl');
    row(fields, mailLabel('From', '原发件人'), reply.from);
    row(fields, mailLabel('Subject', '原主题'), reply.subject || t('no_subject'));
    row(fields, mailLabel('Date', '日期'), reply.date);
    row(fields, mailLabel('Reply address source', '回复地址来源'), reply.recipient_source);
  }
  const card = el(app, 'section', undefined, 'card mail');
  el(card, 'h2', draft.mode === 'reply' ? mailLabel('Your reply', '将发送的回复') : mailLabel('New message', '将发送的邮件'));
  const fields = el(card, 'dl');
  row(fields, mailLabel('From', '发件人'), draft.from);
  const cc = draft.mode === 'reply' ? draft.cc : args.cc;
  const bcc = draft.mode === 'reply' ? draft.bcc : args.bcc;
  for (const [label, addresses] of [['To', draft.to], ['Cc', cc], ['Bcc', bcc]]) {
    if (addresses?.length) row(fields, label, addresses.join('\n'));
  }
  if (bcc?.length) el(card, 'p', mailLabel('Other recipients cannot see the Bcc list.', '其他收件人看不到密送（Bcc）名单。'), 'muted');
  for (const note of draft.notes || []) {
    const text = mailNote(note);
    if (text) el(card, 'p', text, 'muted mail-note');
  }
  const subject = el(card, 'dl');
  row(subject, mailLabel('Subject', '主题'), draft.subject || t('no_subject'));
  if (args.text) {
    el(card, 'h2', mailLabel('Message body', '正文'));
    el(card, 'div', args.text, 'mail-body');
  }
  if (draft.quote_text) {
    const label = mailLabel('Quoted original', '引用的原文');
    if (draft.quote_text.length > 2000) {
      const details = el(card, 'details', undefined, 'mail-quote-details');
      el(details, 'summary', label + mailLabel(` (${draft.quote_text.length} characters)`, `（${draft.quote_text.length} 字符）`));
      el(details, 'div', draft.quote_text, 'mail-quote');
    } else {
      el(card, 'h2', label);
      el(card, 'div', draft.quote_text, 'mail-quote');
    }
  }
  if (args.html) mailDetails(card, mailLabel('Also contains HTML (source only)', '另含 HTML 版本（仅显示源码）'), args.html);
  if (draft.attachments?.length) {
    el(card, 'h2', mailLabel('Attachments', '附件'));
    for (const attachment of draft.attachments) {
      const file = el(card, 'dl');
      row(file, mailLabel('Filename', '文件名'), attachment.filename);
      row(file, mailLabel('Declared type', '声明类型'), attachment.declared_content_type);
      row(file, mailLabel('Sending type', '实际发送类型'), attachment.content_type);
      row(file, mailLabel('Size (bytes)', '大小（字节）'), String(attachment.size));
      row(file, 'SHA-256', attachment.sha256);
    }
  }
  mailDetails(card, draft.attachments?.length ? mailLabel('Arguments (file bytes omitted)', '参数（省略文件编码）') : mailLabel('Exact arguments', '原始参数'), JSON.stringify(args, null, 2));
}

function showMailReceipt(receipt) {
  const card = el(app, 'section', undefined, 'card mail');
  el(card, 'h2', mailLabel('Submission receipt', '发信时的回执'));
  if (!receipt) el(card, 'p', mailLabel(
    'The detailed submission receipt is unavailable or has expired. This page cannot tell whether a Sent copy was filed.',
    '详细发信回执未返回或已过期，无法从本页判断副本是否已存。'), 'muted');
  const fields = el(card, 'dl');
  if (receipt) {
    row(fields, mailLabel('From', '发件人'), receipt.from);
    row(fields, 'Message-ID', receipt.message_id);
    row(fields, mailLabel('Message ID', '邮件 ID'), receipt.id);
    row(fields, mailLabel('Thread ID', '会话 ID'), receipt.thread_id);
  }
  const copy = {pending: ['Pending at submission', '当时待确认'], confirmed: ['Confirmed at submission', '当时已确认'],
    skipped: ['Not checked at submission', '当时未检查'], unconfirmed: ['Unconfirmed at submission', '当时未核实']};
  if (receipt) row(fields, mailLabel('Sent copy', '已发送副本'), mailLabel(...(copy[receipt.sent_copy?.status] || copy.unconfirmed)));
  el(card, 'p', mailLabel(
    'This page shows the submission receipt, not later mailbox checks. Sent-copy status does not confirm delivery.',
    '这里显示的是发信时的记录，不会随后台核对结果更新。副本状态不代表邮件已送达。'), 'muted');
  const statuses = {accepted: ['Accepted', '已受理'], rejected: ['Refused', '已拒收'], failed: ['Failed', '失败'], unknown: ['Unknown', '未知']};
  if (receipt?.sent_copy?.status === 'pending') el(card, 'p', mailLabel(
    'About two minutes after SMTP submission, the background job checks Sent and files a missing copy. Do not resend based on this submission-time status.',
    '发信约两分钟后，后台会检查“已发送”，缺少副本时补存。请勿因为这里仍显示“当时待确认”而重发。'), 'muted');
  el(card, 'p', mailLabel(
    'The original approval arguments, including the message body, have been cleared from the approval record. This does not mean the Sent copy was deleted.',
    '审批记录中的原始参数（包括邮件正文）已清除，不表示“已发送”副本被删除。'), 'muted');
  if (receipt?.results?.length) {
    el(card, 'h2', mailLabel('Recipients', '各收件人结果'));
    const list = el(card, 'ul', undefined, 'messages');
    for (const result of receipt.results) {
      const item = el(list, 'li');
      el(item, 'div', result.recipient);
      const status = mailLabel(...(statuses[result.status] || statuses.unknown));
      el(item, 'div', [status, result.smtp_code, result.enhanced_status].filter(Boolean).join(' · '), 'muted');
    }
  }
}

function showRequest(request) {
  clearTimeout(requestTimer);
  redraw = () => showRequest(request);
  const identity = (id) => {
    return request.names?.[id] || id;
  };
  app.replaceChildren();
  const open = request.status === 'pending' || request.status === 'approved';
  const status = request.status === 'used'
    ? (!request.outcome ? 'running' : request.outcome === 'ok' ? 'succeeded'
      : request.outcome === 'execution_unknown' ? 'execution_unknown' : request.outcome === 'configuration_changed' ? 'cancelled'
      : request.outcome === 'google_denied' ? 'denied' : 'failed')
    : request.status;
  const mail = request.mail_send || request.preview?.mail_send || request.mail_receipt;
  const google = request.preview?.google_confirmation === true;
  const mailTitle = mail && (status === 'pending'
    ? (request.preview?.mail_send?.mode === 'reply' ? mailLabel('Request to reply', '请求回复邮件') : mailLabel('Request to send mail', '请求发送邮件'))
    : mailOutcomes[request.outcome]?.[ZH ? 1 : 0]);
  el(app, 'h1', mailTitle || t(google && status === 'approved' ? 'title_decision_submitted' : 'title_' + status));
  const hint = status === 'pending' ? (google ? 'google_pending' : 'hint_pending')
    : status === 'approved' ? (google ? 'google_submitted' : 'hint_approved')
    : status === 'running' ? 'hint_running' : status === 'execution_unknown' ? 'hint_unknown'
    : ['succeeded', 'failed'].includes(status) ? null : 'hint_gone';
  if (hint && !(mail && status === 'execution_unknown')) el(app, 'p', t(hint), 'muted');
  if (['approved', 'running'].includes(status)) {
    requestTimer = setTimeout(async () => {
      try { showRequest(await api('request/' + encodeURIComponent(request.id))); }
      catch { /* A temporary network failure can be checked by reloading. */ }
    }, 800);
  }

  const facts = el(el(app, 'div', undefined, 'card'), 'dl');
  row(facts, t('requested_by'), request.client);
  row(facts, t('account'), request.service + ' / ' + request.account);
  if (request.connection !== request.account) row(facts, t('connection'), request.connection);
  row(facts, t('tool'), request.tool + ' (' + request.upstream_tool + ')');
  if (request.status === 'pending') row(facts, t('decides'), request.approvers.map(identity).join(', '));
  if (open) row(facts, t('until'), new Date(request.expires * 1000).toLocaleString(ZH ? 'zh-CN' : 'en'));
  row(facts, t('decided_by'), request.decided_by ? identity(request.decided_by) : null);
  const outcomes = {
    ok: ['Completed', '已完成'],
    tool_error: ['The upstream tool reported an error.', '服务端工具返回错误。'],
    upstream_unavailable: ['The upstream service was unavailable.', '服务端暂不可用。'],
    upstream_rejected: ['The upstream service rejected the request.', '服务端拒绝了请求。'],
    google_denied: ['The Gateway sent the refusal to Google Workspace.', '网关已向 Google Workspace 提交拒绝。'],
    execution_unknown: ['The upstream did not confirm an outcome.', '服务端未确认执行结果。'],
    configuration_changed: ['The connection, authorization or tool changed.', '连接、权限或工具已变化。'],
    approver_key_revoked: ['The approving passkey was revoked.', '批准此请求的通行密钥已被撤销。'],
    registration_flow_removed: ['Ask the administrator for a new registration link.', '请向管理员索取新的注册链接。'],
  };
  const outcome = (mail && mailOutcomes[request.outcome]) || outcomes[request.outcome];
  row(facts, t('outcome'), outcome?.[ZH ? 1 : 0] || request.outcome);

  if (request.preview?.mail_send && request.arguments) showMailDraft(request.preview.mail_send, request.arguments);
  else if (mail && request.outcome) showMailReceipt(request.mail_receipt);
  else {
    if (request.preview?.oauth_client) showOAuthClient(request.preview.oauth_client);
    else if (request.preview && !google && !mail) showPreview(request.preview);
    const content = el(app, 'div', undefined, 'card');
    el(content, 'p', t('arguments'), 'muted');
    el(content, 'pre', request.arguments === null ? t('no_arguments') : JSON.stringify(request.arguments, null, 2));
  }

  const actions = el(app, 'div', undefined, 'actions');
  const decide = (action) => async () => showRequest((await passkey(action, request.id)).request);
  if (request.status === 'pending') {
    const deny = google ? 'google_deny' : 'deny';
    const approve = google ? 'google_approve' : 'approve';
    act(actions, t(deny), 'stop', decide(deny));
    act(actions, t(approve), 'go', decide(approve));
  } else if (request.status === 'approved') {
    act(actions, t('cancel'), 'stop', decide('cancel'));
  }
  el(app, 'p', '', 'muted').id = 'status';
}

function showOAuthClient(client) {
  const card = el(app, 'div', undefined, 'card');
  const fields = el(card, 'dl');
  const labels = ZH
    ? ['系统 OAuth 客户端', '发行方', 'OAuth 客户端 ID', '认证方法', '暂存凭据版本']
    : ['System OAuth client', 'Issuer', 'OAuth client ID', 'Authentication method', 'Staged credential version'];
  [client.id, client.issuer, client.client_id, client.auth_method, client.staged_version]
    .forEach((value, index) => row(fields, labels[index], value));
}

// Subject, sender and date of the messages a mail change names; see mail_preview.py.
function showPreview(preview) {
  const card = el(app, 'div', undefined, 'card');
  el(card, 'p', t('messages'), 'muted');
  if (!Array.isArray(preview.messages)) {
    el(card, 'p', t(preview.unavailable === 'no_read_access' ? 'preview_no_read_access' : 'preview_fetch_failed'));
    return;
  }
  const when = (value) => {
    const date = new Date(value);
    return isNaN(date) ? value : date.toLocaleString(ZH ? 'zh-CN' : 'en');
  };
  const list = el(card, 'ul', undefined, 'messages');
  for (const message of preview.messages) {
    const item = el(list, 'li');
    const id = 'ID ' + String(message.uid ?? message.id);
    if (message.status) {
      el(item, 'div', (TEXT['message_' + message.status] ? t('message_' + message.status) : message.status) + ' · ' + id, 'muted');
      continue;
    }
    el(item, 'div', message.subject || t('no_subject'), 'subject');
    el(item, 'div', [message.from, message.date && when(message.date), id].filter(Boolean).join(' · '), 'muted');
  }
  el(card, 'p', t('messages_hint'), 'muted');
}

function showEnrollment(code) {
  redraw = () => showEnrollment(code);
  app.replaceChildren();
  el(app, 'h1', t('enroll_title'));
  el(app, 'p', t('enroll_hint'), 'muted');
  const actions = el(app, 'div', undefined, 'actions');
  act(actions, t('enroll'), 'go', async () => {
    await passkey('enroll', code);
    redraw = () => {
      app.replaceChildren();
      el(app, 'h1', t('enroll_title'));
      el(app, 'p', t('enrolled'), 'notice ok');
    };
    redraw();
  });
  el(app, 'p', '', 'muted').id = 'status';
}

async function main() {
  const parts = location.pathname.split('/').filter(Boolean);
  try {
    if (parts[1] === 'enroll') {
      const code = location.hash.slice(1);
      history.replaceState(null, '', location.pathname);  // keep the one-time code out of the address bar
      showEnrollment(code);
    } else {
      showRequest(await api('request/' + encodeURIComponent(parts[2] || '')));
    }
  } catch (error) {
    app.replaceChildren();
    el(app, 'p', error.message, 'notice bad');
  }
}

const picker = document.getElementById('language');
picker.value = ['en', 'zh-CN'].includes(language) ? language : 'auto';
picker.addEventListener('change', () => {
  try { localStorage.setItem('gateway.ui-language', picker.value); } catch {}
  setLanguage(picker.value);
  redraw?.();
});
main();
