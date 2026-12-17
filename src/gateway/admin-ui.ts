import {
  Ban,
  CircleAlert,
  CircleCheck,
  CircleHelp,
  KeyRound,
  Link2,
  Lock,
  LogIn,
  LogOut,
  Package,
  Pencil,
  Plus,
  Power,
  PowerOff,
  Server,
  ShieldCheck,
  Trash2,
} from "lucide";
import type { IconNode } from "lucide";
import type { GrantSummary, TeamEndpointSummary } from "../shared/types";

export interface StatusInfo {
  status: number;
  at: number;
  method: string;
}

export interface ServerRow {
  slug: string;
  label: string;
  transport: string;
  location: string;
  configEnabled: boolean;
  enabled: boolean;
  writable: boolean;
  allowedTools: string[] | null;
  writeTools: string[];
  status?: StatusInfo;
}

export interface BundleIncludeRow {
  server: string;
  prefix: string;
  tools: string[];
  writeTools: string[];
}

export interface BundleRow {
  slug: string;
  label: string;
  configEnabled: boolean;
  enabled: boolean;
  writable: boolean;
  includes: BundleIncludeRow[];
  status?: StatusInfo;
}

export interface CreatedTeamEndpoint {
  slug: string;
  label: string;
  scopes: string[];
  pathUrl: string;
  subdomainUrl: string;
}

export interface DashboardData {
  csrf: string;
  servers: ServerRow[];
  bundles: BundleRow[];
  grants: GrantSummary[];
  teamEndpoints?: TeamEndpointSummary[];
  createdTeamEndpoint?: CreatedTeamEndpoint;
  notice?: string;
}

const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  "\"": "&quot;",
  "'": "&#39;",
};

export function escapeHtml(value: string): string {
  return String(value).replace(/[&<>"']/g, (ch) => ESCAPES[ch] ?? ch);
}

function icon(node: IconNode, size = 16): string {
  const body = node
    .map(([tag, attrs]) => {
      const list = Object.entries(attrs)
        .map(([key, value]) => `${key}="${escapeHtml(String(value))}"`)
        .join(" ");
      return `<${tag} ${list}></${tag}>`;
    })
    .join("");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${body}</svg>`;
}

const STYLE = `
:root { color-scheme: light; }
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: #fff; color: #111827; }
body { font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; padding: 16px; }
.wrap { max-width: 1080px; margin: 0 auto; }
.login { max-width: 340px; margin: 10vh auto 0; border: 1px solid #e5e7eb; border-radius: 10px; padding: 20px; }
.login h1 { font-size: 16px; }
.login p { margin: 8px 0 0; font-size: 13px; }
.login label { display: block; font-size: 13px; margin: 14px 0 4px; color: #374151; }
.login input[type=password] { width: 100%; padding: 8px 10px; border: 1px solid #d1d5db; border-radius: 6px; font: inherit; }
.login .btn { margin-top: 14px; width: 100%; justify-content: center; }
header.top { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
h1 { font-size: 18px; font-weight: 600; display: flex; align-items: center; gap: 8px; margin: 0; }
h2 { font-size: 15px; font-weight: 600; margin: 22px 0 8px; display: flex; align-items: center; gap: 6px; }
.count { font-size: 12px; font-weight: 400; color: #6b7280; border: 1px solid #e5e7eb; border-radius: 999px; padding: 0 6px; }
.muted { color: #6b7280; }
.small { font-size: 12px; }
.notice { border: 1px solid #a7f3d0; background: #ecfdf5; color: #065f46; padding: 8px 10px; border-radius: 6px; margin-bottom: 12px; }
.error { border: 1px solid #fecaca; background: #fef2f2; color: #991b1b; padding: 8px 10px; border-radius: 6px; margin-bottom: 12px; }
.table-wrap { overflow-x: auto; border: 1px solid #e5e7eb; border-radius: 8px; }
table { width: 100%; border-collapse: collapse; }
.table-wrap table { min-width: 680px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
tbody tr:last-child td { border-bottom: 0; }
th { font-size: 12px; font-weight: 600; color: #6b7280; white-space: nowrap; background: #f9fafb; }
.name { font-weight: 500; }
.slug { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #6b7280; }
.break { word-break: break-all; }
.tools { display: flex; flex-wrap: wrap; gap: 4px; }
.inc { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; margin-bottom: 4px; }
.inc:last-child { margin-bottom: 0; }
.tag { display: inline-flex; align-items: center; font-size: 12px; padding: 1px 6px; border: 1px solid #e5e7eb; border-radius: 4px; background: #f9fafb; white-space: nowrap; }
.tag.write { border-color: #fde68a; background: #fffbeb; color: #92400e; }
button, select, input { font: inherit; }
.btn { display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border: 1px solid #d1d5db; border-radius: 6px; background: #fff; color: #111827; cursor: pointer; }
.btn:hover { background: #f9fafb; }
.btn.icon { padding: 5px; }
.btn.danger { color: #b91c1c; border-color: #fecaca; }
.btn.danger:hover { background: #fef2f2; }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; }
.toolbar input[type=text], .toolbar select { padding: 5px 8px; border: 1px solid #d1d5db; border-radius: 6px; background: #fff; }
.secret-url { display: block; margin-top: 4px; padding: 6px 8px; border: 1px solid #a7f3d0; border-radius: 4px; background: #fff; color: #111827; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-all; user-select: all; }
.switch { display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 999px; border: 1px solid #d1d5db; border-radius: 999px; background: #f3f4f6; color: #374151; cursor: pointer; font-size: 12px; white-space: nowrap; }
.switch.on { background: #ecfdf5; border-color: #a7f3d0; color: #065f46; }
.switch.write.on { background: #fffbeb; border-color: #fde68a; color: #92400e; }
.switch:disabled { opacity: .55; cursor: not-allowed; }
.status { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
.status.ok { color: #047857; }
.status.bad { color: #b91c1c; }
.status.unknown { color: #6b7280; }
.empty { padding: 12px; color: #6b7280; }
form.inline { display: inline; margin: 0; }
@media (max-width: 640px) {
  body { padding: 10px; }
  th, td { padding: 6px 8px; }
}
`;

function layout(title: string, body: string): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)}</title>
<style>${STYLE}</style>
</head>
<body>${body}</body>
</html>`;
}

export function renderLoginPage(data: { csrf: string; error?: string }): string {
  const error = data.error ? `<div class="error" role="alert">${escapeHtml(data.error)}</div>` : "";
  return layout(
    "登录 · MCP Hub 管理后台",
    `<main class="login">
<h1>${icon(ShieldCheck, 18)}<span>MCP Hub 管理后台</span></h1>
<p class="muted">请输入管理员密码。</p>
${error}
<form method="post" action="/admin/login" autocomplete="off">
<input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
<label for="password">管理员密码</label>
<input id="password" name="password" type="password" required autofocus autocomplete="current-password">
<button class="btn" type="submit">${icon(LogIn, 16)}<span>登录</span></button>
</form>
</main>`,
  );
}

function formatTime(at: number): string {
  const date = new Date(at);
  if (Number.isNaN(date.getTime())) return "—";
  return `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

function statusCell(status?: StatusInfo): string {
  if (!status) {
    return `<span class="status unknown">${icon(CircleHelp, 14)}<span>未知</span></span>`;
  }
  const ok = status.status >= 200 && status.status < 400;
  const detail = `HTTP ${status.status} · ${formatTime(status.at)}`;
  return `<span class="status ${ok ? "ok" : "bad"}">${icon(ok ? CircleCheck : CircleAlert, 14)}<span>${ok ? "最近正常" : "最近异常"}</span></span><div class="muted small">${escapeHtml(detail)}</div>`;
}

function toolTag(name: string, write: boolean): string {
  return `<span class="tag${write ? " write" : ""}">${escapeHtml(name)}${write ? " · 写" : ""}</span>`;
}

function serverToolsCell(row: ServerRow): string {
  const writeSet = new Set(row.writeTools);
  if (row.allowedTools === null) {
    const extra = row.writeTools.length
      ? `<div class="tools">${row.writeTools.map((tool) => toolTag(tool, true)).join("")}</div>`
      : "";
    return `<span class="muted">未配置工具白名单</span>${extra}`;
  }
  if (row.allowedTools.length === 0) {
    return `<span class="muted">白名单为空</span>`;
  }
  return `<div class="tools">${row.allowedTools.map((tool) => toolTag(tool, writeSet.has(tool))).join("")}</div>`;
}

function bundleToolsCell(row: BundleRow): string {
  if (!row.includes.length) return `<span class="muted">未包含任何工具</span>`;
  return row.includes
    .map((item) => {
      const writeSet = new Set(item.writeTools);
      const tags = item.tools
        .map((tool) => toolTag(item.prefix + tool, writeSet.has(tool)))
        .join("");
      return `<div class="inc"><span class="slug">${escapeHtml(item.server)}</span>${tags}</div>`;
    })
    .join("");
}

function switchForm(
  csrf: string,
  slug: string,
  kind: "enabled" | "write",
  on: boolean,
  configEnabled: boolean,
): string {
  const disabled = !configEnabled;
  const isWrite = kind === "write";
  const cls = `switch${isWrite ? " write" : ""}${on && !disabled ? " on" : ""}`;
  const node = disabled ? Ban : kind === "enabled" ? (on ? Power : PowerOff) : (on ? Pencil : Lock);
  let label: string;
  let title: string;
  if (disabled) {
    label = "配置禁用";
    title = "配置中已禁用，后台不能启用";
  } else if (isWrite) {
    label = on ? "写操作已开" : "写操作关闭";
    title = on ? "点击关闭写操作" : "点击开启写操作";
  } else {
    label = on ? "已启用" : "已停用";
    title = on ? "点击停用" : "点击启用";
  }
  const button = `<button class="${cls}" type="submit" role="switch" aria-checked="${on && !disabled ? "true" : "false"}" aria-label="${escapeHtml(title)}" title="${escapeHtml(title)}"${disabled ? " disabled" : ""}>${icon(node, 14)}<span>${escapeHtml(label)}</span></button>`;
  if (disabled) return button;
  return `<form class="inline" method="post" action="/admin/toggle">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<input type="hidden" name="slug" value="${escapeHtml(slug)}">
<input type="hidden" name="switch" value="${kind}">
<input type="hidden" name="value" value="${on ? "off" : "on"}">
${button}
</form>`;
}

function serversSection(data: DashboardData): string {
  const rows = data.servers.length
    ? data.servers
        .map(
          (row) => `<tr>
<td><div class="name">${escapeHtml(row.label)}</div><div class="slug">${escapeHtml(row.slug)} · ${escapeHtml(row.transport)} · ${escapeHtml(row.location)}</div></td>
<td>${switchForm(data.csrf, row.slug, "enabled", row.enabled, row.configEnabled)}</td>
<td>${switchForm(data.csrf, row.slug, "write", row.writable, row.configEnabled)}</td>
<td>${serverToolsCell(row)}</td>
<td>${statusCell(row.status)}</td>
</tr>`,
        )
        .join("")
    : `<tr><td colspan="5" class="empty">暂无服务</td></tr>`;
  return `<h2>${icon(Server, 16)}<span>服务</span><span class="count">${data.servers.length}</span></h2>
<div class="table-wrap"><table>
<thead><tr><th>服务</th><th>启用</th><th>写操作</th><th>工具白名单</th><th>最近状态</th></tr></thead>
<tbody>${rows}</tbody>
</table></div>`;
}

function bundlesSection(data: DashboardData): string {
  const rows = data.bundles.length
    ? data.bundles
        .map(
          (row) => `<tr>
<td><div class="name">${escapeHtml(row.label)}</div><div class="slug">${escapeHtml(row.slug)}</div></td>
<td>${switchForm(data.csrf, row.slug, "enabled", row.enabled, row.configEnabled)}</td>
<td>${switchForm(data.csrf, row.slug, "write", row.writable, row.configEnabled)}</td>
<td>${bundleToolsCell(row)}</td>
<td>${statusCell(row.status)}</td>
</tr>`,
        )
        .join("")
    : `<tr><td colspan="5" class="empty">暂无组合包</td></tr>`;
  return `<h2>${icon(Package, 16)}<span>组合包</span><span class="count">${data.bundles.length}</span></h2>
<div class="table-wrap"><table>
<thead><tr><th>组合包</th><th>启用</th><th>写操作</th><th>包含工具</th><th>最近状态</th></tr></thead>
<tbody>${rows}</tbody>
</table></div>`;
}

function grantsSection(data: DashboardData): string {
  const rows = data.grants.length
    ? data.grants
        .map((grant) => {
          const scopes = grant.scopes.length
            ? grant.scopes.map((scope) => `<span class="tag">${escapeHtml(scope)}</span>`).join(" ")
            : `<span class="muted">无</span>`;
          return `<tr>
<td class="break">${escapeHtml(grant.clientId)}</td>
<td class="break">${escapeHtml(grant.resource)}</td>
<td><div class="tools">${scopes}</div></td>
<td class="slug break">${escapeHtml(grant.id)}</td>
<td><form class="inline" method="post" action="/admin/revoke">
<input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
<input type="hidden" name="id" value="${escapeHtml(grant.id)}">
<button class="btn icon danger" type="submit" title="吊销授权" aria-label="吊销授权">${icon(Trash2, 16)}</button>
</form></td>
</tr>`;
        })
        .join("")
    : `<tr><td colspan="5" class="empty">暂无有效授权</td></tr>`;
  return `<h2>${icon(KeyRound, 16)}<span>授权</span><span class="count">${data.grants.length}</span></h2>
<div class="table-wrap"><table>
<thead><tr><th>客户端</th><th>资源</th><th>权限范围</th><th>授权 ID</th><th>操作</th></tr></thead>
<tbody>${rows}</tbody>
</table></div>`;
}

function teamEndpointsSection(data: DashboardData): string {
  const endpoints = data.teamEndpoints ?? [];
  const targets = [
    ...data.servers.filter((s) => s.configEnabled).map((s) => ({ slug: s.slug, label: `${s.label} (${s.slug})` })),
    ...data.bundles.filter((b) => b.configEnabled).map((b) => ({ slug: b.slug, label: `${b.label} (${b.slug} · 组合包)` })),
  ];
  const optionsHtml = targets
    .map((t) => `<option value="${escapeHtml(t.slug)}">${escapeHtml(t.label)}</option>`)
    .join("");
  const createForm = targets.length
    ? `<form class="toolbar" method="post" action="/admin/team-create" autocomplete="off">
<input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
<select name="slug" aria-label="目标端点" required>${optionsHtml}</select>
<input type="text" name="label" maxlength="64" placeholder="备注名称（默认 Gemini Team）" aria-label="备注名称">
<select name="access" aria-label="权限范围">
<option value="read">只读 (mcp:read)</option>
<option value="write">读写 (mcp:read + mcp:write)</option>
</select>
<button class="btn" type="submit">${icon(Plus, 14)}<span>生成免鉴权入口</span></button>
</form>`
    : "";
  const rows = endpoints.length
    ? endpoints
        .map((ep) => {
          const scopes = ep.scopes
            .map((s) => `<span class="tag${s === "mcp:write" ? " write" : ""}">${escapeHtml(s)}</span>`)
            .join(" ");
          const sourceLabel = ep.source === "static" ? "静态配置" : `后台创建 · ${ep.createdAt ? formatTime(ep.createdAt) : "—"}`;
          const action = ep.source === "static"
            ? `<span class="muted small">由环境变量管理</span>`
            : `<form class="inline" method="post" action="/admin/team-revoke">
<input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
<input type="hidden" name="id" value="${escapeHtml(ep.id)}">
<button class="btn icon danger" type="submit" title="吊销入口" aria-label="吊销入口">${icon(Trash2, 16)}</button>
</form>`;
          return `<tr>
<td class="slug">${escapeHtml(ep.slug)}</td>
<td>${escapeHtml(ep.label)}</td>
<td><div class="tools">${scopes}</div></td>
<td class="muted small">${escapeHtml(sourceLabel)}</td>
<td>${action}</td>
</tr>`;
        })
        .join("")
    : `<tr><td colspan="5" class="empty">暂无免鉴权密钥入口</td></tr>`;

  return `<h2>${icon(Link2, 16)}<span>Team 免鉴权入口</span><span class="count">${endpoints.length}</span></h2>
${createForm}
<div class="table-wrap"><table>
<thead><tr><th>端点</th><th>备注</th><th>权限范围</th><th>来源</th><th>操作</th></tr></thead>
<tbody>${rows}</tbody>
</table></div>`;
}

function createdEndpointBanner(created?: CreatedTeamEndpoint): string {
  if (!created) return "";
  return `<div class="notice" role="status">
<div><strong>已生成 Team 免鉴权入口（${escapeHtml(created.label)} · ${escapeHtml(created.slug)}）</strong> — 请立即复制保存，刷新页面后不再显示完整密钥：</div>
<div class="small muted">路径模式 URL：</div>
<code class="secret-url">${escapeHtml(created.pathUrl)}</code>
<div class="small muted">子域模式 URL：</div>
<code class="secret-url">${escapeHtml(created.subdomainUrl)}</code>
</div>`;
}

export function renderDashboard(data: DashboardData): string {
  const notice = data.notice ? `<div class="notice" role="status">${escapeHtml(data.notice)}</div>` : "";
  const created = createdEndpointBanner(data.createdTeamEndpoint);
  const logout = `<form class="inline" method="post" action="/admin/logout">
<input type="hidden" name="csrf" value="${escapeHtml(data.csrf)}">
<button class="btn icon" type="submit" title="退出登录" aria-label="退出登录">${icon(LogOut, 16)}</button>
</form>`;
  return layout(
    "MCP Hub 管理后台",
    `<div class="wrap">
<header class="top"><h1>${icon(ShieldCheck, 18)}<span>MCP Hub 管理后台</span></h1>${logout}</header>
${notice}
${created}
${serversSection(data)}
${bundlesSection(data)}
${teamEndpointsSection(data)}
${grantsSection(data)}
</div>`,
  );
}
