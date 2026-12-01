// ===== 平台无关业务内核（唯一来源）=====
// Cloudflare：_worker.js 直接 import 本文件。
// EdgeOne：scripts/build.js 去掉模块语法后内联进 edge-functions/api/[[default]].js。
// 约定：所有端点与工具函数统一收 (context) => Response，context = { request, env }。
// 修改后必须运行：node scripts/build.js
import { jwtVerify, issueAdminToken, TOKEN_TTL_SECONDS, validateLinks, sanitizeSettings, DEFAULT_LINKS, DEFAULT_SETTINGS } from './core.js';

export const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization'
};

// 动态数据统一 no-store；避免浏览器缓存导致后台改动不生效
export function json(data, status = 200, extraHeaders) {
  return new Response(JSON.stringify(data), {
    status,
    headers: Object.assign(
      { 'Content-Type': 'application/json; charset=UTF-8', 'Cache-Control': 'no-store' },
      CORS_HEADERS,
      extraHeaders || {}
    )
  });
}

// 业务异常：status 决定 HTTP 状态码；非本类的异常一律按 500 处理
export class ApiError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

function hasKvMethods(value) {
  return !!value && typeof value.get === 'function' && typeof value.put === 'function';
}

// KV 绑定：优先 context.env.NAV_LINKS（Cloudflare / EdgeOne 挂载在 env 上的形态），
// 再用全局变量 NAV_LINKS 兜底（EdgeOne 控制台绑定的变量名会注入为全局变量）。
// 必须同时有 get 与 put 才算有效，避免绑定成普通字符串时误判为可用。
export function getKV(context) {
  const env = (context && context.env) || {};
  if (hasKvMethods(env.NAV_LINKS)) return env.NAV_LINKS;
  if (typeof NAV_LINKS !== 'undefined' && hasKvMethods(NAV_LINKS)) return NAV_LINKS;
  return null;
}

// 登录限流的键：只认平台注入的真实客户端 IP。
// 勿改用 X-Forwarded-For：该头可被客户端伪造绕过限流。
export function clientIp(request) {
  const headers = request && request.headers;
  if (!headers) return 'unknown';
  return headers.get('CF-Connecting-IP') || headers.get('EO-Client-IP') || 'unknown';
}

export function getConfig(context) {
  const env = (context && context.env) || {};
  if (!env.ADMIN_USERNAME || !env.ADMIN_PASSWORD || !env.JWT_SECRET) {
    throw new ApiError('服务器未正确配置，请联系管理员', 500);
  }
  return { username: env.ADMIN_USERNAME, password: env.ADMIN_PASSWORD, jwtSecret: env.JWT_SECRET };
}

export async function requireAuth(context) {
  const config = getConfig(context);
  const request = context.request;
  const header = (request.headers.get('Authorization')) || '';
  if (!header.startsWith('Bearer ')) throw new ApiError('未提供认证令牌', 401);
  try {
    return await jwtVerify(header.slice(7), config.jwtSecret);
  } catch (e) {
    throw new ApiError('令牌无效或已过期', 401);
  }
}

// 内存限流：只在单个实例内生效（Cloudflare isolate / EdgeOne 实例），
// 跨实例严格限流需要 KV 或 Durable Object。
const rateLimiter = new Map();

export function allowRequest(key, limit = 8, windowMs = 60000) {
  const now = Date.now();
  if (rateLimiter.size > 1000) {
    for (const [k, rec] of rateLimiter) if (now - rec.start > windowMs) rateLimiter.delete(k);
  }
  const rec = rateLimiter.get(key);
  if (!rec || now - rec.start > windowMs) {
    rateLimiter.set(key, { start: now, count: 1 });
    return true;
  }
  if (rec.count >= limit) return false;
  rec.count++;
  return true;
}

async function readJsonBody(request) {
  try {
    return await request.json();
  } catch (e) {
    throw new ApiError('无效的请求体', 400);
  }
}

async function readKV(context, key, fallback) {
  const kv = getKV(context);
  if (!kv) return { value: fallback, source: 'default' };
  try {
    const raw = await kv.get(key);
    if (!raw) return { value: fallback, source: 'default' };
    return { value: JSON.parse(raw), source: 'kv' };
  } catch (e) {
    console.error('[api] 读取 ' + key + ' 失败:', e.message);
    return { value: fallback, source: 'fallback' };
  }
}

async function writeKV(context, key, value) {
  const kv = getKV(context);
  if (!kv) throw new ApiError('KV 存储未配置', 500);
  try {
    await kv.put(key, JSON.stringify(value));
  } catch (e) {
    console.error('[api] 保存 ' + key + ' 失败:', e.message);
    throw new ApiError('保存失败', 500);
  }
}

// ===== 端点 =====
async function handleHealth(context) {
  const env = (context && context.env) || {};
  const kv = getKV(context);
  const globalKv = typeof NAV_LINKS === 'undefined' ? null : NAV_LINKS;
  const diagnostics = {
    // 平台标识由入口注入（cloudflare / edgeone），便于确认部署形态
    runtime: (context && context.runtime) || 'unknown',
    kvBound: !!kv,
    // 绑定排查用：逐项报告各取值来源的形态（不回显值）
    kvSources: {
      envNAV_LINKS: !env.NAV_LINKS ? 'absent' : (hasKvMethods(env.NAV_LINKS) ? 'object' : 'not-kv'),
      globalNAV_LINKS: typeof NAV_LINKS === 'undefined'
        ? 'undefined'
        : (hasKvMethods(globalKv) ? 'object' : 'not-kv')
    },
    // 环境变量是否就位（只报有无）
    envs: {
      ADMIN_USERNAME: !!env.ADMIN_USERNAME,
      ADMIN_PASSWORD: !!env.ADMIN_PASSWORD,
      JWT_SECRET: !!env.JWT_SECRET
    },
    // 绑定变量名必须与此处一致，否则取不到
    expectedBindingName: 'NAV_LINKS'
  };

  // KV 可用时实际读一次，确认权限正常
  if (kv) {
    try {
      const probe = await kv.get('__health_probe__');
      diagnostics.kvReadable = true;
      diagnostics.kvProbeValue = probe === null ? 'null' : String(probe).substring(0, 40);
    } catch (e) {
      diagnostics.kvReadable = false;
      diagnostics.kvReadError = e.message;
    }
  }

  return json(Object.assign({ status: 'ok', timestamp: new Date().toISOString(), kv: !!kv }, diagnostics));
}

async function handleLogin(context) {
  const config = getConfig(context);
  if (!allowRequest(clientIp(context.request), 8, 60000)) {
    return json({ error: '请求过于频繁，请稍后再试' }, 429, { 'Retry-After': '60' });
  }

  const body = await readJsonBody(context.request);
  const { username, password } = body || {};
  if (!username || !password) return json({ error: '请提供用户名和密码' }, 400);
  if (username !== config.username || password !== config.password) {
    return json({ error: '用户名或密码错误' }, 401);
  }

  const token = await issueAdminToken(username, config.jwtSecret);
  return json({ token, user: { username, role: 'admin' }, expiresIn: TOKEN_TTL_SECONDS });
}

async function handleVerify(context) {
  const user = await requireAuth(context);
  return json({ valid: true, user });
}

async function handleGetLinks(context) {
  const result = await readKV(context, 'links', DEFAULT_LINKS);
  return json({ links: result.value, source: result.source });
}

async function handlePutLinks(context) {
  const body = await readJsonBody(context.request);
  const result = validateLinks(body && body.links);
  if (result.error) return json({ error: result.error }, 400);
  await writeKV(context, 'links', result.links);
  return json({ success: true, message: '链接已保存', count: result.links.length });
}

async function handleGetSettings(context) {
  const result = await readKV(context, 'settings', DEFAULT_SETTINGS);
  return json({ settings: result.value, source: result.source });
}

async function handlePutSettings(context) {
  const body = await readJsonBody(context.request);
  const settings = body && body.settings;
  if (!settings || typeof settings !== 'object') return json({ error: '无效的数据格式' }, 400);
  await writeKV(context, 'settings', sanitizeSettings(settings));
  return json({ success: true, message: '设置已保存' });
}

// 鉴权失败由 handleApi 统一按 ApiError.status 转成 JSON
function authed(handler) {
  return async function (context) {
    await requireAuth(context);
    return handler(context);
  };
}

export const ROUTES = {
  'GET /api/health': handleHealth,
  'POST /api/auth/login': handleLogin,
  'GET /api/auth/verify': handleVerify,
  'GET /api/links': handleGetLinks,
  'PUT /api/links': authed(handlePutLinks),
  'GET /api/settings': handleGetSettings,
  'PUT /api/settings': authed(handlePutSettings)
};

export async function handleApi(context) {
  const request = context && context.request;
  if (!request) throw new Error('handleApi 需要 context.request');

  const method = request.method;
  if (method === 'OPTIONS') return new Response(null, { headers: CORS_HEADERS });

  const { pathname } = new URL(request.url);
  const handler = ROUTES[method + ' ' + pathname];
  if (!handler) {
    // 路径存在但方法不支持 → 405；路径本身不存在 → null（交由上层 404）
    const pathKnown = Object.keys(ROUTES).some((k) => k.endsWith(' ' + pathname));
    return pathKnown ? json({ error: 'Method Not Allowed' }, 405) : null;
  }

  try {
    return await handler(context);
  } catch (error) {
    const known = error instanceof ApiError;
    if (!known) console.error('[api] ' + method + ' ' + pathname + ' 异常:', error && error.message);
    return json({ error: known ? error.message : 'Internal Server Error' }, known ? error.status : 500);
  }
}
