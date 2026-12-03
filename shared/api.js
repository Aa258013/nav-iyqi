// ===== 平台无关业务内核（唯一来源）=====
// Cloudflare：_worker.js 直接 import 本文件。
// EdgeOne：scripts/build.js 去掉模块语法后内联进 edge-functions/api/[[default]].js。
// 约定：所有端点与工具函数统一收 (context) => Response，context = { request, env }。
// 修改后必须运行：node scripts/build.js
import { jwtVerify, issueAdminToken, TOKEN_TTL_SECONDS, validateLinks, sanitizeSettings, DEFAULT_LINKS, DEFAULT_SETTINGS } from './core.js';
import { getStore } from './storage.js';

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

// ===== 边缘缓存 =====
// API 响应进 Worker 内部缓存（caches.default），避免每次回源读存储：
// EdgeOne Blob 缓存未命中时回源约 1.3s，命中约 0.2s。后台写入时主动清除。
//
// 两个响应头必须分开设：
// - 给 cache.put 的副本：s-maxage=60（Cache API 要求有 s-maxage/max-age 才会存）
// - 返回给客户端的：no-store（禁止 CDN 与浏览器缓存）
//   否则 Cloudflare 面板的 Browser Cache TTL 会把整个响应缓到 CDN 层，
//   后续请求根本不进 Worker，后台改数据后看不到（实测被覆盖成 max-age=14400）。
const EDGE_CACHE_TTL = 60;

function edgeCache() {
  try {
    return typeof caches !== 'undefined' && caches.default ? caches.default : null;
  } catch (e) {
    return null;
  }
}

// 规范化 key：忽略 query，保证 GET 读取与 PUT 清除命中同一个 key
function edgeCacheKey(request) {
  const url = new URL(request.url);
  url.search = '';
  return new Request(url.toString(), { method: 'GET' });
}

// 读成 ArrayBuffer 再重建两份响应：缓存体与客户端体各自独立，避免流被消费
function rebuild(body, headers, cacheControl, marker) {
  const r = new Response(body, { status: 200, headers: new Headers(headers) });
  r.headers.set('Cache-Control', cacheControl);
  if (marker) r.headers.set('X-Edge-Cache', marker);
  return r;
}

async function withEdgeCache(request, build) {
  const cache = edgeCache();
  if (!cache) return build();
  const key = edgeCacheKey(request);
  try {
    const hit = await cache.match(key);
    if (hit) {
      const body = await hit.arrayBuffer();
      return rebuild(body, hit.headers, 'no-store', 'HIT');
    }
  } catch (e) { /* 缓存查询失败不影响主流程 */ }
  const resp = await build();
  if (resp.status !== 200) return resp;
  try {
    const body = await resp.arrayBuffer();
    await cache.put(key, rebuild(body, resp.headers, 's-maxage=' + EDGE_CACHE_TTL));
    return rebuild(body, resp.headers, 'no-store', 'MISS');
  } catch (e) {
    return resp;
  }
}

async function purgeEdgeCache(request) {
  const cache = edgeCache();
  if (!cache) return;
  try {
    await cache.delete(edgeCacheKey(request));
  } catch (e) { /* 清除失败交给 TTL 兜底 */ }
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

// 统一读写：存储后端由 shared/storage.js 按 KV → ESA Blob → EdgeOne Blob 探测
// source 字段回报实际驱动名（kv / esa-blob / edgeone-blob），便于排查
async function readStore(context, key, fallback) {
  const store = await getStore(context);
  if (!store) return { value: fallback, source: 'default', driver: null };
  try {
    const raw = await store.get(key);
    if (!raw) return { value: fallback, source: 'default', driver: store.driver };
    return { value: JSON.parse(raw), source: store.driver, driver: store.driver };
  } catch (e) {
    console.error('[api] 读取 ' + key + ' 失败:', e.message);
    return { value: fallback, source: 'fallback', driver: store.driver };
  }
}

async function writeStore(context, key, value) {
  const store = await getStore(context);
  if (!store) throw new ApiError('存储未配置（KV 或 Blob 均不可用）', 500);
  try {
    await store.put(key, JSON.stringify(value));
  } catch (e) {
    console.error('[api] 保存 ' + key + ' 失败:', e.message);
    throw new ApiError('保存失败', 500);
  }
}

// ===== 端点 =====
// 存储形态探测：把三种可能来源的形态逐项报告，便于一眼看出卡在哪
function storageSources(context) {
  const env = (context && context.env) || {};
  const shape = (v, predicate) => {
    if (v == null) return 'absent';
    try { return predicate(v) ? 'object' : 'not-usable'; } catch (e) { return 'throw'; }
  };
  const isBlob = (x) => hasKvMethods(x) || (x && typeof x.get === 'function');
  const globalOr = (name) => {
    try {
      return typeof globalThis[name] === 'undefined' ? 'undefined' : shape(globalThis[name], isBlob);
    } catch (e) { return 'throw'; }
  };
  return {
    envNAV_LINKS: shape(env.NAV_LINKS, hasKvMethods),
    globalNAV_LINKS: globalOr('NAV_LINKS'),
    envESA_BLOB: shape(env.ESA_BLOB, isBlob),
    globalESA_BLOB: globalOr('ESA_BLOB')
  };
}

async function handleHealth(context) {
  const env = (context && context.env) || {};
  const store = await getStore(context);
  const diagnostics = {
    // 平台标识由入口注入（cloudflare / edgeone），便于确认部署形态
    runtime: (context && context.runtime) || 'unknown',
    // 实际生效的存储后端：kv / esa-blob / edgeone-blob / null
    storageDriver: store ? store.driver : null,
    storageBound: !!store,
    // 兼容旧字段
    kvBound: !!store && store.driver === 'kv',
    // 各来源形态（不回显值）
    storageSources: storageSources(context),
    // 环境变量是否就位（只报有无）
    envs: {
      ADMIN_USERNAME: !!env.ADMIN_USERNAME,
      ADMIN_PASSWORD: !!env.ADMIN_PASSWORD,
      JWT_SECRET: !!env.JWT_SECRET
    },
    expectedBindingName: 'NAV_LINKS（KV）／ ESA_BLOB（阿里云 Blob）'
  };

  // 实际读一次，确认权限正常（探测键不存在返回 null 属正常）
  if (store) {
    try {
      const probe = await store.get('__health_probe__');
      const probeValue = probe === null ? 'null' : String(probe).substring(0, 40);
      diagnostics.storageReadable = true;
      diagnostics.storageProbeValue = probeValue;
      // 旧字段：仅 KV 驱动下回报，避免其他后端冒充 KV
      if (store.driver === 'kv') {
        diagnostics.kvReadable = true;
        diagnostics.kvProbeValue = probeValue;
      }
    } catch (e) {
      diagnostics.storageReadable = false;
      diagnostics.storageReadError = e.message;
    }
  }

  return json(Object.assign({ status: 'ok', timestamp: new Date().toISOString(), kv: !!store }, diagnostics));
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
  return withEdgeCache(context.request, async () => {
    const result = await readStore(context, 'links', DEFAULT_LINKS);
    return json({ links: result.value, source: result.source });
  });
}

async function handlePutLinks(context) {
  const body = await readJsonBody(context.request);
  const result = validateLinks(body && body.links);
  if (result.error) return json({ error: result.error }, 400);
  await writeStore(context, 'links', result.links);
  await purgeEdgeCache(context.request);
  return json({ success: true, message: '链接已保存', count: result.links.length });
}

async function handleGetSettings(context) {
  return withEdgeCache(context.request, async () => {
    const result = await readStore(context, 'settings', DEFAULT_SETTINGS);
    return json({ settings: result.value, source: result.source });
  });
}

async function handlePutSettings(context) {
  const body = await readJsonBody(context.request);
  const settings = body && body.settings;
  if (!settings || typeof settings !== 'object') return json({ error: '无效的数据格式' }, 400);
  await writeStore(context, 'settings', sanitizeSettings(settings));
  await purgeEdgeCache(context.request);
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
