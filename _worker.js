// Cloudflare Pages 高级模式 Worker（薄入口）
// 业务逻辑唯一来源：shared/api.js（平台无关）；本文件只做静态资源服务与绑定适配。
// assets 绑定名：wrangler.toml 里是 STATIC，Pages 默认注入的是 ASSETS，两者都认。
import { handleApi } from './shared/api.js';
import { DEFAULT_LINKS, DEFAULT_SETTINGS } from './shared/core.js';

const resolveAssets = (env) => env.STATIC || env.ASSETS;

// 敏感路径拦截：源码 / 配置 / 日志绝不对外提供。
// 不能只靠 .assetsignore —— 实测 Cloudflare Pages 的 Git 集成构建不读取该文件，
// /shared/*、/scripts/*、/wrangler.toml、/package.json、/README.md 会被直接下载。
// 故在 Worker 层强制拦截（对 Pages 与 Workers 两种部署都生效）。
const BLOCKED_PREFIXES = ['/shared/', '/scripts/', '/edge-functions/'];
const BLOCKED_FILES = new Set([
  '/_worker.js', '/wrangler.toml', '/wrangler.workers.toml', '/edgeone.json',
  '/package.json', '/package-lock.json', '/pnpm-lock.yaml',
  '/README.md', '/LICENSE', '/.gitignore', '/.assetsignore',
  '/nav-iyqi.log', '/.dev.vars', '/.dev.vars.example'
]);

function isBlocked(pathname) {
  if (BLOCKED_FILES.has(pathname)) return true;
  return BLOCKED_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

function notFound() {
  return new Response(JSON.stringify({ error: 'Not Found' }), {
    status: 404,
    headers: {
      'Content-Type': 'application/json; charset=UTF-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    }
  });
}

// ===== 静态资源（边缘缓存 + 首屏数据注入 + CSP）=====
// Pages 高级模式下所有请求经 Worker 出，Cloudflare 不会自动缓存 Worker 响应，
// 必须用 Cache API 显式写入边缘缓存（实测 HTML TTFB 0.8~1.9s → 命中后 ~50ms）
function assetsTtl(pathname) {
  if (pathname === '/' || pathname === '/index.html') return 60; // 含注入数据，短缓存
  return 300;
}

// 首屏数据注入：把 KV 里的链接与设置写进 HTML，首访无需等 /api/links
// （原逻辑 HTML 到达后必须等 API 才渲染，实测空窗 600~1300ms）
async function injectBoot(html, env) {
  let links = DEFAULT_LINKS;
  let settings = DEFAULT_SETTINGS;
  try {
    if (env.NAV_LINKS) {
      const [rawLinks, rawSettings] = await Promise.all([
        env.NAV_LINKS.get('links'),
        env.NAV_LINKS.get('settings')
      ]);
      const parsedLinks = rawLinks ? JSON.parse(rawLinks) : null;
      const parsedSettings = rawSettings ? JSON.parse(rawSettings) : null;
      if (Array.isArray(parsedLinks)) links = parsedLinks;
      if (parsedSettings && typeof parsedSettings === 'object') settings = parsedSettings;
    }
  } catch (e) {
    console.warn('[Worker] 首屏数据注入失败，用默认值:', e.message);
  }
  // 转义 < 防止数据里出现 </script> 提前闭合（JSON 内 < 转 \u003c 仍合法）
  const boot = JSON.stringify({ links, settings }).replace(/</g, '\\u003c');
  // CSP 阻止 Cloudflare 自动注入的 Web Analytics beacon：它是 type=module（defer 语义），
  // 实测其加载完成时刻正是 DCL 触发点，白占首访 1.2~1.3s。
  // 仅限定 script-src（不影响 img/font/connect），放行同源与内联脚本。
  const csp = '<meta http-equiv="Content-Security-Policy" content="script-src \'self\' \'unsafe-inline\'">';
  return html
    .replace('</head>', '<script>window.__BOOT__=' + boot + '</script></head>')
    .replace('<head>', '<head>' + csp);
}

async function serveAsset(request, env, pathname, method) {
  if (isBlocked(pathname)) return new Response('Not Found', { status: 404 });
  const assets = resolveAssets(env);
  if (!assets) return new Response('Not Found', { status: 404 });
  if (method !== 'GET') return assets.fetch(request);

  const cache = caches.default;
  const cacheKey = new Request(new URL(pathname, request.url).toString(), { method: 'GET' });

  const hit = await cache.match(cacheKey);
  if (hit) return hit;

  const response = await assets.fetch(request);
  if (response.status !== 200 && !(response.status >= 300 && response.status < 400)) return response;

  const isHtml = pathname === '/' || pathname === '/index.html';
  let body = response.body;
  if (isHtml && response.status === 200) {
    body = await injectBoot(await response.text(), env);
  }

  // ASSETS 响应头不可变，必须 new Response 包一层才能改
  const cached = new Response(body, response);
  cached.headers.set('Cache-Control', 'public, max-age=' + assetsTtl(pathname));
  if (isHtml) cached.headers.delete('Content-Length'); // 注入后长度变化
  try { await cache.put(cacheKey, cached.clone()); } catch (e) { /* 缓存失败不影响响应 */ }
  return cached;
}

export default {
  async fetch(request, env) {
    // 命中的 /api/ 路由（含 OPTIONS 预检）由内核直接返回；未命中返回 null
    const apiResponse = await handleApi({ request, env, runtime: 'cloudflare' });
    if (apiResponse) return apiResponse;

    const { pathname } = new URL(request.url);
    if (pathname.startsWith('/api/')) return notFound();
    return serveAsset(request, env, pathname, request.method);
  }
};
