// ===== 统一存储抽象（唯一来源，三平台共用）=====
// 固定优先级：Cloudflare/EdgeOne KV → ESA Blob（binding）→ EdgeOne Blob（SDK）
// 与 OpenList-Worker 的 auto 探测同思路，但这里不做成可配置项，避免环境变量膨胀。
//
// 为什么必须做接口校验（isKvLike / isBlobLike）：环境变量可能只是「绑定名」字符串，
// 直接当绑定用会得到 "xxx.get is not a function"。属性访问包 try 是为了防御异常 getter。

function hasMethod(obj, name) {
  try {
    return !!obj && typeof obj === 'object' && typeof obj[name] === 'function';
  } catch (e) {
    return false;
  }
}

function isKvLike(x) {
  return hasMethod(x, 'get') && hasMethod(x, 'put');
}

// ESA Blob 用 put，EdgeOne Blob SDK 用 set —— 两者都认
function isBlobLike(x) {
  return hasMethod(x, 'get') && (hasMethod(x, 'put') || hasMethod(x, 'set'));
}

function firstValid(candidates, predicate) {
  for (const c of candidates) {
    try {
      if (predicate(c)) return c;
    } catch (e) { /* 跳过 */ }
  }
  return null;
}

// ===== 驱动 1：KV =====
// Cloudflare: env.NAV_LINKS（binding）；EdgeOne: 绑定变量名注入的全局 NAV_LINKS
function getKvBinding(context) {
  const env = (context && context.env) || {};
  const candidates = [env.NAV_LINKS];
  try {
    if (typeof NAV_LINKS !== 'undefined') candidates.push(NAV_LINKS);
  } catch (e) { /* 全局未声明 */ }
  return firstValid(candidates, isKvLike);
}

// 保留旧的导出名，health 端点与外部排查仍在用
export function getKV(context) {
  return getKvBinding(context);
}

// ===== 驱动 2：ESA Blob（阿里云边缘加速，binding 形态）=====
function getEsaBlobBinding(context) {
  const env = (context && context.env) || {};
  const candidates = [env.ESA_BLOB];
  try {
    if (typeof ESA_BLOB !== 'undefined') candidates.push(ESA_BLOB);
  } catch (e) { /* 全局未声明 */ }
  return firstValid(candidates, isBlobLike);
}

// ===== 驱动 3：EdgeOne Blob（腾讯云，SDK 形态）=====
// 动态 import：Cloudflare 上没有这个包，静态导入会导致打包失败。
// EdgeOne 运行时若不支持解析 npm 包，这里同样失败并降级 —— 属预期行为。
async function getEdgeOneBlobStore(namespace) {
  try {
    // 用变量形式做动态 import：让打包器无法静态解析，从而不在 Cloudflare 构建期报错。
    // Cloudflare 没有这个包 → 运行时 import 失败 → catch 降级；EdgeOne 有则正常使用。
    const pkgName = '@edgeone/' + 'pages-blob';
    const mod = await import(/* @vite-ignore */ pkgName);
    if (!mod || typeof mod.getStore !== 'function') return null;
    const store = mod.getStore(namespace || 'default');
    return isBlobLike(store) ? store : null;
  } catch (e) {
    return null;
  }
}

// ===== 统一适配层：对外只有 get / put / delete / driver =====
function wrapKv(kv) {
  return {
    driver: 'kv',
    async get(key) {
      const v = await kv.get(key);
      return v == null ? null : String(v);
    },
    async put(key, value) {
      await kv.put(key, value);
    },
    async delete(key) {
      if (hasMethod(kv, 'delete')) await kv.delete(key);
    }
  };
}

function wrapEsaBlob(blob) {
  return {
    driver: 'esa-blob',
    async get(key) {
      const obj = await blob.get(key);
      if (!obj) return null;
      // ESA Blob 返回对象，需 .text()；若已是字符串则直接用
      if (typeof obj.text === 'function') return await obj.text();
      return String(obj);
    },
    async put(key, value) {
      await blob.put(key, value);
    },
    async delete(key) {
      await blob.delete(key);
    }
  };
}

function wrapEdgeOneBlob(store) {
  return {
    driver: 'edgeone-blob',
    async get(key) {
      const v = await store.get(key);
      if (v == null) return null;
      return typeof v === 'string' ? v : JSON.stringify(v);
    },
    async put(key, value) {
      // EdgeOne SDK 的写入方法是 set，不是 put（与 KV/ESA 不同）
      if (hasMethod(store, 'set')) await store.set(key, value);
      else await store.put(key, value);
    },
    async delete(key) {
      await store.delete(key);
    }
  };
}

// ===== 对外入口：按固定优先级探测，全不可用时返回 null =====
export async function getStore(context) {
  const kv = getKvBinding(context);
  if (kv) return wrapKv(kv);

  const esa = getEsaBlobBinding(context);
  if (esa) return wrapEsaBlob(esa);

  const eo = await getEdgeOneBlobStore();
  if (eo) return wrapEdgeOneBlob(eo);

  return null;
}
