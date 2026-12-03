#!/usr/bin/env node
// ===== 构建脚本 =====
// 唯一来源：shared/core.js（平台无关逻辑）+ shared/api.js（业务内核）+ shared/frontend.js（浏览器公共层）
// 产物：
//   - edge-functions/api/[[default]].js（EdgeOne Makers 单文件函数，内核内联）
//   - index.html / admin.html 的 @inject:frontend-common 注入区
// Cloudflare 侧不再生成产物：_worker.js 手写薄入口，直接 import shared/*.js。
// 产物已提交入库，部署时无需构建；修改 shared/* 后必须运行：node scripts/build.js
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const SHARED = path.join(ROOT, 'shared');

// EdgeOne 只支持单文件函数：去掉 import/export 语法后把源文件拼成一个模块。
// 产物末行由本脚本补 export default onRequest，故这里全部剥离即可。
function stripModuleSyntax(source) {
  return source
    .replace(/^import\s+.*$/gm, '')
    .replace(/^export\s+default\s+/gm, '')
    .replace(/^export\s+(?=async\s+function|function|class|const|let|var)/gm, '')
    .replace(/^export\s*\{[^}]*\}\s*;?[ \t]*$/gm, '');
}

// ===================== EdgeOne 产物 =====================
const EDGEONE_ROUTER = `
export default async function onRequest(context){
  const r = await handleApi({ ...context, runtime: 'edgeone' });
  if(r) return r;
  return new Response(JSON.stringify({error:'Not Found'}),{status:404,headers:{'Content-Type':'application/json; charset=UTF-8','Access-Control-Allow-Origin':'*'}});
}
`;

function buildEdgeOne() {
  const core = stripModuleSyntax(fs.readFileSync(path.join(SHARED, 'core.js'), 'utf8'));
  // EdgeOne 的构建器能静态解析包名，故把源里的「变量形式动态 import」
  // 换成字符串形式（Cloudflare 侧仍需变量形式，避免打包器尝试解析而失败）
  const storage = stripModuleSyntax(fs.readFileSync(path.join(SHARED, 'storage.js'), 'utf8'))
    .replace(
      /const pkgName = '@edgeone\/' \+ 'pages-blob';\s*\n\s*const mod = await import\(\/\* @vite-ignore \*\/ pkgName\);/,
      "const mod = await import('@edgeone/pages-blob');"
    );
  const api = stripModuleSyntax(fs.readFileSync(path.join(SHARED, 'api.js'), 'utf8'));
  const header =
    `// EdgeOne Makers Edge Function —— 路由 /api/*\n` +
    `// EdgeOne 单文件函数不支持 import，故 shared/{core,storage,api}.js 去模块语法后内联于此。\n` +
    `// 本文件由 scripts/build.js 生成，请勿手改；修改源后运行：node scripts/build.js\n`;

  const outPath = path.join(ROOT, 'edge-functions', 'api', '[[default]].js');
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, header + '\n' + core + '\n' + storage + '\n' + api + EDGEONE_ROUTER);
  console.log('生成: edge-functions/api/[[default]].js');
}

// ===================== 前端公共层注入 =====================
// 把 shared/frontend.js 注入 index.html / admin.html 的 @inject 标记处。
// 内联而非外链：applyTheme 必须在首屏渲染前执行，外链会延迟导致主题闪白。
const FRONTEND_SRC = path.join(SHARED, 'frontend.js');
const PAGES = ['index.html', 'admin.html'];
const INJECT_MARK = '/* @inject:frontend-common';

function injectFrontend() {
  const snippet = fs.readFileSync(FRONTEND_SRC, 'utf8').trimEnd();
  for (const page of PAGES) {
    const file = path.join(ROOT, page);
    const html = fs.readFileSync(file, 'utf8');
    const markerLine = html.split('\n').find((line) => line.trim().startsWith(INJECT_MARK));
    if (!markerLine) {
      console.warn(`跳过 ${page}：未找到注入标记`);
      continue;
    }
    // 用「标记行 + 源码」替换「标记行 + 旧内容」；标记行保留作为下次定位锚点
    const startIdx = html.indexOf(markerLine);
    const endIdx = html.indexOf('</script>', startIdx);
    if (endIdx < 0) {
      console.warn(`跳过 ${page}：注入区未闭合`);
      continue;
    }
    fs.writeFileSync(file, html.slice(0, startIdx) + markerLine + '\n' + snippet + '\n' + html.slice(endIdx));
    console.log('注入: ' + page);
  }
}

buildEdgeOne();
injectFrontend();
console.log('\n完成：EdgeOne 产物 + 前端公共层注入（源：shared/core.js、shared/api.js、shared/frontend.js）');
