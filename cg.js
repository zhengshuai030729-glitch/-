/** * 51吃瓜（51cg）· movie-plugin/2 custom 协议 * ============================================================ * 非苹果 CMS，自建主题（Typecho Mirages 系），全站走 HTML 解析， * 插件对站点零知识：选择器 / 路由 / 播放器 / 解密算法全部写在本文件里。 * * 路由（2026-12 实测，域名会换，base 在导入后可在插件管理里改）： * 最新流 GET /page/{n}/ 首页分页，n=1 时用 / * 分类 GET /category/{slug}/{n}/ n=1 时省略分页段 * 搜索 GET /search/{关键词}/{n}/ 唯一能正确翻页的搜索入口 * 文章 GET /archives/{id}/ dplayer 的 data-config 里是真实 m3u8 * * 列表卡片：<article> 内 * itemprop="url mainEntityOfPage" content="/archives/数字/" * itemprop="headline" 标题 * x-bg-loader-url / z-bg-loader-url 封面（AES-128-CBC 加密二进制，不是明文图） * * 封面：站点图片字节是 AES-128-CBC 密文（Content-Type: binary/octet-stream）， * <image src> 直连必裂。这里用 ctx.http 的 binary 通道拿无损 base64 密文， * 在插件内手写 AES 解密（沙箱放行 Uint8Array/位运算，无 crypto 全局）， * 再转 data: URI 塞进 poster。列表只解首屏若干张，避免超请求预算 / 内存。 * * 播放：文章页每个 <div class="dplayer" data-config='{...}'> 一个播放项， * config.video.url / config.video_h265.url 为带时效 auth_key 的 m3u8。 * * 沙箱约束：单文件自包含，不引用任何外部模块，也不碰浏览器宿主全局； * HTML 用正则解析（ctx.dom 不可用时也能跑），网络只能走 ctx.http。 */

var DEFAULT_BASE = "https://51cg5.com";
var UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

/* 封面 AES-128-CBC 参数（UTF-8 字符串当 key/iv，各 16 字节），站点固定 */
var IMG_KEY_STR = "f5d965df75336270";
var IMG_IV_STR = "97b60394abc2fbe1";
var COVER_LIMIT = 9; // 列表每次最多解密的封面数（控请求预算：1 HTML + 9 图 ≪ 30）
var COVER_CONCURRENCY = 4; // 封面解密并发
var COVER_CACHE_MAX = 40; // 顶层封面缓存条目上限

/* ============================ 纯工具 ============================ */

function txt(v) {
  return v === null || v === undefined ? "" : String(v).trim();
}

/** 数字 / 命名 HTML 实体解码 */
function decodeEntities(s) {
  if (s === null || s === undefined) return "";
  return String(s)
    .replace(/&#x([0-9a-f]+);/gi, function (m, h) {
      var cp = parseInt(h, 16);
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    })
    .replace(/&#(\d+);/g, function (m, d) {
      var cp = parseInt(d, 10);
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    })
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ");
}

function toHttps(url) {
  return url ? String(url).replace(/^http:\/\//i, "https://") : "";
}

function isHttp(url) {
  return /^https?:\/\/[^\s]+$/i.test(txt(url));
}

function numericId(id) {
  var raw = txt(id);
  if (!raw) return "";
  if (/^\d+$/.test(raw)) return raw;
  var m = raw.match(/\/archives\/(\d+)\//);
  return m ? m[1] : raw;
}

/** ASCII 字符串 → 字节数组（key/iv 都是纯 ASCII） */
function asciiBytes(str) {
  var s = String(str);
  var out = new Array(s.length);
  for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

/* ===================== 纯 JS AES-128-CBC + Base64 ===================== */
/* 只用 Math / 位运算 / 普通数组，沙箱完全放行；已与 node:crypto 逐字节对标 */

var SBOX = [
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe,
  0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4,
  0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7,
  0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3,
  0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09,
  0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3,
  0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe,
  0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
  0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92,
  0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c,
  0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19,
  0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
  0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2,
  0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5,
  0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
  0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
  0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86,
  0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e,
  0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
  0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];
var INV_SBOX = [
  0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81,
  0xf3, 0xd7, 0xfb, 0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e,
  0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23,
  0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e, 0x08, 0x2e, 0xa1, 0x66,
  0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25, 0x72,
  0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65,
  0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46,
  0x57, 0xa7, 0x8d, 0x9d, 0x84, 0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a,
  0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c, 0x1e, 0x8f, 0xca,
  0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91,
  0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6,
  0x73, 0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8,
  0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f,
  0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2,
  0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4, 0x1f, 0xdd, 0xa8,
  0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
  0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93,
  0xc9, 0x9c, 0xef, 0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb,
  0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61, 0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6,
  0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];
var RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
var B64_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function gmul(a, b) {
  var p = 0;
  for (var i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    var hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

function keyExpansion(key) {
  var w = new Array(44);
  for (var i = 0; i < 4; i++)
    w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
  for (var j = 4; j < 44; j++) {
    var t = w[j - 1].slice();
    if (j % 4 === 0) {
      t = [t[1], t[2], t[3], t[0]];
      for (var k = 0; k < 4; k++) t[k] = SBOX[t[k]];
      t[0] ^= RCON[j / 4 - 1];
    }
    w[j] = w[j - 4].map(function (x, idx) {
      return x ^ t[idx];
    });
  }
  return w;
}

function addRoundKey(s, w, round) {
  for (var c = 0; c < 4; c++) {
    for (var r = 0; r < 4; r++) s[c * 4 + r] ^= w[round * 4 + c][r];
  }
}

function invSubBytes(s) {
  for (var i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]];
}

function invShiftRows(s) {
  var o = s.slice();
  for (var r = 0; r < 4; r++) {
    for (var c = 0; c < 4; c++) s[c * 4 + r] = o[((c - r + 4) % 4) * 4 + r];
  }
}

function invMixColumns(s) {
  for (var c = 0; c < 4; c++) {
    var i = c * 4;
    var a = s.slice(i, i + 4);
    s[i] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
    s[i + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
    s[i + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
    s[i + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
  }
}

function decryptBlock(block, w) {
  var s = block.slice();
  addRoundKey(s, w, 10);
  for (var round = 9; round >= 1; round--) {
    invShiftRows(s);
    invSubBytes(s);
    addRoundKey(s, w, round);
    invMixColumns(s);
  }
  invShiftRows(s);
  invSubBytes(s);
  addRoundKey(s, w, 0);
  return s;
}

/** AES-128-CBC 解密 + PKCS7 去填充，输入/输出均为字节数组 */
function aesCbcDecrypt(cipher, key, iv) {
  var w = keyExpansion(key);
  var plain = [];
  var prev = iv;
  for (var off = 0; off + 16 <= cipher.length; off += 16) {
    var dec = decryptBlock(cipher.slice(off, off + 16), w);
    for (var i = 0; i < 16; i++) plain.push(dec[i] ^ prev[i]);
    prev = cipher.slice(off, off + 16);
  }
  var pad = plain.length ? plain[plain.length - 1] : 0;
  if (pad > 0 && pad <= 16) plain.splice(plain.length - pad, pad);
  return plain;
}

/** base64 字符串 → 字节数组（自写表，不依赖 atob，兼容旧 WebView） */
function b64Decode(str) {
  var s = String(str || "").replace(/[^A-Za-z0-9+/]/g, "");
  var eq = (String(str || "").match(/=+$/) || [""])[0].length;
  var bytes = [];
  for (var i = 0; i < s.length; i += 4) {
    var n =
      (B64_ALPHABET.indexOf(s[i]) << 18) |
      (B64_ALPHABET.indexOf(s[i + 1] || "A") << 12) |
      (B64_ALPHABET.indexOf(s[i + 2] || "A") << 6) |
      B64_ALPHABET.indexOf(s[i + 3] || "A");
    bytes.push((n >> 16) & 255, (n >> 8) & 255, n & 255);
  }
  return eq ? bytes.slice(0, bytes.length - eq.length) : bytes;
}

/** 字节数组 → base64（分段也安全，纯字符串拼接） */
function b64Encode(bytes) {
  var out = "";
  for (var i = 0; i < bytes.length; i += 3) {
    var b0 = bytes[i];
    var b1 = i + 1 < bytes.length ? bytes[i + 1] : null;
    var b2 = i + 2 < bytes.length ? bytes[i + 2] : null;
    out += B64_ALPHABET.charAt(b0 >> 2);
    out += B64_ALPHABET.charAt(((b0 & 3) << 4) | (b1 === null ? 0 : b1 >> 4));
    out +=
      b1 === null
        ? "="
        : B64_ALPHABET.charAt(((b1 & 15) << 2) | (b2 === null ? 0 : b2 >> 6));
    out += b2 === null ? "=" : B64_ALPHABET.charAt(b2 & 63);
  }
  return out;
}

/** 按文件头判断是不是图片，顺便返回 MIME */
function imageMime(bytes) {
  if (!bytes || bytes.length < 4) return "";
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return "image/jpeg";
  if (
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  )
    return "image/png";
  if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46)
    return "image/gif";
  if (
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45
  )
    return "image/webp";
  return "";
}

var IMG_KEY_BYTES = asciiBytes(IMG_KEY_STR);
var IMG_IV_BYTES = asciiBytes(IMG_IV_STR);

/* 顶层封面缓存：存 Promise 实现单飞，跨方法复用，避免同一图重复解密 */
var coverCache = new Map();

/** * 取一张加密封面 → data URI。 * binary 通道拿无损密文 → AES 解密 → 魔数校验 → base64 → dataUri。 * 任何失败都返回 ''，让页面回退占位图，绝不把加密 URL 留给 <image>。 */
async function decodeCover(ctx, url) {
  var u = toHttps(txt(url));
  if (!isHttp(u)) return "";
  if (coverCache.has(u)) return coverCache.get(u);

  var task = (async function () {
    try {
      var b64 = await ctx.http.get(u, {
        binary: true,
        timeout: 15000,
        headers: { Referer: ctx.plugin.base + "/" },
      });
      var cipher = b64Decode(b64);
      if (!cipher.length || cipher.length % 16 !== 0) return "";
      var plain = aesCbcDecrypt(cipher, IMG_KEY_BYTES, IMG_IV_BYTES);
      var mime = imageMime(plain);
      if (!mime) return "";
      var outB64 = b64Encode(plain);
      if (ctx.util && typeof ctx.util.dataUri === "function")
        return ctx.util.dataUri(outB64, mime);
      return "data:" + mime + ";base64," + outB64;
    } catch (e) {
      return "";
    }
  })();

  coverCache.set(u, task);
  task.then(function (v) {
    if (!v) coverCache.delete(u);
    else if (coverCache.size > COVER_CACHE_MAX) {
      var oldest = coverCache.keys().next().value;
      if (oldest !== undefined) coverCache.delete(oldest);
    }
  });
  return task;
}

/** 给列表批量补封面：只解前 COVER_LIMIT 张，受限并发；其余 poster 留空走占位图 */
async function fillPosters(ctx, list) {
  var targets = [];
  for (var i = 0; i < list.length && targets.length < COVER_LIMIT; i++) {
    var cover = list[i].raw && list[i].raw.cover;
    if (cover) targets.push(list[i]);
  }
  if (!targets.length) return;
  var queue = targets.slice();
  var workers = new Array(Math.min(COVER_CONCURRENCY, queue.length))
    .fill(0)
    .map(async function () {
      while (queue.length) {
        var m = queue.shift();
        if (!m) break;
        var uri = await decodeCover(ctx, m.raw.cover);
        if (uri) m.poster = uri;
      }
    });
  await Promise.all(workers);
}

/* ============================ 分类 ============================ */

var FALLBACK_CATEGORIES = [
  { id: "wpcz", name: "今日吃瓜" },
  { id: "cbdj", name: "AI成人短剧" },
  { id: "mrds", name: "每日大赛" },
  { id: "whhj", name: "网黄合集" },
  { id: "mrdg", name: "吃瓜榜单" },
  { id: "qghj", name: "瓜友点播" },
  { id: "rdsj", name: "热门大瓜" },
  { id: "bkdg", name: "必看大瓜" },
  { id: "ysyl", name: "成人视频" },
  { id: "lldd", name: "伦理道德" },
  { id: "gcjq", name: "国产视频" },
  { id: "thjx", name: "探花精选" },
  { id: "xsxy", name: "学生校园" },
  { id: "whhl", name: "网红黑料" },
  { id: "snsn", name: "骚男骚女" },
  { id: "whmx", name: "明星爆料" },
  { id: "hwcg", name: "海外吃瓜" },
  { id: "rrcg", name: "人人吃瓜" },
  { id: "ldcg", name: "领导干部" },
  { id: "jpll", name: "软萌甜妹" },
  { id: "sjb", name: "竞技吃瓜" },
  { id: "qubk", name: "吃瓜看戏" },
  { id: "dcbq", name: "擦边撩骚" },
  { id: "cgxw", name: "吃瓜新闻" },
  { id: "51djc", name: "51原创短剧" },
  { id: "yczq", name: "原创博主" },
];

function parseNavCategories(html) {
  var seen = {};
  var list = [];
  var re =
    /<a[^>]+href="(?:https?:\/\/[^"]*)?\/category\/([a-z0-9_-]+)\/?"[^>]*>([\s\S]*?)<\/a>/gi;
  var m;
  while ((m = re.exec(String(html)))) {
    var slug = txt(m[1]);
    var name = decodeEntities(m[2].replace(/<[^>]+>/g, "").replace(/\s+/g, ""));
    if (!slug || !name || seen[slug]) continue;
    seen[slug] = true;
    list.push({ id: slug, name: name });
  }
  return list;
}

/* ============================ 列表解析 ============================ */

function parseArticles(html) {
  var items = [];
  var chunks = String(html)
    .split(/<article\b/i)
    .slice(1);
  for (var i = 0; i < chunks.length; i++) {
    var a = chunks[i];
    var urlM = a.match(/itemprop="url mainEntityOfPage"\s+content="([^"]+)"/i);
    if (!urlM) continue;
    var url = decodeEntities(urlM[1]);
    var idM = url.match(/\/archives\/(\d+)\//);
    var titleM =
      a.match(/itemprop="headline"[^>]*>([^<]+)</i) ||
      a.match(/<h2[^>]*itemprop="headline"[^>]*>([^<]+)</i);
    var coverM = a.match(/(?:z|x)-bg-loader-url="([^"]+)"/i);
    items.push({
      id: idM ? idM[1] : "",
      title: decodeEntities(((titleM && titleM[1]) || "").trim()),
      url: url,
      cover: coverM ? decodeEntities(coverM[1]) : "",
    });
  }
  return items;
}

function parseCardPage(html, page) {
  var src = String(html || "");
  var infoM = src.match(/class="page-info"[^>]*>\s*(\d+)\s*\/\s*(\d+)/i);
  var totalPages = infoM ? Math.max(1, parseInt(infoM[2], 10) || 1) : 1;
  var hasMore = page < totalPages;

  var items = parseArticles(src);
  if (items.length) return { items: items, hasMore: hasMore };

  var fallback = [];
  var re =
    /<a[^>]+href="([^"]*\/archives\/\d+\/)"[^>]*>[\s\S]{0,2000}?itemprop="headline"[^>]*>([^<]+)</gi;
  var m;
  while ((m = re.exec(src)) && fallback.length < 60) {
    var u = decodeEntities(m[1]);
    var idM2 = u.match(/\/archives\/(\d+)\//);
    fallback.push({
      id: idM2 ? idM2[1] : "",
      title: decodeEntities(m[2].trim()),
      url: u,
      cover: "",
    });
  }
  return {
    items: fallback,
    hasMore: hasMore || (fallback.length > 0 && totalPages <= 1),
  };
}

/** * 列表项 → 统一 Movie。 * 加密封面 URL 不放 poster（直连会裂图），暂存 raw.cover，由 fillPosters 解密后回填。 */
function toMovie(item, sourceName) {
  return {
    id: item.id || "",
    title: item.title || "未知影视",
    poster: "",
    typeName: "",
    source: sourceName || "",
    raw: { url: item.url || "", cover: toHttps(item.cover || "") },
  };
}

/* ============================ 文章页 / 播放 ============================ */

function parsePlayers(html) {
  var episodes = [];
  var seen = {};
  var tagRe = /<div\s+class="dplayer"\s+([^>]*)>/gi;
  var m;
  var no = 0;
  while ((m = tagRe.exec(String(html)))) {
    no++;
    var attrs = m[1];
    var cfgM = attrs.match(/data-config='([^']+)'/i);
    if (!cfgM) continue;
    var cfg;
    try {
      cfg = JSON.parse(cfgM[1]);
    } catch (e) {
      continue;
    }
    var hls =
      cfg.video && typeof cfg.video.url === "string" ? cfg.video.url : "";
    var h265 =
      cfg.video_h265 && typeof cfg.video_h265.url === "string"
        ? cfg.video_h265.url
        : "";
    var tM = attrs.match(/data-video_title="([^"]*)"/i);
    var title = tM ? decodeEntities(tM[1]) : no > 1 ? "第" + no + "集" : "正片";
    var url = toHttps(hls || h265);
    var key = String(url || "")
      .split(/[?#]/)[0]
      .replace(/\/+$/, "");
    if (!key || seen[key] || !isHttp(url)) continue;
    seen[key] = true;
    episodes.push({ title: title, url: url });
  }
  return episodes;
}

/** 文章页标题 / 简介 / 标签 / 真封面（og:image 是默认社交图，不能用） */
function parseArticleMeta(html) {
  var src = String(html || "");
  var title = "";
  var h1 =
    src.match(/<h1[^>]*itemprop="name headline"[^>]*>([\s\S]*?)<\/h1>/i) ||
    src.match(/<meta[^>]*itemprop="headline"[^>]*content="([^"]+)"/i);
  if (h1) title = decodeEntities(h1[1].replace(/<[^>]+>/g, "").trim());

  var desc = "";
  var og =
    src.match(/<meta[^>]+property="og:description"[^>]*content="([^"]*)"/i) ||
    src.match(/<meta[^>]+name="description"[^>]*content="([^"]*)"/i);
  if (og) desc = decodeEntities(og[1].trim());

  // 真封面：itemprop=image，与列表 x-bg-loader-url 同源加密图
  var image = "";
  var imgM =
    src.match(/<meta[^>]+itemprop="image"[^>]*content="([^"]+)"/i) ||
    src.match(/<meta[^>]+content="([^"]+)"[^>]*itemprop="image"/i);
  if (imgM) image = toHttps(decodeEntities(imgM[1].trim()));

  var genres = [];
  var tagM = src.match(/data-video_tag_name="([^"]*)"/i);
  if (tagM) {
    genres = decodeEntities(tagM[1])
      .split(/[,，/、]/)
      .map(function (s) {
        return s.trim();
      })
      .filter(Boolean)
      .slice(0, 4);
  }
  var typeName = "";
  var typeM = src.match(/data-video_type_name="([^"]*)"/i);
  if (typeM) typeName = decodeEntities(typeM[1].trim());

  return {
    title: title,
    description: desc,
    genres: genres,
    typeName: typeName,
    image: image,
  };
}

/* ============================ 插件注册 ============================ */

TJMoviePlugin({
  meta: {
    schema: "movie-plugin/2",
    id: "cg-51",
    name: "51吃瓜",
    protocol: "custom",
    base: DEFAULT_BASE,
    version: "2.1.0",
    description:
      "51cg HTML 解析：最新/分类/搜索翻页 + 文章页 m3u8，AES 加密封面插件内解密",
    request: {
      headers: {
        "User-Agent": UA,
        Accept:
          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9",
      },
      timeout: 15000,
      minInterval: 200,
    },
  },

  async categories(ctx) {
    var cached = ctx.cache.get("cats");
    if (cached) return cached;
    var list = [];
    try {
      var home = await ctx.http.get("/", {
        headers: { Referer: ctx.plugin.base + "/" },
      });
      list = parseNavCategories(home);
    } catch (e) {
      ctx.log("首页分类导航抓取失败，使用内置分类：" + txt(e && e.message));
    }
    if (!list.length)
      list = FALLBACK_CATEGORIES.map(function (c) {
        return { id: c.id, name: c.name };
      });
    ctx.cache.set("cats", list, 30 * 60 * 1000);
    return list;
  },

  async categoryList(ctx, args) {
    var page = Math.max(1, parseInt((args && args.page) || 1, 10) || 1);
    var slug = txt(args && args.categoryId);
    var url;
    var referer;
    if (!slug || slug === "all" || slug === "latest") {
      url = page <= 1 ? "/" : "/page/" + page + "/";
      referer = ctx.plugin.base + "/";
    } else {
      url =
        page <= 1
          ? "/category/" + slug + "/"
          : "/category/" + slug + "/" + page + "/";
      referer = ctx.plugin.base + "/category/" + slug + "/";
    }
    var html = await ctx.http.get(url, { headers: { Referer: referer } });
    var parsed = parseCardPage(html, page);
    if (!parsed.items.length) {
      throw new Error(
        "分类「" +
          (slug || "最新") +
          "」第 " +
          page +
          " 页没有解析到内容，站点结构可能已变更"
      );
    }
    var list = parsed.items.map(function (it) {
      return toMovie(it, ctx.plugin.name);
    });
    await fillPosters(ctx, list);
    return { list: list, hasMore: parsed.hasMore };
  },

  async search(ctx, args) {
    var keyword = txt(args && args.keyword);
    if (!keyword) return { list: [], hasMore: false };
    var page = Math.max(1, parseInt((args && args.page) || 1, 10) || 1);
    var enc = encodeURIComponent(keyword);
    var url =
      page <= 1 ? "/search/" + enc + "/" : "/search/" + enc + "/" + page + "/";
    var html = await ctx.http.get(url, {
      headers: { Referer: ctx.plugin.base + "/" },
    });
    var parsed = parseCardPage(html, page);
    var list = parsed.items.map(function (it) {
      return toMovie(it, ctx.plugin.name);
    });
    await fillPosters(ctx, list);
    return { list: list, hasMore: parsed.hasMore };
  },

  async detail(ctx, args) {
    var id = numericId(args && args.id);
    if (!id) throw new Error("缺少影视 id");
    var html = await ctx.http.get("/archives/" + id + "/", {
      headers: { Referer: ctx.plugin.base + "/" },
    });
    if (!html || html.length < 200) {
      throw new Error("文章页内容为空或被拦截：/archives/" + id + "/");
    }

    var meta = parseArticleMeta(html);
    var players = parsePlayers(html);

    var movie = {
      id: id,
      title: meta.title || ctx.plugin.name,
      poster: "",
      typeName: meta.typeName,
      genres: meta.genres,
      description: meta.description,
      source: ctx.plugin.name,
    };
    // 详情页只解一张真封面，预算无忧
    if (meta.image) {
      var uri = await decodeCover(ctx, meta.image);
      if (uri) movie.poster = uri;
    }
    if (players.length) {
      movie.playSources = [
        {
          name: ctx.plugin.name,
          total: players.length,
          episodes: players.map(function (ep, i) {
            return { index: i + 1, title: ep.title, url: ep.url };
          }),
        },
      ];
    }
    ctx.cache.set("article:" + id, html, 20 * 60 * 1000);
    return movie;
  },

  async episodes(ctx, args) {
    var id = numericId(args && args.id);
    if (!id) throw new Error("缺少影视 id");
    var html = await ctx.cache.get("article:" + id);
    if (!html) {
      html = await ctx.http.get("/archives/" + id + "/", {
        headers: { Referer: ctx.plugin.base + "/" },
      });
      ctx.cache.set("article:" + id, html, 20 * 60 * 1000);
    }
    var players = parsePlayers(html);
    if (!players.length) {
      throw new Error("该文章没有解析到视频播放项（可能是纯图文帖），id=" + id);
    }
    var list = players.map(function (ep, i) {
      return { index: i + 1, title: ep.title, url: ep.url };
    });
    return {
      total: list.length,
      list: list,
      lines: [{ id: "0", name: ctx.plugin.name, total: list.length }],
    };
  },

  async playUrl(ctx, args) {
    var id = numericId(args && args.id);
    if (!id) throw new Error("缺少影视 id");
    var index = Math.max(1, parseInt((args && args.index) || 1, 10) || 1);
    var cacheKey = "url:" + id + ":" + index;
    var hit = ctx.cache.get(cacheKey);
    if (hit) return hit;

    var html = await ctx.cache.get("article:" + id);
    if (!html) {
      html = await ctx.http.get("/archives/" + id + "/", {
        headers: { Referer: ctx.plugin.base + "/" },
      });
      ctx.cache.set("article:" + id, html, 20 * 60 * 1000);
    }
    var players = parsePlayers(html);
    var target = players[index - 1];
    if (!target || !isHttp(target.url)) {
      throw new Error(
        "第 " + index + " 集没有可用地址（视频可能已下架或鉴权过期），id=" + id
      );
    }
    ctx.cache.set(cacheKey, target.url, 10 * 60 * 1000);
    return target.url;
  },
});
