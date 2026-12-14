/**
 * 橙果短剧 · movie-plugin/2  custom 协议
 * ============================================================
 * 入口：cgdj1.com（官方导航页）→ 主站 chengguodj.com（另有备用线路）
 * 接口主机：https://api2.chengguodj.com
 *
 * 逆向结论（2026-12 实测，接口不接受明文 JSON，但查询参数全在 URL 上）：
 *   1) 统一加密接口，读接口全部为 POST，请求体发空表单体即可：
 *      POST /api/v1/home
 *      POST /api/v1/dramas?page={p}&line={channel}&tag={slug}&status=&sort={hot|new|fav}
 *      POST /api/v1/search?q={kw}&page={p}
 *      POST /api/v1/tags?page={p}&page_size={n}
 *      POST /api/v1/tags/{slug}?page={p}
 *      POST /api/v1/channels/{code}?page={p}
 *      POST /api/v1/dramas/{slug}                      → 详情（含全部分集目录）
 *      POST /api/v1/dramas/{slug}/episodes/{number}    → 单集播放地址
 *   2) 响应体：{"errcode":0,"timestamp":...,"data":"<base64 密文>","sign":"..."}
 *      data = AES-128-CBC / PKCS7，key = "2acf7e91e9864673"（16 位 ASCII），
 *      iv = "1c29882d3ddfcfd6"（16 位 ASCII），解出 UTF-8 JSON：
 *      {"success":true,"data":{...}}。沙箱没有 crypto，AES 在本文件内纯 JS 实现。
 *   3) 封面图也是 AES-128-CBC 加密的二进制（不是明文图），key = "f5d965df75336270"，
 *      iv = "97b60394abc2fbe1"。必须走 binary 通道拿密文字节 → 解密 → data URI；
 *      列表只解首屏 COVER_LIMIT 张，避免撑爆请求预算（30 次 / 20 秒）。
 *   4) 分集：详情接口一次返回完整目录（number / title / web_playable），
 *      每集地址单独取：/api/v1/dramas/{slug}/episodes/{number} → data.media.source_url
 *      是带短时效 auth_key 的 m3u8。最新几集可能 web_playable=false（仅 APP 可看），
 *      这类分集在目录里直接过滤掉，不进播放列表。
 *   5) 播放地址 auth_key 时效很短，playUrl 只做 20 秒短缓存，避免点开时地址已过期。
 */

var API_BASE = 'https://api2.chengguodj.com'
var UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
	'(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'

/* 接口响应 AES-128-CBC（ASCII 16 字节 key / iv） */
var API_KEY_STR = '2acf7e91e9864673'
var API_IV_STR = '1c29882d3ddfcfd6'
/* 封面图 AES-128-CBC（ASCII 16 字节 key / iv） */
var IMG_KEY_STR = 'f5d965df75336270'
var IMG_IV_STR = '97b60394abc2fbe1'

var COVER_LIMIT = 8         // 列表每次最多解密的封面数（1 次接口 + 8 张图 ≪ 30 次预算）
var COVER_CONCURRENCY = 4   // 封面解密并发
var COVER_DEADLINE = 4500   // 封面阶段最长耗时（毫秒，从方法开始算）；到点未完成的封面走占位图
var COVER_MAX_B64 = 1200000 // 密文 base64 超过该长度（约 900 KB）的封面不解，省 CPU / 内存
var COVER_CACHE_MAX = 60    // 顶层封面 Promise 缓存条目上限

var CHANNELS = [
	{ code: 'yuanchuang', name: '橙果原创' },
	{ code: 'aiduanju', name: 'AI短剧' },
	{ code: 'zhenren', name: '真人短剧' },
	{ code: 'mogai', name: 'AI魔改' },
	{ code: 'manju', name: 'AI漫剧' }
]

var CHANNEL_NAMES = {
	yuanchuang: '橙果原创',
	aiduanju: 'AI短剧',
	zhenren: '真人短剧',
	mogai: 'AI魔改',
	manju: 'AI漫剧'
}

/* 标签接口不可用时的兜底（2026-12 实测的 15 个标签） */
var FALLBACK_TAGS = [
	{ id: 'tag:tag', name: '甜宠恋爱' },
	{ id: 'tag:xuanhuan', name: '古装玄幻' },
	{ id: 'tag:tag-d2d363', name: '乱伦精选' },
	{ id: 'tag:nixi', name: '屌丝逆袭' },
	{ id: 'tag:chuanyue', name: '穿越重生' },
	{ id: 'tag:tag-06118f', name: '虐恋情深' },
	{ id: 'tag:fuchou', name: '复仇翻盘' },
	{ id: 'tag:tianchong', name: '霸总激情' },
	{ id: 'tag:xuanyi', name: '惊悚悬疑' },
	{ id: 'tag:zhanshen', name: '末世生存' },
	{ id: 'tag:tag-88650e', name: '战神归来' },
	{ id: 'tag:tag-474939', name: '网红明星' },
	{ id: 'tag:dushi', name: '都市邻里' },
	{ id: 'tag:tag-c83717', name: '校园恋爱' },
	{ id: 'tag:tag-120544', name: '天菜男同' }
]

/* ============================ 纯工具 ============================ */

function txt(v) {
	return v === null || v === undefined ? '' : String(v).trim()
}

function toHttps(url) {
	return url ? String(url).replace(/^http:\/\//i, 'https://') : ''
}

/** ASCII 字符串 → 字节数组（key / iv 都是纯 ASCII） */
function asciiBytes(str) {
	var s = String(str)
	var out = new Array(s.length)
	for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff
	return out
}

/** 字节数组 → UTF-8 字符串（优先 TextDecoder，回退手写解码） */
function utf8Decode(bytes) {
	try {
		if (typeof TextDecoder === 'function') {
			return new TextDecoder('utf-8').decode(new Uint8Array(bytes))
		}
	} catch (e) { /* 回退手写 */ }
	var out = ''
	var i = 0
	while (i < bytes.length) {
		var c = bytes[i++]
		if (c < 0x80) {
			out += String.fromCharCode(c)
		} else if (c < 0xe0) {
			out += String.fromCharCode(((c & 0x1f) << 6) | (bytes[i++] & 0x3f))
		} else if (c < 0xf0) {
			out += String.fromCharCode(((c & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f))
		} else {
			var cp = ((c & 0x07) << 18) | ((bytes[i++] & 0x3f) << 12) |
				((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f)
			out += String.fromCodePoint(cp)
		}
	}
	return out
}

/* ===================== 纯 JS AES-128-CBC + Base64 ===================== */
/* 只用 Math / 位运算 / 普通数组，沙箱完全放行 */

var SBOX = [0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16]
var INV_SBOX = [0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d]
var RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]
var B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

function gmul(a, b) {
	var p = 0
	for (var i = 0; i < 8; i++) {
		if (b & 1) p ^= a
		var hi = a & 0x80
		a = (a << 1) & 0xff
		if (hi) a ^= 0x1b
		b >>= 1
	}
	return p
}

function keyExpansion(key) {
	var w = new Array(44)
	for (var i = 0; i < 4; i++) w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]
	for (var j = 4; j < 44; j++) {
		var t = w[j - 1].slice()
		if (j % 4 === 0) {
			t = [t[1], t[2], t[3], t[0]]
			for (var k = 0; k < 4; k++) t[k] = SBOX[t[k]]
			t[0] ^= RCON[j / 4 - 1]
		}
		w[j] = w[j - 4].map(function (x, idx) { return x ^ t[idx] })
	}
	return w
}

function addRoundKey(s, w, round) {
	for (var c = 0; c < 4; c++) {
		for (var r = 0; r < 4; r++) s[c * 4 + r] ^= w[round * 4 + c][r]
	}
}

function invSubBytes(s) {
	for (var i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]]
}

function invShiftRows(s) {
	var o = s.slice()
	for (var r = 0; r < 4; r++) {
		for (var c = 0; c < 4; c++) s[c * 4 + r] = o[((c - r + 4) % 4) * 4 + r]
	}
}

function invMixColumns(s) {
	for (var c = 0; c < 4; c++) {
		var i = c * 4
		var a = s.slice(i, i + 4)
		s[i] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9)
		s[i + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13)
		s[i + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11)
		s[i + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14)
	}
}

function decryptBlock(block, w) {
	var s = block.slice()
	addRoundKey(s, w, 10)
	for (var round = 9; round >= 1; round--) {
		invShiftRows(s)
		invSubBytes(s)
		addRoundKey(s, w, round)
		invMixColumns(s)
	}
	invShiftRows(s)
	invSubBytes(s)
	addRoundKey(s, w, 0)
	return s
}

/** AES-128-CBC 解密 + PKCS7 去填充，输入 / 输出均为字节数组 */
function aesCbcDecrypt(cipher, key, iv) {
	var w = keyExpansion(key)
	var plain = []
	var prev = iv
	for (var off = 0; off + 16 <= cipher.length; off += 16) {
		var dec = decryptBlock(cipher.slice(off, off + 16), w)
		for (var i = 0; i < 16; i++) plain.push(dec[i] ^ prev[i])
		prev = cipher.slice(off, off + 16)
	}
	var pad = plain.length ? plain[plain.length - 1] : 0
	if (pad > 0 && pad <= 16) plain.splice(plain.length - pad, pad)
	return plain
}

/** base64 字符串 → 字节数组（自写表，不依赖 atob，兼容旧 WebView） */
function b64Decode(str) {
	var s = String(str || '').replace(/[^A-Za-z0-9+/]/g, '')
	var eq = (String(str || '').match(/=+$/) || [''])[0].length
	var bytes = []
	for (var i = 0; i < s.length; i += 4) {
		var n = (B64_ALPHABET.indexOf(s[i]) << 18) |
			(B64_ALPHABET.indexOf(s[i + 1] || 'A') << 12) |
			(B64_ALPHABET.indexOf(s[i + 2] || 'A') << 6) |
			B64_ALPHABET.indexOf(s[i + 3] || 'A')
		bytes.push((n >> 16) & 255, (n >> 8) & 255, n & 255)
	}
	return eq ? bytes.slice(0, bytes.length - eq) : bytes
}

/** 字节数组 → base64（纯字符串拼接，大图也安全） */
function b64Encode(bytes) {
	var out = ''
	for (var i = 0; i < bytes.length; i += 3) {
		var b0 = bytes[i]
		var b1 = i + 1 < bytes.length ? bytes[i + 1] : null
		var b2 = i + 2 < bytes.length ? bytes[i + 2] : null
		out += B64_ALPHABET.charAt(b0 >> 2)
		out += B64_ALPHABET.charAt(((b0 & 3) << 4) | (b1 === null ? 0 : b1 >> 4))
		out += b1 === null ? '=' : B64_ALPHABET.charAt(((b1 & 15) << 2) | (b2 === null ? 0 : b2 >> 6))
		out += b2 === null ? '=' : B64_ALPHABET.charAt(b2 & 63)
	}
	return out
}

/** 按文件头判断是不是图片，顺便返回 MIME */
function imageMime(bytes) {
	if (!bytes || bytes.length < 4) return ''
	if (bytes[0] === 0xff && bytes[1] === 0xd8) return 'image/jpeg'
	if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return 'image/png'
	if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) return 'image/gif'
	if (bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
		bytes[8] === 0x57 && bytes[9] === 0x45) return 'image/webp'
	return ''
}

var API_KEY = asciiBytes(API_KEY_STR)
var API_IV = asciiBytes(API_IV_STR)
var IMG_KEY = asciiBytes(IMG_KEY_STR)
var IMG_IV = asciiBytes(IMG_IV_STR)

/* ============================ 接口层 ============================ */

/**
 * 调一次加密接口：POST 空表单体 + query 参数 → 解密 data → 返回 payload.data
 */
async function apiPost(ctx, path, params) {
	var url = API_BASE + path
	if (params) {
		var qs = []
		for (var k in params) {
			if (!Object.prototype.hasOwnProperty.call(params, k)) continue
			var v = params[k]
			if (v === undefined || v === null || v === '') continue
			qs.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(v)))
		}
		if (qs.length) url += (url.indexOf('?') >= 0 ? '&' : '?') + qs.join('&')
	}

	var text = await ctx.http.post(url, '', {
		headers: {
			'Content-Type': 'application/x-www-form-urlencoded',
			'Accept': 'application/json, text/plain, */*'
		},
		timeout: 15000
	})

	var out
	try {
		out = JSON.parse(text)
	} catch (e) {
		throw new Error('接口返回不是 JSON（可能被防火墙拦截或站点改版）')
	}
	if (!out || typeof out.data !== 'string' || !out.data) {
		throw new Error('接口响应缺少 data 密文（可能站点改版）')
	}
	var cipher = b64Decode(out.data.replace(/ /g, '+'))
	if (!cipher.length || cipher.length % 16 !== 0) throw new Error('接口响应密文长度异常')

	var payload
	try {
		payload = JSON.parse(utf8Decode(aesCbcDecrypt(cipher, API_KEY, API_IV)))
	} catch (e) {
		throw new Error('接口响应解密失败（密钥可能已更换）')
	}
	if (payload && payload.success === false) {
		var msg = (payload.error && payload.error.message) || payload.msg || payload.message || '接口返回失败'
		throw new Error(String(msg))
	}
	return payload && payload.data !== undefined ? payload.data : payload
}

/* ============================ 封面 ============================ */

var coverCache = new Map()

/**
 * 取一张封面 → data URI。站点封面是 AES-128-CBC 密文（不是明文图）。
 * binary 通道拿无损密文 → 已是图片则直接用；否则 AES 解密 → 魔数校验 → data URI。
 * 任何失败都返回 ''，让页面回退占位图，绝不把加密 URL 留给 <image>。
 */
async function decodeCover(ctx, url, timeoutMs) {
	var u = toHttps(txt(url))
	if (!/^https?:\/\//i.test(u)) return ''
	var cacheKey = 'cover:' + u
	var hit = ctx.cache.get(cacheKey)
	if (hit) return hit
	if (coverCache.has(u)) return coverCache.get(u)

	var task = (async function () {
		try {
			var b64 = await ctx.http.get(u, {
				binary: true,
				timeout: timeoutMs || 4000,
				headers: { Referer: ctx.plugin.base + '/' }
			})
			if (!b64 || b64.length > COVER_MAX_B64) return ''
			var raw = b64Decode(b64)
			if (!raw.length) return ''
			var bytes = raw
			if (!imageMime(bytes)) {
				if (bytes.length % 16 !== 0) return ''
				bytes = aesCbcDecrypt(bytes, IMG_KEY, IMG_IV)
			}
			var mime = imageMime(bytes)
			if (!mime) return ''
			var outB64 = b64Encode(bytes)
			var uri = (ctx.util && typeof ctx.util.dataUri === 'function')
				? ctx.util.dataUri(outB64, mime)
				: ('data:' + mime + ';base64,' + outB64)
			ctx.cache.set(cacheKey, uri, 5 * 60 * 1000)
			return uri
		} catch (e) {
			return ''
		}
	})()

	coverCache.set(u, task)
	task.then(function (v) {
		if (!v) {
			coverCache.delete(u)
		} else if (coverCache.size > COVER_CACHE_MAX) {
			var oldest = coverCache.keys().next().value
			if (oldest !== undefined) coverCache.delete(oldest)
		}
	})
	return task
}

/**
 * 给列表批量补封面：
 *   · 已缓存的封面直接填（不占请求预算、不受数量限制）
 *   · 未缓存的只解前 COVER_LIMIT 张，受限并发
 *   · startTs 为方法开始时间，超过 COVER_DEADLINE 就不再起新图，在途的也只再等 1.5 秒，
 *     剩余 poster 留空走占位图 —— 保住单方法 20 秒硬预算
 */
async function fillPosters(ctx, list, startTs) {
	var pending = []
	for (var i = 0; i < list.length; i++) {
		var it = list[i]
		if (!it || !it.raw || !it.raw.cover) continue
		var u = toHttps(txt(it.raw.cover))
		var hit = u ? ctx.cache.get('cover:' + u) : null
		if (hit) {
			it.poster = hit
			continue
		}
		pending.push(it)
	}
	if (!pending.length) return

	var deadline = (startTs || Date.now()) + COVER_DEADLINE
	var queue = pending.slice(0, COVER_LIMIT)
	var workers = []
	for (var w = 0; w < Math.min(COVER_CONCURRENCY, queue.length); w++) {
		workers.push((async function () {
			while (queue.length) {
				if (Date.now() >= deadline) break
				var m = queue.shift()
				if (!m) break
				var wait = Math.max(1, deadline + 1500 - Date.now())
				var uri = await Promise.race([
					decodeCover(ctx, m.raw.cover),
					new Promise(function (resolve) { setTimeout(function () { resolve('') }, wait) })
				])
				if (uri) m.poster = uri
			}
		})())
	}
	await Promise.all(workers)
}

/* ============================ 数据映射 ============================ */

function slugOf(id) {
	var s = txt(id)
	if (!s) return ''
	var m = s.match(/\/drama\/([^/?#]+)/)
	if (m) return m[1]
	return s.replace(/^\/+|\/+$/g, '')
}

function channelName(code) {
	var c = txt(code)
	return CHANNEL_NAMES[c] || c
}

function tagNames(tags) {
	var out = []
	if (!tags || !tags.length) return out
	for (var i = 0; i < tags.length; i++) {
		var t = tags[i]
		var n = typeof t === 'string' ? t : txt(t && t.name)
		if (n && out.indexOf(n) < 0) out.push(n)
	}
	return out
}

function remarksOf(status, latest, total) {
	if (status === 'completed') return total ? '全' + total + '集' : '已完结'
	if (latest > 0) return '更新至' + latest + '集'
	if (total > 0) return '共' + total + '集'
	return ''
}

/** 统一把 home / browse / search 三种形状的条目转成 Movie */
function movieFromItem(it) {
	it = it || {}
	var slug = txt(it.slug)
	if (!slug) {
		var m = txt(it.detail_route || it.route || '').match(/\/drama\/([^/?#]+)/)
		if (m) slug = m[1]
	}
	if (!slug && it.id) slug = String(it.id)

	var coverUrl = ''
	var coverEnc = false
	var cv = it.cover
	if (typeof cv === 'string') {
		coverUrl = cv
		coverEnc = it.cover_encrypted === true
	} else if (cv && typeof cv === 'object') {
		coverUrl = txt(cv.url || cv.fallback_url)
		coverEnc = cv.encrypted !== false
	}

	var status = txt(it.serial_status || it.status)
	var total = Number(it.total_episodes || it.total_episode_count || it.published_episode_count || 0) || 0
	// play_episode_number 是网页可播放的最新一集（最新一集可能仅 APP 可看），优先用它
	var latest = Number(it.play_episode_number || it.latest_episode_number || 0) || 0

	var typeName = ''
	if (it.line && it.line.name) typeName = txt(it.line.name)
	else if (it.channel) typeName = typeof it.channel === 'string' ? channelName(it.channel) : txt(it.channel.name)

	var movie = {
		id: slug,
		title: txt(it.title) || '未知影视',
		poster: '',
		remarks: remarksOf(status, latest, total),
		typeName: typeName,
		genres: tagNames(it.tags).slice(0, 4),
		raw: { cover: coverUrl, coverEnc: coverEnc }
	}
	return movie
}

function hasMoreFromPagination(p) {
	if (!p) return false
	if (p.dramas_has_more === true) return true
	var page = Number(p.page || 1) || 1
	var pages = Number(p.total_pages || p.pages || 0) || 0
	if (pages > 0) return page < pages
	return false
}

/** 按 id 取详情（含分集目录），同一影片在 detail / episodes 之间共享缓存 */
async function loadDetail(ctx, slug) {
	var cacheKey = 'detail:' + slug
	var hit = ctx.cache.get(cacheKey)
	if (hit) return hit
	var data = await apiPost(ctx, '/api/v1/dramas/' + encodeURIComponent(slug))
	if (!data || !data.slug) throw new Error('详情接口没有返回影片数据（可能站点改版）')
	ctx.cache.set(cacheKey, data, 5 * 60 * 1000)
	return data
}

/** 过滤掉 web_playable=false / action=download_app 的分集（仅 APP 可看） */
function playableEpisodes(eps) {
	var out = []
	if (!eps || !eps.length) return out
	for (var i = 0; i < eps.length; i++) {
		var ep = eps[i] || {}
		if (ep.web_playable === false || ep.action === 'download_app') continue
		out.push(ep)
	}
	return out
}

/* ============================ 插件注册 ============================ */

TJMoviePlugin({
	meta: {
		schema: 'movie-plugin/2',
		id: 'chengguodj',
		name: '橙果短剧',
		protocol: 'custom',
		base: 'https://chengguodj.com',
		version: '1.0.0',
		description: '橙果短剧（cgdj1.com 官方入口 → chengguodj.com）：分类/标签浏览、搜索、详情、分集与 m3u8 直链，接口与封面 AES 解密均在插件内实现',
		request: {
			headers: {
				'User-Agent': UA,
				'Referer': 'https://chengguodj.com/'
			},
			timeout: 15000,
			minInterval: 100
		}
	},

	async categories(ctx) {
		var list = [
			{ id: 'home', name: '首页推荐' },
			{ id: 'sort:new', name: '最新上线' },
			{ id: 'sort:hot', name: '最热' },
			{ id: 'sort:fav', name: '追剧最多' }
		]
		for (var i = 0; i < CHANNELS.length; i++) {
			list.push({ id: 'line:' + CHANNELS[i].code, name: CHANNELS[i].name })
		}

		var tagChildren = []
		try {
			var data = await apiPost(ctx, '/api/v1/tags', { page: 1, page_size: 50 })
			var items = (data && data.items) || []
			for (var j = 0; j < items.length; j++) {
				var slug = txt(items[j].slug)
				var name = txt(items[j].name)
				if (slug && name) tagChildren.push({ id: 'tag:' + slug, name: name })
			}
		} catch (e) { /* 用兜底标签 */ }
		if (!tagChildren.length) tagChildren = FALLBACK_TAGS.slice()

		list.push({ id: 'tags', name: '题材标签', children: tagChildren })
		return list
	},

	async categoryList(ctx, args) {
		var started = Date.now()
		var categoryId = txt(args && args.categoryId)
		var page = Math.max(1, parseInt((args && args.page) || 1, 10) || 1)

		var list = []
		var hasMore = false
		var data

		if (categoryId === 'home' || categoryId === '') {
			data = await apiPost(ctx, '/api/v1/home')
			var groups = []
			if (data.featured && data.featured.items) groups.push(data.featured.items)
			if (data.hot && data.hot.items) groups.push(data.hot.items)
			if (data.freshest && data.freshest.items) groups.push(data.freshest.items)
			var seen = {}
			for (var g = 0; g < groups.length; g++) {
				for (var i = 0; i < groups[g].length; i++) {
					var it = groups[g][i] || {}
					var key = txt(it.slug)
					if (!key || seen[key]) continue
					seen[key] = true
					list.push(movieFromItem(it))
				}
			}
		} else if (categoryId.indexOf('sort:') === 0) {
			data = await apiPost(ctx, '/api/v1/dramas', { page: page, sort: categoryId.slice(5) })
			list = ((data && data.items) || []).map(movieFromItem)
			hasMore = hasMoreFromPagination(data && data.pagination)
		} else if (categoryId.indexOf('line:') === 0) {
			data = await apiPost(ctx, '/api/v1/dramas', { page: page, line: categoryId.slice(5) })
			list = ((data && data.items) || []).map(movieFromItem)
			hasMore = hasMoreFromPagination(data && data.pagination)
		} else if (categoryId.indexOf('tag:') === 0) {
			data = await apiPost(ctx, '/api/v1/tags/' + encodeURIComponent(categoryId.slice(4)), { page: page })
			list = ((data && data.items) || []).map(movieFromItem)
			hasMore = hasMoreFromPagination(data && data.pagination)
		} else if (categoryId === 'tags') {
			return { list: [], hasMore: false }
		} else {
			data = await apiPost(ctx, '/api/v1/dramas', { page: page })
			list = ((data && data.items) || []).map(movieFromItem)
			hasMore = hasMoreFromPagination(data && data.pagination)
		}

		if (!list.length && page === 1) {
			throw new Error('分类「' + (categoryId || '默认') + '」第 1 页没有解析到影片（接口结构可能变化）')
		}
		await fillPosters(ctx, list, started)
		return { list: list, hasMore: hasMore }
	},

	async search(ctx, args) {
		var started = Date.now()
		var keyword = txt(args && args.keyword)
		var page = Math.max(1, parseInt((args && args.page) || 1, 10) || 1)
		if (!keyword) return { list: [], hasMore: false }

		var data = await apiPost(ctx, '/api/v1/search', { q: keyword, page: page })
		var list = ((data && data.dramas) || []).map(movieFromItem)
		var pagination = data && data.pagination
		var hasMore = hasMoreFromPagination(pagination)
		await fillPosters(ctx, list, started)
		return { list: list, hasMore: hasMore }
	},

	async detail(ctx, args) {
		var slug = slugOf(args && args.id)
		if (!slug) throw new Error('缺少影片 id')

		var data = await loadDetail(ctx, slug)
		var eps = playableEpisodes(data.episodes || [])
		var latest = 0
		for (var i = 0; i < eps.length; i++) {
			var n = Number(eps[i].number) || 0
			if (n > latest) latest = n
		}

		var poster = ''
		var cv = data.cover || {}
		if (cv.url) poster = cv.encrypted === false ? toHttps(cv.url) : await decodeCover(ctx, cv.url, 7000)

		var published = txt(data.published_at)
		return {
			id: slug,
			title: txt(data.title) || '未知影视',
			poster: poster,
			year: published.slice(0, 4),
			typeName: channelName(data.channel && data.channel.name),
			genres: tagNames(data.tags).slice(0, 4),
			remarks: remarksOf(txt(data.serial_status), latest, eps.length),
			description: txt(data.intro),
			raw: { cover: cv.url || '' }
		}
	},

	async episodes(ctx, args) {
		var slug = slugOf(args && args.id)
		if (!slug) throw new Error('缺少影片 id')

		var data = await loadDetail(ctx, slug)
		var eps = playableEpisodes(data.episodes || [])
		if (!eps.length) throw new Error('该剧暂无可播放分集（可能仅支持官方 APP 观看）')
		eps.sort(function (a, b) { return (Number(a.number) || 0) - (Number(b.number) || 0) })

		var list = eps.map(function (ep, i) {
			var num = Number(ep.number) || (i + 1)
			return {
				index: num,
				title: txt(ep.title) || ('第' + num + '集'),
				episodeId: String(num)
			}
		})
		return {
			total: list.length,
			list: list,
			lines: [{ id: '0', name: '默认线路', total: list.length }]
		}
	},

	async playUrl(ctx, args) {
		var slug = slugOf(args && args.id)
		if (!slug) throw new Error('缺少影片 id')
		var num = parseInt(txt(args && (args.episodeId || args.index)) || '', 10)
		if (!num || num < 1) num = parseInt(txt(args && args.index) || '1', 10) || 1

		var key = 'url:' + slug + ':' + num
		var cached = ctx.cache.get(key)
		if (cached) return cached

		var data
		try {
			data = await apiPost(ctx, '/api/v1/dramas/' + encodeURIComponent(slug) + '/episodes/' + num)
		} catch (e) {
			throw new Error('第' + num + '集取址失败：' + (e && e.message ? e.message : '接口异常'))
		}
		var media = data && data.media
		var url = txt(media && (media.source_url || media.h265_url))
		if (!url) throw new Error('第' + num + '集没有网页播放地址（可能仅支持官方 APP 观看）')
		if (!/^https?:\/\//i.test(url)) throw new Error('播放地址不是 http(s)：' + url)

		ctx.cache.set(key, url, 20 * 1000)
		return url
	},

	async playHeaders(ctx, args) {
		var mediaUrl = txt(args && args.url)
		return ctx.http.snapshot({
			'User-Agent': UA,
			'Referer': ctx.plugin.base + '/'
		}, mediaUrl || (ctx.plugin.base + '/'))
	}
})
