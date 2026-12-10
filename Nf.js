/** * 南瓜电影（v.vcinema.cn）· movie-plugin/2 * ============================================================ * 站点是 Nuxt 前端 + open-web-api-v2，每个接口都要带一套「签名头」， * 裸调一律返回 error_code 190410000000（安全校验失败）。 * * 逆向要点（本文件已全部实现）： * 1) 令牌：GET https://oauth-api.vcinema.cn/apply_api_token * → content.token / content.verify_info，约 1 小时有效 * 2) 签名： * qs = action&api_version&app_version&cid&device_id&format& * platform_name&session_id&signature_nonce&timestamp&user_id（顺序固定） * msg = METHOD & %2F & encodeURIComponent(qs) * sig = base64(HMAC-SHA1(msg, token + '&'))，再 encodeURIComponent * **action 只放路径，不能带 query**（带 query 必被打回安全校验失败， * 实测踩过：get_filtrate_v2?user_type= 就是这么挂的） * **请求体不参与签名**，所以 POST 的参数可以随意加 * 3) 搜索 / 分类浏览：POST search/get_search_result_v4 * search_key 为空串即「按条件浏览全网」，带 movie_types / movie_country / * movie_year / film_television / movie_sort 即为筛选项 * 4) 详情：GET movie/get_movie_info_by_id/v2/{movie_type}/{movie_id}/0 * 5) 季集：GET movie/get_movie_season_list/{movie_id} * 6) 播放：POST media/get_play_movie_urls_v3 * **一次请求就返回 SD/HD/FHD 三档**（未登录时通常只有 HD 有地址）， * 所以逐集取址只要 1 个请求，不用并发拉三档 * 7) 分类树：GET search/get_filtrate_v2 * * 多集处理：episodes() 只回总集数与每集的 episodeId（站点侧的 movie_id）， * 地址交给 playUrl() 一集一取，页面点哪集取哪集，集数不设上限。 */

var API_ROOT = "https://open-web-api-v2.vcinema.cn/v5.0/";
var OAUTH_ROOT = "https://oauth-api.vcinema.cn";

// 站点版本号：跟着官网前端一起变，改版后如果全网 190410000000 先怀疑这两个值
var APP_VERSION = "3.7.3";
var API_VERSION = "5.1.9";

var UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

var SITE_NAME = "南瓜电影";
var PAGE_SIZE = 30;

// 设备号：签名里的 cid / device_id 必须全程一致，插件加载时生成一次
var DEVICE_ID = makeDeviceId();

/* ============================ 摘要与编码 ============================ */

/** 字符串转字节（UTF-8） */
function strBytes(str) {
  var s = String(str == null ? "" : str);
  var out = [];
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else {
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return out;
}

/** SHA-1（按字节数组），返回 20 字节数组 */
function sha1(bytes) {
  var ml = bytes.length * 8;
  var buf = bytes.slice(0);
  buf.push(0x80);
  while (buf.length % 64 !== 56) buf.push(0);
  var hi = Math.floor(ml / 4294967296);
  buf.push(
    (hi >>> 24) & 0xff,
    (hi >>> 16) & 0xff,
    (hi >>> 8) & 0xff,
    hi & 0xff
  );
  buf.push(
    (ml >>> 24) & 0xff,
    (ml >>> 16) & 0xff,
    (ml >>> 8) & 0xff,
    ml & 0xff
  );

  var h0 = 0x67452301;
  var h1 = 0xefcdab89;
  var h2 = 0x98badcfe;
  var h3 = 0x10325476;
  var h4 = 0xc3d2e1f0;
  var w = new Array(80);

  for (var i = 0; i < buf.length; i += 64) {
    for (var j = 0; j < 16; j++) {
      var p = i + j * 4;
      w[j] =
        (buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3];
    }
    for (var k = 16; k < 80; k++) {
      var x = w[k - 3] ^ w[k - 8] ^ w[k - 14] ^ w[k - 16];
      w[k] = (x << 1) | (x >>> 31);
    }
    var a = h0,
      b = h1,
      c = h2,
      d = h3,
      e = h4;
    for (var t = 0; t < 80; t++) {
      var f, kk;
      if (t < 20) {
        f = (b & c) | (~b & d);
        kk = 0x5a827999;
      } else if (t < 40) {
        f = b ^ c ^ d;
        kk = 0x6ed9eba1;
      } else if (t < 60) {
        f = (b & c) | (b & d) | (c & d);
        kk = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        kk = 0xca62c1d6;
      }
      var tmp = (((a << 5) | (a >>> 27)) + f + e + kk + w[t]) | 0;
      e = d;
      d = c;
      c = (b << 30) | (b >>> 2);
      b = a;
      a = tmp;
    }
    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
  }

  var out = [];
  var hs = [h0, h1, h2, h3, h4];
  for (var m = 0; m < 5; m++) {
    var v = hs[m];
    out.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }
  return out;
}

/** HMAC-SHA1，返回 20 字节数组 */
function hmacSha1(keyStr, msgStr) {
  var key = strBytes(keyStr);
  if (key.length > 64) key = sha1(key);
  while (key.length < 64) key.push(0);
  var oKey = [];
  var iKey = [];
  for (var i = 0; i < 64; i++) {
    oKey.push(key[i] ^ 0x5c);
    iKey.push(key[i] ^ 0x36);
  }
  var inner = sha1(iKey.concat(strBytes(msgStr)));
  return sha1(oKey.concat(inner));
}

var B64_CHARS =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** 字节数组转 Base64（不用 btoa，APP 端 WebView 版本不可靠） */
function base64(bytes) {
  var out = "";
  for (var i = 0; i < bytes.length; i += 3) {
    var b0 = bytes[i];
    var b1 = i + 1 < bytes.length ? bytes[i + 1] : null;
    var b2 = i + 2 < bytes.length ? bytes[i + 2] : null;
    out += B64_CHARS.charAt(b0 >> 2);
    out += B64_CHARS.charAt(((b0 & 0x03) << 4) | (b1 === null ? 0 : b1 >> 4));
    out +=
      b1 === null
        ? "="
        : B64_CHARS.charAt(((b1 & 0x0f) << 2) | (b2 === null ? 0 : b2 >> 6));
    out += b2 === null ? "=" : B64_CHARS.charAt(b2 & 0x3f);
  }
  return out;
}

/* ============================ 设备号与签名 ============================ */

function randomHex(length) {
  var s = "";
  for (var i = 0; i < length; i++)
    s += Math.floor(Math.random() * 16).toString(16);
  return s;
}

/** 站点用随机串当设备号，只要求 8-4-4-4-12 十六进制形态 */
function makeDeviceId() {
  var s = randomHex(32);
  return [
    s.slice(0, 8),
    s.slice(8, 12),
    s.slice(12, 16),
    s.slice(16, 20),
    s.slice(20, 32),
  ].join("-");
}

/** * 组装签名头 * @param {string} method 'GET' / 'POST' * @param {string} action 只放路径（如 '/search/get_filtrate_v2'），禁止带 query * @param {string} token 访问令牌，申请令牌时传空串 * @param {string} verify verify_info */
function signHeaders(method, action, token, verify) {
  var timestamp = Date.now();
  var nonce = randomHex(64);
  var qs = [
    "action=" + encodeURIComponent(action),
    "api_version=" + API_VERSION,
    "app_version=" + APP_VERSION,
    "cid=" + DEVICE_ID,
    "device_id=" + DEVICE_ID,
    "format=JSON",
    "platform_name=tv-pc",
    "session_id=0",
    "signature_nonce=" + nonce,
    "timestamp=" + timestamp,
    "user_id=0",
  ].join("&");
  var msg =
    method + "&" + encodeURIComponent("/") + "&" + encodeURIComponent(qs);
  var secret = encodeURIComponent(
    base64(hmacSha1(String(token || "") + "&", msg))
  );

  return {
    timestamp: String(timestamp),
    signature_nonce: nonce,
    signature_secret: secret,
    verify_info: verify || "",
  };
}

/* ============================ 小工具 ============================ */

function safeJson(text) {
  try {
    return JSON.parse(text);
  } catch (e) {
    return null;
  }
}

function txt(value) {
  return value === null || value === undefined ? "" : String(value).trim();
}

/** 演员 / 导演 / 类型：站点用英文逗号分隔 */
function splitNames(value) {
  var s = txt(value);
  if (!s) return [];
  return s
    .split(/[,，/、]/)
    .map(function (item) {
      return item.trim();
    })
    .filter(Boolean);
}

/** 图片地址：补尺寸占位符（不填 OSS 会 400），并升级 https */
function fixPic(raw) {
  var url = txt(raw);
  if (!url) return "";
  url = url.replace(/^http:\/\//i, "https://");
  url = url.replace(/<width>/gi, "480").replace(/<height>/gi, "640");
  return url;
}

/** id 形如 "1:113050"（类型:影片ID）；兼容只给数字 */
function parseId(id) {
  var raw = txt(id);
  if (!raw) return null;
  var pos = raw.indexOf(":");
  if (pos < 0) return { type: 1, movieId: raw };
  var type = parseInt(raw.slice(0, pos), 10);
  return { type: type === 2 ? 2 : 1, movieId: raw.slice(pos + 1) };
}

function isHttp(url) {
  return /^https?:\/\/[^\s]+$/i.test(txt(url));
}

/* ============================ 网络与令牌 ============================ */

var tokenState = { value: "", verify: "", exp: 0 };

/** 申请 / 复用访问令牌（约 1 小时有效，这里留 25 分钟） */
async function ensureToken(ctx) {
  if (tokenState.value && tokenState.exp > Date.now()) return tokenState;
  var startedAt = Date.now();
  var headers = signHeaders("GET", "/apply_api_token", "", "");
  var text = await ctx.http.get(OAUTH_ROOT + "/apply_api_token", {
    headers: headers,
  });
  var data = safeJson(text);
  var content = data && data.content;
  if (!content || !content.token) {
    throw new Error(
      "获取访问令牌失败：" +
        (txt(data && (data.message || data.error_message)) ||
          "响应里没有 token")
    );
  }
  tokenState = {
    value: content.token,
    verify: txt(content.verify_info),
    exp: startedAt + 25 * 60 * 1000,
  };
  return tokenState;
}

/** 统一解析：只要 error_code 不是 0 就抛，文案带上站点原始信息 */
function unwrap(text) {
  var data = typeof text === "string" ? safeJson(text) : text;
  if (!data || typeof data !== "object") {
    throw new Error("接口返回不是 JSON（可能被风控拦截）");
  }
  var code = txt(
    data.error_code !== undefined && data.error_code !== null
      ? data.error_code
      : data.code
  );
  if (code !== "0" && code !== "0000") {
    var reason =
      txt(data.message || data.error_message || data.error_info) ||
      "error_code=" + code;
    if (code === "190410000000") {
      throw new Error(
        "安全校验失败：" + reason + "（签名算法的 action 不能带 query）"
      );
    }
    throw new Error("站点返回错误：" + reason);
  }
  return data.content;
}

/** * 带签名的接口调用 * @param {object} ctx * @param {string} method 'GET' / 'POST' * @param {string} path 'search/get_search_result_v4'（可带 query） * @param {object} [body] POST 体（不参与签名） */
async function api(ctx, method, path, body) {
  var attempt = 0;
  while (attempt < 2) {
    attempt++;
    var token = await ensureToken(ctx);
    var action = "/" + path.split("?")[0];
    var headers = signHeaders(method, action, token.value, token.verify);
    var url = API_ROOT + path;
    try {
      var text;
      if (method === "GET") {
        text = await ctx.http.get(url, { headers: headers });
      } else {
        headers["content-type"] = "application/json; charset=UTF-8";
        text = await ctx.http.post(url, JSON.stringify(body || {}), {
          headers: headers,
        });
      }
      return unwrap(text);
    } catch (e) {
      var msg = txt(e && e.message);
      // 令牌过期时站点也报安全校验失败：清掉重申请一次
      var expired =
        msg.indexOf("安全校验失败") > -1 || msg.indexOf("令牌") > -1;
      if (expired && attempt === 1) {
        tokenState = { value: "", verify: "", exp: 0 };
        continue;
      }
      throw e;
    }
  }
  return null;
}

/* ============================ 数据整形 ============================ */

/** 接口条目 → 统一 Movie（文档 4.3） */
function toMovie(raw) {
  if (!raw || !raw.movie_id) return null;
  var type = Number(raw.movie_type) === 2 ? 2 : 1;
  var score = txt(raw.movie_score);
  return {
    id: type + ":" + txt(raw.movie_id),
    title: txt(raw.movie_name) || "未知影视",
    subtitle: txt(raw.movie_title),
    poster: fixPic(
      raw.movie_image_url ||
        raw.movie_cover_image_url ||
        raw.movie_horizontal_pic_str
    ),
    year: txt(raw.movie_year),
    area: txt(raw.movie_country),
    typeName: type === 2 ? "剧集" : "电影",
    // 站点没评分时给的是 "0"，别让它变成 ★0 角标
    rating: score && score !== "0" && score !== "0.0" ? score : "",
    remarks: txt(raw.need_seed_desc_str || raw.effect_time_desc),
    cast: splitNames(raw.movie_actor),
    director: splitNames(raw.movie_director),
    description: txt(raw.movie_desc),
    source: SITE_NAME,
  };
}

/** 列表结果归一化：{ list, hasMore } */
function toList(content) {
  var arr = content && Array.isArray(content.data) ? content.data : [];
  var list = arr.map(toMovie).filter(function (item) {
    return !!item;
  });
  return {
    list: list,
    hasMore: !!arr.length && !!(content && content.next_page),
  };
}

/** * 分类 id 编码：'电影' / '电影/t:喜剧' / '电影/y:2024-2024' / '全部' * 页面只回传一个字符串，所以把「片种 + 类型 + 年份」压进这个串里。 */
function parseCategory(categoryId) {
  var raw = txt(categoryId);
  if (!raw) return { film: "", type: "", year: "" };
  var parts = raw.split("/");
  var film = parts[0] === "全部" ? "" : parts[0];
  var type = "";
  var year = "";
  for (var i = 1; i < parts.length; i++) {
    var seg = parts[i];
    if (seg.indexOf("t:") === 0) type = seg.slice(2);
    else if (seg.indexOf("y:") === 0) year = seg.slice(2);
  }
  return { film: film, type: type, year: year };
}

/** 解析季集列表 → [{index, title, episodeId}] */
function flattenEpisodes(content) {
  var seasons =
    content && Array.isArray(content.movie_season_list)
      ? content.movie_season_list
      : [];
  // 多季时集号会每季从 1 重来，平铺后必须重新编号，否则 index 撞车
  var multi = seasons.length > 1;
  var list = [];
  seasons.forEach(function (season, si) {
    var eps =
      season && Array.isArray(season.movie_series_list)
        ? season.movie_series_list
        : [];
    eps.forEach(function (ep) {
      if (!ep || !ep.movie_id) return;
      var num = Number(ep.movie_number) || list.length + 1;
      var title = txt(ep.movie_number_str) || "第" + num + "集";
      var index = num;
      if (multi) {
        index = list.length + 1;
        var seasonName =
          txt(ep.movie_season_now_number_str) ||
          txt(season.movie_season_number_str) ||
          "第" + (si + 1) + "季";
        title = seasonName + " " + title;
      }
      list.push({ index: index, title: title, episodeId: String(ep.movie_id) });
    });
  });
  return list;
}

/** 取季集（带缓存，episodes 与 playUrl 共用） */
async function loadEpisodes(ctx, movieId) {
  var key = "eps:" + movieId;
  var hit = ctx.cache.get(key);
  if (hit) return hit;
  var content = await api(ctx, "GET", "movie/get_movie_season_list/" + movieId);
  var list = flattenEpisodes(content);
  ctx.cache.set(key, list, 20 * 60 * 1000);
  return list;
}

/** 清晰度优选：站点默认档 > FHD > HD > SD */
function pickMedia(list, want) {
  var items = (Array.isArray(list) ? list : []).filter(function (item) {
    return item && isHttp(item.media_url);
  });
  if (!items.length) return "";
  var order = ["FHD", "HD", "SD"];
  var wanted = items.filter(function (item) {
    return txt(item.media_resolution) === want;
  });
  if (wanted.length) return wanted[0].media_url;
  var preferred = items.filter(function (item) {
    return Number(item.default_rate) === 1;
  });
  if (preferred.length) return preferred[0].media_url;
  items.sort(function (a, b) {
    return (
      order.indexOf(txt(a.media_resolution)) -
      order.indexOf(txt(b.media_resolution))
    );
  });
  return items[0].media_url;
}

/* ============================ 插件注册 ============================ */

TJMoviePlugin({
  meta: {
    schema: "movie-plugin/2",
    id: "vcinema",
    name: "南瓜电影",
    protocol: "custom",
    base: "https://v.vcinema.cn",
    version: "2.0.0",
    description:
      "南瓜电影：请求带 HMAC-SHA1 签名，支持分类浏览 / 搜索 / 逐集取 m3u8 直链",
    request: {
      headers: {
        "User-Agent": UA,
        "content-type": "application/json; charset=UTF-8",
        Accept: "application/json, text/plain, */*",
        Referer: "https://v.vcinema.cn/",
        format: "JSON",
        channel: "PC02",
        platform: "6",
        platform_name: "tv-pc",
        device_info: "Windows_Chrome(126.0.0.0)",
        api_version: API_VERSION,
        app_version: APP_VERSION,
        cid: DEVICE_ID,
        device_id: DEVICE_ID,
        session_id: "0",
        user_id: "0",
      },
      timeout: 15000,
      minInterval: 150,
    },
  },

  /** * 分类：从站点的筛选树动态生成，失败时退回内置三项 * 一级 = 片种（电影 / 电视剧 / 全部影视），二级 = 类型 + 近几年代 */
  async categories(ctx) {
    var cached = ctx.cache.get("cats");
    if (cached) return cached;

    var groups = {};
    try {
      var tree = await api(ctx, "GET", "search/get_filtrate_v2?user_type=");
      if (Array.isArray(tree)) {
        tree.forEach(function (group) {
          if (group && group.filtrate_catg_type) {
            groups[group.filtrate_catg_type] = group.filtrate_catg_obj || [];
          }
        });
      }
    } catch (e) {
      ctx.log("分类接口不可用，用内置分类：" + txt(e && e.message));
    }

    var types = (groups.movie_types || [])
      .map(function (o) {
        return txt(o && o.filtrate_type);
      })
      .filter(function (v) {
        return v && v !== "全部";
      });

    var years = (groups.movie_year || [])
      .map(function (o) {
        return {
          name: txt(o && o.filtrate_name),
          value: txt(o && o.filtrate_type),
        };
      })
      .filter(function (o) {
        return o.value && o.value !== "0-2030" && /^\d{4}/.test(o.value);
      })
      .slice(0, 5);

    var films = (groups.film_television || [])
      .map(function (o) {
        return txt(o && o.filtrate_type);
      })
      .filter(function (v) {
        return v && v !== "全部";
      });
    if (!films.length) films = ["电影", "电视剧"];

    var childrenOf = function (film) {
      var list = [{ id: film + "/", name: "全部" }];
      types.forEach(function (type) {
        list.push({ id: film + "/t:" + type, name: type });
      });
      years.forEach(function (year) {
        list.push({ id: film + "/y:" + year.value, name: year.name });
      });
      return list;
    };

    var out = [];
    films.forEach(function (film) {
      out.push({ id: film, name: film, children: childrenOf(film) });
    });
    out.push({ id: "全部", name: "全部影视" });

    ctx.cache.set("cats", out, 30 * 60 * 1000);
    return out;
  },

  /** 分类内容：搜索接口的「空关键词 + 筛选条件」写法 */
  async categoryList(ctx, args) {
    var spec = parseCategory(args && args.categoryId);
    var page = Math.max(0, (Number(args && args.page) || 1) - 1);
    var content = await api(ctx, "POST", "search/get_search_result_v4", { search_key: "", page_num: page, page_size: PAGE_SIZE, movie_types: spec.type, movie_country: "", movie_year: spec.year, film_television: spec.film, movie_sort: "2", });
    return toList(content);
  },

  async search(ctx, args) {
    var keyword = txt(args && args.keyword);
    if (!keyword) return { list: [], hasMore: false };
    var page = Math.max(0, (Number(args && args.page) || 1) - 1);
    var content = await api(ctx, "POST", "search/get_search_result_v4", { search_key: keyword, page_num: page, page_size: PAGE_SIZE, movie_types: "", movie_country: "", movie_year: "", film_television: "", movie_sort: "", });
    return toList(content);
  },

  async detail(ctx, args) {
    var parsed = parseId(args && args.id);
    if (!parsed) return null;
    var content = await api( ctx, "GET", "movie/get_movie_info_by_id/v2/" + parsed.type + "/" + parsed.movieId + "/0" );
    if (!content || !content.movie_id) return null;

    var movie = toMovie(content);
    var genre = txt(content.movie_category);
    // 详情页的 movie_category 是类型（悬疑），列表页的同名字段是分级（POSITIVE），要区分
    if (genre && !/^[A-Z_]+$/.test(genre)) movie.genres = splitNames(genre);
    movie.director = splitNames(content.movie_director);
    return movie;
  },

  /** 只回总集数与每集标识，地址留给 playUrl 逐集取 */
  async episodes(ctx, args) {
    var parsed = parseId(args && args.id);
    if (!parsed) throw new Error("缺少影视 id");

    var list = await loadEpisodes(ctx, parsed.movieId);
    if (!list.length) {
      // 电影没有季集结构，按「正片」单集处理
      list = [{ index: 1, title: "正片", episodeId: parsed.movieId }];
      ctx.cache.set("eps:" + parsed.movieId, list, 20 * 60 * 1000);
    }

    return {
      total: list.length,
      list: list,
      lines: [{ id: "0", name: SITE_NAME, total: list.length }],
    };
  },

  /** * 单集地址：一次请求就会带回 SD/HD/FHD 三档，挑有地址的那一档 * 未登录时多数影片只有 HD 可用，所以这里只暴露一条线路 */
  async playUrl(ctx, args) {
    var parsed = parseId(args && args.id);
    if (!parsed) throw new Error("缺少影视 id");
    var index = Number(args && args.index) || 1;
    var want = txt(args && args.resolution) || "HD";

    var cacheKey = "url:" + parsed.movieId + ":" + index;
    var hit = ctx.cache.get(cacheKey);
    if (hit) return hit;

    var episodeId = txt(args && args.episodeId);
    if (!episodeId) {
      var list = await loadEpisodes(ctx, parsed.movieId);
      var target = null;
      for (var i = 0; i < list.length; i++) {
        if (list[i].index === index) {
          target = list[i];
          break;
        }
      }
      if (!target && index === 1 && !list.length) episodeId = parsed.movieId;
      else if (target) episodeId = target.episodeId;
    }
    if (!episodeId) episodeId = parsed.movieId;

    var content = await api(ctx, "POST", "media/get_play_movie_urls_v3", { movie_id: Number(episodeId) || episodeId,
      user_id: 0,
      resolution: want,
      subtitle_type: "",
    });
    var mediaList = (content && content.movie_url_list) || [];
    var url = pickMedia(mediaList, want);

    // 万一站点这次只回了请求的那一档且是空的，再换一档试一次
    if (!url) {
      var spare = ["FHD", "HD", "SD"].filter(function (item) {
        return item !== want;
      });
      for (var k = 0; k < spare.length && !url; k++) {
        var again = await api(ctx, "POST", "media/get_play_movie_urls_v3", { movie_id: Number(episodeId) || episodeId,
          user_id: 0,
          resolution: spare[k],
          subtitle_type: "",
        });
        url = pickMedia((again && again.movie_url_list) || [], spare[k]);
      }
    }

    if (!url) {
      throw new Error(
        "第 " + index + " 集没有可用地址（可能需登录 / 已下架 / 仅试看）"
      );
    }

    url = url.replace(/^http:\/\//i, "https://");
    ctx.cache.set(cacheKey, url, 20 * 60 * 1000);
    return url;
  },
});
