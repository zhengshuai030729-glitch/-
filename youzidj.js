TJMoviePlugin({
  meta: {
    schema: 'movie-plugin/2',
    id: 'youzidj',
    name: '柚子短剧',
    protocol: 'custom',
    base: 'https://youzidj.com',
    version: '1.0.1',
    description: '柚子短剧：支持分类/标签浏览、搜索、详情、选集与播放地址',
    request: {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36',
        'Referer': 'https://youzidj.com/',
        'Origin': 'https://youzidj.com',
        'Sec-Fetch-Site': 'same-origin',
        'Sec-Fetch-Mode': 'cors',
        'Sec-Fetch-Dest': 'empty',
        'Accept': 'application/json'
      },
      timeout: 20000,
      minInterval: 200
    }
  },

  async categories() {
    var main = [
      { id: 'cat:cultivation', name: '修仙' },
      { id: 'cat:wealthy-family', name: '豪门' },
      { id: 'cat:urban', name: '都市' },
      { id: 'cat:costume', name: '古装' },
      { id: 'cat:family-ethics', name: '家庭伦理' },
      { id: 'cat:martial-arts', name: '武侠' },
      { id: 'cat:campus', name: '校园' },
      { id: 'hot', name: '柚子热播' },
      { id: 'latest', name: '柚子上新' },
      { id: 'serial', name: '柚子连载' },
      { id: 'ai-face-swap', name: 'AI换脸' },
      { id: 'ai-adult', name: 'AI成人视频' },
      { id: 'ai-adult-remix', name: '柚子魔改' }
    ]
    var tags = [
      ['apocalypse', '末日'], ['chong-sheng', '重生'], ['chuan-yue', '穿越'], ['feng-man', '丰满'],
      ['fu-chou', '复仇'], ['fu-nu', '父女'], ['hou-gong', '后宫'], ['hou-ru', '后入'],
      ['hu-shi', '护士'], ['jiao-shi', '教师'], ['jie-di', '姐弟'], ['jie-fu', '姐夫'],
      ['ju-ru', '巨乳'], ['kong-jie', '空姐'], ['kou-jiao', '口交'], ['lei-si', '蕾丝'],
      ['lu-mao', '绿帽'], ['luo-li', '萝莉'], ['mei-hei', '媚黑'], ['meng-chong', '萌宠'],
      ['ming-xing', '明星'], ['mi-shu', '秘书'], ['mu-zi', '母子'], ['nan-tong', '男同'],
      ['ni-xi', '逆袭'], ['nu-pu', '女仆'], ['qiang-jian', '强奸'], ['qi-huan', '奇幻'],
      ['qun-jiao', '群交'], ['ren-qi', '人妻'], ['romance', '情感'], ['shi-sheng', '师生'],
      ['shu-nu', '熟女'], ['tiao-jiao', '调教'], ['tou-qing', '偷情'], ['wang-hong', '网红'],
      ['xiang-cun', '乡村'], ['xiong-mei', '兄妹'], ['xi-tong', '系统'], ['xuan-yi', '悬疑'],
      ['yan-she', '颜射'], ['yi-neng', '异能'], ['yu-jie', '御姐'], ['zi-wei', '自慰']
    ].map(function (pair) {
      return { id: 'tag:' + pair[0], name: pair[1] }
    })
    return main.concat([{ id: 'tags', name: '标签', children: tags }])
  },

  async categoryList(ctx, args) {
    var categoryId = String((args && args.categoryId) || '')
    var page = Number((args && args.page) || 1)
    if (categoryId === 'tags') return { list: [], hasMore: false }

    // 频道/排序/魔改：直接抓取网页分页
    if (categoryId === 'hot' || categoryId === 'latest' || categoryId === 'serial' || categoryId === 'ai-face-swap' || categoryId === 'ai-adult' || categoryId === 'ai-adult-remix') {
      var pathMap = {
        'hot': '/dramas/page/' + page + '/?sort=popular',
        'latest': '/dramas/page/' + page + '/',
        'serial': '/dramas/page/' + page + '/?sort=latest',
        'ai-face-swap': '/ai-face-swap/page/' + page + '/',
        'ai-adult': '/ai-adult/page/' + page + '/',
        'ai-adult-remix': '/ai-adult/remix/page/' + page + '/'
      }
      var p = pathMap[categoryId]
      var html = await ctx.http.get(p)
      var list = parseCards(ctx, html)
      // 简单分页：按卡片数判断是否还有下一页
      var hasMore = list.length >= 15
      return { list: list, hasMore: hasMore }
    }

    var url = '/api/catalogue/browse?page=' + encodeURIComponent(page)
    if (categoryId.indexOf('cat:') === 0) {
      url += '&category=' + encodeURIComponent(categoryId.slice(4))
    } else if (categoryId.indexOf('tag:') === 0) {
      url += '&tag=' + encodeURIComponent(categoryId.slice(4))
    } else if (categoryId) {
      url += '&category=' + encodeURIComponent(categoryId)
    }

    var html = await ctx.http.get(url)
    return { list: parseCards(ctx, html), hasMore: parseHasMore(ctx, html) }
  },

  async search(ctx, args) {
    var keyword = String((args && args.keyword) || '')
    var page = Number((args && args.page) || 1)
    var url = '/api/catalogue/search?q=' + encodeURIComponent(keyword) + '&page=' + encodeURIComponent(page)
    var html = await ctx.http.get(url)
    return { list: parseCards(ctx, html), hasMore: parseHasMore(ctx, html) }
  },

  async detail(ctx, args) {
    var id = String((args && args.id) || '')
    if (!id) throw new Error('缺少影视 id')
    var html = await ctx.http.get('/dramas/' + encodeURIComponent(id) + '/')
    var doc = ctx.dom.load(html)
    var title = ''
    if (doc) title = ctx.dom.text(ctx.dom.one(doc, 'h1'))
    if (!title) {
      var m = html.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i)
      if (m) title = ctx.util.text(m[1])
    }
    if (!title) throw new Error('详情页未解析到标题')

    var poster = ''
    if (doc) poster = ctx.dom.attr(doc, 'meta[property="og:image"]', 'content')
    if (!poster) {
      var pm = html.match(/"image"\s*:\s*"([^"]+)"/i)
      if (pm) poster = pm[1].replace(/\\u002F/g, '/')
    }

    var year = ''
    var ym = html.match(/发布年份[\s\S]{0,120}?(\d{4})/i)
    if (ym) year = ym[1]

    var area = ''
    var am = html.match(/语言[\s\S]{0,80}?([\u4e00-\u9fa5]{2,8})/i)
    if (am) area = am[1]

    var genres = []
    var gm = html.match(/\/tags\/[a-z0-9-]+\/"[^>]*>\s*<span>([^<]+)<\/span>/gi)
    if (gm) {
      gm.forEach(function (item) {
        var mm = item.match(/<span>([^<]+)<\/span>/i)
        if (mm && genres.indexOf(mm[1].trim()) < 0) genres.push(mm[1].trim())
      })
    }

    var description = ''
    var dm = html.match(/剧情简介[\s\S]{0,40}([\s\S]{0,500})/i)
    if (dm) description = ctx.util.text(dm[1]).slice(0, 300)

    return {
      id: id,
      title: title,
      poster: ctx.util.abs(poster),
      year: year,
      area: area,
      typeName: '',
      genres: genres.slice(0, 4),
      description: description
    }
  },

  async episodes(ctx, args) {
    var id = String((args && args.id) || '')
    if (!id) throw new Error('缺少影视 id')
    var html = await ctx.http.get('/dramas/' + encodeURIComponent(id) + '/')
    var list = []
    var re = /\/dramas\/[^/]+\/season-(\d+)\/episode-(\d+)\//gi
    var m
    while ((m = re.exec(html)) !== null) {
      var index = Number(m[2])
      if (!list.some(function (x) { return x.index === index })) {
        list.push({ index: index, title: '第' + index + '集', episodeId: m[0] })
      }
    }
    list.sort(function (a, b) { return a.index - b.index })
    if (!list.length) throw new Error('没有解析到播放列表（页面结构可能变化）')
    return {
      total: list.length,
      list: list,
      lines: [{ id: '0', name: '默认线路', total: list.length }]
    }
  },

  async playUrl(ctx, args) {
    await ensureSession(ctx)
    var id = String((args && args.id) || '')
    var index = Number((args && args.index) || 1)
    var episodeId = String((args && args.episodeId) || '')
    var key = 'url:' + id + ':' + index
    var cached = ctx.cache.get(key)
    if (cached) return cached

    var pagePath = episodeId
    if (!pagePath || pagePath.indexOf('/dramas/') !== 0) {
      pagePath = '/dramas/' + encodeURIComponent(id) + '/season-1/episode-' + encodeURIComponent(index) + '/'
    }
    var page = await ctx.http.get(pagePath, { headers: { 'Referer': ctx.plugin.base + '/dramas/' + id + '/', 'Origin': ctx.plugin.base, 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document', 'Accept': 'text/html' } })

    var videoId = ''
    var vm = page.match(/data-video="([0-9a-f-]{36})"/i)
    if (vm) videoId = vm[1]
    if (!videoId) throw new Error('播放页未找到视频标识')

    var apiPath = '/api/playback/' + encodeURIComponent(videoId) + '?mode=mse'
    var data = await ctx.http.json(apiPath, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Referer': ctx.plugin.base + pagePath, 'Origin': ctx.plugin.base, 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Dest': 'empty', 'Accept': 'application/json' },
      data: {}
    })
    if (!data || !data.url) throw new Error('播放接口未返回地址')

    var url = ctx.util.abs(data.url)
    if (!/^https?:/i.test(url)) throw new Error('解析出的地址不是 http(s)：' + url)
    ctx.cache.set(key, url, 15 * 60 * 1000)
    // 播放器随后会调 playHeaders：按媒体地址记本集页面，
    // 这样预取下一集（prefetchNext）改写 play-referer 也不会污染当前集的 Referer
    ctx.cache.set('ref:' + url, ctx.plugin.base + pagePath, 15 * 60 * 1000)
    ctx.cache.set('play-referer', ctx.plugin.base + pagePath, 15 * 60 * 1000)
    return url
  },

  /**
   * 播放器请求头
   * ------------------------------------------------------------
   * 站点在 /api/playback 下发的 eden_play_{vid} / eden_free_play_{vid}
   * 是 Path=/media/{vid}/ 的 HttpOnly cookie，必须按媒体地址匹配才会带上。
   * 框架默认的 playHeaders 不传 url，snapshot() 只按 base 的 '/' 取 cookie，
   * 正好漏掉这两个 → 播放器 403。这里显式传 args.url 让 Cookie 齐全。
   */
  async playHeaders(ctx, args) {
    var mediaUrl = String((args && args.url) || '')
    var referer = ctx.cache.get('ref:' + mediaUrl) || ctx.cache.get('play-referer') || (ctx.plugin.base + '/')
    return ctx.http.snapshot({
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36',
      'Referer': referer,
      'Origin': ctx.plugin.base
    }, mediaUrl || ctx.plugin.base + '/')
  }
})

function parseCards(ctx, html) {
  var doc = ctx.dom.load(html)
  var rows = doc ? ctx.dom.all(doc, '.drama-card') : []
  var list = rows.map(function (el) {
    var link = ctx.dom.one(el, 'a.home-drama-card-link')
    if (!link) link = ctx.dom.one(el, 'a[aria-label^="查看详情"]')
    var href = ctx.dom.attr(link || el, 'href')
    var id = ''
    var m = href && String(href).match(/\/dramas\/([^/]+)\/?/)
    if (m) id = m[1]

    var title = ''
    if (link) title = ctx.dom.attr(link, 'aria-label')
    if (title) title = String(title).replace(/^查看详情：/, '')
    if (!title) title = ctx.dom.text(ctx.dom.one(el, '.drama-card-title'))
    if (!title) title = ctx.dom.text(ctx.dom.one(el, '.drama-card-copy'))

    var img = ctx.dom.one(el, 'img.drama-poster-image')
    var poster = ''
    if (img) poster = ctx.dom.attr(img, 'data-image-src|src')

    var remarks = ctx.dom.text(ctx.dom.one(el, '.home-card-episodes-long'))
    if (!remarks) remarks = ctx.dom.text(ctx.dom.one(el, '.home-card-episodes'))

    return {
      id: id || String(href || ''),
      title: title || '未知影视',
      poster: ctx.util.abs(poster),
      remarks: remarks
    }
  }).filter(function (item) { return !!item.id && !!item.title })
  if (list.length) return list
  return parseCardsFallback(ctx, html)
}

/** 无 DOMParser（部分原生 WebView / 测试环境）时的正则兜底 */
function parseCardsFallback(ctx, html) {
  var source = String(html || '')
  var out = []
  var re = /<article\b[^>]*class="[^"]*drama-card[^"]*"[^>]*>([\s\S]*?)<\/article>/gi
  var block
  while ((block = re.exec(source)) !== null) {
    var body = block[1]
    var href = ctx.dom.regex(body, /href="(\/dramas\/[^"#?]+)"/i)
    var m = href && href.match(/\/dramas\/([^/]+)\/?/)
    if (!m) continue
    var title = ctx.dom.regex(body, /aria-label="([^"]*)"/i)
    if (title) title = title.replace(/^查看详情：/, '')
    if (!title) title = ctx.util.text(ctx.dom.regex(body, /class="[^"]*drama-card-title[^"]*"[^>]*>([\s\S]*?)<\//i))
    if (!title) title = ctx.util.text(ctx.dom.regex(body, /class="[^"]*drama-card-copy[^"]*"[^>]*>([\s\S]*?)<\//i))
    var poster = ctx.dom.regex(body, /data-image-src="([^"]+)"/i)
    var remarks = ctx.util.text(ctx.dom.regex(body, /class="[^"]*home-card-episodes-long[^"]*"[^>]*>([\s\S]*?)<\//i))
    out.push({
      id: m[1],
      title: title || '未知影视',
      poster: ctx.util.abs(poster),
      remarks: remarks
    })
  }
  return out
}

function parseHasMore(ctx, html) {
  var doc = ctx.dom.load(html)
  if (!doc) return parseHasMoreFallback(html)
  var meta = ctx.dom.one(doc, '[data-browse-response]')
  if (!meta) meta = ctx.dom.one(doc, '[data-pages]')
  if (!meta) return parseHasMoreFallback(html)
  var pages = Number(ctx.dom.attr(meta, 'data-pages'))
  var page = Number(ctx.dom.attr(meta, 'data-page'))
  if (!pages) return parseHasMoreFallback(html)
  if (!page) page = 1
  return page < pages
}

function parseHasMoreFallback(html) {
  var source = String(html || '')
  var pages = Number((source.match(/data-pages="(\d+)"/i) || [])[1])
  var page = Number((source.match(/data-page="(\d+)"/i) || [])[1]) || 1
  return !!pages && page < pages
}

async function ensureSession(ctx) {
  // 只给 playUrl 用：age-confirmation 种 eden_age_v2，bootstrap 建访客号种 eden_account。
  // 两个接口幂等，重跑无副作用；jar 由 runtime 跨方法共享，后续 playHeaders 才拿得到 cookie。
  var sh = { 'Content-Type': 'application/json', 'Referer': ctx.plugin.base + '/', 'Origin': ctx.plugin.base, 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Dest': 'empty', 'Accept': 'application/json' }
  try { await ctx.http.post('/api/account/age-confirmation', null, { headers: sh }) } catch (e) { /* noop */ }
  try { await ctx.http.post('/api/account/bootstrap', {}, { headers: sh }) } catch (e) { /* noop */ }
}
