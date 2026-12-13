/* Code Flow 前端：Cytoscape 流程圖，點節點展開／收合，右側看細節與原始碼。 */
(function () {
  'use strict';

  var KIND_LABEL = {
    phase: '階段', module: '模組', library: 'Library', function: '函式', protocol: 'Protocol', ppi: 'PPI',
    guid: 'GUID', event: '事件', smi: 'SMI', pcd: 'PCD', table: '全域資料', fv: '韌體卷', more: '更多', mark: '標記'
  };
  var EDGE_LABEL = {
    contains: '包含', dispatch: '派送', next: '下一階段', entry: '進入點', calls: '呼叫', calls_via_protocol: '經 Protocol 呼叫',
    registers: '註冊 callback', notify: '通知', smi_handler: 'SMI handler', implemented_by: '實作',
    fp_assign: '函式指標', installs: '安裝', locates: '取得', depends_on: 'DEPEX', reads_pcd: '讀 PCD',
    writes_pcd: '寫 PCD', uses_table: '用到全域資料', table_fn: '表內函式', parallel: '平行／獨立',
    log_loaded: '輸出前最近載入', log_phase: 'log 中於此階段載入'
  };
  function isLogEdge(edge) { return !!LOG_EDGE_HELP[edge.data('kind')]; }
  // Lines the log player draws from timing alone, not from the index: never shown as real relations.
  var LOG_EDGE_HELP = {
    log_loaded: '索引裡找不到從開機流程走到這個函式的路徑。這條線只表示 log 印出這行之前，最近載入的是這個模組；函式不一定屬於它（可能來自共用函式庫，或別的模組註冊的 callback）。',
    log_phase: '這個模組沒有排進 dispatch 順序（例如不在任何 FV）。這條線只表示 log 在這個開機階段載入了它。'
  };
  var UNRESOLVED_REASON = {
    call_through_variable: '透過變數（函式指標）呼叫，找不到被指定的函式',
    too_many_candidates: '符合的函式太多，無法判斷是哪一個',
    static_ptr_never_set: '指標變數在建置集中從來沒有被設定',
    protocol_impl_not_found: '找不到這個 Protocol 成員的實作',
    cpp_method_not_found: '找不到對應的 C++ 方法',
    member_type_mismatch: '結構成員有被指定函式，但型別對不上',
    member_call: '透過結構成員呼叫，推不出結構型別',
    callback_is_variable: 'callback 是變數，無法確定是哪個函式',
    callback_not_found: '找不到 callback 函式',
    descriptor_not_found: '找不到 Protocol／PPI 描述結構',
    guid_not_resolved: 'GUID 解不出來',
    entry_not_found: '找不到模組進入點',
    missing_source: '原始檔不在建置集裡',
    host_unreachable: '所在的 Library 函式沒有被用到',
    guard_protocol_absent: '外層條件要求的 Protocol 在平台上不存在'
  };
  var CONFIDENCE_HELP = {
    exact: '確定：名稱或規則唯一對應。',
    rule: '規則推得：依 EDK2 慣例推出（例如 Protocol 的安裝與取得、函式指標的指定），通常可信。',
    guess: '推測：候選不只一個，或只靠名稱比對。請看下方程式碼證據再確認。'
  };

  // Quick edge filters: a few common combinations instead of ticking 14 boxes.
  var FILTER_PRESETS = {
    all: null,
    calls: ['calls', 'calls_via_protocol'],
    protocol: ['calls_via_protocol', 'installs', 'locates', 'implemented_by', 'notify', 'registers', 'depends_on', 'smi_handler']
  };
  var FILTER_KINDS = ['calls', 'calls_via_protocol', 'registers', 'notify', 'smi_handler', 'implemented_by',
    'fp_assign', 'installs', 'locates', 'depends_on', 'reads_pcd', 'writes_pcd', 'uses_table', 'table_fn'];
  var BOOT_PHASES = ['SEC', 'PEI', 'DXE', 'BDS'];
  var PHASES = BOOT_PHASES.concat('SMM');
  var NEIGHBOR_OWNER = 'neighbors:';

  var $ = function (id) { return document.getElementById(id); };
  var state = { platform: '', expandedBy: {}, expanded: {}, neighborhoods: {}, hiddenKinds: {}, hiddenConf: {}, path: [], keepPath: false,
    phase: '', span: {}, phaseStats: {}, selected: '', preview: null, indexed: false, graphQueries: false, bootPaths: false, pageSize: 10, mode: 'lane', view: 'graph' };
  var history = [], redoHistory = [], HISTORY_MAX = 40;
  var cy = null, graphEpoch = 0, pendingExpand = Object.create(null);
  var detailNode = null, detailEdge = null, detailTab = 'summary', detailRevision = 0, detailWanted = false;
  var relationPage = null, activeBulk = null, pathPanel = null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function api(path, params, body) {
    var url = path + (params ? '?' + new URLSearchParams(params).toString() : '');
    var opts = body ? { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Toolbox-Request': '1' },
      body: JSON.stringify(body) } : {};
    return fetch(url, opts).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok || j.ok === false) { throw new Error((j.error && j.error.message) || ('HTTP ' + r.status)); }
        return j;
      });
    });
  }

  function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

  // 用瀏覽器解析 Hub 的 color-mix()，並將玻璃色疊在頁面底色上，轉成 Cytoscape 可讀的不透明 RGB。
  var colorCanvas = document.createElement('canvas');
  colorCanvas.width = colorCanvas.height = 1;
  var colorContext = colorCanvas.getContext('2d', { alpha: false, willReadFrequently: true });
  function solidVar(name) {
    colorContext.fillStyle = cssVar('--tb-bg');
    colorContext.fillRect(0, 0, 1, 1);
    colorContext.fillStyle = cssVar(name);
    colorContext.fillRect(0, 0, 1, 1);
    var pixel = colorContext.getImageData(0, 0, 1, 1).data;
    return 'rgb(' + pixel[0] + ', ' + pixel[1] + ', ' + pixel[2] + ')';
  }

  // 漸層色票是用空白分開的清單，rgb(…) 裡的空白會讓 Cytoscape 讀錯：一律轉成 #rrggbb。
  function hexColor(c) {
    var m = String(c || '').match(/rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)/);
    if (!m) { return String(c || '#888888').trim(); }
    return '#' + [m[1], m[2], m[3]].map(function (v) { return ('0' + (+v).toString(16)).slice(-2); }).join('');
  }

  function graphStyle() {
    var kinds = ['phase', 'module', 'library', 'function', 'protocol', 'ppi', 'guid', 'event', 'smi', 'pcd', 'table', 'fv', 'more'];
    var text = solidVar('--tb-text'), surface = solidVar('--tb-surface'), muted = solidVar('--tb-muted');
    var style = [
      { selector: 'node', style: {
        'label': 'data(label)', 'font-size': 11, 'color': text, 'text-valign': 'center', 'text-halign': 'center',
        'text-wrap': 'wrap', 'text-max-width': 150, 'shape': 'round-rectangle', 'width': 'label', 'height': 'label',
        'padding': 8, 'background-color': surface, 'border-width': 2, 'border-color': muted,
        'font-family': cssVar('--tb-font') || 'sans-serif' } },
      { selector: 'node[?expanded]', style: { 'border-width': 3, 'background-color': solidVar('--tb-surface-2') } },
      { selector: 'node:selected', style: { 'outline-color': text, 'outline-width': 2, 'outline-offset': 3 } },
      { selector: 'node[?pinned]', style: { 'border-style': 'double', 'border-width': 5 } },
      { selector: 'edge', style: {
        'width': 1.6, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'arrow-scale': 0.9,
        'line-color': muted, 'target-arrow-color': muted, 'label': 'data(label)', 'font-size': 9,
        'color': muted, 'text-background-color': solidVar('--tb-bg'), 'text-background-opacity': 0.85,
        'text-background-padding': 2, 'text-rotation': 'autorotate', 'min-zoomed-font-size': 5.5,
        'text-opacity': 0, 'text-background-opacity': 0 } },
      // 連線文字平常不畫，滑過、選取或連到選取的節點時才顯示。
      { selector: 'edge:selected, edge.cf-hover, edge.cf-near', style: { 'text-opacity': 1, 'text-background-opacity': 0.85, 'z-index': 9 } },
      { selector: 'edge[confidence = "rule"]', style: { 'line-style': 'dashed' } },
      { selector: 'edge[confidence = "guess"]', style: { 'line-style': 'dotted', 'opacity': 0.55 } },
      { selector: 'edge:selected', style: { 'width': 3.5, 'overlay-color': cssVar('--tb-accent'), 'overlay-opacity': 0.18 } },
      { selector: '.cf-hidden, .cf-hidden-node', style: { 'display': 'none' } },
      { selector: 'edge[kind = "log_loaded"], edge[kind = "log_phase"]', style: { 'line-style': 'dashed',
        'line-dash-pattern': [2, 5], 'target-arrow-shape': 'none', 'opacity': 0.8 } },
      { selector: 'edge[kind = "dispatch"]', style: { 'line-style': 'dashed', 'line-color': cssVar('--cf-phase'),
        'target-arrow-color': cssVar('--cf-phase') } }
    ];
    kinds.forEach(function (k) {
      style.push({ selector: 'node[kind = "' + k + '"]', style: { 'border-color': cssVar('--cf-' + k) } });
    });
    style.push({ selector: 'node[kind = "phase"]', style: { 'font-size': 14, 'font-weight': 600, 'padding': 14,
      'background-color': cssVar('--cf-phase'), 'color': surface } });
    style.push({ selector: 'node[kind = "more"]', style: { 'border-style': 'dashed', 'color': muted } });
    var mark = cssVar('--cf-mark');
    style.push({ selector: 'node[kind = "mark"]', style: { 'border-style': 'dashed', 'border-width': 2, 'font-size': 12,
      'background-color': solidVar('--tb-bg'), 'border-color': mark } });
    style.push({ selector: 'node.cf-start', style: { 'border-width': 4, 'border-color': mark } });
    style.push({ selector: 'node.cf-first, node.cf-last', style: { 'border-width': 4, 'border-color': mark } });
    style.push({ selector: 'edge[kind = "next"]', style: { 'width': 2.2 } });
    style.push({ selector: 'node#phase\\:SMM', style: { 'border-style': 'dashed', 'border-width': 3, 'border-color': mark } });
    var accent = cssVar('--tb-accent');
    style.push({ selector: 'node.cf-log-seen', style: { 'border-color': mark, 'border-width': 4, 'border-style': 'dashed' } });
    style.push({ selector: 'node.cf-log-trail', style: { 'border-color': accent, 'border-width': 3 } });
    style.push({ selector: 'node.cf-log-current', style: { 'border-color': accent, 'border-width': 6, 'border-style': 'solid',
      'underlay-color': accent, 'underlay-opacity': 0.22, 'underlay-padding': 9 } });
    style.push({ selector: 'edge.cf-log-trail', style: { 'line-color': accent, 'target-arrow-color': accent, 'width': 3.2,
      'opacity': 1 } });
    style.push({ selector: 'edge[kind = "parallel"]', style: { 'line-style': 'dashed', 'target-arrow-shape': 'none' } });
    if (state.mode !== 'graph') {
      var border = solidVar('--tb-border') || muted;
      style.push({ selector: 'node', style: { 'font-size': 12, 'text-justification': 'left', 'text-max-width': 200,
        'padding': 10, 'border-width': 1, 'line-height': 1.35 } });
      kinds.forEach(function (k) {
        if (k === 'phase') { return; }
        var c = cssVar('--cf-' + k) ? solidVar('--cf-' + k) : muted;
        style.push({ selector: 'node[kind = "' + k + '"]', style: { 'background-fill': 'linear-gradient',
          'background-gradient-direction': 'to-right', 'background-gradient-stop-colors': [hexColor(c), hexColor(c), hexColor(surface), hexColor(surface)].join(' '),
          'background-gradient-stop-positions': '0% 4% 4% 100%' } });
      });
      style.push({ selector: 'node[kind = "more"], node[kind = "mark"]', style: { 'background-fill': 'solid' } });
      style.push({ selector: 'node[?expanded]', style: { 'border-width': 2 } });
      style.push({ selector: 'node[kind = "phase"]', style: { 'text-justification': 'center', 'border-width': 0 } });
      style.push({ selector: 'node.cf-start, node.cf-first, node.cf-last', style: { 'border-width': 3, 'border-color': mark } });
      style.push({ selector: 'node.cf-log-seen', style: { 'border-color': mark, 'border-width': 3, 'border-style': 'dashed' } });
      style.push({ selector: 'node.cf-log-trail', style: { 'border-color': accent, 'border-width': 3 } });
      style.push({ selector: 'node.cf-log-current', style: { 'border-color': accent, 'border-width': 5, 'border-style': 'solid' } });
      void border;
    }
    if (state.mode === 'graph') {
      // 散開: filled circles with the name underneath, straight-ish lines, like a property-graph browser.
      style.push({ selector: 'node', style: { 'shape': 'ellipse', 'width': 34, 'height': 34, 'padding': 0,
        'text-valign': 'bottom', 'text-margin-y': 5, 'text-max-width': 130, 'font-size': 10, 'border-width': 2,
        'border-color': surface, 'text-background-color': solidVar('--tb-bg'), 'text-background-opacity': 0.75,
        'text-background-padding': 1 } });
      kinds.concat(['mark']).forEach(function (k) {
        var c = cssVar('--cf-' + k);
        if (c) { style.push({ selector: 'node[kind = "' + k + '"]', style: { 'background-color': c } }); }
      });
      style.push({ selector: 'node[kind = "phase"]', style: { 'width': 64, 'height': 64, 'font-size': 13, 'color': text,
        'background-color': cssVar('--cf-phase') } });
      style.push({ selector: 'node[kind = "more"], node[kind = "mark"]', style: { 'border-style': 'dashed',
        'border-color': muted, 'width': 26, 'height': 26 } });
      style.push({ selector: 'node[?expanded]', style: { 'border-width': 4, 'border-color': text } });
      style.push({ selector: 'node.cf-start, node.cf-first, node.cf-last', style: { 'border-width': 4, 'border-color': mark } });
      style.push({ selector: 'edge', style: { 'curve-style': 'bezier', 'width': 1.3, 'arrow-scale': 0.8 } });
    }
    [['calls_via_protocol', '--cf-protocol'], ['implemented_by', '--cf-protocol'], ['installs', '--cf-protocol'],
      ['locates', '--cf-protocol'], ['notify', '--cf-event'], ['registers', '--cf-event'], ['smi_handler', '--cf-smi'],
      ['reads_pcd', '--cf-pcd'], ['writes_pcd', '--cf-pcd'], ['depends_on', '--cf-guid']].forEach(function (p) {
      var c = cssVar(p[1]);
      style.push({ selector: 'edge[kind = "' + p[0] + '"]', style: { 'line-color': c, 'target-arrow-color': c } });
    });
    return style;
  }

  // ▸ / ▾ tell at a glance whether a node's children are on the graph.
  function label(n, badge) {
    if (n.kind === 'mark' || n.kind === 'more') { return n.name; }
    if (n.kind === 'phase') {
      var size = state.phaseStats[n.name];
      return (n.expanded ? '▾ ' : '▸ ') + (n.name === 'SMM' ? 'SMM 模式（獨立）' : n.name) +
        (size ? '\n' + size.modules + ' 模組 · ' + size.functions + ' 函式' : '');
    }
    badge = badge || n.badge;
    if (n.kind === 'fv') { return (n.expanded ? '▾ ' : '▸ ') + n.name + '\n' + n.count + ' 個模組'; }
    // 卡片：第一行名稱，第二行「種類 · 模組」，種類顏色畫在左邊的色條。
    var sub = n.kind === 'function' && n.module ? ' · ' + n.module : (n.kind === 'module' && n.seq ? ' · #' + n.seq + (n.fv ? ' · ' + n.fv : '') : '');
    return (n.expanded ? '▾ ' : '▸ ') + n.name + '\n' + (KIND_LABEL[n.kind] || n.kind) + sub +
      (badge ? '\n' + badge : '');
  }

  function ownerNodeId(owner) { return owner.startsWith(NEIGHBOR_OWNER) ? owner.slice(NEIGHBOR_OWNER.length) : owner; }

  function addNode(n, expander) {
    var existing = cy.getElementById(n.id);
    if (expander && n.id !== ownerNodeId(expander)) {
      var owners = state.expandedBy[n.id] = state.expandedBy[n.id] || [];
      if (owners.indexOf(expander) < 0) { owners.push(expander); }
    }
    if (existing.nonempty()) {
      if (!expander) { existing.data('standalone', true); }
      if (n.seq && !existing.data('seq')) {
        existing.data({ seq: n.seq, fv: n.fv });
        relabel(existing);
      }
      return existing;
    }
    return cy.add({ group: 'nodes', data: Object.assign({}, n, { label: label(n), standalone: !expander }) });
  }

  function relabel(node) {
    if (node.nonempty()) { node.data('label', label(node.data())); }
  }

  function relationSites(data) {
    return data.sites || [{ at: data.at || '', code: data.code || '', confidence: data.confidence || 'exact',
      owners: data.owners || [], standalone: data.standalone !== false && !(data.owners || []).length }];
  }

  function addEdge(e, owner) {
    return mergeEdge(e.src, e.dst, e.kind, [{ at: e.at || '', code: e.code || '', confidence: e.confidence || 'exact',
      owners: owner ? [owner] : [], standalone: !owner }]);
  }

  function mergeEdge(src, dst, kind, sites) {
    var id = JSON.stringify([src, dst, kind]), edge = cy.getElementById(id);
    if (edge.empty()) {
      edge = cy.add({ group: 'edges', data: { id: id, source: src, target: dst, kind: kind, sites: [], confidence: 'exact', label: '' } });
    }
    var merged = new Map();
    edge.data('sites').concat(sites).forEach(function (site) {
      var key = JSON.stringify([site.at, site.code, site.confidence]);
      var previous = merged.get(key);
      var owners = previous ? Array.from(new Set(previous.owners.concat(site.owners))) : site.owners;
      merged.set(key, Object.assign({}, site, { owners: owners, standalone: site.standalone || !!(previous && previous.standalone) }));
    });
    edge.data('sites', Array.from(merged.values()));
    return edge;
  }

  function visibleGraph() { return cy.elements().filter(':visible'); }

  // On wide screens the detail panel sits beside the graph, so the whole canvas is visible.
  function viewWidth() { return cy.width(); }
  function viewHeight() { return cy.height() - (window.innerWidth <= 700 ? $('detail').offsetHeight : 0); }

  function fitGraph() {
    var elements = visibleGraph().not('edge[kind = "wrap"]');
    if (!elements.nodes().length) { return; }
    var bb = elements.boundingBox();
    var top = laneTop(), width = Math.max(80, viewWidth()), height = Math.max(80, viewHeight() - top);
    var zoom = Math.max(cy.minZoom(), Math.min(1.1, (width - 48) / bb.w, (height - 48) / bb.h));
    cy.viewport({ zoom: zoom, pan: { x: width / 2 - (bb.x1 + bb.x2) * zoom / 2,
      y: top + height / 2 - (bb.y1 + bb.y2) * zoom / 2 } });
  }

  // The rendered area that is not covered by the floating zoom tools or the bottom detail sheet.
  function visibleArea() {
    var tools = document.querySelector('.cf-viewport-tools');
    var bottom = viewHeight() - (tools ? tools.offsetHeight + 20 : 0);
    return { x1: 12, y1: 12 + laneTop(), x2: Math.max(60, viewWidth() - 12), y2: Math.max(60, bottom) };
  }

  // Bring an expanded node and its new children into view. Pans as little as possible; zooms out only
  // when the group does not fit, and never below a readable zoom (then the anchor end stays in view).
  function revealNodes(eles, direction) {
    eles = eles.filter(':visible');
    if (!eles.length) { return; }
    var bb = eles.boundingBox(), area = visibleArea(), zoom = cy.zoom(), pan = cy.pan();
    var aw = area.x2 - area.x1, ah = area.y2 - area.y1;
    var fit = Math.min(aw / bb.w, ah / bb.h);
    // While the log plays, the zoom is the user's (wheel / buttons): only pan, and pan at once, so a
    // running animation never snaps the zoom back between ticks.
    var playing = typeof logState !== 'undefined' && logState.play;
    if (fit < zoom && !playing) { zoom = Math.max(cy.minZoom(), Math.min(zoom, Math.max(0.5, fit))); }
    function axis(lo, hi, min, max, cur, preferEnd) {
      var a = lo * zoom + cur, b = hi * zoom + cur;
      if (b - a > max - min) { return preferEnd ? max - b + cur : min - a + cur; }
      if (a < min) { return cur + min - a; }
      if (b > max) { return cur + max - b; }
      return cur;
    }
    if (zoom !== cy.zoom()) {
      // Keep the view centre fixed while zooming out, then pan the group in.
      var cx = (area.x1 + area.x2) / 2, cyy = (area.y1 + area.y2) / 2, old = cy.zoom();
      pan = { x: cx - (cx - pan.x) * zoom / old, y: cyy - (cyy - pan.y) * zoom / old };
    }
    var next = { x: axis(bb.x1, bb.x2, area.x1, area.x2, pan.x, false),
      y: axis(bb.y1, bb.y2, area.y1, area.y2, pan.y, direction === 'in') };
    if (zoom === cy.zoom() && Math.abs(next.x - cy.pan().x) < 1 && Math.abs(next.y - cy.pan().y) < 1) { return; }
    cy.stop();
    if (playing) { cy.pan(next); return; }
    cy.animate({ zoom: zoom, pan: next }, { duration: 260, easing: 'ease-out-quad' });
  }

  function compactRanks(nodes) {
    var locked = nodes.filter(function (node) { return node.locked(); }).map(function (node) { return node.boundingBox(); });
    var ranks = new Map(), limit = Math.min(850, Math.max(355, viewWidth()));
    nodes.forEach(function (node) {
      if (node.locked()) { return; }
      var pos = node.position(), box = node.boundingBox();
      var key = Math.round(pos.y);
      if (!ranks.has(key)) { ranks.set(key, []); }
      ranks.get(key).push({ node: node, x: pos.x, w: box.w, h: box.h });
    });

    var y = 0, gap = 24;
    function packRow(row, width) {
      if (!row.length) { return; }
      var h = Math.max.apply(null, row.map(function (item) { return item.h; }));
      var bounds = { x1: -width / 2, x2: width / 2, y1: y, y2: y + h };
      var clear = false;
      while (!clear) {
        var obstruction = locked.find(function (box) {
          return box.x1 < bounds.x2 + gap && box.x2 > bounds.x1 - gap &&
            box.y1 < bounds.y2 + gap && box.y2 + gap > bounds.y1;
        });
        clear = !obstruction;
        if (obstruction) {
          bounds.y1 = obstruction.y2 + gap;
          bounds.y2 = bounds.y1 + h;
        }
      }
      var x = bounds.x1;
      row.forEach(function (item) {
        item.node.position({ x: x + item.w / 2, y: bounds.y1 + h / 2 });
        x += item.w + gap;
      });
      y = bounds.y2 + gap;
    }

    cy.batch(function () {
      Array.from(ranks.keys()).sort(function (a, b) { return a - b; }).forEach(function (rank) {
        var row = [], width = 0;
        ranks.get(rank).sort(function (a, b) { return a.x - b.x; }).forEach(function (item) {
          if (row.length && (row.length >= 5 || width + gap + item.w > limit)) {
            packRow(row, width);
            row = [];
            width = 0;
          }
          width += (row.length ? gap : 0) + item.w;
          row.push(item);
        });
        packRow(row, width);
        y += 30;
      });
    });
  }

  function layout(noFit) {
    if (state.mode === 'lane') { return laneRelayout(!noFit); }
    var opts = { name: 'dagre', rankDir: 'TB', nodeSep: 24, rankSep: 46, edgeSep: 8, animate: false, fit: false };
    if (state.mode === 'graph') {
      opts = { name: 'cose', randomize: false, animate: false, fit: false,
        nodeRepulsion: function () { return 9000; }, idealEdgeLength: function () { return 70; }, edgeElasticity: function () { return 80; },
        gravity: 0.3, numIter: 1200, nodeDimensionsIncludeLabels: true, componentSpacing: 60 };
    }
    var shown = visibleGraph().not('edge[kind = "wrap"]');
    if (!shown.nodes().length) { return; }
    var run = shown.layout(opts);
    run.one('layoutstop', function () {
      if (state.mode === 'tree') { compactRanks(shown.nodes()); }
      fitGraph();
    });
    run.run();
  }

  // Lay the visible graph out around one node: callers / users above it (tree) or on inner rings (graph),
  // what it calls below, one rank per step. Nodes not connected to it go to the right of the block.
  function centerLayout(center) {
    if (!center || center.empty()) { return; }
    if (state.mode === 'lane') {
      laneRelayout(false);
      cy.animate({ center: { eles: center } }, { duration: 260, easing: 'ease-out-quad' });
      return;
    }
    var shown = visibleGraph().not('edge[kind = "wrap"]'), edges = shown.edges();
    var level = new Map([[center.id(), 0]]), queue = [center];
    while (queue.length) {
      var n = queue.shift(), l = level.get(n.id());
      n.outgoers('edge').intersection(edges).targets().forEach(function (t) {
        if (!level.has(t.id())) { level.set(t.id(), l + 1); queue.push(t); }
      });
      n.incomers('edge').intersection(edges).sources().forEach(function (s) {
        if (!level.has(s.id())) { level.set(s.id(), l - 1); queue.push(s); }
      });
    }
    var movable = shown.nodes().filter(function (node) { return !node.locked(); });
    var origin = center.position(), x0 = origin.x, y0 = origin.y;
    if (state.mode === 'graph') {
      var far = 0;
      level.forEach(function (v) { far = Math.max(far, Math.abs(v)); });
      movable.layout({ name: 'concentric', animate: false, fit: false, minNodeSpacing: 28, startAngle: -Math.PI / 2,
        concentric: function (node) { return level.has(node.id()) ? far + 1 - Math.abs(level.get(node.id())) : 0; },
        levelWidth: function () { return 1; } }).run();
      var moved = center.position();
      movable.positions(function (node) { var p = node.position(); return { x: p.x - moved.x + x0, y: p.y - moved.y + y0 }; });
    } else {
      var stepX = 184, stepY = 104, perRow = 6, ranks = new Map(), x = {}, right = x0;
      movable.forEach(function (node) {
        if (!level.has(node.id())) { return; }
        var l = level.get(node.id());
        if (!ranks.has(l)) { ranks.set(l, []); }
        ranks.get(l).push(node);
      });
      // Rows nearest the center first, so each row can follow the order of the row it hangs from.
      var order = Array.from(ranks.keys()).sort(function (a, b) { return Math.abs(a) - Math.abs(b) || a - b; });
      var top = new Map([[0, 0]]), bottom = new Map([[0, 0]]);
      cy.batch(function () {
        order.forEach(function (l) {
          var row = ranks.get(l);
          var key = function (node) {
            if (node.same(center)) { return x0; }
            var near = node.neighborhood('node').filter(function (m) { return x[m.id()] != null && level.get(m.id()) !== l; });
            return near.length ? near.reduce(function (sum, m) { return sum + x[m.id()]; }, 0) / near.length : x0 + 1e6;
          };
          row.sort(function (a, b) { return key(a) - key(b) || String(a.data('name')).localeCompare(String(b.data('name'))); });
          if (l === 0) {
            // Keep the center node in the middle of its own row.
            row = row.filter(function (node) { return !node.same(center); });
            row.splice(Math.floor(row.length / 2), 0, center);
          }
          var lines = Math.ceil(row.length / perRow), dir = l < 0 ? -1 : 1;
          var start = l === 0 ? 0 : (dir < 0 ? top.get(l + 1) : bottom.get(l - 1)) + dir;
          for (var i = 0; i < row.length; i++) {
            var line = Math.floor(i / perRow), inLine = Math.min(perRow, row.length - line * perRow), col = i % perRow;
            var px = x0 + (col - (inLine - 1) / 2) * stepX;
            var lineIndex = l === 0 ? line : start + dir * line;
            row[i].position({ x: px, y: y0 + lineIndex * stepY });
            x[row[i].id()] = px;
            right = Math.max(right, px);
          }
          var last = l === 0 ? lines - 1 : start + dir * (lines - 1);
          if (l <= 0) { top.set(l, l === 0 ? 0 : last); }
          if (l >= 0) { bottom.set(l, last); }
        });
        // Not connected to the center: a grid to the right.
        var rest = movable.filter(function (node) { return !level.has(node.id()); });
        rest.forEach(function (node, i) {
          node.position({ x: right + stepX * (1.5 + Math.floor(i / 8)), y: y0 + (i % 8) * stepY });
        });
      });
    }
    cy.animate({ center: { eles: center } }, { duration: 260, easing: 'ease-out-quad' });
  }


  // ---- 階段泳道（0.6.0）：SEC／PEI／DXE／BDS／SMM 各一欄，沒有階段的節點跟著連到它的節點走 ----
  var LANE_ORDER = ['SEC', 'PEI', 'DXE', 'BDS', 'SMM', 'OTHER'];
  var LANE_GAP = 72, LANE_PAD = 26, LANE_CARD_GAP = 22, LANE_ROW_GAP = 30, LANE_PER_ROW = 3;
  function laneTop() { return state.mode === 'lane' && state.view !== 'chain' ? 34 : 0; }
  function laneOf(node) {
    if (node.data('kind') === 'phase') { return node.data('name'); }
    var phase = node.data('phase');
    return PHASES.indexOf(phase) >= 0 ? phase : '';
  }
  function assignLanes(nodes) {
    var lanes = new Map();
    nodes.forEach(function (n) { var l = laneOf(n); if (l) { lanes.set(n.id(), l); } });
    for (var pass = 0; pass < 6; pass++) {
      var changed = false;
      nodes.forEach(function (n) {
        if (lanes.has(n.id())) { return; }
        var from = n.incomers('node').intersection(nodes).filter(function (m) { return lanes.has(m.id()); });
        if (!from.length) { from = n.outgoers('node').intersection(nodes).filter(function (m) { return lanes.has(m.id()); }); }
        if (from.length) { lanes.set(n.id(), lanes.get(from[0].id())); changed = true; }
      });
      if (!changed) { break; }
    }
    nodes.forEach(function (n) { if (!lanes.has(n.id())) { lanes.set(n.id(), 'OTHER'); } });
    return lanes;
  }
  function laneBoxes(nodes, lanes) {
    var boxes = {};
    nodes.forEach(function (n) {
      var name = lanes.get(n.id()), b = n.boundingBox(), box = boxes[name];
      if (!box) { boxes[name] = { name: name, x1: b.x1, x2: b.x2, y1: b.y1, y2: b.y2, count: 0 }; box = boxes[name]; }
      else { box.x1 = Math.min(box.x1, b.x1); box.x2 = Math.max(box.x2, b.x2); box.y1 = Math.min(box.y1, b.y1); box.y2 = Math.max(box.y2, b.y2); }
      if (n.data('kind') !== 'phase' && n.data('kind') !== 'more' && n.data('kind') !== 'mark') { box.count++; }
    });
    return LANE_ORDER.filter(function (name) { return boxes[name]; }).map(function (name) { return boxes[name]; });
  }
  // dagre 決定上下順序，再把每個階段的節點收進自己的欄：同一層最多 3 張卡片一列，各欄從左到右排。
  function laneArrange(nodes) {
    var lanes = assignLanes(nodes), groups = {};
    nodes.forEach(function (n) {
      if (n.locked()) { return; }
      var name = lanes.get(n.id());
      (groups[name] = groups[name] || []).push(n);
    });
    var x = 0;
    cy.batch(function () {
      LANE_ORDER.forEach(function (name) {
        var list = groups[name];
        if (!list) { return; }
        var rows = [], ranks = new Map();
        var heads = list.filter(function (n) { return n.data('kind') === 'phase'; });
        if (heads.length) { rows.push(heads); }
        list.forEach(function (n) {
          if (n.data('kind') === 'phase') { return; }
          var key = Math.round(n.position('y'));
          if (!ranks.has(key)) { ranks.set(key, []); }
          ranks.get(key).push(n);
        });
        Array.from(ranks.keys()).sort(function (a, b) { return a - b; }).forEach(function (key) {
          var rank = ranks.get(key).sort(function (a, b) { return a.position('x') - b.position('x'); });
          for (var i = 0; i < rank.length; i += LANE_PER_ROW) { rows.push(rank.slice(i, i + LANE_PER_ROW)); }
        });
        var widthOf = function (row) {
          return row.reduce(function (sum, n) { return sum + n.boundingBox().w; }, 0) + LANE_CARD_GAP * (row.length - 1);
        };
        var laneW = Math.max(200, Math.max.apply(null, rows.map(widthOf)));
        var y = 0;
        rows.forEach(function (row) {
          var h = Math.max.apply(null, row.map(function (n) { return n.boundingBox().h; }));
          var cx = x + (laneW - widthOf(row)) / 2;
          row.forEach(function (n) {
            var w = n.boundingBox().w;
            n.position({ x: cx + w / 2, y: y + h / 2 });
            cx += w + LANE_CARD_GAP;
          });
          y += h + LANE_ROW_GAP;
        });
        x += laneW + LANE_GAP;
      });
    });
    invalidateLanes();
  }
  function laneRelayout(fit) {
    var shown = visibleGraph().not('edge[kind = "wrap"]');
    if (!shown.nodes().length) { drawLanes(); return; }
    var run = shown.layout({ name: 'dagre', rankDir: 'TB', nodeSep: 24, rankSep: 46, edgeSep: 8, animate: false, fit: false });
    run.one('layoutstop', function () {
      laneArrange(shown.nodes());
      if (fit) { fitGraph(); }
    });
    run.run();
  }
  // 泳道模式展開時整張重排：dagre 決定上下順序，階段節點永遠在欄頂，路徑一定由上往下。
  // 呼叫端常常先加節點、之後才補連線，所以重排延到這一輪程式跑完（連線都到齊）再做，最後把新節點帶進畫面。
  var lanePending = null;
  function lanePlace(anchor, fresh, direction) {
    if (!lanePending) {
      lanePending = { ids: [], anchor: anchor, direction: direction };
      setTimeout(function () {
        var job = lanePending;
        lanePending = null;
        if (!cy || state.mode !== 'lane') { return; }
        laneRelayout(false);
        var show = cy.collection(job.ids.map(function (id) { return cy.getElementById(id)[0]; }).filter(Boolean));
        if (job.anchor && job.anchor.nonempty() && job.anchor.inside()) { show = show.union(job.anchor); }
        if (state.selected && cy.getElementById(state.selected).nonempty()) { show = show.union(cy.getElementById(state.selected)); }
        revealNodes(show.filter(function (n) { return n.inside(); }), job.direction);
      }, 0);
    }
    fresh.forEach(function (n) { lanePending.ids.push(n.id()); });
    // 先放在錨點旁邊，重排前那一瞬間不會跑到原點。
    var at = anchor && anchor.nonempty() ? anchor.position() : null;
    if (at) { fresh.forEach(function (n, i) { n.position({ x: at.x + 30 * (i % 5), y: at.y + 90 }); }); }
  }
  var laneCache = null, laneFrame = 0;
  function invalidateLanes() { laneCache = null; scheduleLanes(); }
  function scheduleLanes() {
    if (laneFrame) { return; }
    laneFrame = requestAnimationFrame(function () { laneFrame = 0; drawLanes(); });
  }
  function drawLanes() {
    var bands = $('lanes'), heads = $('lane-heads');
    if (!cy || state.mode !== 'lane' || state.view === 'chain') {
      bands.textContent = ''; heads.textContent = ''; bands.dataset.key = ''; heads.hidden = true; return;
    }
    if (!laneCache) {
      var nodes = cy.nodes(':visible');
      laneCache = nodes.length ? laneBoxes(nodes, assignLanes(nodes)) : [];
    }
    heads.hidden = !laneCache.length;
    var w = cy.width(), zoom = cy.zoom(), pan = cy.pan(), key = laneCache.map(function (b) { return b.name + b.count; }).join();
    if (bands.dataset.key !== key) {
      bands.dataset.key = key;
      bands.innerHTML = laneCache.map(function (b) { return '<div class="cf-lane cf-lane--' + b.name + '"></div>'; }).join('');
      heads.innerHTML = laneCache.map(function (b) {
        var label = b.name === 'OTHER' ? '其他' : b.name;
        return b.name === 'OTHER' ? '<span class="cf-lane-head" data-lane="OTHER">' + label + '<span class="cf-lane-n">' + b.count + '</span></span>' :
          '<button type="button" class="cf-lane-head" data-lane="' + b.name + '" title="跳到 ' + label + ' 階段">' + label +
          '<span class="cf-lane-n">' + b.count + '</span></button>';
      }).join('');
    }
    // 相鄰兩欄的分界取中點，最左／最右欄延伸到畫布邊，整張畫布都屬於某一欄。
    laneCache.forEach(function (b, i) {
      var prev = laneCache[i - 1], next = laneCache[i + 1];
      var x1 = prev ? ((prev.x2 + b.x1) / 2) * zoom + pan.x : Math.min(0, (b.x1 - LANE_PAD) * zoom + pan.x);
      var x2 = next ? ((b.x2 + next.x1) / 2) * zoom + pan.x : Math.max(w, (b.x2 + LANE_PAD) * zoom + pan.x);
      var band = bands.children[i], head = heads.children[i];
      band.style.left = x1 + 'px'; band.style.width = Math.max(0, x2 - x1) + 'px';
      var hl = Math.max(4, Math.min(x1 + 6, x2 - 70)), hr = Math.min(w - 4, x2 - 6);
      head.style.left = hl + 'px';
      head.style.maxWidth = Math.max(0, hr - hl) + 'px';
      head.hidden = x2 < 0 || x1 > w || hr - hl < 30;
    });
  }

  function placeNear(anchor, ids, direction) {
    if (!ids.length) { return; }
    var fresh = cy.collection(ids.map(function (id) { return cy.getElementById(id)[0]; }));
    if (state.mode === 'lane') { lanePlace(anchor, fresh, direction); return; }
    var occupied = cy.nodes(':visible').not(fresh).map(function (node) { return node.boundingBox(); });
    var zoom = cy.zoom(), pan = cy.pan(), width = Math.max(180, viewWidth());
    var stepX = 184, stepY = 104;
    var cols = Math.max(1, Math.min(3, Math.floor(width / (stepX * zoom))));
    var center = anchor.nonempty() ? anchor.position() : { x: (width / 2 - pan.x) / zoom, y: (viewHeight() / 2 - pan.y) / zoom };
    var left = (-pan.x + 12) / zoom, right = (width - pan.x - 12) / zoom, span = stepX * (cols - 1);
    var start = Math.max(left + stepX / 2, Math.min(center.x - span / 2, right - stepX / 2 - span));
    // For an off-screen anchor, keep the branch near the anchor so panning still follows the edges.
    if (center.x < left || center.x > right) { start = center.x - span / 2; }
    var firstY = center.y + (anchor.nonempty() ? stepY : 0), dy = direction === 'in' ? -1 : 1;
    if (dy < 0) { firstY = center.y - stepY; }
    if (!state.phase && anchor.data('kind') === 'phase' && direction === 'out') {
      // Put phase branches beside the boot sequence, leaving SEC → BDS clear.
      var spaceLeft = center.x - left - stepX / 2, spaceRight = right - center.x - stepX / 2;
      var toRight = spaceRight > spaceLeft;
      cols = Math.max(1, Math.min(3, Math.floor(Math.max(spaceLeft, spaceRight) / stepX)));
      start = center.x + (toRight ? stepX : -stepX * cols);
      stepY = 84;
      firstY = Math.max((56 - pan.y) / zoom, center.y - stepY * Math.min(2, Math.floor((fresh.length - 1) / cols)));
    }
    // When the block of new nodes would land on drawn nodes (a busy canvas), move the whole block to the
    // right of them instead of scattering the children down the page.
    var rows = Math.ceil(fresh.length / cols), lastY = firstY + (rows - 1) * stepY * dy;
    var bandTop = Math.min(firstY, lastY) - stepY / 2, bandBottom = Math.max(firstY, lastY) + stepY / 2;
    for (var tries = 0; tries < 8; tries++) {
      var x0 = start - stepX / 2, x1 = start + stepX * (cols - 1) + stepX / 2;
      var blocking = occupied.filter(function (b) { return b.x2 > x0 && b.x1 < x1 && b.y2 > bandTop && b.y1 < bandBottom; });
      if (!blocking.length) { break; }
      start = Math.max.apply(null, blocking.map(function (b) { return b.x2; })) + stepX / 2 + 16;
    }
    var slot = 0;
    fresh.forEach(function (node) {
      var box = node.boundingBox(), x, y, hit;
      do {
        x = start + (slot % cols) * stepX;
        y = firstY + Math.floor(slot / cols) * stepY * dy;
        slot++;
        hit = occupied.some(function (other) {
          return Math.abs(x - (other.x1 + other.x2) / 2) < (box.w + other.w) / 2 + 14 &&
            Math.abs(y - (other.y1 + other.y2) / 2) < (box.h + other.h) / 2 + 14;
        });
      } while (hit);
      node.position({ x: x, y: y });
      occupied.push(node.boundingBox());
    });
  }

  // ---- 復原與重做 ----
  function snapshot() {
    return { els: JSON.parse(JSON.stringify(cy.elements().jsons())), zoom: cy.zoom(), pan: Object.assign({}, cy.pan()),
      inspect: { tab: detailTab, open: !$('detail').hidden, edge: detailEdge && detailEdge.id,
        direction: relationPage && relationPage.direction },
      st: JSON.parse(JSON.stringify({ expandedBy: state.expandedBy, expanded: state.expanded, neighborhoods: state.neighborhoods,
        path: state.path, keepPath: state.keepPath, phase: state.phase, jumpPhase: state.jumpPhase == null ? null : state.jumpPhase,
        span: state.span, selected: state.selected, preview: state.preview })),
      // The log player's own state goes with the canvas, so Undo after tidying the trail can be tidied again.
      log: { keep: $('log-keep').checked, added: Array.from(logState.added) } };
  }

  function remember(snap) {
    snap = snap || snapshot();
    // An empty canvas recorded twice in a row would just cost one more Undo press.
    var last = history[history.length - 1];
    if (!snap.els.length && last && !last.els.length) { return; }
    history.push(snap);
    if (history.length > HISTORY_MAX) { history.shift(); }
    redoHistory.length = 0;
    updateButtons();
  }

  function undo() {
    if (!history.length) { return; }
    redoHistory.push(snapshot());
    restoreSnapshot(history.pop());
  }

  function redo() {
    if (!redoHistory.length) { return; }
    history.push(snapshot());
    restoreSnapshot(redoHistory.pop());
  }

  function restoreSnapshot(snap) {
    graphEpoch++;
    pendingExpand = Object.create(null);
    cy.batch(function () {
      cy.elements().remove();
      cy.add(snap.els);
    });
    Object.assign(state, snap.st);
    if (snap.log) {
      $('log-keep').checked = snap.log.keep;
      logState.added = new Set(snap.log.added);
    }
    pref('cf.phase', state.phase);
    applyFilters();
    cy.viewport({ zoom: snap.zoom, pan: snap.pan });
    if (snap.inspect.edge && cy.getElementById(snap.inspect.edge).nonempty()) {
      inspectEdge(cy.getElementById(snap.inspect.edge));
    } else if (state.selected && (state.preview || cy.getElementById(state.selected).nonempty())) {
      select(state.selected, state.preview, { tab: snap.inspect.tab, preserveSelection: true, keepPath: snap.st.keepPath });
      if (snap.inspect.tab === 'relations' && snap.inspect.direction === 'in') { loadRelations('in'); }
    } else { clearInspector(true); }
    setInspectorOpen(snap.inspect.open);
    if (snap.st.path.every(crumbAvailable)) {
      state.path = snap.st.path;
    } else { state.keepPath = false; refreshPath(); }
    renderCrumbs();
    updateButtons();
  }

  function updateButtons() {
    updateGraphLabel();
    writeHash();
    var ready = platformStatus === 'ready' && state.indexed;
    $('btn-back').disabled = !ready || !history.length;
    $('btn-forward').disabled = !ready || !redoHistory.length;
    $('btn-unhide').disabled = !ready || !cy.nodes('.cf-hidden-node').length;
    var empty = !cy.nodes().length;
    $('btn-clear').disabled = !ready || empty;
    $('clear-hint').hidden = !empty || !ready;
    updateSelectionBar();
    Array.prototype.forEach.call(document.querySelectorAll('#phase-pick [data-phase]'), function (b) {
      var at = state.jumpPhase != null ? state.jumpPhase : state.phase;
      b.setAttribute('aria-pressed', b.dataset.phase === at ? 'true' : 'false');
      b.disabled = !ready;
    });
    refreshHitLabels();
    // 只看 <phase>: offered once a phase button jumped somewhere on a canvas that holds more than that phase.
    var only = $('btn-only-phase'), target = state.jumpPhase;
    only.hidden = !ready || !target || state.phase === target;
    only.textContent = '只看 ' + (target || '');
  }

  // ---- 開機階段畫面 ----
  function resetGraph(kept) {
    graphEpoch++;
    pendingExpand = Object.create(null);
    var elements = cy.elements();
    (kept ? elements.not(kept) : elements).remove();
    state.expandedBy = {}; state.expanded = {}; state.neighborhoods = {}; state.path = []; state.span = {};
    logState.added.clear();
    if (kept) {
      activeBulk = null;
      state.keepPath = false;
    } else { clearInspector(); }
  }

  function clearCanvas(kept) {
    if (!cy.nodes().length || (kept && (kept.empty() || cy.elements().length === 1))) { return; }
    remember();
    state.phase = '';
    state.jumpPhase = null;
    pref('cf.phase', state.phase);
    resetGraph(kept);
    if (kept) {
      kept.data({ expanded: false, standalone: true }).removeClass('cf-start cf-first cf-last').removeData('badge').select();
      relabel(kept);
      refreshPath();
      refreshInspectorActions();
      if (detailTab === 'summary') { renderSummary(); }
      else if (detailTab === 'relations' && relationPage) { renderRelations(); }
    }
    updateButtons();
  }

  // The overview shows the primary boot sequence. SMM is available separately as a module view.
  function showView(phase, keepHistory, skipExpand) {
    if (!keepHistory) { remember(); }
    state.phase = phase || '';
    state.jumpPhase = state.phase;
    pref('cf.phase', state.phase);
    resetGraph();
    if (!state.phase) {
      overviewPhases().forEach(function (p) { addNode({ id: 'phase:' + p, kind: 'phase', name: p }); });
      linkPhases();
      layout();
      applyFilters();
      updateButtons();
      renderCrumbs();
      return Promise.resolve();
    }
    addNode({ id: 'phase:' + state.phase, kind: 'phase', name: state.phase });
    markPhase();
    layout();
    applyFilters();
    updateButtons();
    renderCrumbs();
    return skipExpand ? Promise.resolve() : expand('phase:' + state.phase, 0, true);
  }


  // Phase buttons jump to a phase on the current canvas instead of starting over. Starting over (the old
  // behaviour) is Shift+click, or what happens anyway when the canvas is empty.
  function jumpToPhase(phase, only) {
    phase = phase || '';
    if (only || !cy.nodes().length) { return showView(phase); }
    remember();
    state.jumpPhase = phase;
    if (pref('cf.jumpHint') !== '1') {
      pref('cf.jumpHint', '1');
      toast('階段按鈕會在目前畫面上跳到該階段，不會清空。要只看這個階段，按旁邊的「只看」。');
    }
    if (!phase) {
      var added = [];
      overviewPhases().forEach(function (p) {
        if (cy.getElementById('phase:' + p).empty()) { added.push('phase:' + p); addNode({ id: 'phase:' + p, kind: 'phase', name: p }); }
      });
      linkPhases();
      var lead = BOOT_PHASES.map(function (p) { return cy.getElementById('phase:' + p); })
        .filter(function (n) { return added.indexOf(n.id()) < 0; })[0];
      placeNear(lead ? lead : cy.collection(), added, 'out');
      applyFilters();
      updateButtons();
      fitGraph();
      return Promise.resolve();
    }
    var id = 'phase:' + phase, node = cy.getElementById(id);
    if (node.empty()) {
      node = addNode({ id: id, kind: 'phase', name: phase });
      linkPhases();
      var neighbor = node.neighborhood('node');
      placeNear(neighbor.nonempty() ? neighbor.first() : cy.collection(), [id], 'out');
    }
    node.removeClass('cf-hidden-node');
    applyFilters();
    select(id);
    updateButtons();
    if (state.expanded[id]) { revealNodes(node.union(node.outgoers('node')), 'out'); return Promise.resolve(); }
    revealNodes(node);
    return expand(id, 0, true);
  }

  // The overview: the boot line, plus SMM (dashed, beside DXE) when the platform builds SMM modules.
  function overviewPhases() {
    var smm = state.phaseStats.SMM;
    return smm && smm.modules ? BOOT_PHASES.concat('SMM') : BOOT_PHASES;
  }

  // Connects boot phases that are both on the canvas (SEC → PEI → DXE → BDS, and DXE ┄ SMM).
  function linkPhases() {
    function both(a, b) { return cy.getElementById(a).nonempty() && cy.getElementById(b).nonempty(); }
    for (var i = 0; i < BOOT_PHASES.length - 1; i++) {
      var a = 'phase:' + BOOT_PHASES[i], b = 'phase:' + BOOT_PHASES[i + 1];
      if (both(a, b)) { addEdge({ src: a, dst: b, kind: 'next', confidence: 'exact' }); }
    }
    if (both('phase:DXE', 'phase:SMM')) { addEdge({ src: 'phase:DXE', dst: 'phase:SMM', kind: 'parallel', confidence: 'exact' }); }
  }

  // Marks where the picked phase starts (its node) and ends (a marker after the last dispatched module).
  function markPhase() {
    if (!state.phase) { return; }
    var pid = 'phase:' + state.phase, at = BOOT_PHASES.indexOf(state.phase), info = state.span[pid] || {};
    var prev = BOOT_PHASES[at - 1], next = at >= 0 && BOOT_PHASES[at + 1], smm = state.phase === 'SMM';
    var start = cy.getElementById(pid);
    if (start.empty()) { return; }
    var heading = smm ? 'SMM 系統管理模式' : state.phase + ' 開始';
    start.addClass('cf-start').data('label', (state.expanded[pid] ? '▾ ' : '▸ ') + heading + (prev ? '\n（接在 ' + prev + ' 之後）' : '') +
      (info.total != null ? '\n' + info.total + ' 個模組' : ''));
    cy.nodes('.cf-first, .cf-last').forEach(function (n) { n.removeClass('cf-first cf-last').removeData('badge'); n.data('label', label(n.data())); });
    [[info.first, 'cf-first', smm ? '▶ 第一筆' : '▶ 第一個執行'], [info.last, 'cf-last', smm ? '■ 最後一筆' : '■ 最後執行']].forEach(function (m) {
      var n = m[0] && cy.getElementById(m[0].id);
      if (n && n.nonempty()) { n.addClass(m[1]).data('badge', m[2]); n.data('label', label(n.data())); }
    });
    var endId = 'mark:end:' + state.phase;
    var name = (smm ? 'SMM 清單結尾' : state.phase + ' 結束') + (info.last ? '\n最後：' + info.last.name + (info.last.seq ? ' #' + info.last.seq : '') : '') +
      (next ? '\n接著進入 ' + next : '');
    var end = addNode({ id: endId, kind: 'mark', name: name, lastOf: pid });
    end.data({ name: name, label: name });
    var from = pid;
    if (info.last && cy.getElementById(info.last.id).nonempty()) { from = info.last.id; }
    var kind = smm ? 'contains' : 'next';
    end.incomers('edge').filter(function (edge) { return edge.source().id() !== from || edge.data('kind') !== kind; }).remove();
    addEdge({ src: from, dst: endId, kind: kind, confidence: 'exact' });
  }

  // Clicking the end marker brings the last module into view even when its page is not loaded yet.
  function showLast(pid) {
    var info = state.span[pid];
    if (!info || !info.last) { return; }
    if (cy.getElementById(info.last.id).empty()) {
      remember();
      var group = fvId(pid, info.last.fv || '');
      var owner = cy.getElementById(group).nonempty() ? group : pid;
      addNode(info.last, owner);
      addEdge({ src: owner, dst: info.last.id, kind: 'contains', confidence: 'exact' }, owner);
      placeNear(cy.getElementById(owner), [info.last.id], 'out');
      markPhase();
    }
    if (cy.getElementById(info.last.id).hasClass('cf-hidden-node')) { previewOnCanvas(info.last, false); }
    applyFilters();
    select(info.last.id);
    centerNode(cy.getElementById(info.last.id));
  }

  function fvId(phaseId, fv) { return 'fv:' + phaseId + ':' + encodeURIComponent(fv); }

  function expansionPage(anchor, offset) {
    var data = anchor.data(), id = anchor.id();
    var params = { platform: state.platform, node: id, offset: offset, limit: state.pageSize };
    if (data.kind === 'fv') {
      params.node = data.phaseId;
      params.fv = data.fv;
    }
    if (data.kind !== 'phase' || !state.graphQueries) { return api('/api/children', params); }
    return api('/api/dispatch', { platform: state.platform, node: id }).then(function (r) {
      r.nodes = r.groups.map(function (group) {
        return { id: fvId(id, group.fv), name: group.fv || '未分配韌體卷', kind: 'fv', phase: data.name,
          phaseId: id, fv: group.fv, count: group.count };
      });
      r.edges = r.nodes.map(function (node) { return { src: id, dst: node.id, kind: 'contains' }; });
      return r;
    });
  }

  function expand(id, offset, keepHistory, skipReveal) {
    var anchor = cy.getElementById(id);
    if (anchor.empty() || pendingExpand[id]) { return Promise.resolve(); }
    var token = {}, epoch = graphEpoch, platform = state.platform;
    pendingExpand[id] = token;
    refreshInspectorActions();
    return expansionPage(anchor, offset || 0).then(function (r) {
      if (pendingExpand[id] !== token || epoch !== graphEpoch || platform !== state.platform || anchor.removed()) { return; }
      if (!r.nodes.length && !offset && anchor.data('kind') !== 'phase') {
        toast('這個節點沒有可展開的關係。');
        return;
      }
      if (!keepHistory) { remember(); }
      var fresh = [], moreId = id + '::more';
      cy.batch(function () {
        cy.getElementById(moreId).remove();
        delete state.expandedBy[moreId];
        r.nodes.forEach(function (node) {
          if (cy.getElementById(node.id).empty()) { fresh.push(node.id); }
          addNode(node, id);
        });
        r.edges.forEach(function (edge) {
          if (anchor.data('kind') === 'fv') { edge.src = id; }
          addEdge(edge, id);
        });
        if (r.more) {
          addNode({ id: moreId, kind: 'more', name: '載入更多…', pageOf: id, offset: r.offset }, id);
          addEdge({ src: id, dst: moreId, kind: 'contains' }, id);
          fresh.push(moreId);
        }
        state.expanded[id] = true;
        relabel(anchor.data('expanded', true));
        updateGraphLabel();
        if (anchor.data('kind') === 'phase') { state.span[id] = { total: r.total, first: r.first, last: r.last }; }
        if (state.phase) { markPhase(); }
      });
      placeNear(anchor, fresh, 'out');
      applyFilters();
      if (!skipReveal) { revealNodes(anchor.union(cy.collection(fresh.map(function (f) { return cy.getElementById(f)[0]; }))), 'out'); }
      refreshPath();
      if (detailNode && detailNode.id === id && detailTab === 'summary') { renderSummary(); }
      if (!r.nodes.length && !offset) { toast('這個階段沒有模組。'); }
      writeHash();
    }).catch(function (err) {
      if (pendingExpand[id] === token && platform === state.platform) { showError(err); }
    }).finally(function () {
      if (pendingExpand[id] === token) { delete pendingExpand[id]; refreshInspectorActions(); }
    });
  }

  // 拖曳: dragging the background pans. 選取: dragging the background draws a box; drag any selected node
  // to move the whole selection.
  function setPointer(mode) {
    var box = mode === 'select';
    cy.boxSelectionEnabled(box);
    cy.userPanningEnabled(!box);
    cy.selectionType(box ? 'additive' : 'single');
    pref('cf.pointer', box ? 'select' : 'pan');
    Array.prototype.forEach.call(document.querySelectorAll('#pointer-pick [data-pointer]'), function (b) {
      b.setAttribute('aria-pressed', b.dataset.pointer === (box ? 'select' : 'pan') ? 'true' : 'false');
    });
  }

  function setMode(mode) {
    state.mode = mode === 'graph' || mode === 'tree' ? mode : 'lane';
    pref('cf.mode2', state.mode);
    Array.prototype.forEach.call(document.querySelectorAll('#mode-pick [data-mode]'), function (b) {
      b.setAttribute('aria-pressed', b.dataset.mode === state.mode ? 'true' : 'false');
    });
    if (!cy) { return; }
    cy.style(graphStyle());
    renderCrumbs();
    invalidateLanes();
    layout();
  }

  // ---- 呼叫鏈（0.6.0）：把目前的路徑列成一層一層縮排的清單，和流程圖用同一份資料 ----
  function setView(view) {
    state.view = view === 'chain' ? 'chain' : 'graph';
    pref('cf.view', state.view);
    Array.prototype.forEach.call(document.querySelectorAll('#view-pick [data-view]'), function (b) {
      b.setAttribute('aria-pressed', b.dataset.view === state.view ? 'true' : 'false');
    });
    $('chain').hidden = state.view !== 'chain';
    document.querySelector('.cf-workspace').classList.toggle('cf-chain-view', state.view === 'chain');
    renderChain();
    invalidateLanes();
    if (state.view === 'graph' && cy) {
      cy.resize();
      var picked = state.selected && cy.getElementById(state.selected);
      if (picked && picked.nonempty() && picked.visible()) { centerNode(picked); }
    }
  }

  function chainRelation(from, to) {
    var a = cy.getElementById(from), b = cy.getElementById(to);
    var fwd = a.edgesTo(b).filter(function (e) { return !e.hasClass('cf-hidden'); });
    if (fwd.length) { return { text: EDGE_LABEL[fwd[0].data('kind')] || fwd[0].data('kind'), back: false }; }
    var rev = b.edgesTo(a);
    if (rev.length) { return { text: EDGE_LABEL[rev[0].data('kind')] || rev[0].data('kind'), back: true }; }
    return { text: '', back: false };
  }

  function renderChain() {
    var el = $('chain');
    if (!el || el.hidden) { return; }
    var path = state.path || [];
    if (!path.length) {
      el.dataset.sig = '';
      el.innerHTML = '<div class="cf-chain-empty"><i data-tb-icon="list-tree" data-size="28"></i><p>還沒有路徑。</p>' +
        '<p class="tb-small tb-muted">在流程圖上點選節點、雙擊展開下游，或打開「追到開機」，這裡就會把經過的節點一層一層列出來。</p></div>';
      if (window.TbIcons) { TbIcons.render(el); }
      return;
    }
    // 路徑沒變只換「目前」標記，不重畫清單（重畫會吃掉雙擊的第二下）。
    var sig = path.join('\n');
    if (el.dataset.sig === sig && el.querySelector('.cf-chain-list')) {
      Array.prototype.forEach.call(el.querySelectorAll('.cf-chain-row'), function (li, i) {
        if (path[i] === state.selected) { li.setAttribute('aria-current', 'true'); } else { li.removeAttribute('aria-current'); }
      });
      return;
    }
    el.dataset.sig = sig;
    var rows = path.map(function (id, i) {
      var node = cy.getElementById(id), d = node.nonempty() ? node.data() : (state.preview && state.preview.id === id ? state.preview : { name: id });
      var rel = i ? chainRelation(path[i - 1], id) : null;
      var kind = d.kind || '', lane = node.nonempty() ? (laneOf(node) || '') : (d.phase || '');
      var module = d.kind === 'function' && d.module ? d.module : (d.kind === 'module' && d.fv ? d.fv : '');
      return '<li class="cf-chain-row"' + (id === state.selected ? ' aria-current="true"' : '') + '>' +
        (rel ? '<span class="cf-chain-rel' + (rel.back ? ' cf-chain-rel--back' : '') + '">' + (rel.back ? '↑ ' : '↳ ') + esc(rel.text || '相關') + '</span>' : '') +
        '<button type="button" data-id="' + esc(id) + '" title="單擊選取，雙擊回到流程圖並定位">' +
        (kind ? '<span class="cf-kind cf-k-' + esc(kind) + '">' + esc(KIND_LABEL[kind] || kind) + '</span>' : '') +
        '<span class="cf-chain-name">' + esc(d.name || id) + '</span>' +
        (module ? '<span class="cf-chain-mod">' + esc(module) + '</span>' : '') +
        (lane && kind !== 'phase' ? '<span class="cf-chain-phase">' + esc(lane) + '</span>' : '') + '</button></li>';
    });
    el.innerHTML = '<div class="cf-chain-head"><strong>呼叫鏈</strong><span class="tb-small tb-muted">' + path.length +
      ' 層 · 單擊選取，雙擊回到流程圖</span></div><ol class="cf-chain-list">' + rows.join('') + '</ol>';
    Array.prototype.forEach.call(el.querySelectorAll('.cf-chain-row'), function (li, i) {
      li.style.marginLeft = Math.min(i, 14) * 18 + 'px';
    });
    var current = el.querySelector('[aria-current="true"]');
    if (current) { current.scrollIntoView({ block: 'nearest' }); }
  }

  function collapse(id, neighborhood, quiet) {
    var anchor = cy.getElementById(id);
    if (anchor.empty()) { return; }
    if (!quiet) { remember(); }
    var removedOwner = neighborhood ? NEIGHBOR_OWNER + id : id;
    if (neighborhood) { delete state.neighborhoods[id]; }
    else { delete pendingExpand[id]; }
    var roots = cy.nodes().filter(function (node) {
      return node.data('standalone') || !(state.expandedBy[node.id()] || []).length;
    }).map(function (node) { return node.id(); });
    var children = Object.create(null);
    Object.keys(state.expandedBy).forEach(function (child) {
      state.expandedBy[child] = state.expandedBy[child].filter(function (owner) { return owner !== removedOwner; });
      state.expandedBy[child].forEach(function (owner) {
        var parent = ownerNodeId(owner);
        (children[parent] = children[parent] || []).push(child);
      });
    });
    var retained = new Set(roots);
    for (var i = 0; i < roots.length; i++) {
      (children[roots[i]] || []).forEach(function (child) {
        if (!retained.has(child)) { retained.add(child); roots.push(child); }
      });
    }
    cy.batch(function () {
      cy.nodes().filter(function (node) {
        if (retained.has(node.id())) { return false; }
        delete state.expanded[node.id()];
        delete state.neighborhoods[node.id()];
        delete pendingExpand[node.id()];
        return true;
      }).remove();
      Object.keys(state.expandedBy).forEach(function (child) {
        var owners = state.expandedBy[child].filter(function (owner) { return retained.has(ownerNodeId(owner)); });
        if (retained.has(child) && owners.length) { state.expandedBy[child] = owners; }
        else { delete state.expandedBy[child]; }
      });
      cy.edges().forEach(function (edge) {
        var active = relationSites(edge.data()).map(function (site) {
          return Object.assign({}, site, { owners: site.owners.filter(function (owner) { return owner !== removedOwner && retained.has(ownerNodeId(owner)); }) });
        }).filter(function (site) { return site.standalone || site.owners.length; });
        if (active.length) { edge.data('sites', active); }
        else { edge.remove(); }
      });
      if (!neighborhood) {
        state.expanded[id] = false;
        relabel(anchor.data('expanded', false));
      }
      if (state.phase) { markPhase(); }
    });
    applyFilters();
    if ((state.selected && !state.preview && !retained.has(state.selected)) ||
        (detailEdge && cy.getElementById(detailEdge.id).empty())) { clearInspector(); }
    else { refreshInspectorActions(); }
    refreshPath();
    updateButtons();
  }

  function collapseAll() { return showView(state.phase, false, true); }

  function onTap(node) {
    if (!state.indexed) { return; }
    var d = node.data();
    if (d.kind === 'more') {
      expand(d.pageOf, d.offset);
      return;
    }
    if (d.kind === 'mark') { showLast(d.lastOf); return; }
    if (d.id !== state.selected) { select(d.id); }
    if (state.expanded[d.id]) { collapse(d.id); } else { expand(d.id); }
  }

  // Once shown (細節, Enter, a search preview, an edge), the panel follows the selection until the user
  // closes it (wanted = false). A plain click on a node never opens it, so the canvas does not jump.
  function setInspectorOpen(open, wanted) {
    if (wanted != null) { detailWanted = wanted; }
    var available = !!(detailNode || detailEdge);
    if (open && available && wanted == null) { detailWanted = true; }
    var was = $('detail').hidden;
    $('detail').hidden = !open || !available;
    document.querySelector('.cf-workspace').classList.toggle('cf-detail-open', !$('detail').hidden);
    if (was && !$('detail').hidden) { peekDock('right', 2500); }
    $('btn-right').disabled = !available;
    $('btn-right').setAttribute('aria-expanded', String(!$('detail').hidden));
  }

  function updateGraphLabel() {
    var node = state.selected && cy.getElementById(state.selected);
    var label = '流程圖';
    if (node && node.nonempty()) {
      var d = node.data();
      label += '，' + d.name + '，' + (KIND_LABEL[d.kind] || d.kind) + '，' + (state.expanded[d.id] ? '已展開' : '未展開');
    }
    $('graph').setAttribute('aria-label', label);
  }

  function clearInspector(preserveSelection) {
    detailRevision++;
    detailNode = null;
    detailEdge = null;
    relationPage = null;
    pathPanel = null;
    activeBulk = null;
    state.selected = '';
    updateGraphLabel();
    state.preview = null;
    state.keepPath = false;
    if (cy && !preserveSelection) { cy.elements().unselect(); }
    $('btn-center').disabled = true;
    setInspectorOpen(false);
    updatePath('');
  }

  function select(id, preview, options) {
    var node = cy.getElementById(id);
    if (node.empty() && !preview) { return; }
    options = options || {};
    var revision = ++detailRevision;
    detailNode = node.nonempty() ? node.data() : preview;
    detailEdge = null;
    relationPage = null;
    pathPanel = null;
    activeBulk = null;
    state.selected = id;
    state.preview = node.empty() ? preview : null;
    state.keepPath = !!options.keepPath;
    if (!options.preserveSelection && (!cy.boxSelectionEnabled() || !node.selected())) { cy.elements().unselect(); }
    if (node.nonempty() && !options.preserveSelection) { node.select(); }
    if (state.keepPath) { highlightCrumb(); } else { updatePath(id); }
    renderInspectorHeading();
    writeHash();
    setInspectorOpen(detailWanted || !!state.preview || !!options.open || !!options.tab);
    showInspectorTab(options.tab || 'summary');
    updateButtons();
    if (detailNode.kind === 'fv') { return; }
    var platform = state.platform;
    api('/api/node', { platform: platform, node: id }).then(function (r) {
      if (detailRevision !== revision || platform !== state.platform) { return; }
      detailNode = r.node;
      renderInspectorHeading();
      if (detailTab === 'summary') { renderSummary(); }
    }).catch(function (err) {
      if (detailRevision === revision && platform === state.platform) { showError(err); }
    });
  }

  function drawnPath(id) {
    var start = cy.getElementById(id);
    if (start.empty() || !start.visible()) { return []; }
    var list = [start], onward = new Map([[id, '']]), endpoint = '';
    for (var i = 0; i < list.length; i++) {
      var node = list[i];
      if (node.data('kind') === 'phase') { endpoint = node.id(); break; }
      var incoming = node.incomers('edge').filter(function (edge) {
        // Log timing lines are not code paths: the breadcrumb must not walk back along them.
        return edge.visible() && edge.data('kind') !== 'next' && edge.data('kind') !== 'parallel' && !isLogEdge(edge) &&
          edge.source().id() !== node.id();
      });
      if (i && !incoming.length && !endpoint) { endpoint = node.id(); }
      incoming.forEach(function (edge) {
        var source = edge.source(), key = source.id();
        if (list.length < 250 && !onward.has(key)) { onward.set(key, node.id()); list.push(source); }
      });
    }
    var path = [];
    var current = endpoint || (list[1] && list[1].id()) || id;
    while (current) { path.push(current); current = onward.get(current); }
    return path;
  }

  function updatePath(id) {
    var chain = [], cur = id, seen = new Set();
    while (cur && !seen.has(cur)) {
      chain.unshift(cur);
      seen.add(cur);
      var owner = (state.expandedBy[cur] || []).find(function (key) { return cy.getElementById(ownerNodeId(key)).visible(); });
      cur = owner && ownerNodeId(owner);
    }
    var connected = id ? drawnPath(id) : [];
    state.path = connected.length > 1 ? connected : chain;
    renderCrumbs();
  }

  function refreshPath() {
    if (state.keepPath && state.path.every(crumbAvailable)) { return; }
    state.keepPath = false;
    if (!detailEdge) { updatePath(state.selected); return; }
    var edge = cy.getElementById(detailEdge.id);
    if (!edge.visible()) { updatePath(detailEdge.target); return; }
    var source = edge.source().id(), target = edge.target().id(), path = drawnPath(source);
    if (source === target) { state.path = [source]; }
    else { state.path = path.indexOf(target) >= 0 ? [source, target] : path.concat(target); }
    renderCrumbs();
  }

  function crumbAvailable(id) {
    return cy.getElementById(id).visible() || (state.preview && state.preview.id === id);
  }

  function highlightCrumb() {
    var current = state.selected || (detailEdge && detailEdge.target);
    $('crumbs').querySelectorAll('button[data-id]').forEach(function (button) {
      if (button.dataset.id === current) { button.setAttribute('aria-current', 'location'); }
      else { button.removeAttribute('aria-current'); }
    });
  }

  function renderCrumbs() {
    var el = $('crumbs');
    if (!state.path.length) { el.classList.remove('cf-crumbs--open'); el.textContent = '單擊選取，空白鍵看細節，雙擊或 Enter 展開下游。'; renderChain(); return; }
    var directed = state.path.slice(1).every(function (id, i) {
      return cy.getElementById(state.path[i]).edgesTo(cy.getElementById(id)).filter(':visible').nonempty();
    });
    var label = state.path.length > 1 ? (directed ? '路徑' : '展開來源') : '目前節點';
    var context = '';
    if (state.path.length === 1 && state.preview) {
      context = [state.preview.phase, state.preview.module].filter(function (part) { return part && part !== state.preview.name; }).join(' › ');
    }
    // 超過 5 項時只留頭 2 項和最後 3 項，中間收成「… N」，按了才全部展開（換行，最多約三行）。
    var sig = state.path.join('\n');
    if (crumbsOpenFor && crumbsOpenFor !== sig) { crumbsOpenFor = ''; }
    var collapsed = state.path.length > 5 && crumbsOpenFor !== sig, hiddenCount = state.path.length - 5;
    el.classList.toggle('cf-crumbs--open', !collapsed && state.path.length > 5);
    el.innerHTML = '<span class="cf-crumb-label">' + label + '</span>' + (context ? esc(context) + ' › ' : '') + state.path.map(function (id, i) {
      if (collapsed && i >= 2 && i < state.path.length - 3) {
        return i === 2 ? ' › <button type="button" class="cf-crumb-more" data-crumb-more title="顯示中間 ' + hiddenCount +
          ' 項">… ' + hiddenCount + '</button>' : '';
      }
      var node = cy.getElementById(id);
      var name = node.nonempty() ? node.data('name') : (state.preview && state.preview.name) || id;
      return (collapsed && i === state.path.length - 3 ? ' › ' : crumbJoint(i ? state.path[i - 1] : null, id)) +
        '<button type="button" data-id="' + esc(id) + '" title="' + esc(name) + '（單擊定位，雙擊截短路徑）">' + esc(name) + '</button>';
    }).join('');
    el.scrollTop = el.scrollHeight;
    highlightCrumb();
    renderChain();
  }
  var crumbsOpenFor = '';

  // ' › ' between two crumbs, or a marked joint when only a log timing line links them (log player).
  function crumbJoint(from, to) {
    if (!from) { return ''; }
    var edges = cy.getElementById(from).edgesTo(cy.getElementById(to));
    var log = edges.filter(isLogEdge);
    if (!log.length || log.length < edges.length) { return ' › '; }
    var kind = log[0].data('kind');
    return ' <span class="cf-crumb-log" title="' + esc(LOG_EDGE_HELP[kind]) + '">⋯ ' +
      (kind === 'log_phase' ? 'log 中於此階段載入' : '最近載入') + ' ⋯</span> ';
  }

  function navigateCrumb(id, trim) {
    var index = state.path.indexOf(id);
    if (index < 0 || !crumbAvailable(id)) { return; }
    var shortened = trim && index < state.path.length - 1;
    if (shortened) {
      remember();
      state.path = state.path.slice(0, index + 1);
      renderCrumbs();
    }
    var preview = state.preview && state.preview.id === id ? state.preview : null;
    if (state.selected === id) {
      // A double click arrives as two clicks first: the node is already shown, don't load it again.
      state.keepPath = true;
      highlightCrumb();
      if (trim) { setInspectorOpen(true); }
    } else { select(id, preview, { keepPath: true }); }
    centerNode(cy.getElementById(id));
    var crumb = shortened && $('crumbs').querySelector('button[data-id="' + CSS.escape(id) + '"]');
    if (crumb) { crumb.focus({ preventScroll: true }); }
  }

  function previewOnCanvas(node, center) {
    var element = cy.getElementById(node.id);
    if (element.empty() || element.hasClass('cf-hidden-node')) {
      remember();
      if (element.empty()) {
        element = addNode(node);
        placeNear(cy.collection(), [node.id], 'out');
      }
      element.removeClass('cf-hidden-node');
      applyFilters();
    }
    if (center) { centerNode(element); }
    return element;
  }

  function centerNode(element) {
    if (element.empty() || element.hasClass('cf-hidden-node')) { return; }
    var zoom = cy.zoom(), pos = element.position();
    cy.pan({ x: Math.max(80, viewWidth()) / 2 - pos.x * zoom, y: Math.max(80, viewHeight()) / 2 - pos.y * zoom });
  }

  function detailButton(action, title, extra) {
    return '<button class="tb-btn tb-btn--sm" data-act="' + action + '" type="button"' + (extra || '') + '>' + title + '</button>';
  }

  function renderInspectorHeading() {
    var n = detailNode;
    if (!n) { return; }
    var element = cy.getElementById(n.id);
    var type = n.id === 'phase:SMM' ? '管理模式' : (KIND_LABEL[n.kind] || n.kind);
    $('detail-kind').innerHTML = '<span class="cf-kind cf-k-' + esc(n.kind) + '">' +
      esc(type) + '</span>' + (element.hasClass('cf-hidden-node') ? ' <span class="tb-muted tb-small">已隱藏</span>' : '');
    $('detail-heading').textContent = n.name;
    $('detail-tabs').hidden = false;
    $('detail-tabs').querySelector('[data-tab="relations"]').disabled = n.kind === 'fv';
    $('detail-tabs').querySelector('[data-tab="code"]').disabled = !n.at;
    $('detail-tabs').querySelector('[data-tab="paths"]').hidden = !state.bootPaths || n.kind === 'fv';
    refreshInspectorActions();
  }

  function refreshInspectorActions() {
    if (!detailNode) { return; }
    var id = detailNode.id, element = cy.getElementById(id);
    var tools = $('detail-actions'), focused = tools.contains(document.activeElement) && document.activeElement.dataset.act;
    var actions = '';
    // Three fixed toggles: 下游 (same as a double-click), 上游, 上下游一層. Each opens and closes in the
    // same place, and its label names the direction. The rest sits under 更多.
    var onCanvas = element.nonempty() && !element.hasClass('cf-hidden-node'), more = '';
    var opened = state.neighborhoods[id], related = detailNode.kind !== 'fv';
    if (!onCanvas) {
      actions = detailButton('add', '加入畫布');
    } else {
      var busy = !!pendingExpand[id];
      actions = detailButton('expand', busy ? '載入中…' : state.expanded[id] ? '收合下游' : '展開下游',
        ' aria-pressed="' + !!state.expanded[id] + '" title="它呼叫、用到的節點（和雙擊節點一樣）"' + (busy ? ' disabled' : ''));
    }
    if (related) {
      // While a direction is on its way both stay disabled; the one not yet open says 載入中….
      var loading = !!activeBulk;
      actions += detailButton('upstream', loading && opened !== 'in' ? '載入中…' : opened === 'in' ? '收合上游' : '展開上游',
        ' aria-pressed="' + (opened === 'in') + '" title="呼叫、使用它的節點"' + (loading ? ' disabled' : '')) +
        detailButton('neighborhood', loading && opened !== 'both' ? '載入中…' : opened === 'both' ? '收合上下游一層' : '展開上下游一層',
        ' aria-pressed="' + (opened === 'both') + '" title="上游和下游各一層"' + (loading ? ' disabled' : ''));
    }
    if (onCanvas) {
      actions += detailButton('center-layout', '以此為中心重排', ' title="以這個節點為中心重新排列：呼叫它的在上，它呼叫的在下（C）"');
      more += detailButton('pin', element.locked() ? '解除固定' : '固定位置') + detailButton('hide', '隱藏') +
        detailButton('keep-only', '只保留此節點', cy.elements().length === 1 ? ' disabled' : '');
    }
    if (more) {
      actions += '<details class="cf-menu"><summary class="tb-btn tb-btn--sm" aria-label="更多節點操作">更多 ▾</summary>' +
        '<div class="cf-menu-popover">' + more + '</div></details>';
    }
    $('btn-center').disabled = element.empty() || element.hasClass('cf-hidden-node');
    tools.innerHTML = actions;
    if (focused) {
      var same = tools.querySelector('[data-act="' + focused + '"]');
      if (same && !same.disabled) { same.focus(); }
    }
  }

  function renderSummary() {
    var n = detailNode;
    if (!n) { return; }
    var trail = [n.phase, n.module].filter(Boolean).join(' › ');
    var html = (trail ? '<div class="cf-pos">' + esc(trail) + '</div>' : '') +
      (n.at ? '<div class="cf-at">' + esc(n.at) + '</div><div class="cf-open-row">' +
        '<button type="button" class="tb-btn tb-btn--sm" data-act="open-code" title="在 VS Code 開到這一行">VS Code 開啟</button>' +
        '<button type="button" class="tb-btn tb-btn--sm" data-act="open-explorer" title="在檔案總管選取這個檔案">檔案總管</button></div>' : '');
    if (n.kind === 'fv') {
      html += '<p>' + esc(n.count) + (n.phase === 'SMM' ? ' 個模組，展開後依索引順序排列。' : ' 個模組，展開後依開機順序排列。') + '</p>';
    }
    if (n.kind === 'phase' && state.span[n.id]) { html += '<p>' + esc(state.span[n.id].total) + ' 個模組</p>'; }
    if (n.attrs || n.otherCopies != null) {
      var attrs = n.attrs || {};
      html += '<details><summary>索引屬性</summary><dl class="cf-attrs">';
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === '' || value == null || (Array.isArray(value) && !value.length)) { return; }
        if (typeof value === 'object' && !Array.isArray(value)) { value = JSON.stringify(value); }
        html += '<dt>' + esc(key) + '</dt><dd>' + esc(Array.isArray(value) ? value.join(', ') : value) + '</dd>';
      });
      if (n.otherCopies != null) { html += '<dt>未建置的其他副本</dt><dd>' + esc(n.otherCopies) + '</dd>'; }
      html += '</dl></details>';
    }
    if (n.unresolved && n.unresolved.length) {
      html += '<details class="cf-section cf-unresolved" open><summary class="cf-section__title">無法解析的呼叫（' +
        n.unresolved.length + (n.unresolvedMore ? '+' : '') + '）</summary><ul>' + n.unresolved.map(function (u) {
          var why = UNRESOLVED_REASON[u.reason] || (u.reason.indexOf('scan_error') === 0 ? '掃描這個檔案時出錯' : '');
          return '<li><code>L' + esc(u.line) + '</code> <code>' + esc(u.name) + '</code><span class="tb-small tb-muted">' +
            esc(why ? why + '（' + u.reason + '）' : u.reason) + '</span></li>';
        }).join('') + '</ul><p class="tb-small tb-muted">這些呼叫在流程圖上沒有連線，追流程時要自己看原始碼。</p></details>';
    } else if (n.kind === 'function' && n.unresolved) {
      html += '<p class="tb-small tb-muted cf-section">這個函式裡的呼叫都解得出來。</p>';
    }
    if (n.kind !== 'fv') {
      html += '<div class="cf-section cf-relation-tools">' + detailButton('relations', '關係清單…') +
        (state.bootPaths ? detailButton('paths', '追到開機階段') : '') + detailButton('copy', '複製 ID') + '</div>';
    }
    $('detail-content').innerHTML = html;
  }

  function showInspectorTab(tab) {
    if (!detailNode) { return; }
    detailTab = tab;
    $('detail-tabs').querySelectorAll('[data-tab]').forEach(function (button) {
      button.setAttribute('aria-pressed', String(button.dataset.tab === tab));
    });
    if (tab === 'summary') { renderSummary(); }
    if (tab === 'relations') {
      if (relationPage) { renderRelations(); }
      else { loadRelations('out'); }
    }
    if (tab === 'code') { showCode(detailNode.id); }
    if (tab === 'paths') {
      if (pathPanel) { renderBootPaths(); }
      else { loadBootPaths('', false); }
    }
  }

  function showCode(id) {
    var revision = detailRevision, platform = state.platform;
    $('detail-content').innerHTML = '<p class="tb-muted">載入原始碼…</p>';
    api('/api/code', { platform: platform, node: id }).then(function (r) {
      if (revision !== detailRevision || detailTab !== 'code' || platform !== state.platform) { return; }
      $('detail-content').innerHTML = '<div class="cf-at">' + esc(r.file) + '</div><pre class="cf-code">' +
        esc(r.lines.join('\n')) + '</pre>';
    }).catch(function (err) {
      if (revision === detailRevision && detailTab === 'code' && platform === state.platform) {
        $('detail-content').innerHTML = '<p class="tb-muted">' + esc(err.message) + '</p>';
      }
    });
  }

  function readRelations(platform, id, direction, offset, limit) {
    if (state.graphQueries) {
      return api('/api/relations', { platform: platform, node: id, direction: direction, offset: offset, limit: limit });
    }
    return api('/api/node', { platform: platform, node: id }).then(function (r) {
      var key = direction === 'in' ? 'incoming' : 'outgoing';
      return { relations: r.node[key], more: false, limited: r.node[key + 'More'] };
    });
  }

  function loadRelations(direction, append) {
    if (!detailNode) { return; }
    if (!append) {
      relationPage = { direction: direction, rows: [], offset: 0, more: false, checked: new Set(), busy: false, error: '' };
    }
    var page = relationPage, platform = state.platform, id = detailNode.id;
    if (!page || page.busy) { return; }
    page.busy = true;
    page.error = '';
    renderRelations();
    readRelations(platform, id, direction, page.offset, 30).then(function (r) {
      if (relationPage !== page || platform !== state.platform) { return; }
      page.rows = page.rows.concat(r.relations);
      page.more = r.more;
      page.offset = r.offset;
      page.limited = r.limited;
    }).catch(function (err) {
      if (relationPage === page) { page.error = err.message; }
    }).finally(function () {
      page.busy = false;
      if (relationPage === page && detailTab === 'relations' && platform === state.platform) { renderRelations(); }
    });
  }

  function evidenceDetails(site, code) {
    return (site ? '<div class="cf-at">' + esc(site) + '</div>' : '') +
      (code ? '<pre class="cf-code">' + esc(code) + '</pre>' : '');
  }

  function confidenceText(confidence) {
    return { exact: '確定', rule: '規則推得', guess: '推測' }[confidence] || confidence || '';
  }

  function relationKey(edge) { return JSON.stringify([edge.kind, edge.node.id]); }

  function sitesMarkup(sites) {
    var samples = sites.filter(function (site) { return site.at || site.code; });
    if (!samples.length) { return ''; }
    return '<ol class="cf-sites">' + samples.map(function (site) {
      var confidence = '<span class="tb-small tb-muted">' + esc(confidenceText(site.confidence)) + '</span>';
      return '<li>' + confidence + evidenceDetails(site.at, site.code) + '</li>';
    }).join('') + '</ol>';
  }

  function renderRelations() {
    var page = relationPage;
    if (!page) { return; }
    var html = '<p class="tb-small tb-muted">勾選要加入畫布的項目。只是要展開，用上方的「展開下游／展開上游」比較快。</p>' +
      '<div class="tb-seg cf-relation-dir" role="group" aria-label="方向">' +
      '<button class="tb-seg__btn" data-act="up" type="button" aria-pressed="' + (page.direction === 'in') + '">上游（誰用到它）</button>' +
      '<button class="tb-seg__btn" data-act="down" type="button" aria-pressed="' + (page.direction === 'out') + '">下游（它用到誰）</button></div>';
    var groups = new Map();
    page.rows.forEach(function (edge, i) {
      if (!groups.has(edge.kind)) { groups.set(edge.kind, new Map()); }
      var byNode = groups.get(edge.kind);
      if (!byNode.has(edge.node.id)) { byNode.set(edge.node.id, { edge: edge, index: i, sites: [] }); }
      byNode.get(edge.node.id).sites.push(edge);
    });
    if (page.rows.length) {
      html += '<div class="cf-relation-tools">' + detailButton('select-relations', '全選已載入') +
        '<button id="add-relations" class="tb-btn tb-btn--sm" data-act="add-relations" type="button"' +
        (page.checked.size ? '' : ' disabled') + '>加入勾選</button>' +
        detailButton('add-direction', activeBulk ? '載入中…' : '加入此方向全部', activeBulk ? ' disabled' : '') + '</div>';
    }
    groups.forEach(function (byNode, kind) {
      html += '<section class="cf-section"><div class="cf-group-heading"><span class="cf-section__title">' +
        esc(EDGE_LABEL[kind] || kind) + '（' + byNode.size + '）</span>' +
        detailButton('select-relation-group', '全選本組', ' data-kind="' + esc(kind) + '"') + '</div><ul class="cf-edges">';
      byNode.forEach(function (item) {
        var edge = item.edge, name = esc(edge.node.name), count = item.sites.length;
        var confidence = Array.from(new Set(item.sites.map(function (site) { return confidenceText(site.confidence); })));
        var meta = [edge.node.phase, edge.node.module, confidence.join('／')].filter(Boolean);
        var evidence = sitesMarkup(item.sites), checked = page.checked.has(relationKey(edge)) ? ' checked' : '';
        html += '<li><input type="checkbox" data-check="' + item.index + '" aria-label="加入 ' + name + '"' + checked +
          '><div><button class="cf-relation-name" type="button" data-relation="' + item.index + '">' + name +
          (count > 1 ? ' <span class="cf-count">×' + count + '</span>' : '') +
          '</button><span class="cf-relation-meta tb-small tb-muted">' + esc(meta.join(' · ')) + '</span>' +
          (evidence ? '<details class="cf-relation-evidence"><summary>程式碼證據' +
            (count > 1 ? '（' + count + ' 個位置）' : '') + '</summary>' + evidence + '</details>' : '') + '</div></li>';
      });
      html += '</ul></section>';
    });
    if (page.busy) { html += '<p class="tb-muted" role="status">載入關係…</p>'; }
    else if (page.error) { html += '<p class="cf-error" role="alert">' + esc(page.error) + '</p>' + detailButton('more-relations', '重試'); }
    else if (!page.rows.length) { html += '<p class="tb-muted">沒有找到這個方向的直接關係。</p>'; }
    if (page.more && !page.busy && !page.error) { html += detailButton('more-relations', '載入更多關係'); }
    if (page.limited) { html += '<p class="tb-muted">目前服務只回傳前 30 筆。重新啟動 Code Flow 後可繼續分頁。</p>'; }
    $('detail-content').innerHTML = html;
    syncRelationChecks();
  }

  function relationKeys(kind) {
    return new Set(relationPage.rows.filter(function (edge) { return !kind || edge.kind === kind; }).map(relationKey));
  }

  function syncRelationChecks() {
    var page = relationPage, el = $('detail-content');
    if (!page.rows.length) { return; }
    el.querySelectorAll('input[data-check]').forEach(function (box) {
      box.checked = page.checked.has(relationKey(page.rows[+box.dataset.check]));
    });
    el.querySelectorAll('[data-act="select-relations"], [data-act="select-relation-group"]').forEach(function (button) {
      var keys = relationKeys(button.dataset.kind);
      var all = Array.from(keys).every(function (key) { return page.checked.has(key); });
      button.textContent = button.dataset.kind ? (all ? '取消本組' : '全選本組') : (all ? '取消全選' : '全選已載入');
      button.setAttribute('aria-pressed', String(all));
    });
    $('add-relations').disabled = !page.checked.size;
  }

  function selectRelations(kind) {
    var page = relationPage, keys = relationKeys(kind);
    var all = Array.from(keys).every(function (key) { return page.checked.has(key); });
    keys.forEach(function (key) { if (all) { page.checked.delete(key); } else { page.checked.add(key); } });
    syncRelationChecks();
  }

  function addRelations(node, sides, neighborhood, snap) {
    remember(snap);
    var anchor = cy.getElementById(node.id), isNew = anchor.empty();
    if (isNew || !neighborhood) { anchor = addNode(node); }
    if (isNew) { placeNear(cy.collection(), [node.id], 'out'); }
    anchor.removeClass('cf-hidden-node').select();
    state.preview = null;
    var owner = neighborhood ? NEIGHBOR_OWNER + node.id : undefined;
    if (neighborhood) { state.neighborhoods[node.id] = neighborhood === true ? 'both' : neighborhood; }
    var added = anchor;
    sides.forEach(function (side) {
      var fresh = [], inbound = side.direction === 'in';
      cy.batch(function () {
        side.rows.forEach(function (edge) {
          var other = edge.node.id;
          if (cy.getElementById(other).empty()) { fresh.push(other); }
          var neighbor = addNode(edge.node, owner);
          if (!neighborhood) { neighbor.removeClass('cf-hidden-node'); }
          addEdge({ src: inbound ? other : node.id, dst: inbound ? node.id : other, kind: edge.kind,
            confidence: edge.confidence, at: edge.at, code: edge.code }, owner);
        });
      });
      placeNear(anchor, fresh, side.direction);
      fresh.forEach(function (f) { added = added.union(cy.getElementById(f)); });
    });
    applyFilters();
    revealNodes(added, sides.length === 1 ? sides[0].direction : 'out');
    refreshPath();
    refreshInspectorActions();
    updateButtons();
  }

  function addCheckedRelations() {
    var page = relationPage;
    if (!page || !detailNode || !page.checked.size) { return; }
    var rows = page.rows.filter(function (edge) { return page.checked.has(relationKey(edge)); });
    addRelations(detailNode, [{ direction: page.direction, rows: rows }]);
    page.checked.clear();
    syncRelationChecks();
  }

  function collectRelations(platform, id, direction, isCurrent) {
    var rows = [];
    function read(offset) {
      if (!isCurrent()) { return Promise.resolve(null); }
      return readRelations(platform, id, direction, offset, 100).then(function (r) {
        r.relations.forEach(function (edge) { rows.push(edge); });
        return r.more ? read(r.offset) : { direction: direction, rows: rows, limited: r.limited };
      });
    }
    return read(0);
  }

  // replace: switching 上游 ↔ 上下游一層. The new direction is fetched first; only when it arrives is the
  // old one closed and the new one drawn, as a single Undo step. A failed fetch leaves the old one as it was.
  function addAllRelations(directions, neighborhood, replace) {
    if (activeBulk || !detailNode || detailNode.kind === 'fv') { return; }
    var node = detailNode, platform = state.platform, epoch = graphEpoch, revision = detailRevision, token = {};
    activeBulk = token;
    function isCurrent() {
      return activeBulk === token && epoch === graphEpoch && revision === detailRevision && platform === state.platform;
    }
    refreshInspectorActions();
    if (detailTab === 'relations') { renderRelations(); }
    Promise.all(directions.map(function (direction) {
      return collectRelations(platform, node.id, direction, isCurrent);
    })).then(function (sides) {
      if (!isCurrent()) { return; }
      if (!sides.some(function (side) { return side.rows.length; })) { toast('沒有可加入的直接關係。'); return; }
      var snap = null;
      if (replace && state.neighborhoods[node.id]) {
        snap = snapshot();
        collapse(node.id, true, true);
      }
      addRelations(node, sides, neighborhood, snap);
      var limited = sides.some(function (side) { return side.limited; });
      toast(limited ? '已加入目前服務可提供的直接關係。' : '已加入所有直接關係。');
    }).catch(function (err) {
      if (isCurrent()) { showError(err); }
    }).finally(function () {
      if (activeBulk !== token) { return; }
      activeBulk = null;
      if (epoch === graphEpoch && revision === detailRevision && platform === state.platform) {
        refreshInspectorActions();
        if (detailTab === 'relations') { renderRelations(); }
      }
    });
  }

  function loadBootPaths(phase, guess) {
    if (!detailNode || !state.bootPaths) { return; }
    var query = { phase: phase, guess: guess, busy: true, result: null, error: '' };
    var platform = state.platform;
    pathPanel = query;
    renderBootPaths();
    api('/api/boot-paths', { platform: platform, node: detailNode.id, phase: phase, guess: guess ? 1 : 0 }).then(function (data) {
      query.result = data;
    }).catch(function (err) { query.error = err.message; }).finally(function () {
      query.busy = false;
      if (pathPanel === query && platform === state.platform && detailTab === 'paths') { renderBootPaths(); }
    });
  }

  function routeMarkup(route, index, membership) {
    var options = ' data-route="' + index + '" data-membership="' + membership + '"';
    var dispatchSources = { bootlog: '開機記錄', image: '映像內容報告', fdf: 'FDF', name: '依名稱排序' };
    var html = '<details class="cf-route"' + (index === 0 && !membership ? ' open' : '') + '><summary>' +
      esc(route.phase === 'SMM' ? 'SMM 管理模式' : route.phase) + ' · ' + route.edges.length + ' 段</summary>';
    if (route.source) { html += '<small class="tb-muted">派送來源 ' + esc(dispatchSources[route.source] || route.source) + '</small>'; }
    html += '<ol>' + route.nodes.map(function (node, i) {
      var edge = route.edges[i - 1];
      var kind = edge && (EDGE_LABEL[edge.kind] || edge.kind);
      return '<li><span class="cf-kind cf-k-' + esc(node.kind) + '">' + esc(KIND_LABEL[node.kind] || node.kind) +
        '</span> ' + esc(node.name) + (kind ? '<small>' + esc(kind) + ' · ' + esc(confidenceText(edge.confidence)) + '</small>' : '') + '</li>';
    }).join('') + '</ol>';
    if (route.edges.length) { html += detailButton('add-path', '加入畫布', options); }
    return html + '</details>';
  }

  // Where the chain stops when no route reaches a dispatched module: the longest chain found and why.
  function partialMarkup(partial) {
    var root = partial.root;
    var html = '<div class="cf-partial"><h3 class="cf-section__title">追到這裡就斷了</h3><p class="tb-small">' +
      (partial.steps ? '往上追了 ' + partial.steps + ' 段，最遠到 <strong>' + esc(root.name) + '</strong>。' :
        partial.code === 'cycle' ? '<strong>' + esc(root.name) + '</strong> 只被自己呼叫。' :
        '<strong>' + esc(root.name) + '</strong>：') + esc(partial.reason) + '</p>';
    if (partial.steps) {
      html += '<ol class="cf-partial-chain">' + partial.nodes.map(function (node) {
        return '<li><span class="cf-kind cf-k-' + esc(node.kind) + '">' + esc(KIND_LABEL[node.kind] || node.kind) + '</span> ' + esc(node.name) + '</li>';
      }).join('') + '</ol>';
    }
    html += '<div class="cf-relation-tools">' + (partial.steps ? detailButton('add-path', '畫到斷點', ' data-route="partial"') : '') +
      detailButton('partial-upstream', '展開 ' + esc(root.name) + ' 的上游', ' title="把斷點節點加入畫布並展開呼叫、使用它的節點"') +
      (partial.code === 'guess_only' ? detailButton('paths-guess', '包含推測再查') : '') + '</div></div>';
    return html;
  }

  function renderBootPaths() {
    var query = pathPanel;
    var phases = [''].concat(PHASES);
    var html = '<div class="cf-relation-tools cf-path-controls"><label>階段<select id="path-phase" class="tb-select tb-select--sm">' +
      phases.map(function (phase) {
        return '<option value="' + phase + '"' + (phase === query.phase ? ' selected' : '') + '>' +
          (phase === 'SMM' ? 'SMM（管理模式）' : phase || '全部階段（含 SMM）') + '</option>';
      }).join('') + '</select></label><label><input id="path-guess" type="checkbox"' + (query.guess ? ' checked' : '') +
      '>包含推測</label>' + detailButton('search-paths', '查詢') + '</div>';
    if (query.busy) { html += '<p class="tb-muted" role="status">追查開機階段中…</p>'; }
    else if (query.error) { html += '<p class="cf-error" role="alert">' + esc(query.error) + '</p>'; }
    else {
      var result = query.result;
      if (result.paths.length) {
        html += '<h3 class="cf-section__title">索引路徑</h3>' + (result.via === 'locates' ? '<p class="tb-small cf-conf-help cf-conf-guess">' +
          '沒有找到呼叫它的地方，改從它取得的 Protocol／PPI 是誰安裝的往上追（要先安裝，它才拿得到），所以是推定的開機路徑。</p>' : '') +
          result.paths.map(function (route, i) {
          return routeMarkup(route, i, false);
        }).join('');
      } else {
        html += '<p class="tb-muted">沒有找到從指定階段到此節點的索引路徑。</p>';
        if (result.partial) { html += partialMarkup(result.partial); }
      }
      if (result.truncated) { html += '<p class="tb-muted">已達搜尋上限，可能還有其他路徑。</p>'; }
      if (result.membership.length) {
        html += '<h3 class="cf-section__title">模組歸屬</h3><p class="tb-small tb-muted">這裡顯示該節點所屬模組的派送階段。</p>' +
          result.membership.map(function (route, i) { return routeMarkup(route, i, true); }).join('');
      }
    }
    $('detail-content').innerHTML = html;
  }

  function addBootRoute(index, membership) {
    var result = pathPanel && pathPanel.result;
    var route = result && (index === 'partial' ? result.partial : (membership ? result.membership : result.paths)[index]);
    if (!route || !route.edges.length) { return; }
    remember();
    drawRoute(route);
  }

  // Draw a route (phase → … → node, or a chain that stops early) onto the canvas, each new node next to the
  // one after it, and mark it as the current path.
  function drawRoute(route) {
    var neighbor = cy.collection();
    route.nodes.slice().reverse().forEach(function (node) {
      var fresh = cy.getElementById(node.id).empty(), element = addNode(node).removeClass('cf-hidden-node');
      if (fresh) { placeNear(neighbor, [node.id], neighbor.nonempty() ? 'in' : 'out'); }
      neighbor = element;
    });
    route.edges.forEach(function (edge) { addEdge(edge); });
    cy.getElementById(state.selected).select();
    state.preview = null;
    applyFilters();
    state.keepPath = false;
    state.path = route.nodes.map(function (node) { return node.id; });
    renderCrumbs();
    refreshInspectorActions();
    updateButtons();
  }

  // 一鍵追到開機: clicking a node draws its shortest route from a boot phase right away. With no exact
  // route it tries guessed edges, then draws the chain up to where it stops and says why.
  var autoBootToken = 0;
  function autoBootRoute(node) {
    var kind = node.data('kind');
    if (kind === 'phase' || kind === 'fv' || kind === 'more' || kind === 'mark') { return; }
    var token = ++autoBootToken, platform = state.platform, epoch = graphEpoch, id = node.id();
    function current() { return token === autoBootToken && platform === state.platform && epoch === graphEpoch; }
    function shortest(result) {
      return (result.paths || []).slice().sort(function (a, b) { return a.edges.length - b.edges.length; })[0];
    }
    api('/api/boot-paths', { platform: platform, node: id, phase: '' }).then(function (result) {
      if (!current()) { return null; }
      var route = shortest(result);
      if (route) { return { route: route, note: result.via === 'locates' ? '（經它取得的 Protocol 推定）' : '' }; }
      return api('/api/boot-paths', { platform: platform, node: id, phase: '', guess: 1 }).then(function (guessed) {
        var other = shortest(guessed);
        if (other) { return { route: other, note: '（含推測的連線）' }; }
        return { partial: result.partial, truncated: result.truncated };
      });
    }).then(function (found) {
      if (!found || !current()) { return; }
      var name = node.data('name');
      if (found.route) {
        if (found.route.edges.length) { remember(); drawRoute(found.route); }
        toast(name + '：從 ' + found.route.phase + ' 走 ' + found.route.edges.length + ' 段到這裡' + found.note);
      } else if (found.partial && found.partial.edges.length) {
        remember();
        drawRoute(found.partial);
        toast(name + '：追到 ' + found.partial.root.name + ' 就斷了。' + found.partial.reason, 'warn');
      } else {
        toast(name + '：' + (found.partial ? found.partial.reason : found.truncated ? '已達搜尋上限，沒有找到路徑。' : '沒有找到開機路徑。'), 'warn');
      }
    }).catch(showError);
  }

  function inspectEdge(edge) {
    if (edge.empty() || edge.data('kind') === 'wrap') { return; }
    clearInspector();
    edge.select();
    detailEdge = edge.data();
    refreshPath();
    var path = edge.source().data('name') + ' → ' + edge.target().data('name');
    $('detail-kind').innerHTML = '<span class="cf-kind">連線</span>';
    $('detail-heading').textContent = EDGE_LABEL[detailEdge.kind] || detailEdge.kind;
    $('detail-actions').innerHTML = '';
    $('detail-tabs').hidden = true;
    var sites = relationSites(detailEdge), evidence = sitesMarkup(sites);
    var levels = Array.from(new Set(sites.map(function (site) { return site.confidence; })));
    $('detail-content').innerHTML = '<p>' + esc(path) + '</p>' +
      (LOG_EDGE_HELP[detailEdge.kind] ? '<p class="tb-small cf-conf-help cf-conf-guess">' + esc(LOG_EDGE_HELP[detailEdge.kind]) + '</p>' : '') +
      levels.map(function (level) {
      return CONFIDENCE_HELP[level] ? '<p class="tb-small cf-conf-help cf-conf-' + esc(level) + '">' + esc(CONFIDENCE_HELP[level]) + '</p>' : '';
    }).join('') +
      (evidence ? '<h3 class="cf-section__title">程式碼證據</h3>' + evidence :
        '<p class="tb-muted">信心 ' + esc(confidenceText(detailEdge.confidence)) + '。沒有附原始碼片段。</p>');
    setInspectorOpen(true);
  }

  function selectedNodes() {
    return cy.nodes(':selected:visible').not('node[kind = "more"], node[kind = "mark"]');
  }

  function updateSelectionBar() {
    var nodes = selectedNodes();
    $('selection-bar').hidden = nodes.length < 2;
    $('selection-count').textContent = '已選 ' + nodes.length + ' 個';
    $('btn-pin-selection').disabled = !nodes.some(function (node) { return !node.locked(); });
    $('btn-unpin-selection').disabled = !nodes.some(function (node) { return node.locked(); });
  }

  function setPinned(nodes, pinned) {
    if (!nodes.length) { return; }
    remember();
    nodes.data('pinned', pinned);
    if (pinned) { nodes.lock(); } else { nodes.unlock(); }
    refreshInspectorActions();
    updateSelectionBar();
  }

  function hideNodes(nodes) {
    if (!nodes.length) { return; }
    remember();
    if (nodes.some(function (node) { return node.id() === state.selected; })) { clearInspector(); }
    nodes.addClass('cf-hidden-node').unselect();
    applyFilters();
    refreshPath();
    updateButtons();
  }

  function unhideNodes() {
    var nodes = cy.nodes('.cf-hidden-node');
    if (!nodes.length) { return; }
    remember();
    nodes.removeClass('cf-hidden-node');
    applyFilters();
    refreshPath();
    if (detailNode) { renderInspectorHeading(); }
    updateButtons();
  }

  function applyFilters() {
    cy.batch(function () {
      cy.edges().forEach(function (e) {
        var kind = e.data('kind'), sites = relationSites(e.data());
        var shown = sites.filter(function (site) { return !state.hiddenConf[site.confidence]; });
        var confidence = ['exact', 'rule', 'guess'].find(function (key) {
          return shown.some(function (site) { return site.confidence === key; });
        }) || sites[0].confidence;
        var label = kind === 'next' || kind === 'contains' ? '' : (EDGE_LABEL[kind] || kind);
        e.data({ confidence: confidence, label: label && shown.length > 1 ? label + ' ×' + shown.length : label });
        e.toggleClass('cf-hidden', !!state.hiddenKinds[kind] || !shown.length ||
          e.source().hasClass('cf-hidden-node') || e.target().hasClass('cf-hidden-node'));
      });
    });
  }

  function filterChanged() {
    var hidden = FILTER_KINDS.filter(function (k) { return state.hiddenKinds[k]; }).length;
    var conf = ['exact', 'rule', 'guess'].filter(function (c) { return state.hiddenConf[c]; }).length;
    var parts = [];
    if (hidden) { parts.push('隱藏 ' + hidden + ' 種連線'); }
    if (conf) { parts.push('隱藏 ' + conf + ' 種信心'); }
    $('filter-state').textContent = parts.length ? '（' + parts.join('、') + '）' : '（全部顯示）';
    $('filter-state').classList.toggle('cf-filter-on', parts.length > 0);
    Object.keys(FILTER_PRESETS).forEach(function (name) {
      var keep = FILTER_PRESETS[name];
      var match = FILTER_KINDS.every(function (k) { return !state.hiddenKinds[k] === (!keep || keep.indexOf(k) >= 0); });
      var button = $('filter-presets').querySelector('[data-preset="' + name + '"]');
      if (button) { button.setAttribute('aria-pressed', String(match)); }
    });
    applyFilters();
    refreshPath();
  }

  function applyPreset(name) {
    var keep = FILTER_PRESETS[name];
    FILTER_KINDS.forEach(function (k) {
      state.hiddenKinds[k] = !!keep && keep.indexOf(k) < 0;
      var box = $('kind-filter').querySelector('[data-kind="' + k + '"]');
      if (box) { box.checked = !state.hiddenKinds[k]; }
    });
    filterChanged();
  }

  function buildFilters() {
    $('kind-filter').innerHTML = FILTER_KINDS.map(function (k) {
      return '<label><input type="checkbox" data-kind="' + k + '" checked>' + esc(EDGE_LABEL[k]) + '</label>';
    }).join('');
    $('conf-filter').innerHTML = [['exact', '確定'], ['rule', '規則推得'], ['guess', '推測']].map(function (c) {
      return '<label><input type="checkbox" data-conf="' + c[0] + '" checked>' + c[1] + '</label>';
    }).join('');
    $('kind-filter').addEventListener('change', function (ev) {
      state.hiddenKinds[ev.target.dataset.kind] = !ev.target.checked;
      filterChanged();
    });
    $('conf-filter').addEventListener('change', function (ev) {
      state.hiddenConf[ev.target.dataset.conf] = !ev.target.checked;
      filterChanged();
    });
    $('filter-presets').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-preset]');
      if (b) { applyPreset(b.dataset.preset); }
    });
    filterChanged();
  }

  function buildLegend() {
    var html = ['fv', 'module', 'library', 'function', 'protocol', 'ppi', 'event', 'smi', 'pcd', 'table'].map(function (k) {
      return '<span><span class="cf-swatch cf-k-' + k + '"></span>' + esc(KIND_LABEL[k]) + '</span>';
    }).join('');
    html += '<span><span class="cf-line"></span>確定</span><span><span class="cf-line cf-line--rule"></span>規則推得</span>' +
      '<span><span class="cf-line cf-line--guess"></span>推測（要驗證）</span>';
    $('legend').innerHTML = html;
  }

  var searchTimer = null, searchRevision = 0;
  // Each search hit says what a click does: 加入 (adds it) or 定位 (already drawn, just go there).
  var searchHits = [];
  function refreshHitLabels() {
    Array.prototype.forEach.call($('results').querySelectorAll('button[data-i]'), function (button) {
      var hit = searchHits[+button.dataset.i], label = button.querySelector('.cf-hit-act');
      if (!hit || !label || !cy) { return; }
      var drawn = cy.getElementById(hit.id), onCanvas = drawn.nonempty() && !drawn.hasClass('cf-hidden-node');
      label.textContent = onCanvas ? '定位' : '加入';
      button.title = onCanvas ? '已在畫布上：定位到它' : '加入畫布並定位';
    });
  }

  // Kind chips over the search results (0.6.0): 全部／函式／模組／Protocol／全域資料／檔案／Debug 字串.
  var HIT_CATS = [['function', '函式'], ['module', '模組'], ['protocol', 'Protocol／PPI'], ['data', '全域資料'],
    ['file', '檔案'], ['string', 'Debug 字串'], ['other', '其他']];
  var hitCat = '';
  function hitCategory(n) {
    if (n.string) { return 'string'; }
    if (n.kind === 'function') { return 'function'; }
    if (n.kind === 'module' || n.kind === 'library') { return 'module'; }
    if (['protocol', 'ppi', 'guid', 'event', 'smi'].indexOf(n.kind) >= 0) { return 'protocol'; }
    if (n.kind === 'pcd' || n.kind === 'table') { return 'data'; }
    return 'other';
  }
  function showKindChips() {
    var box = $('kind-chips'), counts = {}, total = 0;
    Array.prototype.forEach.call($('results').children, function (li) {
      var cat = li.dataset.cat;
      if (!cat || li.classList.contains('cf-hit-group')) { return; }
      counts[cat] = (counts[cat] || 0) + 1;
      total++;
    });
    var cats = HIT_CATS.filter(function (c) { return counts[c[0]]; });
    if (hitCat && !counts[hitCat]) { hitCat = ''; }
    box.hidden = cats.length < 2;
    box.innerHTML = box.hidden ? '' : '<button type="button" class="tb-chip" data-cat="" aria-pressed="' + String(!hitCat) +
      '">全部 <span class="tb-chip__n">' + total + '</span></button>' + cats.map(function (c) {
        return '<button type="button" class="tb-chip" data-cat="' + c[0] + '" aria-pressed="' + String(hitCat === c[0]) + '">' +
          esc(c[1]) + ' <span class="tb-chip__n">' + counts[c[0]] + '</span></button>';
      }).join('');
    filterHits();
  }
  function filterHits() {
    Array.prototype.forEach.call($('results').children, function (li) {
      if (li.dataset.cat) { li.hidden = !!hitCat && li.dataset.cat !== hitCat; }
    });
  }

  function search() {
    var q = $('q').value.trim(), platform = state.platform, revision = ++searchRevision;
    clearTimeout(searchTimer);
    $('results').innerHTML = '';
    showKindChips();
    if (q.length === 1 && platform && state.indexed) { $('results').innerHTML = '<li class="tb-muted">請至少輸入 2 個字元。</li>'; }
    if (q.length < 2 || !platform || !state.indexed) { return; }
    searchTimer = setTimeout(function () {
      $('results').innerHTML = '<li class="tb-muted">搜尋中…</li>';
      api('/api/search', { platform: platform, q: q }).then(function (r) {
        if (revision !== searchRevision || platform !== state.platform) { return; }
        searchHits = r.results;
        // Node hits first, then debug-string hits ("在 X 裡找到字串"), so a name listed twice is not confusing.
        var seen = new Set(), nodes = [], strings = [];
        r.results.forEach(function (n, i) {
          if (n.string) { strings.push(i); }
          else if (!seen.has(n.id)) { seen.add(n.id); nodes.push(i); }
        });
        function row(i) {
          var n = r.results[i], where = [n.phase, n.module].filter(Boolean).join(' › ') || n.at || '';
          var title = n.string ? '在 ' + esc(n.name) + ' 裡找到字串' : esc(n.name);
          var drawn = cy.getElementById(n.id), onCanvas = drawn.nonempty() && !drawn.hasClass('cf-hidden-node');
          return '<li class="cf-hit" data-cat="' + hitCategory(n) + '"><button type="button" data-i="' + i + '" title="' + (onCanvas ? '已在畫布上：定位到它' : '加入畫布並定位') +
            '"><span class="cf-hit-line"><span class="cf-kind cf-k-' + esc(n.kind) + '">' + esc(KIND_LABEL[n.kind] || n.kind) +
            '</span><span class="cf-hit-name" title="' + esc(n.name) + '">' + title + '</span><span class="cf-hit-act">' + (onCanvas ? '定位' : '加入') +
            '</span></span><span class="cf-sub">' +
            esc(n.string || where) + '</span>' + (n.string && where ? '<span class="cf-sub">' + esc(where) + '</span>' : '') +
            '</button><button class="cf-hit-peek" type="button" data-peek="' + i + '" title="預覽：只看細節，不改動畫布" aria-label="預覽 ' +
            esc(n.name) + '"><i data-tb-icon="eye" data-size="14"></i></button></li>';
        }
        var html = nodes.map(row).join('');
        // Source files whose name matches: one collapsed group each, listing the functions and tables in it.
        (r.files || []).forEach(function (f, k) {
          var start = r.results.length;
          r.results.push.apply(r.results, f.items);
          var base = f.file.split('/').pop(), id = 'hit-file-' + k;
          html += '<li class="cf-hit-file" data-cat="file"><button type="button" class="cf-hit-file-toggle" aria-expanded="false" aria-controls="' + id +
            '" title="' + esc(f.file) + '"><span class="cf-kind cf-k-file">檔案</span> ' + esc(base) + '<span class="cf-hit-act">' +
            f.count + ' 個</span><span class="cf-sub">' + esc([f.phase, f.module].filter(Boolean).join(' › ') || f.file) +
            '</span></button><ul id="' + id + '" class="cf-hit-file-items" hidden>' +
            f.items.map(function (_, j) { return row(start + j); }).join('') +
            (f.count > f.items.length ? '<li class="tb-muted cf-sub">只列前 ' + f.items.length + ' 個</li>' : '') + '</ul></li>';
        });
        if (r.files && r.files.length >= 8) { html += '<li class="tb-muted cf-sub">符合的檔案只列前 8 個，打完整檔名或加上路徑可以縮小範圍。</li>'; }
        if (strings.length) {
          html += '<li class="cf-hit-group" data-cat="string">Debug 字串命中（' + strings.length + '）</li>' + strings.map(row).join('');
        }
        // Why no file matched (too short, a type the index does not read, not built here…).
        if (r.fileNote) { html = '<li class="tb-muted cf-sub cf-file-note">' + esc(r.fileNote.reason) + '</li>' + html; }
        $('results').innerHTML = html || '<li class="tb-muted">找不到</li>';
        if (window.TbIcons) { TbIcons.render($('results')); }
        showKindChips();
        $('results').onclick = function (ev) {
          var peek = ev.target.closest('button[data-peek]'), button = ev.target.closest('button[data-i]');
          var toggle = ev.target.closest('.cf-hit-file-toggle');
          if (toggle) {
            var open = toggle.getAttribute('aria-expanded') !== 'true';
            toggle.setAttribute('aria-expanded', String(open));
            $(toggle.getAttribute('aria-controls')).hidden = !open;
          } else if (peek) {
            var seenHit = r.results[+peek.dataset.peek];
            select(seenHit.id, seenHit, { open: true });
            $('detail-heading').focus();
          } else if (button) {
            addFromSearch(r.results[+button.dataset.i]);
            closeSearchDrawer();
            $('graph').focus();
          }
        };
      }).catch(function (err) {
        if (revision === searchRevision && platform === state.platform) {
          $('results').innerHTML = '<li class="cf-error">' + esc(err.message) + '</li>';
        }
      });
    }, 250);
  }

  // A search hit goes straight onto the canvas, linked to whatever related nodes are already drawn.
  function addFromSearch(hit) {
    if (!state.indexed) { return; }
    var element = cy.getElementById(hit.id), drawn = element.nonempty() && !element.hasClass('cf-hidden-node');
    var node = Object.assign({}, hit);
    delete node.string;
    if (!drawn) { element = previewOnCanvas(node, false); }
    state.preview = null;
    select(hit.id);
    updateButtons();
    if (drawn) { revealNodes(element); }
    var linked = drawn ? Promise.resolve() : linkToCanvas(hit.id);
    if ($('auto-boot').checked) {
      linked = linked.then(function () { var added = cy.getElementById(hit.id); if (added.nonempty()) { autoBootRoute(added); } });
    }
    return linked;
  }

  function linkToCanvas(id) {
    var platform = state.platform, epoch = graphEpoch;
    return api('/api/node', { platform: platform, node: id }).then(function (r) {
      if (platform !== state.platform || epoch !== graphEpoch) { return; }
      linkFrom(id, r.node, false);
    }).catch(function (err) {
      if (platform === state.platform) { showError(err); }
    });
  }

  // Draws the edges between a node and related nodes already on the canvas (from its /api/node detail).
  function linkFrom(id, detail, quiet) {
      var element = cy.getElementById(id), r = { node: detail };
      if (element.empty()) { return; }
      var linked = cy.collection(), first = null, side = 'out';
      cy.batch(function () {
        [['incoming', 'in'], ['outgoing', 'out']].forEach(function (pair) {
          (r.node[pair[0]] || []).forEach(function (edge) {
            var other = cy.getElementById(edge.node.id), inbound = pair[1] === 'in';
            if (other.empty() || other.id() === id || other.hasClass('cf-hidden-node')) { return; }
            addEdge({ src: inbound ? other.id() : id, dst: inbound ? id : other.id(), kind: edge.kind,
              confidence: edge.confidence, at: edge.at, code: edge.code });
            if (!first) { first = other; side = inbound ? 'out' : 'in'; }
            linked = linked.union(other);
          });
        });
      });
      if (first && !element.locked()) { placeNear(first, [id], side); }
      applyFilters();
      refreshPath();
      if (quiet) { return; }
      revealNodes(element.union(linked));
      if (linked.length) { toast('已接上畫布上的 ' + linked.length + ' 個相關節點。'); }
  }

  // ---- 深連結：網址帶平台、階段、手動加入／展開的節點和選取 ----
  var hashTimer = null, restoringHash = false, hashReady = false;
  function splitList(text) { return text ? text.split('|').filter(Boolean) : []; }
  function readHash() {
    var h = new URLSearchParams(location.hash.slice(1));
    return { p: h.get('p') || '', ph: h.get('ph') || '', a: splitList(h.get('a')), x: splitList(h.get('x')),
      u: splitList(h.get('u')), n: h.get('n') || '' };
  }

  function linkHash() {
    var params = new URLSearchParams();
    if (state.platform) { params.set('p', state.platform); }
    if (state.phase) { params.set('ph', state.phase); }
    var base = state.phase ? ['phase:' + state.phase] : overviewPhases().map(function (p) { return 'phase:' + p; });
    var added = cy.nodes().filter(function (n) {
      var kind = n.data('kind');
      return n.data('standalone') && kind !== 'mark' && kind !== 'more' && kind !== 'fv' && base.indexOf(n.id()) < 0 &&
        !(state.expandedBy[n.id()] || []).length;
    }).map(function (n) { return n.id(); });
    var expanded = Object.keys(state.expanded).filter(function (id) { return state.expanded[id] && cy.getElementById(id).nonempty(); });
    var around = Object.keys(state.neighborhoods).filter(function (id) { return cy.getElementById(id).nonempty(); })
      .map(function (id) { return id + '~' + state.neighborhoods[id]; });
    if (added.length) { params.set('a', added.join('|')); }
    if (expanded.length) { params.set('x', expanded.join('|')); }
    if (around.length) { params.set('u', around.join('|')); }
    if (state.selected && cy.getElementById(state.selected).nonempty()) { params.set('n', state.selected); }
    return '#' + params.toString();
  }

  function writeHash(now) {
    if (restoringHash || !hashReady || !cy || !state.platform) { return; }
    clearTimeout(hashTimer);
    function write() {
      if (restoringHash || !hashReady) { return; }
      var hash = linkHash();
      if (location.hash !== hash) { window.history.replaceState(null, '', hash); }
    }
    if (now) { write(); } else { hashTimer = setTimeout(write, 300); }
  }

  function addById(id) {
    if (cy.getElementById(id).nonempty()) { return Promise.resolve(); }
    if (id.indexOf('phase:') === 0 && PHASES.indexOf(id.slice(6)) >= 0) {
      addNode({ id: id, kind: 'phase', name: id.slice(6) });
      linkPhases();
      return Promise.resolve();
    }
    var epoch = graphEpoch;
    return api('/api/node', { platform: state.platform, node: id }).then(function (r) {
      if (epoch !== graphEpoch) { return; }
      var n = r.node;
      addNode({ id: n.id, kind: n.kind, name: n.name, phase: n.phase, module: n.module, at: n.at });
      placeNear(cy.collection(), [n.id], 'out');
      linkFrom(n.id, n, true);
    }).catch(function () { /* the node is gone after a re-index: skip it */ });
  }

  function restoreHash(link) {
    restoringHash = true;
    var epoch = graphEpoch, steps = Promise.resolve();
    function alive() { return epoch === graphEpoch; }
    link.a.forEach(function (id) { steps = steps.then(function () { return alive() && addById(id); }); });
    link.x.forEach(function (id) {
      steps = steps.then(function () {
        if (alive() && cy.getElementById(id).nonempty() && !state.expanded[id]) { return expand(id, 0, true, true); }
      });
    });
    link.u.forEach(function (entry) {
      var cut = entry.lastIndexOf('~'), id = entry.slice(0, cut), mode = entry.slice(cut + 1);
      steps = steps.then(function () {
        var node = cy.getElementById(id);
        if (!alive() || node.empty() || state.neighborhoods[id]) { return; }
        var platform = state.platform, directions = mode === 'in' ? ['in'] : ['in', 'out'];
        return Promise.all(directions.map(function (d) {
          return collectRelations(platform, id, d, function () { return alive() && platform === state.platform; });
        })).then(function (sides) {
          if (alive() && sides.every(Boolean)) { addRelations(node.data(), sides, mode === 'in' ? 'in' : 'both'); }
        });
      });
    });
    return steps.then(function () {
      if (!alive()) { return; }
      history = [];
      redoHistory = [];
      if (link.a.length || link.x.length || link.u.length) { layout(); }
      if (link.n && cy.getElementById(link.n).nonempty()) { select(link.n); }
      updateButtons();
    }).catch(showError).finally(function () {
      restoringHash = false;
      writeHash(true);
    });
  }

  // ---- 開機 log 對照：一行一行看 log，畫布標出那一行是哪裡印的 ----
  var LOG_ROW = 20, LOG_MAX_BYTES = 256 * 1024 * 1024, LOG_CHUNK_CHARS = 4000000, LOG_LINE_CAP = 8000;
  function emptyLogState() {
    return { play: null, lines: [], map: {}, order: [], visible: [], asserts: new Set(),
      at: -1, routes: {}, added: new Set(), stats: '', boots: [], query: '', hits: [], hitSet: new Set() };
  }
  var logState = emptyLogState();
  var logToken = 0, loadToken = 0, loadingLog = null;

  function logOpen() { return !$('log-panel').hidden; }

  function setLogOpen(open) {
    var was = $('log-panel').hidden;
    $('log-panel').hidden = !open;
    $('btn-log').setAttribute('aria-pressed', String(open));
    if (was && open) { peekDock('bottom', 2500); }
    if (open && !logState.lines.length) { showLogInput(true); }
    if (was && open && !$('log-boot-empty').hidden) { clearLogTarget(); }
    if (was && open && !$('log-view').hidden && logState.at > 0) { gotoLogLine(logState.at, 'restore'); }
    if (!open) { logToken++; clearLogMarks(); setLogPlay(false); }   // a route still on its way must not move the canvas
  }

  function announceLog(message) {
    $('log-announcement').textContent = message;
  }

  function showLogInput(show) {
    $('log-input-box').hidden = !show;
    if (show) { $('log-input').focus(); }
  }

  // The server answers in compact form (ids only, each node once): each line points at its shared node;
  // the site text and the other candidates are built only when a line is shown (a 50 MB log has a million).
  function logSite(node, line) {
    var at = (node && node.at) || '';
    return line && at ? at.replace(/:\d+$/, '') + ':' + line : at;
  }

  function expandLogItem(item, nodes) {
    item.node = nodes[item.id];
    item.id = item.node.id;
    item.module = item.kind === 'load' ? item.id : item.module === undefined ? '' : nodes[item.module].id;
    if (item.candidates) {
      item.pairs = item.candidates;
      item.nodes = nodes;
      item.candidates = null;
    }
    return item;
  }

  function logAt(item) {
    return item.at || logSite(item.node, item.line);
  }

  function logCandidates(item) {
    if (!item.candidates && item.pairs) {
      item.candidates = item.pairs.map(function (pair) {
        var n = item.nodes[pair[0]];
        return { id: n.id, line: pair[1], at: logSite(n, pair[1]), node: n, name: n.name, module: n.module,
          kind: n.kind, phase: n.phase };
      });
      item.pairs = item.nodes = null;
    }
    return item.candidates || [];
  }

  function beginLogLoad(name) {
    var request = { platform: state.platform, token: ++loadToken, name: name };
    setLogPlay(false);
    if (platformStatus !== 'ready' || !state.indexed) { return null; }
    loadingLog = request;
    return request;
  }

  function currentLoad(request) {
    return request.token === loadToken && request.platform === state.platform;
  }

  function loadLogText(text, request) {
    if (!currentLoad(request)) { return; }
    var platform = request.platform, prefix = request.name ? request.name + '｜' : '';
    if (!text.trim()) {
      loadingLog = null;
      $('log-stats').textContent = prefix + '這份 log 沒有內容。';
      announceLog($('log-stats').textContent);
      return;
    }
    announceLog(prefix + '開始比對開機 log。');
    var lines = text.split(/\r\n|\r|\n/);   // like an editor: a lone CR ends a line too
    if (lines.length && lines[lines.length - 1] === '') { lines.pop(); }
    // A long log goes in pieces: each answer stays small, and the stats line shows how far it got.
    var CHUNK = 20000, items = [], counts = {}, mapped = 0, truncated = false, carry = null;
    function piece(from) {
      if (!currentLoad(request)) { return Promise.resolve(false); }
      if (from >= lines.length || truncated) { return Promise.resolve(true); }
      $('log-stats').textContent = prefix + '比對中… ' + Math.floor(from * 100 / lines.length) + '%';
      // The server takes at most 24 MB a request: cut by size as well as by lines, and send at most
      // LOG_LINE_CAP characters of one line (a long hex dump still maps by its start).
      var end = from, size = 0, part = [];
      while (end < lines.length && end - from < CHUNK && (size < LOG_CHUNK_CHARS || end === from)) {
        var one = lines[end].length > LOG_LINE_CAP ? lines[end].slice(0, LOG_LINE_CAP) : lines[end];
        part.push(one); size += one.length + 1; end++;
      }
      return api('/api/logmap', null, { platform: platform, text: part.join('\n'),
        first: from + 1, state: carry }).then(function (r) {
        if (!currentLoad(request)) { return false; }
        r.lines.forEach(function (item) { items.push(expandLogItem(item, r.nodes || [])); });
        Object.keys(r.counts || {}).forEach(function (k) { counts[k] = (counts[k] || 0) + r.counts[k]; });
        mapped += r.matched;
        truncated = !!r.truncated;
        carry = r.state;
        return piece(end);
      });
    }
    piece(0).then(function (done) {
      if (!done || !currentLoad(request)) { return; }
      var r = { lines: items, counts: counts, total: lines.length, matched: mapped, truncated: truncated };
      setLogPlay(false);
      logToken++;
      loadingLog = null;
      clearLogMarks();
      clearInspector();     // a new log (even one that maps nothing) must not keep the old log's function
      state.path = [];
      renderCrumbs();
      logState.lines = lines;
      logState.map = {};
      r.lines.forEach(function (item) { logState.map[item.n] = item; });
      logState.asserts = new Set();
      logState.order = [];
      lines.forEach(function (line, i) {
        var n = i + 1;
        if (line.indexOf('ASSERT') >= 0 && /\bASSERT\b/.test(line)) { logState.asserts.add(n); }
        if (logState.map[n] || logState.asserts.has(n)) { logState.order.push(n); }
      });
      logState.routes = {};
      logState.at = -1;
      logState.stats = $('log-stats').textContent = prefix + '共 ' + r.total + ' 行，已對應原始碼 ' + r.matched + ' 行（模組載入 ' + (counts.load || 0) +
        '、訊息 ' + (counts.string || 0) + '）' + (logState.asserts.size ? '，ASSERT ' + logState.asserts.size + ' 行' : '') +
        (r.truncated ? '，太長只比對了前段' : '') + showBoots(splitBoots(lines));
      showLogInput(false);
      $('log-empty').hidden = true;
      $('log-view').hidden = false;
      $('log-find').hidden = false;
      refreshLogRows();
      runLogSearch(false);
      $('log-route').textContent = '';
      $('log-alt').hidden = true;
      if (logState.order.length) { gotoLogLine(logState.order[0], 'restore'); }
      announceLog('比對完成。' + logState.stats);
      if (logState.asserts.size) { toast('這份 log 有 ' + logState.asserts.size + ' 個 ASSERT（第一個在第 ' + logState.asserts.values().next().value + ' 行）。'); }
      $('log-view').focus();
    }).catch(function (err) {
      // Only the newest request of this platform reports: keep the last good result and say this one failed.
      if (!currentLoad(request)) { return; }
      loadingLog = null;
      $('log-stats').textContent = (logState.stats ? logState.stats + '。' : '') + prefix + '比對失敗';
      announceLog(prefix + '比對失敗。');
      showError(err);
    });
  }

  // Several boots in one capture: a PEIM loaded after DXE drivers starts the next boot (EDK2 core lines,
  // any platform). A line that is exactly "Cold boot" means memory was trained: a cold boot.
  var BOOT_PEIM = /Loading PEIM at /, BOOT_PEIM_NAME = /Loading PEIM at 0x[0-9A-Fa-f]+ EntryPoint=0x[0-9A-Fa-f]+ (\S+?)(?:\.efi)?\s*$/i, BOOT_DRIVER = /Loading driver at 0x[0-9A-Fa-f]+ EntryPoint=0x[0-9A-Fa-f]+ (\S+?)(?:\.efi)?\s*$/i,
    BOOT_COLD = /^\s*Cold boot\s*$/i, BOOT_SESSION = /=~=~=~=~=/;
  function splitBoots(lines) {
    var boots = [], cur = null, dxe = false;
    function start(i) {
      cur = { seq: boots.length + 1, start: i + 1, cold: false, peims: 0, drivers: 0, asserts: 0, last: '', names: new Set() };
      boots.push(cur);
      dxe = false;
    }
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].length > 1000 ? lines[i].slice(0, 1000) : lines[i];

      if (BOOT_SESSION.test(line)) {
        if (cur && logState.asserts.has(i + 1)) { cur.asserts++; }
        continue;
      }
      if (line.indexOf('Loading PEIM') >= 0 && BOOT_PEIM.test(line)) {
        // Same rule as code_flow/boots.py: a PEIM after DXE drivers, or the same PEIM loaded again
        // (a reset while still in PEI), starts a new boot.
        var pm = BOOT_PEIM_NAME.exec(line), peim = pm ? pm[1].toLowerCase() : '';
        if (!cur || dxe || (peim && cur.names.has(peim))) { start(i); }
        if (peim) { cur.names.add(peim); }
        cur.peims++;
      }
      var m = line.indexOf('Loading driver') >= 0 && BOOT_DRIVER.exec(line);
      if (m) {
        if (!cur) { start(i); }
        dxe = true; cur.drivers++; cur.last = m[1];
      }
      if (!cur) { continue; }
      if (BOOT_COLD.test(line)) { cur.cold = true; }
      if (logState.asserts.has(i + 1)) { cur.asserts++; }
    }
    boots.forEach(function (b, k) { b.end = k + 1 < boots.length ? boots[k + 1].start - 1 : lines.length; delete b.names; });
    return boots;
  }

  function showBoots(boots) {
    logState.boots = boots;
    var sel = $('log-boot');
    sel.hidden = !boots.length;
    if (!boots.length) { sel.innerHTML = ''; return ''; }
    var cold = boots.filter(function (b) { return b.cold; }).length;
    var broken = boots.filter(function (b) { return b.asserts; }).length;
    sel.innerHTML = '<option value="">開機 ' + boots.length + ' 次（冷 ' + cold + '、暖 ' + (boots.length - cold) + '）</option>' +
      boots.map(function (b) {
        return '<option value="' + b.start + '" title="' + esc('最後載入 ' + (b.last || '（無）')) + '">#' + b.seq + ' ' +
          (b.cold ? '冷' : '暖') + '｜行 ' + b.start + '–' + b.end + '｜PEIM ' + b.peims + '、DXE ' + b.drivers +
          (b.asserts ? '｜⚠ ASSERT ' + b.asserts : '') + '</option>';
      }).join('');
    return '；開機 ' + boots.length + ' 次' + (broken ? '，' + broken + ' 次有 ASSERT' : '');
  }

  function bootAt(n) {
    var b = logState.boots || [], lo = 0, hi = b.length - 1, found = null;
    while (lo <= hi) {
      var mid = (lo + hi) >> 1;
      if (b[mid].start <= n) { found = b[mid]; lo = mid + 1; } else { hi = mid - 1; }
    }
    return found;
  }

  function refreshLogRows() {
    $('log-boot-empty').hidden = true;
    $('log-view').hidden = !logState.lines.length;
    var only = $('log-only').checked;
    logState.visible = only ? logState.order.slice() : logState.lines.map(function (_, i) { return i + 1; });
    $('log-detail').hidden = visibleIndex(logState.at) < 0;
    $('log-rows').style.height = (logState.visible.length * LOG_ROW) + 'px';
    // The filter can leave a blank list: explain why and offer a way back to the raw log.
    var none = only && logState.lines.length > 0 && !logState.visible.length;
    $('log-nomatch').hidden = !none;
    if (none) { $('log-show-all').textContent = '顯示全部 ' + logState.lines.length + ' 行'; }
    renderLogRows();
    updateLogButtons();
  }

  function logTargetText(item) {
    if (!item) { return ''; }
    var node = item.node || {}, at = logAt(item);
    var label = item.kind === 'load' ? '載入 ' + (node.name || '') : (item.kind === 'assert' ? 'ASSERT → ' : '→ ') + (node.name || '');
    return label + (item.kind !== 'load' && at ? '（' + at.split('/').pop() + '）' : '') +
      (item.picked ? '（手選）' : item.sure === false ? ' ?' : '');
  }

  function renderLogRows() {
    var view = $('log-view'), rows = $('log-rows');
    if (view.hidden) { view.removeAttribute('aria-activedescendant'); return; }
    var first = Math.max(0, Math.floor(view.scrollTop / LOG_ROW) - 10);
    var last = Math.min(logState.visible.length, first + Math.ceil(view.clientHeight / LOG_ROW) + 20);
    var active = visibleIndex(logState.at), html = '';
    function row(i, offscreen) {
      var n = logState.visible[i], item = logState.map[n];
      var kind = logState.asserts.has(n) ? 'assert' : item ? item.kind : 'none';
      var mark = { load: '▶', string: '●', assert: '⚠', none: '·' }[kind];
      var hit = logState.query && logState.hitSet.has(n);
      return '<div class="cf-log-row cf-log-' + kind + (item && item.sure === false ? ' cf-log-guess' : '') +
        (hit ? ' cf-log-hit' : '') + (n === logState.at ? ' cf-on' : '') + (offscreen ? ' tb-sr-only' : '') +
        '" id="log-row-' + n + '" data-n="' + n + '" role="option" aria-posinset="' + (i + 1) +
        '" aria-setsize="' + logState.visible.length + '" aria-selected="' + (n === logState.at) +
        '"><span class="cf-log-num">' + n + '</span><span class="cf-log-mark" aria-hidden="true">' + mark +
        '</span><span class="cf-log-text">' + markText(logState.lines[n - 1], hit) + '</span><span class="cf-log-to">' +
        markText(!item && kind === 'assert' ? '尚未對到原始碼' : logTargetText(item), hit) + '</span></div>';
    }
    // Keep the current option in the accessibility tree even if the user scrolls away from it.
    if (active >= 0 && active < first) { html += row(active, true); }
    for (var i = first; i < last; i++) { html += row(i, false); }
    if (active >= last) { html += row(active, true); }
    // Rows flow normally below a top padding (the page's CSP forbids inline style attributes).
    rows.style.paddingTop = (first * LOG_ROW) + 'px';
    rows.innerHTML = html;
    if (active < 0) { view.removeAttribute('aria-activedescendant'); }
    else {
      var id = 'log-row-' + logState.at;
      if (view.getAttribute('aria-activedescendant') !== id) { view.setAttribute('aria-activedescendant', id); }
    }
  }

  // ---- log 搜尋 ----
  function markText(text, hit) {
    text = text || '';
    var q = logState.query;
    if (!hit || !q) { return esc(text); }
    var lower = text.toLowerCase(), out = '', from = 0, at;
    while ((at = lower.indexOf(q, from)) >= 0) {
      out += esc(text.slice(from, at)) + '<mark>' + esc(text.slice(at, at + q.length)) + '</mark>';
      from = at + q.length;
    }
    return out + esc(text.slice(from));
  }

  function runLogSearch(announce) {
    var q = $('log-q').value.trim().toLowerCase();
    var hadQuery = !!logState.query;
    logState.query = q;
    logState.hits = [];
    logState.hitSet = new Set();
    if (q) {
      // Line text and the function it maps to, case-insensitive; a million lines take well under a second.
      for (var i = 0; i < logState.lines.length; i++) {
        var n = i + 1, item = logState.map[n];
        if (logState.lines[i].toLowerCase().indexOf(q) >= 0 ||
            (item && logTargetText(item).toLowerCase().indexOf(q) >= 0)) { logState.hits.push(n); }
      }
      logState.hitSet = new Set(logState.hits);
    }
    updateLogSearchCount();
    $('log-search-announcement').textContent = announce === false ? '' : q ?
      '搜尋「' + $('log-q').value.trim() + '」，共 ' + logState.hits.length + ' 筆。' : hadQuery ? '已清除 log 搜尋。' : '';
    renderLogRows();
  }

  function updateLogSearchCount() {
    var hits = logState.hits || [], at = -1;
    if (logState.hitSet.has(logState.at)) {
      var lo = 0, hi = hits.length - 1;
      while (lo <= hi) { var mid = (lo + hi) >> 1; if (hits[mid] === logState.at) { at = mid; break; } if (hits[mid] < logState.at) { lo = mid + 1; } else { hi = mid - 1; } }
    }
    $('log-q-count').textContent = !logState.query ? '' : !hits.length ? '找不到' :
      (at >= 0 ? (at + 1) + ' / ' : '') + hits.length + ' 筆';
    $('log-q-prev').disabled = $('log-q-next').disabled = !hits.length;
  }

  function stepLogSearch(dir) {
    var hits = logState.hits || [];
    if (!hits.length) { return; }
    // Binary search for the next / previous hit after the current line.
    var lo = 0, hi = hits.length;
    while (lo < hi) { var mid = (lo + hi) >> 1; if (hits[mid] <= logState.at) { lo = mid + 1; } else { hi = mid; } }
    var k = dir > 0 ? lo : lo - 1 - (hits[lo - 1] === logState.at ? 1 : 0);
    var n = hits[(k + hits.length) % hits.length];
    if (visibleIndex(n) < 0) {
      // The filter hides this hit: show every line so the jump lands on it.
      $('log-only').checked = false;
      refreshLogRows();
      toast('這一筆沒有對到程式碼，已改成顯示全部的行。');
    }
    gotoLogLine(n);
  }

  function updateLogButtons() {
    var asserts = logState.asserts, count = asserts.size, position = 0;
    if (asserts.has(logState.at)) {
      for (var n of asserts) { position++; if (n === logState.at) { break; } }
    }
    $('log-assert-count').textContent = count ? (position ? 'ASSERT ' + position + '／' + count : 'ASSERT ' + count + ' 行') : '';
    $('log-assert-prev').disabled = $('log-assert-next').disabled = !count || (count === 1 && position === 1);
    // A hidden current line (filter, empty boot) sits between two visible ones: ↑／↓ and 自動 go from there.
    var index = visibleIndex(logState.at), at = visibleInsertionIndex(logState.at);
    $('log-prev').disabled = index < 0 ? at <= 0 : index <= 0;
    $('log-next').disabled = index < 0 ? at >= logState.visible.length : index >= logState.visible.length - 1;
    $('log-play').disabled = !logState.visible.length;
  }

  function visibleInsertionIndex(n) {
    var a = logState.visible, lo = 0, hi = a.length;
    while (lo < hi) {
      var mid = (lo + hi) >> 1;
      if (a[mid] < n) { lo = mid + 1; } else { hi = mid; }
    }
    return lo;
  }

  function visibleIndex(n) {
    var i = visibleInsertionIndex(n);
    return logState.visible[i] === n ? i : -1;
  }

  function stepLog(delta) {
    if (!logState.visible.length) { return; }
    var index = visibleIndex(logState.at);
    if (index < 0) {
      // The current line is hidden (filter, empty boot): continue from the nearest visible line.
      index = visibleInsertionIndex(logState.at);
      if (delta > 0) { index -= 1; }
    }
    var next = Math.max(0, Math.min(logState.visible.length - 1, index + delta));
    gotoLogLine(logState.visible[next]);
  }

  function scrollLogTo(n) {
    var view = $('log-view'), index = visibleIndex(n);
    if (index < 0) { return; }
    var top = index * LOG_ROW;
    if (top < view.scrollTop + LOG_ROW) { view.scrollTop = Math.max(0, top - LOG_ROW * 2); }
    else if (top > view.scrollTop + view.clientHeight - LOG_ROW * 2) { view.scrollTop = top - view.clientHeight + LOG_ROW * 3; }
  }

  // The mapped line at or before n: lines that match nothing keep the last known position.
  function logItemAt(n) {
    var boot = bootAt(n), start = boot ? boot.start : 1;
    for (var i = n; i >= start; i--) { if (logState.map[i]) { return logState.map[i]; } }
    return null;
  }

  // The user picked another candidate for a line: it becomes that line's answer for the list, the canvas
  // and the unmatched lines after it; the previous answer joins the other candidates.
  function pickLogCandidate(item, index) {
    var c = logCandidates(item)[index], node = item.node || { id: item.id };
    item.candidates[index] = { id: item.id, line: item.line, at: logAt(item), node: node, name: node.name,
      module: node.module, kind: node.kind, phase: node.phase };
    item.id = c.id;
    item.line = c.line;
    item.at = c.at;
    item.node = c.node || { id: c.id, kind: c.kind, name: c.name, module: c.module, phase: c.phase };
    item.picked = true;
    if ($('log-q').value.trim()) { runLogSearch(); }
    gotoLogLine(item.n);
    $('log-view').focus();   // the clicked button is gone after the redraw: keep ↑／↓ working
  }

  // 自動：step down one visible line at the chosen pace; any other move (keys, clicks, a new log) stops it.
  function setLogPlay(on, message) {
    var wasPlaying = !!logState.play;
    clearTimeout(logState.play);
    logState.play = null;
    if (on && logState.visible.length) {
      var index = visibleIndex(logState.at), after = visibleInsertionIndex(logState.at);
      var first = null;
      // A hidden row starts at the next visible option. When none follow, replay from the top.
      if (index < 0 || index === logState.visible.length - 1) {
        first = index < 0 && after < logState.visible.length ? after : 0;
      }
      schedule(first);
      if (!wasPlaying) { announceLog('開始自動播放。'); }
      if (document.activeElement === $('log-view')) { $('log-play').focus(); }

      function schedule(first) {
        var speed = ($('log-speed').value || '100').split(':');
        logState.play = setTimeout(function () { tick(first, Math.max(1, +speed[1] || 1)); }, +speed[0] || 100);
      }
      function tick(first, steps) {
        if (!logOpen() || !logState.visible.length) { setLogPlay(false); return; }
        var i = visibleIndex(logState.at), last = logState.visible.length - 1;
        if (first == null && i >= last) { setLogPlay(false, '自動播放結束。'); return; }
        var target = Math.min(last, first == null ? i + steps : first);
        // Fast playback can skip redraws, but every ASSERT still stops the player.
        for (var k = first == null ? i + 1 : first; k < target; k++) {
          if (logState.asserts.has(logState.visible[k])) { target = k; break; }
        }
        var timer = logState.play, n = logState.visible[target];
        Promise.resolve(gotoLogLine(n, 'play')).then(function (drawn) {
          if (logState.play !== timer) { return; }
          if (logState.asserts.has(n)) {
            var stopped = '停在 ASSERT（第 ' + n + ' 行）。';
            setLogPlay(false, '自動播放已暫停。' + stopped + (drawn === false ? '路徑查詢失敗，可以重試。' : ''));
            toast(stopped);
          } else if (drawn === false) {
            setLogPlay(false, '自動播放已暫停。第 ' + n + ' 行路徑查詢失敗，可以重試。');
          } else if (visibleIndex(n) >= logState.visible.length - 1) {
            setLogPlay(false, '自動播放結束。');
          } else { schedule(null); }
        });
      }
    } else if (wasPlaying) {
      announceLog(message || '自動播放已暫停。');
    }
    var b = $('log-play');
    var playing = !!logState.play;
    b.setAttribute('aria-pressed', String(playing));
    b.textContent = logState.play ? '⏸ 停止' : '▶ 自動';
    if (playing !== wasPlaying) { $('detail-content').setAttribute('aria-live', playing ? 'off' : 'polite'); }
    updateLogButtons();
  }

  function gotoLogLine(n, mode) {
    if (mode !== 'play' && logState.play) { setLogPlay(false); }
    logToken++;
    $('log-route').textContent = '';
    $('log-boot-empty').hidden = true;
    $('log-view').hidden = false;
    logState.at = n;
    if (logState.boots && logState.boots.length) {
      var inBoot = bootAt(n);
      $('log-boot').value = inBoot ? String(inBoot.start) : '';
    }
    scrollLogTo(n);
    renderLogRows();
    updateLogButtons();
    if (logState.query) { updateLogSearchCount(); }
    var item = logState.map[n], shown = item || (!logState.asserts.has(n) && logItemAt(n));
    $('log-detail').hidden = false;
    $('log-detail-title').textContent = '第 ' + n + ' 行全文';
    $('log-full').textContent = logState.lines[n - 1];
    var source = item && item.node || {};
    $('log-source').textContent = item ? (KIND_LABEL[source.kind] || source.kind || '') + ' ' +
      (source.name || '') + '　' + (logAt(item) || '無檔案位置') : '尚未對到原始碼';
    if (!mode) {
      var line = logState.lines[n - 1], summary = line.slice(0, 160).trim();
      announceLog('第 ' + n + ' 行。' + (summary || (line.trim() ? '行首空白' : '空白行')) +
        (summary && line.length > 160 ? '…' : '') + '。' +
        (item ? '對照' + (KIND_LABEL[source.kind] || '節點') + ' ' + (source.name || item.id) + '。' : '尚未對到原始碼。'));
    }
    var alt = $('log-alt');
    if (!item) {
      alt.hidden = false;
      alt.textContent = logState.asserts.has(n) ? '第 ' + n + ' 行 ASSERT 尚未對到原始碼。' : shown ? '第 ' + n + ' 行對不到程式碼，畫布停在第 ' + shown.n + ' 行的位置。' : '第 ' + n + ' 行對不到程式碼。';
    } else if (logCandidates(item).length) {
      alt.hidden = false;
      // One compact row of chips: the first few, then 「＋N」 opens the rest (the choice is remembered).
      var all = item.candidates, open = logState.altOpen, SHOW = 3;
      var chips = all.map(function (c, i) {
        // Same-named functions live in different modules: show the module so the choices differ.
        return '<button type="button" class="cf-alt-chip" data-alt="' + i + '" title="' + esc((c.module ? c.module + '｜' : '') + (c.at || '')) +
          '"' + (!open && i >= SHOW ? ' hidden' : '') + '>' + esc(c.name || c.id) +
          (c.module ? '<span class="cf-sub">' + esc(c.module) + '</span>' : '') + '</button>';
      }).join('');
      var rest = all.length - SHOW;
      alt.innerHTML = '<span class="cf-alt-label">' + (item.picked ? '已改看你選的 · 其他 ' : item.sure === false ? '不只一處會印 · 其他 ' : '其他可能 ') +
        (all.length + (item.more || 0)) + ' 個</span>' + chips +
        (rest > 0 ? '<button type="button" class="cf-alt-more" data-alt-more>' + (open ? '收起' : '＋' + rest) + '</button>' : '') +
        (open && item.more ? '<span class="tb-muted">另有 ' + item.more + ' 個未列出</span>' : '');
      alt.classList.toggle('cf-open', !!open);
    } else { alt.hidden = true; }
    if (!shown) { clearLogTarget(); return; }
    return showLogTarget(shown.node || { id: shown.id }, shown);
  }

  function bootRoute(node, phase) {
    var key = node.id + '|' + (phase || '');
    var routes = logState.routes;
    if (Object.hasOwn(routes, key)) { return Promise.resolve(routes[key]); }
    return api('/api/boot-paths', { platform: state.platform, node: node.id, phase: phase || '' }).then(function (r) {
      routes[key] = r;
      return r;
    });
  }

  function showLogTarget(node, item) {
    var token = logToken, platform = state.platform;
    if (!logOpen()) { return; }
    var phase = (item.module && cy.getElementById(item.module).data('phase')) || node.phase || item.phase || '';
    phase = phase === 'SMM' || BOOT_PHASES.indexOf(phase) >= 0 ? phase : '';
    var epoch = graphEpoch;   // 清空畫布／復原 after the request: its answer must not draw on the new canvas
    function current() { return token === logToken && epoch === graphEpoch && platform === state.platform && logOpen(); }
    var status = '查無階段路徑';
    return bootRoute(node, phase).then(function (result) {
      // No call path reaches the function (callbacks, function pointers): show it next to the module that
      // was loaded last before this line, with a dotted "輸出前最近載入" line that claims nothing about ownership.
      if (!current()) { return null; }
      var route = (result.paths || [])[0];
      if (route) { status = '找到階段路徑'; }
      if (result.truncated) { status += '（已達搜尋上限）'; }
      var owner = item.module;
      if (!route && phase && cy.getElementById('phase:' + phase).nonempty() && (!owner || owner === node.id)) {
        status += '，僅能依階段推定';
        // A module the dispatch order does not place (no FV / no path): tie it to its phase.
        return { nodes: [{ id: 'phase:' + phase }, node], edges: [{ src: 'phase:' + phase, dst: node.id, kind: 'log_phase',
          confidence: 'guess', at: '', code: '' }] };
      }
      if (route || !owner || owner === node.id) { return route; }
      return bootRoute({ id: owner }, phase).then(function (result) {
        var base = (result.paths || [])[0];
        if (result.truncated) { status += '，最近載入模組的路徑已達搜尋上限'; }
        if (!base) { return null; }
        status += '，僅能依最近載入模組推定';
        return { nodes: base.nodes.concat([node]), edges: base.edges.concat([{ src: owner, dst: node.id, kind: 'log_loaded',
          confidence: 'guess', at: '', code: '' }]) };
      });
    }).then(function (route) {
      if (!current()) { return; }
      $('log-route').textContent = status;
      var ids = route ? route.nodes.map(function (n) { return n.id; }) : [node.id];
      cy.batch(function () {
        var neighbor = cy.collection();
        (route ? route.nodes : [node]).forEach(function (n, i) {
          var fresh = cy.getElementById(n.id).empty();
          var element = addNode(n).removeClass('cf-hidden-node');
          if (fresh) {
            logState.added.add(n.id);
            placeNear(neighbor, [n.id], 'out');
          }
          neighbor = element;
        });
        if (!$('log-keep').checked) { dropLogNodes(ids); }
        cy.elements('.cf-log-trail').removeClass('cf-log-trail');
        cy.nodes('.cf-log-current').removeClass('cf-log-current').addClass('cf-log-seen');
        var trail = cy.collection(ids.map(function (id) { return cy.getElementById(id)[0]; }).filter(Boolean));
        trail.addClass('cf-log-trail');
        // Only the edges of this route light up, not every edge that happens to join two of its nodes.
        if (route) { route.edges.forEach(function (edge) { addEdge(edge).addClass('cf-log-trail'); }); }
        cy.getElementById(node.id).addClass('cf-log-current');
      });
      applyFilters();
      var target = cy.getElementById(node.id);
      if (target.nonempty()) {
        select(node.id);
        revealNodes(target.union(cy.nodes('.cf-log-trail')));
      }
      state.path = ids;
      state.keepPath = false;
      renderCrumbs();
      updateButtons();
    }).catch(function () {
      if (!current()) { return; }
      clearLogTarget();
      $('log-route').innerHTML = '路徑查詢失敗 <button class="tb-btn tb-btn--sm" type="button" data-retry>重試</button>';
      if (!logState.play) { announceLog('第 ' + logState.at + ' 行路徑查詢失敗，可以重試。'); }
      return false;
    });
  }

  function clearLogTarget() {
    clearLogMarks();
    if (!$('log-keep').checked) { dropLogNodes([]); applyFilters(); }
    clearInspector();
    updateButtons();
  }

  // "保留走過的路徑" off: remove what the log player drew earlier, unless the user expanded or kept it.
  function dropLogNodes(keep) {
    logState.added.forEach(function (id) {
      if (keep.indexOf(id) >= 0) { return; }
      var node = cy.getElementById(id);
      if (node.empty()) { logState.added.delete(id); return; }
      if (state.expanded[id] || (state.expandedBy[id] || []).length || node.locked()) { return; }
      if (id.indexOf('phase:') === 0) { return; }
      node.remove();
      logState.added.delete(id);
    });
  }

  function clearLogMarks() {
    if (cy) { cy.elements('.cf-log-trail, .cf-log-current, .cf-log-seen').removeClass('cf-log-trail cf-log-current cf-log-seen'); }
  }

  function initLogPanel() {
    $('btn-log').addEventListener('click', function () { setLogOpen($('log-panel').hidden); });
    $('log-close').addEventListener('click', function () { setLogOpen(false); $('btn-log').focus(); });
    $('log-paste').addEventListener('click', function () { showLogInput($('log-input-box').hidden); });
    $('log-cancel').addEventListener('click', function () {
      // 取消 also stops a comparison still running: its result must not replace the log on screen later.
      if (loadingLog && currentLoad(loadingLog)) {
        loadToken++;
        loadingLog = null;
        $('log-stats').textContent = logState.stats || '';
        announceLog('已取消比對。');
        toast('已取消比對。');
      }
      showLogInput(false);
    });
    $('log-apply').addEventListener('click', function () {
      var request = beginLogLoad('');
      if (request) { loadLogText($('log-input').value, request); }
    });
    $('log-load').addEventListener('click', function () { $('log-file').click(); });
    $('log-file').addEventListener('change', function () {
      var file = this.files[0];
      this.value = '';
      if (!file) { return; }
      var request = beginLogLoad(file.name);
      if (!request) { return; }
      $('log-stats').textContent = '正在讀取 ' + request.name;
      if (file.size > LOG_MAX_BYTES) {
        loadingLog = null;
        $('log-stats').textContent = request.name + ' 超過 256 MB';
        announceLog($('log-stats').textContent);
        toast('log 超過 256 MB，請先擷取需要的那一段。');
        return;
      }
      file.text().then(function (text) {
        if (!currentLoad(request)) { return; }
        $('log-input').value = '';
        loadLogText(text, request);
      }).catch(function () {
        if (currentLoad(request)) {
          loadingLog = null;
          $('log-stats').textContent = '讀取失敗：' + request.name;
          announceLog($('log-stats').textContent);
        }
      });
    });
    $('log-show-all').addEventListener('click', function () {
      $('log-only').checked = false;
      refreshLogRows();
      $('log-view').focus();
    });
    $('log-only').addEventListener('change', function () {
      var showBootStart = !$('log-boot-empty').hidden;
      refreshLogRows();
      if (showBootStart) { gotoLogLine(logState.at); }
      else if (logState.visible.length && logState.at > 0 && visibleIndex(logState.at) < 0) {
        var from = logState.at, i = visibleInsertionIndex(from);
        var before = logState.visible[i - 1], after = logState.visible[i];
        var to = after == null || (before != null && from - before < after - from) ? before : after;
        gotoLogLine(to);
        toast('已從第 ' + from + ' 行移至第 ' + to + ' 行');
      }
      else { scrollLogTo(logState.at); renderLogRows(); }
    });
    // Unticking 保留走過的路徑 tidies the canvas right away: only the current line's path stays (plus what
    // the user expanded or pinned), so the before/after can be compared on the same line.
    $('log-keep').addEventListener('change', function () {
      if (this.checked || !cy) { return; }
      var trail = cy.nodes('.cf-log-trail').map(function (n) { return n.id(); });
      if (!trail.length && !logState.added.size) { return; }
      var snap = snapshot();
      snap.log.keep = true;   // the box is already unticked here: Undo must bring it back ticked
      remember(snap);
      dropLogNodes(trail);
      cy.nodes('.cf-log-seen').removeClass('cf-log-seen');
      applyFilters();
      updateButtons();
    });
    $('log-prev').addEventListener('click', function () { stepLog(-1); });
    $('log-next').addEventListener('click', function () { stepLog(1); });
    $('log-play').addEventListener('click', function () {
      setLogPlay(!logState.play);
      if (!logState.play) { $('log-view').focus(); }
    });
    var searchTimer = null;
    $('log-q').addEventListener('input', function () {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(runLogSearch, 200);
    });
    $('log-q').addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        clearTimeout(searchTimer);
        if ($('log-q').value.trim().toLowerCase() !== logState.query) { runLogSearch(); }
        stepLogSearch(ev.shiftKey ? -1 : 1);
      } else if (ev.key === 'Escape') {
        ev.preventDefault(); ev.stopPropagation();
        $('log-q').value = '';
        runLogSearch();
        $('log-view').focus();
      }
    });
    $('log-q-prev').addEventListener('click', function () { stepLogSearch(-1); });
    $('log-q-next').addEventListener('click', function () { stepLogSearch(1); });
    $('log-route').addEventListener('click', function (ev) {
      if (ev.target.closest('[data-retry]')) { gotoLogLine(logState.at, 'restore'); $('log-view').focus(); }
    });
    function stepAssert(dir) {
      var numbers = Array.from(logState.asserts);
      if (!numbers.length || (numbers.length === 1 && numbers[0] === logState.at)) { return; }
      if (dir < 0) { numbers.reverse(); }
      gotoLogLine(numbers.find(function (n) { return dir * (n - logState.at) > 0; }) || numbers[0]);
    }
    $('log-assert-prev').addEventListener('click', function () { stepAssert(-1); });
    $('log-assert-next').addEventListener('click', function () { stepAssert(1); });
    $('log-boot').addEventListener('change', function () {
      var boot = bootAt(+this.value);
      if (!boot) { return; }
      var n = logState.visible.find(function (v) { return v >= boot.start && v <= boot.end; });
      if (n) { gotoLogLine(n); $('log-view').focus(); return; }
      setLogPlay(false);
      logToken++;
      logState.at = boot.start;
      clearLogTarget();
      $('log-detail').hidden = $('log-view').hidden = $('log-nomatch').hidden = $('log-alt').hidden = true;
      renderLogRows();
      $('log-route').textContent = '';
      $('log-boot-msg').textContent = '第 ' + boot.seq + ' 次開機沒有對到的行';
      $('log-boot-empty').hidden = false;
      announceLog($('log-boot-msg').textContent + '。');
      updateLogButtons();
      updateLogSearchCount();
    });
    $('log-boot-all').addEventListener('click', function () {
      $('log-only').checked = false;
      refreshLogRows();
      gotoLogLine(logState.at);
      $('log-view').focus();
    });
    $('log-view').addEventListener('scroll', function () { requestAnimationFrame(renderLogRows); });
    $('log-view').addEventListener('focus', function () { if (logState.play) { setLogPlay(false); } });
    $('log-rows').addEventListener('click', function (ev) {
      var row = ev.target.closest('[data-n]');
      if (row) { gotoLogLine(+row.dataset.n); $('log-view').focus(); }
    });
    $('log-alt').addEventListener('click', function (ev) {
      if (ev.target.closest('[data-alt-more]')) { logState.altOpen = !logState.altOpen; gotoLogLine(logState.at, 'restore'); return; }
      var b = ev.target.closest('[data-alt]'), item = logState.map[logState.at];
      if (b && item && logCandidates(item)[+b.dataset.alt]) { pickLogCandidate(item, +b.dataset.alt); }
    });
    // Keys work anywhere in the panel (after pressing 上一行／下一行 too), except while typing.
    $('log-panel').addEventListener('keydown', function (ev) {
      if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.key.toLowerCase() === 'f' && !$('log-find').hidden) {
        ev.preventDefault(); ev.stopPropagation();
        $('log-q').focus(); $('log-q').select();
        return;
      }
      if (ev.target.closest('textarea, input, select, summary, #log-detail')) { return; }
      var page = Math.max(1, Math.floor($('log-view').clientHeight / LOG_ROW) - 1);
      var delta = { ArrowUp: -1, ArrowDown: 1, PageUp: -page, PageDown: page }[ev.key];
      if (ev.key === ' ' && !ev.target.closest('button')) {
        ev.preventDefault(); ev.stopPropagation();
        if (logState.visible.length) { setLogPlay(!logState.play); }
        return;
      }
      if (delta) { ev.preventDefault(); ev.stopPropagation(); stepLog(delta); }
      else if (ev.key === 'Home' || ev.key === 'End') {
        ev.preventDefault(); ev.stopPropagation();
        if (logState.visible.length) { gotoLogLine(ev.key === 'Home' ? logState.visible[0] : logState.visible[logState.visible.length - 1]); }
      }
    });
  }

  // ---- 鍵盤：方向鍵在相鄰節點間移動選取 ----
  function moveSelection(key) {
    var nodes = cy.nodes(':visible'), current = state.selected && cy.getElementById(state.selected);
    if (!nodes.length) { return; }
    var next = null;
    if (!current || current.empty() || !current.visible()) {
      var ext = cy.extent(), mid = { x: (ext.x1 + ext.x2) / 2, y: (ext.y1 + ext.y2) / 2 };
      next = nodes.min(function (n) { var p = n.position(); return Math.hypot(p.x - mid.x, p.y - mid.y); }).ele;
    } else {
      var at = current.position();
      // Up/Down follow the drawn edges (branches before the next phase); Left/Right move along the row.
      function along(edges, end) {
        var real = edges.filter(function (e) { return e.visible() && e.data('kind') !== 'next' && e.data('kind') !== 'parallel'; });
        return (real.nonempty() ? real : edges.filter(':visible'))[end]();
      }
      var linked = key === 'ArrowUp' ? along(current.incomers('edge'), 'sources') :
        key === 'ArrowDown' ? along(current.outgoers('edge'), 'targets') : cy.collection();
      linked = linked.not(current).filter(':visible');
      var pool = linked.nonempty() ? linked : nodes.not(current).filter(function (n) {
        var p = n.position();
        if (key === 'ArrowUp') { return p.y < at.y - 5; }
        if (key === 'ArrowDown') { return p.y > at.y + 5; }
        if (key === 'ArrowLeft') { return p.x < at.x - 5 && Math.abs(p.y - at.y) < 60; }
        return p.x > at.x + 5 && Math.abs(p.y - at.y) < 60;
      });
      if (!pool.length) { return; }
      var vertical = key === 'ArrowUp' || key === 'ArrowDown';
      next = pool.min(function (n) {
        var p = n.position(), dx = Math.abs(p.x - at.x), dy = Math.abs(p.y - at.y);
        return vertical ? dy + dx * 0.6 : dx + dy * 3;
      }).ele;
    }
    if (!next) { return; }
    select(next.id());
    revealNodes(next);
  }

  function download(name, href) {
    var a = document.createElement('a');
    a.href = href; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
  }

  function exportJson() {
    var payload = { tool: 'code-flow', platform: state.platform, expanded: state.expanded, expandedBy: state.expandedBy,
      neighborhoods: state.neighborhoods, phase: state.phase, span: state.span, zoom: cy.zoom(), pan: cy.pan(),
      elements: cy.elements().jsons() };
    var blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    download('code-flow-' + state.platform + '.json', URL.createObjectURL(blob));
  }

  function importJson(file) {
    file.text().then(function (text) {
      var j = JSON.parse(text);
      if (j.tool !== 'code-flow' || !Array.isArray(j.elements)) { throw new Error('不是 Code Flow 匯出的 JSON。'); }
      remember();
      resetGraph();
      cy.batch(function () {
        var legacyBootOrder = false;
        cy.add(j.elements.filter(function (e) { return e.group === 'nodes'; }).map(function (e) {
          return { group: e.group, data: e.data, position: e.position, classes: e.classes, locked: e.locked };
        }));
        j.elements.forEach(function (e) {
          if (e.group !== 'edges' || e.data.kind === 'wrap') { return; }
          var src = e.data.source, dst = e.data.target, kind = e.data.kind;
          if (kind === 'next' && ((src === 'phase:SMM' && dst === 'phase:BDS') || (src === 'phase:DXE' && dst === 'phase:SMM'))) {
            legacyBootOrder = true;
            return;
          }
          mergeEdge(src, dst, kind, relationSites(e.data));
        });
        if (legacyBootOrder && cy.getElementById('phase:DXE').nonempty() && cy.getElementById('phase:BDS').nonempty()) {
          addEdge({ src: 'phase:DXE', dst: 'phase:BDS', kind: 'next', confidence: 'exact' });
        }
      });
      state.expanded = j.expanded || {}; state.expandedBy = j.expandedBy || {}; state.neighborhoods = j.neighborhoods || {};
      state.span = j.span || {}; state.phase = j.phase || '';
      if (state.phase && cy.getElementById('phase:' + state.phase).nonempty()) { markPhase(); }
      applyFilters();
      updateButtons();
      renderCrumbs();
      if (Number.isFinite(j.zoom) && j.pan && Number.isFinite(j.pan.x) && Number.isFinite(j.pan.y)) {
        cy.viewport({ zoom: j.zoom, pan: j.pan });
      } else { fitGraph(); }
    }).catch(showError);
  }

  function toast(msg, kind) {
    var area = document.querySelector('.tb-toast-area');
    if (!area) { area = document.createElement('div'); area.className = 'tb-toast-area'; document.body.appendChild(area); }
    var t = document.createElement('div');
    t.className = 'tb-toast' + (kind ? ' tb-toast--' + kind : '');
    t.textContent = msg;
    area.appendChild(t);
    setTimeout(function () { t.remove(); }, 4000);
  }
  function showError(err) { toast(err.message || String(err), 'danger'); }

  var platformLoad = 0, platformStatus = 'loading', platformSelection;
  var jobTimer = null, indexJob = null, indexStarting = false, platformRefreshJob = null;

  function updatePlatformControls() {
    var ready = platformStatus === 'ready', select = $('platform');
    var indexing = indexStarting || (indexJob && indexJob.state === 'running');
    select.disabled = !ready || !select.options.length;
    $('btn-index').disabled = !ready || !state.platform || !!indexing;
    document.querySelectorAll('[data-requires-index]').forEach(function (b) { b.disabled = !ready || !state.indexed; });
    $('index-label').textContent = state.indexed ? '重建索引' : '建立索引';
    var message = '', hint = '', action = '';
    if (platformStatus === 'loading') {
      message = hint = '正在載入平台…';
    } else if (platformStatus === 'error') {
      message = '無法載入平台清單。';
      hint = '請重新載入平台清單。';
      action = '重新載入';
    } else if (!state.platform) {
      message = '還沒有平台。';
      hint = '請先新增平台。';
      action = '新增平台';
    } else if (!state.indexed) {
      if (indexing && (indexStarting || indexJob.platform === state.platform)) {
        message = hint = '正在建立索引…';
      } else {
        message = '這個平台還沒有索引。';
        hint = indexing ? '請等目前的索引工作完成，再建立索引。' : '請先建立索引。';
        if (!indexing) { action = '建立索引'; }
      }
    }
    $('empty').classList.toggle('tb-hidden', !message);
    if ($('empty-message').textContent !== message) { $('empty-message').textContent = message; }
    $('empty-action').hidden = !action;
    $('empty-action').textContent = action;
    $('index-required').hidden = !hint;
    $('index-required').textContent = hint;
  }

  function switchPlatform(name) {
    if (state.platform === name) { return; }
    var previous = state.platform;
    state.platform = name;
    state.indexed = false;
    loadToken++;
    loadingLog = null;
    setLogOpen(false);
    logState = emptyLogState();
    history = [];
    redoHistory = [];
    resetGraph();
    updateButtons();
    $('log-input').value = $('log-q').value = $('log-route').textContent = '';
    $('log-view').scrollTop = 0;
    $('log-rows').textContent = '';
    $('log-input-box').hidden = $('log-find').hidden = $('log-alt').hidden = true;
    $('log-empty').hidden = false;
    $('log-stats').textContent = previous && name ? '已切換至 ' + name + '，請載入此平台的 log' : '';
    announceLog('');
    $('log-search-announcement').textContent = '';
    showBoots([]);
    refreshLogRows();
    updateLogSearchCount();
    search();
    pref('cf.platform', name);
  }

  function loadPlatforms(select) {
    var revision = ++platformLoad;
    function finishLoad() {
      platformStatus = 'ready';
      updatePlatformControls();
    }
    platformSelection = select;
    platformRefreshJob = null;
    platformStatus = 'loading';
    updatePlatformControls();
    updateButtons();
    return api('/api/platforms').then(function (r) {
      if (revision !== platformLoad) { return; }
      var sel = $('platform');
      fillPlatforms(r.platforms);
      var saved = select || (function () { try { return localStorage.getItem('cf.platform'); } catch (e) { return null; } })();
      if (saved && r.platforms.some(function (p) { return p.name === saved; })) { sel.value = saved; }
      switchPlatform(sel.value);
      announcePlatforms();
      var current = r.platforms.filter(function (p) { return p.name === state.platform; })[0];
      state.indexed = !!(current && current.indexed);
      state.graphQueries = r.graphQueries === true;
      state.bootPaths = r.bootPaths === true;
      showJob(r.job);
      history = [];
      redoHistory = [];
      search();
      state.phaseStats = {};
      if (!state.indexed) { finishLoad(); resetGraph(); updateButtons(); return; }
      var platform = state.platform;
      return api('/api/stats', { platform: platform }).then(function (r) {
        if (revision === platformLoad && platform === state.platform) { state.phaseStats = r.stats.phases || {}; }
      }).catch(function () { /* older server: no sizes */ }).then(function () {
        if (revision !== platformLoad) { return; }
        finishLoad();
        return showView(state.phase, true);
      });
    }, function (err) {
      if (revision !== platformLoad) { return; }
      platformStatus = 'error';
      updatePlatformControls();
      updateButtons();
      throw err;
    });
  }

  // The platform list for the header picker and the 平台與索引 page (plat.js listens to cf-platforms).
  var platformRows = [];
  function fillPlatforms(rows) {
    platformRows = rows || [];
    $('platform').innerHTML = platformRows.map(function (p) {
      return '<option value="' + esc(p.name) + '">' + esc(p.name) + (p.error ? '（設定壞了）' : p.indexed ? '' : '（未索引）') + '</option>';
    }).join('');
  }
  function announcePlatforms() {
    document.dispatchEvent(new CustomEvent('cf-platforms', { detail: { platforms: platformRows, current: state.platform } }));
  }

  // A finished or stopped job is only reported when this page saw it running, so an old result from
  // before the page was opened does not show up again (0.6.0).
  var jobSeenRunning = {};
  function showJob(job) {
    var el = $('job');
    indexJob = job;
    clearTimeout(jobTimer);
    updatePlatformControls();
    document.dispatchEvent(new CustomEvent('cf-job', { detail: { job: job } }));
    if (!job || job.state === 'idle') { el.textContent = ''; return; }
    var seen = job.id != null && jobSeenRunning[job.id];
    if (job.state === 'running') {
      if (job.id != null) { jobSeenRunning[job.id] = true; }
      el.textContent = '索引中（' + job.platform + '）：' + (job.message || job.stage || '');
      jobTimer = setTimeout(function () {
        api('/api/job').then(function (r) {
          showJob(r.job);
          if (r.job.state === 'done' || r.job.state === 'stopped') { indexDone(r.job); }
        }).catch(function () {
          // One failed poll must not freeze the status at 索引中: say so and keep asking, a little slower.
          el.textContent = '索引中（' + job.platform + '）：暫時取不到進度，稍後重試…';
          clearTimeout(jobTimer);
          jobTimer = setTimeout(function () { showJob(job); }, 5000);
        });
      }, 1500);
    } else if (!seen) {
      el.textContent = '';
    } else if (job.state === 'done') {
      el.textContent = '索引完成（' + job.platform + '，' + job.seconds + ' 秒）';
    } else if (job.state === 'stopped') {
      el.textContent = '已停止建立索引（' + job.platform + '），沿用原本的索引。';
    } else if (job.state === 'failed') {
      el.textContent = '索引失敗：' + (job.error && job.error.message);
    }
  }

  // A finished index refreshes the platform list only. The canvas being looked at stays: a platform that had
  // no index yet loads at once, the one on screen offers 套用新索引, another platform changes nothing here.
  function indexDone(job) {
    if (job.state === 'stopped') { refreshPlatformList().catch(showError); return; }
    if (job.platform === state.platform && !state.indexed) { loadPlatforms(state.platform).catch(showError); return; }
    var revision = platformLoad;
    platformRefreshJob = null;
    refreshPlatformList().then(function () {
      if (revision !== platformLoad || job.platform !== state.platform) { return; }
      $('job').innerHTML = esc('索引完成（' + job.platform + '，' + job.seconds + ' 秒），畫布仍是舊索引。') +
        ' <button class="tb-btn tb-btn--sm" type="button" data-apply-index>套用新索引</button>';
    }).catch(function (err) {
      if (revision !== platformLoad) { return; }
      platformRefreshJob = job;
      $('job').innerHTML = '無法載入平台清單。 <button class="tb-btn tb-btn--sm" type="button" data-retry-platforms>重新載入</button>';
      showError(err);
    });
  }

  function refreshPlatformList() {
    var revision = platformLoad;
    return api('/api/platforms').then(function (r) {
      if (revision !== platformLoad) { return; }
      fillPlatforms(r.platforms);
      $('platform').value = state.platform;
      announcePlatforms();
    });
  }

  function startIndex(name) {
    if (indexStarting) { return Promise.resolve(); }
    indexStarting = true;
    updatePlatformControls();
    return api('/api/index', null, { platform: name }).then(function (r) { showJob(r.job); }).catch(showError).finally(function () {
      indexStarting = false;
      updatePlatformControls();
    });
  }

  function pref(key, value) {
    try {
      if (value === undefined) { return localStorage.getItem(key); }
      localStorage.setItem(key, value);
    } catch (e) { /* 私密視窗等情況 */ }
    return null;
  }

  function searchPanelOpen() {
    return !document.body.classList.contains('cf-no-left');
  }

  function updateSearchControls() {
    var open = searchPanelOpen();
    $('btn-left').setAttribute('aria-expanded', String(open));
  }

  function setSearchOpen(open) {
    document.body.classList.toggle('cf-no-left', !open);
    if (open) { peekDock('left'); }
    updateSearchControls();
    if (!narrowSearch()) { pref('cf.cf-no-left', open ? '0' : '1'); }
  }
  // ≤1100px 的搜尋是浮在畫布上的抽屜：選了結果或點到外面就收起，也不改寬畫面的偏好。
  function narrowSearch() { return window.innerWidth <= 1100 && window.innerWidth > 700 && !document.body.classList.contains('cf-auto-left'); }
  function closeSearchDrawer() {
    if (narrowSearch() && searchPanelOpen()) { document.body.classList.add('cf-no-left'); updateSearchControls(); }
  }

  function initSidebarResize() {
    var divider = $('sidebar-resize'), panel = $('search-panel'), body = document.querySelector('.cf-body');
    var min = Number(divider.getAttribute('aria-valuemin')), limit = Number(divider.getAttribute('aria-valuemax'));
    var drag = null;
    function width() { return Math.round(panel.getBoundingClientRect().width); }
    function max() { return Math.max(min, Math.floor(Math.min(limit, window.innerWidth * 0.42))); }
    function syncValue() {
      if (!divider.offsetWidth) { return; }
      divider.setAttribute('aria-valuemax', String(max()));
      var current = width();
      divider.setAttribute('aria-valuenow', String(current));
      divider.setAttribute('aria-valuetext', current + ' 像素');
    }
    function setWidth(value) {
      body.style.setProperty('--cf-side-width', Math.min(max(), Math.max(min, value)) + 'px');
      syncValue();
    }

    var saved = Number(pref('cf.sideWidth'));
    if (Number.isFinite(saved) && saved > 0) { body.style.setProperty('--cf-side-width', saved + 'px'); }
    syncValue();
    if (window.ResizeObserver) { new ResizeObserver(syncValue).observe(panel); }
    window.addEventListener('resize', syncValue);

    divider.addEventListener('pointerdown', function (ev) {
      if (ev.button !== 0 || drag) { return; }
      ev.preventDefault();
      drag = { id: ev.pointerId, x: ev.clientX, width: width() };
      divider.setPointerCapture(ev.pointerId);
      divider.focus({ preventScroll: true });
      divider.classList.add('cf-resizing');
    });
    divider.addEventListener('pointermove', function (ev) {
      if (drag && drag.id === ev.pointerId) { setWidth(drag.width + Math.round(ev.clientX - drag.x)); }
    });
    divider.addEventListener('lostpointercapture', function (ev) {
      if (!drag || drag.id !== ev.pointerId) { return; }
      var current = width();
      if (current && current !== drag.width) { pref('cf.sideWidth', current); }
      drag = null;
      divider.classList.remove('cf-resizing');
    });
    divider.addEventListener('keydown', function (ev) {
      var next;
      switch (ev.key) {
        case 'ArrowLeft': next = width() - 16; break;
        case 'ArrowRight': next = width() + 16; break;
        case 'Home': next = min; break;
        case 'End': next = max(); break;
        default: return;
      }
      ev.preventDefault();
      setWidth(next);
      pref('cf.sideWidth', width());
    });
  }

  function watchGraphSize() {
    if (!window.ResizeObserver) { return; }
    var graph = $('graph'), width = graph.clientWidth, height = graph.clientHeight;
    new ResizeObserver(function () {
      var nextWidth = graph.clientWidth, nextHeight = graph.clientHeight;
      if (!nextWidth || !nextHeight) { return; }  // 切到別的分頁時畫布是 0×0，回來再算
      if (nextWidth === width && nextHeight === height) { return; }
      var pan = cy.pan();
      cy.resize();
      if (width && height && nextWidth && nextHeight && cy.nodes().length) {
        cy.pan({ x: pan.x + (nextWidth - width) / 2, y: pan.y + (nextHeight - height) / 2 });
      }
      width = nextWidth;
      height = nextHeight;
      var picked = state.selected && cy.getElementById(state.selected);
      if (picked && picked.nonempty()) { revealNodes(picked); }
    }).observe(graph);
  }

  function toggleFullscreen() {
    if ($('btn-full').disabled) { return; }
    if (document.fullscreenElement) { document.exitFullscreen(); }
    else if (document.documentElement.requestFullscreen) { document.documentElement.requestFullscreen().catch(showError); }
  }

  // Clearing is one click from the toolbar, so it asks first (it can still be undone).
  function confirmClear() {
    var count = cy.nodes().length;
    if (!count) { return; }
    $('clear-msg').textContent = '會移除畫布上的 ' + count + ' 個節點。清空後可以按「復原」（Ctrl+Z）找回來。';
    $('dlg-clear').returnValue = '';
    $('dlg-clear').showModal();
  }

  function setMax(on) {
    document.body.classList.toggle('cf-max', on);
    $('btn-max').setAttribute('aria-pressed', on ? 'true' : 'false');
    $('btn-max').setAttribute('aria-label', on ? '離開全視窗' : '全視窗');
    $('btn-max').title = on ? '離開全視窗（M 或 Esc）' : '全視窗：收起頁首，畫布佔滿視窗（M）';
    applyDocks(true);
  }

  // 全視窗／全螢幕時，上（工具列）、左（搜尋）、右（細節）、下（log）四邊面板可以「固定」或「收到邊緣」。
  // 收起的面板只露出一條邊，滑鼠靠過去（或鍵盤焦點進去）才展開。全螢幕預設收起，全視窗預設固定。
  var DOCKS = ['top', 'left', 'right', 'bottom'];
  function viewMode() {
    if (document.fullscreenElement) { return 'full'; }
    return document.body.classList.contains('cf-max') ? 'max' : '';
  }
  function dockEl(side) { return document.querySelector('[data-dock="' + side + '"]'); }
  function dockPinned(mode, side) {
    var saved = pref('cf.pin.' + mode + '.' + side);
    return saved == null ? mode === 'max' : saved === '1';
  }
  function autoDock(side) { return document.body.classList.contains('cf-auto-' + side); }
  function applyDocks(changed) {
    var mode = viewMode(), body = document.body;
    body.classList.toggle('cf-chromeless', !!mode);
    DOCKS.forEach(function (side) {
      var pinned = !mode || dockPinned(mode, side);
      body.classList.toggle('cf-auto-' + side, !pinned);
      if (!pinned) { dockEl(side).classList.remove('cf-peek'); body.classList.remove('cf-peeking-' + side); }
      document.querySelectorAll('[data-pin="' + side + '"]').forEach(function (b) {
        b.setAttribute('aria-pressed', String(pinned));
        b.setAttribute('aria-label', pinned ? '取消固定' : '固定');
        b.title = pinned ? '已固定。按一下取消固定：滑鼠離開後收到畫面邊緣' : '固定在畫面上，不會自己收起來';
      });
    });
    if (changed && mode && DOCKS.some(autoDock)) {
      $('edge-hint').textContent = '面板已收到畫面邊緣，滑鼠移到邊緣就會展開；按圖釘固定，就不會自己收起來。';
      $('edge-hint').hidden = false;
      clearTimeout(applyDocks.hintTimer);
      applyDocks.hintTimer = setTimeout(function () { $('edge-hint').hidden = true; }, 3500);
    } else if (!mode) { $('edge-hint').hidden = true; }
  }
  // Show a docked-away panel for a moment (e.g. the detail panel the user just asked for).
  function peekDock(side, ms) {
    if (!autoDock(side)) { return; }
    var el = dockEl(side);
    el.classList.add('cf-peek');
    document.body.classList.add('cf-peeking-' + side);
    clearTimeout(el.cfHide);
    if (ms) { el.cfHide = setTimeout(function () { hideDock(side); }, ms); }
  }
  function hideDock(side) {
    var el = dockEl(side);
    clearTimeout(el.cfHide);
    if (!autoDock(side) || el.matches(':hover') || el.querySelector('details[open], .cf-resizing') ||
      el.contains(document.activeElement) && /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) { return; }
    el.classList.remove('cf-peek');
    document.body.classList.remove('cf-peeking-' + side);
  }
  function initDocks() {
    // Thin sensors on the four window edges: the panel's own visible strip can sit under other layers
    // (or off-screen when the page is scrolled), so the edge itself opens the panel.
    document.querySelectorAll('[data-edge]').forEach(function (edge) {
      var side = edge.dataset.edge;
      edge.addEventListener('pointerenter', function () { peekDock(side); });
      edge.addEventListener('pointerdown', function (ev) { ev.preventDefault(); peekDock(side); });
    });
    DOCKS.forEach(function (side) {
      var el = dockEl(side);
      el.addEventListener('pointerenter', function (ev) { if (ev.pointerType !== 'touch') { peekDock(side); } });
      el.addEventListener('pointerleave', function () { clearTimeout(el.cfHide); el.cfHide = setTimeout(function () { hideDock(side); }, 350); });
      el.addEventListener('focusin', function () { peekDock(side); });
      el.addEventListener('focusout', function () {
        setTimeout(function () { if (!el.contains(document.activeElement)) { hideDock(side); } }, 0);
      });
      el.addEventListener('toggle', function () { if (!el.querySelector('details[open]')) { hideDock(side); } }, true);
    });
    document.addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-pin]');
      if (!b) { return; }
      var mode = viewMode(), side = b.dataset.pin;
      if (!mode) { return; }
      pref('cf.pin.' + mode + '.' + side, dockPinned(mode, side) ? '0' : '1');
      applyDocks(false);
      if (autoDock(side)) { peekDock(side, 1200); }
    });
    // Touch screens have no hover: a tap on the visible edge opens the panel.
    document.addEventListener('pointerdown', function (ev) {
      DOCKS.forEach(function (side) {
        var el = dockEl(side);
        if (autoDock(side) && el.classList.contains('cf-peek') && !el.contains(ev.target)) { hideDock(side); }
        else if (autoDock(side) && ev.pointerType === 'touch' && el.contains(ev.target)) { peekDock(side); }
      });
    }, true);
  }

  // Drag (or arrow keys on) a separator to resize a panel; the size is kept between visits.
  function makeResizer(handle, o) {
    var drag = null;
    function clamp(v) { return Math.round(Math.min(o.max(), Math.max(o.min, v))); }
    function set(v) { o.set(clamp(v)); handle.setAttribute('aria-valuenow', String(clamp(o.get()))); }
    var saved = Number(pref(o.key));
    if (Number.isFinite(saved) && saved > 0) { o.set(saved); }
    handle.setAttribute('aria-valuemin', String(o.min));
    handle.addEventListener('pointerdown', function (ev) {
      if (ev.button !== 0 || drag) { return; }
      ev.preventDefault();
      drag = { id: ev.pointerId, at: o.axis === 'x' ? ev.clientX : ev.clientY, size: o.get() };
      handle.setPointerCapture(ev.pointerId);
      handle.classList.add('cf-resizing');
    });
    handle.addEventListener('pointermove', function (ev) {
      if (drag && drag.id === ev.pointerId) { set(drag.size + o.sign * ((o.axis === 'x' ? ev.clientX : ev.clientY) - drag.at)); }
    });
    handle.addEventListener('lostpointercapture', function (ev) {
      if (!drag || drag.id !== ev.pointerId) { return; }
      drag = null;
      handle.classList.remove('cf-resizing');
      pref(o.key, String(o.get()));
    });
    handle.addEventListener('keydown', function (ev) {
      var step = { ArrowLeft: -16, ArrowUp: -16, ArrowRight: 16, ArrowDown: 16 }[ev.key];
      if (!step || (o.axis === 'x') !== /Left|Right/.test(ev.key)) { return; }
      ev.preventDefault();
      set(o.get() + o.sign * step);
      pref(o.key, String(o.get()));
    });
  }

  function initPanelResize() {
    var workspace = document.querySelector('.cf-workspace'), main = document.querySelector('.cf-main');
    makeResizer($('detail-resize'), { axis: 'x', sign: -1, min: 260, key: 'cf.detailWidth',
      get: function () { return Math.round($('detail').getBoundingClientRect().width); },
      max: function () { return Math.max(260, workspace.clientWidth * 0.7); },
      set: function (v) { workspace.style.setProperty('--cf-detail-w', 'min(' + v + 'px, 100%)'); } });
    makeResizer($('log-resize'), { axis: 'y', sign: -1, min: 150, key: 'cf.logHeight',
      get: function () { return Math.round($('log-panel').getBoundingClientRect().height); },
      max: function () { return Math.max(150, main.clientHeight - 120); },
      set: function (v) { main.style.setProperty('--cf-log-h', v + 'px'); } });
  }

  function restorePrefs() {
    if (pref('cf.cf-no-left') === '1') { setSearchOpen(false); }
    // 窄畫面（例如嵌在 Hub 裡）搜尋改成抽屜：一開始收起，不記到偏好。
    else if (window.innerWidth <= 1100) { document.body.classList.add('cf-no-left'); updateSearchControls(); }
    var size = pref('cf.pageSize');
    if (size != null && $('page-size').querySelector('option[value="' + size + '"]')) { $('page-size').value = size; }
    state.pageSize = +$('page-size').value;
    // 0.6.0 起預設是泳道；以前選過「散開」的人保留散開。
    var mode = pref('cf.mode2') || (pref('cf.mode') === 'graph' ? 'graph' : 'lane');
    if (mode !== 'lane') { setMode(mode); } else { setMode('lane'); }
    if (pref('cf.view') === 'chain') { setView('chain'); }
    setPointer(pref('cf.pointer') === 'select' ? 'select' : 'pan');
    var phase = pref('cf.phase');
    if (phase && PHASES.indexOf(phase) >= 0) { state.phase = phase; }
  }

  function init() {
    cy = cytoscape({ container: $('graph'), style: graphStyle(), minZoom: 0.1, maxZoom: 3, wheelSensitivity: 0.15,
      boxSelectionEnabled: false });
    // Cytoscape ignores the wheel for 250 ms after any scroll on the page, and the log player scrolls the
    // log list on every tick: zoom here while it plays, the same way Cytoscape would.
    $('graph').parentNode.addEventListener('wheel', function (e) {
      if (!logState.play || !$('graph').contains(e.target)) { return; }
      e.preventDefault();
      e.stopPropagation();
      var rect = $('graph').getBoundingClientRect();
      var diff = -e.deltaY / 250 * (e.deltaMode === 1 ? 33 : 1) * 0.15;
      cy.zoom({ level: cy.zoom() * Math.pow(10, diff), renderedPosition: { x: e.clientX - rect.left, y: e.clientY - rect.top } });
    }, { capture: true, passive: false });
    // One click shows details, a double-click expands or collapses. Markers ("load more", "end") act on one click.
    cy.on('tap', function () {
      // Leave keyboard focus on the page, not on the last toolbar button, so Enter opens details.
      var active = document.activeElement;
      if (active && active !== document.body && !$('detail').contains(active)) { active.blur(); }
    });
    cy.on('tap', 'node', function (ev) {
      var kind = ev.target.data('kind');
      if (kind === 'more' || kind === 'mark') { onTap(ev.target); }
      else if (state.indexed && ev.target.id() !== state.selected) {
        select(ev.target.id());
        if ($('auto-boot').checked) { autoBootRoute(ev.target); }
      }
    });
    $('auto-boot').checked = pref('cf.autoBoot') === '1';
    $('auto-boot').addEventListener('change', function () {
      pref('cf.autoBoot', this.checked ? '1' : '0');
      var picked = state.selected && cy.getElementById(state.selected);
      if (this.checked && picked && picked.nonempty()) { autoBootRoute(picked); }
    });
    cy.on('dbltap', 'node', function (ev) {
      var kind = ev.target.data('kind');
      if (kind !== 'more' && kind !== 'mark') { onTap(ev.target); }
    });
    cy.on('tap', 'edge', function (ev) { inspectEdge(ev.target); });
    cy.on('tap', function (ev) { if (ev.target === cy) { clearInspector(); } });
    var selectionFrame;
    cy.on('select unselect boxend', function () {
      if (selectionFrame) { return; }
      selectionFrame = requestAnimationFrame(function () {
        selectionFrame = null;
        updateSelectionBar();
        cy.edges('.cf-near').removeClass('cf-near');
        cy.nodes(':selected').connectedEdges().addClass('cf-near');
      });
    });
    cy.on('mouseover', 'edge', function (ev) { ev.target.addClass('cf-hover'); });
    cy.on('mouseout', 'edge', function (ev) { ev.target.removeClass('cf-hover'); });
    cy.on('mouseover', 'node', function (ev) { ev.target.connectedEdges().addClass('cf-hover'); });
    cy.on('mouseout', 'node', function (ev) { ev.target.connectedEdges().removeClass('cf-hover'); });
    cy.on('viewport resize', scheduleLanes);
    cy.on('position add remove class', invalidateLanes);
    buildFilters();
    buildLegend();
    initLogPanel();
    document.addEventListener('tb-theme-change', function () { cy.style(graphStyle()); buildLegend(); });

    $('job').addEventListener('click', function (ev) {
      if (ev.target.closest('[data-retry-platforms]') && platformRefreshJob) { indexDone(platformRefreshJob); return; }
      if (!ev.target.closest('[data-apply-index]')) { return; }
      $('job').textContent = '';
      logState.routes = {};
      loadPlatforms(state.platform).catch(showError);
    });
    $('platform').addEventListener('change', function () {
      switchPlatform(this.value);
      loadPlatforms(state.platform).catch(showError);
    });
    // Re-indexing takes minutes on a real platform, so ask first (the button sits next to the platform picker).
    $('btn-index').addEventListener('click', function () {
      if (!state.platform) { return; }
      if (!state.indexed) { startIndex(state.platform); return; }
      $('index-msg').textContent = '平台「' + state.platform + '」會重新掃描整個建置集，大型平台要幾分鐘。重建期間舊索引照常可以查。';
      $('dlg-index').returnValue = '';
      $('dlg-index').showModal();
    });
    $('dlg-index').addEventListener('close', function () {
      if (this.returnValue === 'ok' && state.platform) { startIndex(state.platform); }
    });
    $('phase-pick').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-phase]');
      if (b && state.indexed) { jumpToPhase(b.dataset.phase, ev.shiftKey); }
    });
    $('btn-only-phase').addEventListener('click', function () {
      if (state.indexed && state.jumpPhase) { showView(state.jumpPhase); }
    });
    $('view-pick').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-view]');
      if (b && b.dataset.view !== state.view) { setView(b.dataset.view); }
    });
    $('lane-heads').addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-lane]');
      if (b && state.indexed) { jumpToPhase(b.dataset.lane); }
    });
    $('chain').addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-id]');
      if (b) { navigateCrumb(b.dataset.id, false); renderChain(); }
    });
    $('chain').addEventListener('dblclick', function (ev) {
      var b = ev.target.closest('button[data-id]');
      if (!b) { return; }
      setView('graph');
      var node = cy.getElementById(b.dataset.id);
      if (node.nonempty()) { centerNode(node); }
    });
    $('mode-pick').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-mode]');
      if (b && b.dataset.mode !== state.mode) { setMode(b.dataset.mode); }
    });
    $('pointer-pick').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-pointer]');
      if (b) { setPointer(b.dataset.pointer); }
    });
    $('btn-back').addEventListener('click', undo);
    $('btn-forward').addEventListener('click', redo);
    $('btn-collapse-all').addEventListener('click', collapseAll);
    $('btn-unhide').addEventListener('click', unhideNodes);
    $('page-size').addEventListener('change', function () {
      state.pageSize = +this.value;
      pref('cf.pageSize', this.value);
    });
    $('btn-left').addEventListener('click', function () {
      var open = !searchPanelOpen();
      setSearchOpen(open);
      if (open) { $('q').focus(); }
    });
    $('btn-right').addEventListener('click', function () { var open = $('detail').hidden; setInspectorOpen(open, open); });
    $('detail-close').addEventListener('click', function () { setInspectorOpen(false, false); $('btn-right').focus(); });
    $('btn-pin-selection').addEventListener('click', function () { setPinned(selectedNodes(), true); });
    $('btn-unpin-selection').addEventListener('click', function () { setPinned(selectedNodes(), false); });
    $('btn-hide-selection').addEventListener('click', function () { hideNodes(selectedNodes()); });
    $('btn-max').addEventListener('click', function () { setMax(!document.body.classList.contains('cf-max')); });
    $('btn-full').addEventListener('click', toggleFullscreen);
    if (!document.fullscreenEnabled) {
      $('btn-full').disabled = true;
      $('btn-full').title = '這個畫面不允許全螢幕（嵌在 Hub 裡時要 Hub 開放）；可以先用全視窗';
    }
    document.addEventListener('fullscreenchange', function () {
      var on = !!document.fullscreenElement;
      $('btn-full').setAttribute('aria-pressed', on ? 'true' : 'false');
      $('btn-full').setAttribute('aria-label', on ? '離開全螢幕' : '全螢幕');
      $('btn-full').title = on ? '離開全螢幕（Shift+F 或 Esc）' : '全螢幕（Shift+F）';
      applyDocks(true);
    });
    document.addEventListener('keydown', function (ev) {
      if ($('pg-flow').hidden) { return; }  // 平台與索引頁：流程圖的快速鍵不作用
      var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName) || ev.target.isContentEditable;
      if (ev.key === 'Escape' && !document.querySelector('dialog[open]')) {
        var menu = document.querySelector('.cf-menu[open]');
        if (menu) { menu.open = false; menu.querySelector('summary').focus(); }
        else if (document.body.classList.contains('cf-max') && !document.fullscreenElement) { setMax(false); }
        else if (!$('detail').hidden) { setInspectorOpen(false, false); }
      }
      var onCanvas = !typing && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !document.querySelector('dialog[open]') &&
        !ev.target.closest('button, a, summary, select, details, [role="button"], [role="separator"], #detail, #log-panel');
      if (onCanvas && platformStatus === 'ready' && state.indexed) {
        var picked = state.selected && cy.getElementById(state.selected), handled = true;
        if (ev.key === '/') {
          setSearchOpen(true);
          $('q').focus();
          $('q').select();
        } else if (ev.key === 'F') {
          toggleFullscreen();
        } else if (ev.key === 'f') {
          fitGraph();
        } else if ((ev.key === 'c' || ev.key === 'C') && picked && picked.nonempty()) {
          remember();
          centerLayout(picked);
        } else if (ev.key === 'm' || ev.key === 'M') {
          setMax(!document.body.classList.contains('cf-max'));
        } else if (ev.key === ' ' && state.selected) {
          var show = $('detail').hidden;
          setInspectorOpen(show, show);
        } else if (ev.key === 'Enter' && picked && picked.nonempty()) {
          if (!state.expanded[state.selected]) { onTap(picked); }
        } else if (ev.key === 'Backspace' && picked && picked.nonempty()) {
          if (state.expanded[state.selected]) { collapse(state.selected); }
        } else if (/^Arrow(Up|Down|Left|Right)$/.test(ev.key)) {
          moveSelection(ev.key);
        } else { handled = false; }
        if (handled) { ev.preventDefault(); }
      }
      if (!typing && (ev.ctrlKey || ev.metaKey) && !ev.altKey) {
        var key = ev.key.toLowerCase();
        if (key === 'z') {
          ev.preventDefault();
          if (ev.shiftKey) { redo(); } else { undo(); }
        } else if (key === 'y' && !ev.shiftKey) {
          ev.preventDefault();
          redo();
        }
      }
    });
    document.addEventListener('click', function (ev) {
      document.querySelectorAll('.cf-menu[open], .cf-legend-pop[open]').forEach(function (menu) {
        if (!menu.contains(ev.target) || ev.target.closest('.cf-menu-popover button')) { menu.open = false; }
      });
    });
    restorePrefs();
    initSidebarResize();
    initPanelResize();
    initDocks();
    watchGraphSize();
    $('btn-fit').addEventListener('click', fitGraph);
    $('btn-relayout').addEventListener('click', function () { remember(); layout(); });
    $('btn-clear').addEventListener('click', confirmClear);
    $('dlg-clear').addEventListener('close', function () {
      if ($('dlg-clear').returnValue === 'ok') { clearCanvas(); $('graph').focus(); }
      else { $('btn-clear').focus(); }
    });
    $('btn-center').addEventListener('click', function () { centerNode(cy.getElementById(state.selected)); });
    [['btn-zoom-out', 0.8], ['btn-zoom-in', 1.25]].forEach(function (item) {
      $(item[0]).addEventListener('click', function () {
        cy.zoom({ level: cy.zoom() * item[1], renderedPosition: { x: viewWidth() / 2, y: viewHeight() / 2 } });
      });
    });
    $('btn-png').addEventListener('click', function () {
      download('code-flow-' + state.platform + '.png', cy.png({ full: true, scale: 2, bg: solidVar('--tb-bg') }));
    });
    $('btn-json').addEventListener('click', exportJson);
    $('btn-import').addEventListener('click', function () { $('file-json').click(); });
    $('file-json').addEventListener('change', function () { if (this.files[0]) { importJson(this.files[0]); } this.value = ''; });
    $('q').addEventListener('input', search);
    $('crumbs').addEventListener('click', function (ev) {
      if (ev.target.closest('[data-crumb-more]')) { crumbsOpenFor = state.path.join('\n'); renderCrumbs(); return; }
      var b = ev.target.closest('button[data-id]');
      if (b) { navigateCrumb(b.dataset.id, false); }
    });
    $('crumbs').addEventListener('dblclick', function (ev) {
      var b = ev.target.closest('button[data-id]');
      if (b) { navigateCrumb(b.dataset.id, true); }
    });
    $('detail').addEventListener('change', function (ev) {
      if (!relationPage || !ev.target.matches('input[data-check]')) { return; }
      var key = relationKey(relationPage.rows[+ev.target.dataset.check]);
      if (ev.target.checked) { relationPage.checked.add(key); } else { relationPage.checked.delete(key); }
      syncRelationChecks();
    });
    $('detail').addEventListener('click', function (ev) {
      if (!detailNode) { return; }
      var id = detailNode.id, node = cy.getElementById(id);
      var target = ev.target.closest('[data-act], [data-tab], [data-relation]');
      if (!target) { return; }
      if (target.dataset.tab) { showInspectorTab(target.dataset.tab); return; }
      if (target.dataset.relation != null && relationPage) {
        var direction = relationPage.direction, related = relationPage.rows[+target.dataset.relation].node;
        select(related.id, related);
        loadRelations(direction);
        showInspectorTab('relations');
        return;
      }
      switch (target.dataset.act) {
        case 'open-code': case 'open-explorer':
          api('/api/open', null, { platform: state.platform, node: id,
            with: target.dataset.act === 'open-code' ? 'code' : 'explorer' }).catch(showError);
          break;
        case 'expand': onTap(node); break;
        case 'pin': setPinned(node, !node.locked()); break;
        case 'hide': hideNodes(node); break;
        case 'keep-only': clearCanvas(node); break;
        case 'center-layout': remember(); centerLayout(node); break;
        case 'add':
          previewOnCanvas(detailNode, false).select();
          state.preview = null;
          renderInspectorHeading();
          updateButtons();
          break;
        case 'up':
        case 'down':
          var dir = target.dataset.act === 'up' ? 'in' : 'out';
          if (!relationPage || relationPage.direction !== dir) { loadRelations(dir); }
          showInspectorTab('relations');
          break;
        case 'more-relations': loadRelations(relationPage.direction, true); break;
        case 'select-relations': selectRelations(); break;
        case 'select-relation-group': selectRelations(target.dataset.kind); break;
        case 'add-relations': addCheckedRelations(); break;
        case 'add-direction': addAllRelations([relationPage.direction]); break;
        case 'neighborhood':
        case 'upstream':
          // The pressed button closes what it opened; the other one switches over to its own direction.
          var mode = target.dataset.act === 'upstream' ? 'in' : 'both';
          var current = state.neighborhoods[id];
          if (current === mode) { collapse(id, true); }
          else { addAllRelations(mode === 'in' ? ['in'] : ['in', 'out'], mode, !!current); }
          break;
        case 'relations': showInspectorTab('relations'); break;
        case 'paths': showInspectorTab('paths'); break;
        case 'search-paths': loadBootPaths($('path-phase').value, $('path-guess').checked); break;
        case 'add-path':
          addBootRoute(target.dataset.route === 'partial' ? 'partial' : +target.dataset.route, target.dataset.membership === 'true');
          break;
        case 'paths-guess': loadBootPaths($('path-phase').value, true); break;
        case 'partial-upstream':
          var stop = pathPanel && pathPanel.result && pathPanel.result.partial;
          if (!stop) { break; }
          remember();
          if (stop.edges.length) { drawRoute(stop); } else { addNode(stop.root).removeClass('cf-hidden-node'); }
          select(stop.root.id);
          addAllRelations(['in'], 'in', false);
          break;
        case 'copy':
          if (navigator.clipboard) { navigator.clipboard.writeText(id).then(function () { toast('已複製'); }).catch(showError); }
          break;
      }
    });
    var theme = $('theme-toggle');
    if (theme && window.TbTheme) {
      theme.addEventListener('click', function () {
        var cur = TbTheme.get().resolved;
        TbTheme.set(cur === 'dark' ? 'light' : 'dark');
      });
    }
    // 平台與索引頁（plat.js）用這些：重新載入清單、切換目前平台、開始建立索引。
    window.CodeFlow = {
      platform: function () { return state.platform; },
      platforms: function () { return platformRows; },
      job: function () { return indexJob; },
      reload: function (select) { return loadPlatforms(select === undefined ? state.platform : select); },
      refresh: function () { return refreshPlatformList(); },
      use: function (name) {
        if (!name || name === state.platform) { return Promise.resolve(); }
        $('platform').value = name;
        switchPlatform(name);
        return loadPlatforms(name);
      },
      startIndex: startIndex,
      watchJob: function (job) { showJob(job); },
      toast: toast,
      error: showError
    };
    document.addEventListener('pointerdown', function (ev) {
      if (narrowSearch() && searchPanelOpen() && !ev.target.closest('.cf-dock-left, #btn-left, .tb-menu, dialog')) { closeSearchDrawer(); }
    });
    $('kind-chips').addEventListener('click', function (ev) {
      var chip = ev.target.closest('.tb-chip');
      if (!chip) { return; }
      hitCat = chip.dataset.cat || '';
      $('kind-chips').querySelectorAll('.tb-chip').forEach(function (c) {
        c.setAttribute('aria-pressed', String((c.dataset.cat || '') === hitCat));
      });
      filterHits();
    });
    var link = readHash();
    if (link.p) { state.phase = PHASES.indexOf(link.ph) >= 0 ? link.ph : ''; }
    function loadInitialPlatforms(select) {
      loadPlatforms(select).then(function () {
        hashReady = true;
        if (link.p && link.p === state.platform && state.indexed) { return restoreHash(link); }
        writeHash(true);
      }).catch(showError);
    }
    $('empty-action').addEventListener('click', function () {
      if (platformStatus === 'error') {
        if (hashReady) { loadPlatforms(platformSelection).catch(showError); }
        else { loadInitialPlatforms(platformSelection); }
      } else if (!state.platform) { document.dispatchEvent(new CustomEvent('cf-add-platform')); }
      else { $('btn-index').click(); }
    });
    loadInitialPlatforms(link.p || undefined);
    window.addEventListener('hashchange', function () {
      if (location.hash !== linkHash()) { location.reload(); }
    });
    $('btn-link').addEventListener('click', function () {
      writeHash(true);
      if (navigator.clipboard) {
        navigator.clipboard.writeText(location.href).then(function () { toast('已複製目前畫面的連結。'); }).catch(showError);
      }
    });
  }

  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
