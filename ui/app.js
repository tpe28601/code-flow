/* Code Flow 前端：Cytoscape 流程圖，點節點展開／收合，右側看細節與原始碼。 */
(function () {
  'use strict';

  var KIND_LABEL = {
    phase: '階段', module: '模組', library: 'Library', function: '函式', protocol: 'Protocol', ppi: 'PPI',
    guid: 'GUID', event: '事件', smi: 'SMI', pcd: 'PCD', more: '更多', mark: '標記'
  };
  var EDGE_LABEL = {
    contains: '包含', next: '下一階段', entry: '進入點', calls: '呼叫', calls_via_protocol: '經 Protocol 呼叫',
    registers: '註冊 callback', notify: '通知', smi_handler: 'SMI handler', implemented_by: '實作',
    fp_assign: '函式指標', installs: '安裝', locates: '取得', depends_on: 'DEPEX', reads_pcd: '讀 PCD',
    writes_pcd: '寫 PCD', uses_table: '用到資料表', table_fn: '表內函式'
  };
  var FILTER_KINDS = ['calls', 'calls_via_protocol', 'registers', 'notify', 'smi_handler', 'implemented_by',
    'fp_assign', 'installs', 'locates', 'depends_on', 'reads_pcd', 'writes_pcd', 'uses_table', 'table_fn'];
  var PHASES = ['SEC', 'PEI', 'DXE', 'SMM', 'BDS'];

  var $ = function (id) { return document.getElementById(id); };
  var state = { platform: '', expandedBy: {}, expanded: {}, hiddenKinds: {}, hiddenConf: {}, path: [], childOrder: {},
    phase: '', span: {}, selected: '', pathOnly: false, pageSize: 50, mode: 'tree' };
  var history = [], HISTORY_MAX = 40;
  var cy = null;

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

  function graphStyle() {
    var kinds = ['phase', 'module', 'library', 'function', 'protocol', 'ppi', 'guid', 'event', 'smi', 'pcd', 'more'];
    var text = cssVar('--tb-text'), surface = cssVar('--tb-surface'), muted = cssVar('--tb-muted');
    var style = [
      { selector: 'node', style: {
        'label': 'data(label)', 'font-size': 11, 'color': text, 'text-valign': 'center', 'text-halign': 'center',
        'text-wrap': 'wrap', 'text-max-width': 150, 'shape': 'round-rectangle', 'width': 'label', 'height': 'label',
        'padding': 8, 'background-color': surface, 'border-width': 2, 'border-color': muted,
        'font-family': cssVar('--tb-font') || 'sans-serif' } },
      { selector: 'node[?expanded]', style: { 'border-width': 3, 'background-color': cssVar('--tb-surface-2') } },
      { selector: 'node:selected', style: { 'overlay-color': cssVar('--tb-accent'), 'overlay-opacity': 0.18, 'overlay-padding': 6 } },
      { selector: 'edge', style: {
        'width': 1.6, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'arrow-scale': 0.9,
        'line-color': muted, 'target-arrow-color': muted, 'label': 'data(label)', 'font-size': 9,
        'color': muted, 'text-background-color': cssVar('--tb-bg'), 'text-background-opacity': 0.85,
        'text-background-padding': 2, 'text-rotation': 'autorotate' } },
      { selector: 'edge[confidence = "rule"]', style: { 'line-style': 'dashed' } },
      { selector: 'edge[confidence = "guess"]', style: { 'line-style': 'dotted', 'opacity': 0.55 } },
      { selector: '.cf-hidden', style: { 'display': 'none' } },
      // Invisible edges that stack many siblings into rows (see wrapChildren); dagre still lays them out.
      { selector: 'edge[kind = "wrap"]', style: { 'opacity': 0, 'events': 'no', 'label': '' } },
      { selector: '.cf-offpath', style: { 'display': 'none' } }
    ];
    kinds.forEach(function (k) {
      style.push({ selector: 'node[kind = "' + k + '"]', style: { 'border-color': cssVar('--cf-' + k) } });
    });
    style.push({ selector: 'node[kind = "phase"]', style: { 'font-size': 14, 'font-weight': 600, 'padding': 14,
      'background-color': cssVar('--cf-phase'), 'color': surface } });
    style.push({ selector: 'node[kind = "more"]', style: { 'border-style': 'dashed', 'color': muted } });
    var mark = cssVar('--cf-mark');
    style.push({ selector: 'node[kind = "mark"]', style: { 'border-style': 'dashed', 'border-width': 2, 'font-size': 12,
      'background-color': cssVar('--tb-bg'), 'border-color': mark } });
    style.push({ selector: 'node.cf-start', style: { 'border-width': 4, 'border-color': mark } });
    style.push({ selector: 'node.cf-first, node.cf-last', style: { 'border-width': 4, 'border-color': mark } });
    style.push({ selector: 'edge[kind = "next"]', style: { 'width': 2.2 } });
    if (state.mode === 'graph') {
      // 散開: filled circles with the name underneath, straight-ish lines, like a property-graph browser.
      style.push({ selector: 'node', style: { 'shape': 'ellipse', 'width': 34, 'height': 34, 'padding': 0,
        'text-valign': 'bottom', 'text-margin-y': 5, 'text-max-width': 130, 'font-size': 10, 'border-width': 2,
        'border-color': surface, 'text-background-color': cssVar('--tb-bg'), 'text-background-opacity': 0.75,
        'text-background-padding': 1 } });
      kinds.concat(['mark', 'table']).forEach(function (k) {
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
    badge = badge || n.badge;
    var sub = n.kind === 'function' && n.module ? '\n' + n.module : (n.kind === 'module' && n.seq ? '\n#' + n.seq + (n.fv ? ' · ' + n.fv : '') : '');
    return (n.expanded ? '▾ ' : '▸ ') + (n.kind === 'phase' ? '' : '[' + (KIND_LABEL[n.kind] || n.kind) + '] ') + n.name + sub +
      (badge ? '\n' + badge : '');
  }

  function addNode(n, expander) {
    var existing = cy.getElementById(n.id);
    if (existing.nonempty()) { return existing; }
    var ele = cy.add({ group: 'nodes', data: Object.assign({}, n, { label: label(n) }) });
    if (expander) { (state.expandedBy[n.id] = state.expandedBy[n.id] || []).push(expander); }
    return ele;
  }

  function relabel(node) {
    if (node.nonempty()) { node.data('label', label(node.data())); }
    if (state.phase && node.id() === 'phase:' + state.phase) { markPhase(); }
  }

  function addEdge(e) {
    var id = e.src + '>' + e.dst + '>' + e.kind;
    if (cy.getElementById(id).nonempty()) { return; }
    cy.add({ group: 'edges', data: { id: id, source: e.src, target: e.dst, kind: e.kind, confidence: e.confidence || 'exact',
      label: (e.kind === 'next' || e.kind === 'contains') ? '' : (EDGE_LABEL[e.kind] || e.kind), at: e.at || '', code: e.code || '' } });
  }

  // Many siblings in one dagre rank make a line thousands of pixels wide, and fitting it shrinks
  // everything to a thin strip. Past WRAP_AT children, invisible edges chain child i-COLS -> child i,
  // so dagre stacks them COLS per row under the parent.
  var WRAP_AT = 8, WRAP_COLS = 6;

  function wrapChildren(id) {
    cy.edges().filter(function (e) { return e.data('kind') === 'wrap' && e.data('owner') === id; }).remove();
    if (state.mode === 'graph') { return; }
    var kids = (state.childOrder[id] || []).filter(function (k) { return cy.getElementById(k).nonempty(); });
    kids.forEach(function (k, i) {
      if (kids.length > WRAP_AT && i >= WRAP_COLS) {
        cy.add({ group: 'edges', data: { id: 'wrap:' + id + ':' + i, source: kids[i - WRAP_COLS], target: k,
          kind: 'wrap', owner: id, confidence: 'exact', label: '' } });
      }
    });
  }

  function layout(fitAll, focusId) {
    var opts = { name: 'dagre', rankDir: 'TB', nodeSep: 24, rankSep: 46, edgeSep: 8, animate: true, animationDuration: 250,
      fit: !!fitAll, padding: 30 };
    if (state.mode === 'graph') {
      // Force-directed from the current positions, so a new ring of children settles instead of the whole graph jumping.
      opts = { name: 'cose', randomize: false, animate: 'end', animationDuration: 300, fit: !!fitAll, padding: 30,
        nodeRepulsion: function () { return 9000; }, idealEdgeLength: function () { return 70; }, edgeElasticity: function () { return 80; },
        gravity: 0.3, numIter: 1200, nodeDimensionsIncludeLabels: true, componentSpacing: 60 };
    }
    var run = cy.elements().not('.cf-offpath').layout(opts);
    run.one('layoutstop', function () {
      // Fitting two or three nodes would blow them up to poster size.
      if (fitAll && cy.zoom() > 1.1) { cy.zoom(1.1); cy.center(cy.elements().not('.cf-offpath')); }
      if (!focusId) { return; }
      var node = cy.getElementById(focusId);
      if (node.empty()) { return; }
      // Frame the node and its first rows of children at a readable zoom; the rest is a scroll away.
      var kids = (state.childOrder[focusId] || []).slice(0, WRAP_COLS * 3).map(function (k) { return cy.getElementById(k); });
      var eles = node.union(node.incomers().nodes().filter(':visible'));
      kids.forEach(function (k) { if (k.visible()) { eles = eles.union(k); } });
      if (!kids.length) { eles = eles.union(node.outgoers().filter(':visible')); }
      var bb = eles.boundingBox();
      var zoom = Math.min(1.1, Math.max(0.6, Math.min(cy.width() / (bb.w + 80), cy.height() / (bb.h + 80))));
      cy.animate({ zoom: zoom, center: { eles: eles } }, { duration: 250 });
    });
    run.run();
  }

  // ---- 返回上一步 ----
  function snapshot() {
    return { els: cy.elements().jsons(), zoom: cy.zoom(), pan: Object.assign({}, cy.pan()),
      st: JSON.parse(JSON.stringify({ expandedBy: state.expandedBy, expanded: state.expanded, childOrder: state.childOrder,
        path: state.path, phase: state.phase, span: state.span, selected: state.selected, pathOnly: state.pathOnly })) };
  }

  function remember(snap) {
    if (!cy.elements().length) { return; }
    history.push(snap || snapshot());
    if (history.length > HISTORY_MAX) { history.shift(); }
    updateButtons();
  }

  function undo() {
    var snap = history.pop();
    if (!snap) { return; }
    cy.batch(function () {
      cy.elements().remove();
      cy.add(snap.els.map(function (e) { return { group: e.group, data: e.data, position: e.position, classes: e.classes }; }));
    });
    Object.assign(state, snap.st);
    applyFilters();
    applyPathOnly();
    cy.viewport({ zoom: snap.zoom, pan: snap.pan });
    renderCrumbs();
    updateButtons();
  }

  function updateButtons() {
    $('btn-back').disabled = !history.length;
    $('btn-path').setAttribute('aria-pressed', state.pathOnly ? 'true' : 'false');
    Array.prototype.forEach.call(document.querySelectorAll('#phase-pick [data-phase]'), function (b) {
      b.setAttribute('aria-pressed', b.dataset.phase === state.phase ? 'true' : 'false');
    });
  }

  // ---- 開機階段畫面 ----
  function resetGraph() {
    cy.elements().remove();
    state.expandedBy = {}; state.expanded = {}; state.path = []; state.childOrder = {}; state.span = {};
    state.selected = ''; state.pathOnly = false;
  }

  // phase '' shows the five phases in a row; one phase shows only that phase, from its start to its end.
  function showView(phase, keepHistory) {
    if (!keepHistory) { remember(); }
    state.phase = phase || '';
    pref('cf.phase', state.phase);
    resetGraph();
    updateButtons();
    if (!state.phase) {
      PHASES.forEach(function (p) { addNode({ id: 'phase:' + p, kind: 'phase', name: p }); });
      for (var i = 0; i < PHASES.length - 1; i++) {
        addEdge({ src: 'phase:' + PHASES[i], dst: 'phase:' + PHASES[i + 1], kind: 'next', confidence: 'exact' });
      }
      layout(true);
      renderCrumbs();
      return Promise.resolve();
    }
    addNode({ id: 'phase:' + state.phase, kind: 'phase', name: state.phase });
    markPhase();
    renderCrumbs();
    return expand('phase:' + state.phase, 0, true);
  }


  // Marks where the picked phase starts (its node) and ends (a marker after the last dispatched module).
  function markPhase() {
    if (!state.phase) { return; }
    var pid = 'phase:' + state.phase, at = PHASES.indexOf(state.phase), info = state.span[pid] || {};
    var prev = PHASES[at - 1], next = PHASES[at + 1];
    var start = cy.getElementById(pid);
    start.addClass('cf-start').data('label', (state.expanded[pid] ? '▾ ' : '▸ ') + state.phase + ' 開始' + (prev ? '\n（接在 ' + prev + ' 之後）' : '') +
      (info.total != null ? '\n' + info.total + ' 個模組' : ''));
    cy.nodes('.cf-first, .cf-last').forEach(function (n) { n.removeClass('cf-first cf-last').removeData('badge'); n.data('label', label(n.data())); });
    [[info.first, 'cf-first', '▶ 第一個執行'], [info.last, 'cf-last', '■ 最後執行']].forEach(function (m) {
      var n = m[0] && cy.getElementById(m[0].id);
      if (n && n.nonempty()) { n.addClass(m[1]).data('badge', m[2]); n.data('label', label(n.data())); }
    });
    var endId = 'mark:end:' + state.phase;
    cy.getElementById(endId).remove();
    var name = state.phase + ' 結束' + (info.last ? '\n最後：' + info.last.name + (info.last.seq ? ' #' + info.last.seq : '') : '') +
      (next ? '\n接著進入 ' + next : '');
    addNode({ id: endId, kind: 'mark', name: name, lastOf: pid });
    var from = pid;
    if (info.last && cy.getElementById(info.last.id).nonempty()) { from = info.last.id; }
    else if (cy.getElementById(pid + '::more').nonempty()) { from = pid + '::more'; }
    addEdge({ src: from, dst: endId, kind: 'next', confidence: 'exact' });
  }

  // Clicking the end marker brings the last module into view even when its page is not loaded yet.
  function showLast(pid) {
    var info = state.span[pid];
    if (!info || !info.last) { return; }
    if (cy.getElementById(info.last.id).empty()) {
      remember();
      addNode(info.last, pid);
      addEdge({ src: pid, dst: info.last.id, kind: 'contains', confidence: 'exact' });
      var order = state.childOrder[pid] || [];
      order.push(info.last.id);
      state.childOrder[pid] = order;
      wrapChildren(pid);
      markPhase();
      applyPathOnly();
      layout(false);
    }
    focusNode(cy.getElementById(info.last.id).data());
  }

  function expand(id, offset, keepHistory) {
    var before = keepHistory ? null : snapshot();
    return api('/api/children', { platform: state.platform, node: id, offset: offset || 0, limit: state.pageSize }).then(function (r) {
      if (before) { remember(before); }
      cy.batch(function () {
        var moreId = id + '::more';
        cy.getElementById(moreId).remove();
        var order = (state.childOrder[id] || []).filter(function (k) { return k !== moreId; });
        r.nodes.forEach(function (n) {
          var isNew = cy.getElementById(n.id).empty();
          addNode(n, id);
          if (isNew && order.indexOf(n.id) < 0) { order.push(n.id); }
        });
        r.edges.forEach(addEdge);
        if (r.more) {
          // Not `parent`: in Cytoscape that makes the expanded node a compound box around this one.
          addNode({ id: moreId, kind: 'more', name: '載入更多…', pageOf: id, offset: r.offset }, id);
          addEdge({ src: id, dst: moreId, kind: 'contains', confidence: 'exact' });
          order.push(moreId);
        }
        state.childOrder[id] = order;
        wrapChildren(id);
        if (state.mode === 'graph') { ring(id, order); }
        state.expanded[id] = true;
        relabel(cy.getElementById(id).data('expanded', true));
        if (r.total != null) { state.span[id] = { total: r.total, first: r.first, last: r.last }; }
        if (id === 'phase:' + state.phase) { markPhase(); }
      });
      applyFilters();
      applyPathOnly();
      layout(false, id);
      if (!r.nodes.length) { toast('這個節點沒有可展開的連線。'); }
    }).catch(showError);
  }

  // 散開: new children start on rings around their parent, then the force layout spreads them.
  function ring(id, order) {
    var center = cy.getElementById(id).position();
    var fresh = order.map(function (k) { return cy.getElementById(k); })
      .filter(function (n) { return n.nonempty() && !n.data('placed'); });
    var perRing = 14;
    fresh.forEach(function (n, i) {
      var r = 90 + Math.floor(i / perRing) * 60, count = Math.min(perRing, fresh.length - Math.floor(i / perRing) * perRing);
      var a = 2 * Math.PI * (i % perRing) / count + Math.floor(i / perRing) * 0.3;
      n.position({ x: center.x + r * Math.cos(a), y: center.y + r * Math.sin(a) });
      n.data('placed', true);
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
    state.mode = mode === 'graph' ? 'graph' : 'tree';
    pref('cf.mode', state.mode);
    Array.prototype.forEach.call(document.querySelectorAll('#mode-pick [data-mode]'), function (b) {
      b.setAttribute('aria-pressed', b.dataset.mode === state.mode ? 'true' : 'false');
    });
    if (!cy) { return; }
    cy.style(graphStyle());
    cy.nodes().data('placed', true);
    Object.keys(state.childOrder).forEach(wrapChildren);
    renderCrumbs();
    layout(true);
  }

  function collapse(id, keepHistory) {
    if (!keepHistory) { remember(); }
    var removed = true;
    while (removed) {
      removed = false;
      Object.keys(state.expandedBy).forEach(function (child) {
        var by = state.expandedBy[child].filter(function (p) { return p !== id && cy.getElementById(p).nonempty(); });
        if (by.length !== state.expandedBy[child].length) {
          state.expandedBy[child] = by;
          if (!by.length && !child.startsWith('phase:')) {
            collapseChildren(child);
            cy.getElementById(child).remove();
            delete state.expandedBy[child];
            removed = true;
          }
        }
      });
    }
    state.expanded[id] = false;
    delete state.childOrder[id];
    relabel(cy.getElementById(id).data('expanded', false));
    if (id === 'phase:' + state.phase) { markPhase(); }
    applyPathOnly();
    layout(false);
  }

  function collapseChildren(id) {
    if (state.expanded[id]) { state.expanded[id] = false; collapse(id, true); }
  }

  // 全部收合: back to the starting view of the current phase choice.
  function collapseAll() { return showView(state.phase); }

  // ---- 只看上下游 ----
  function lineage(start) {
    var keep = [start], seen = {};
    seen[start.id()] = true;
    ['up', 'down'].forEach(function (dir) {
      var queue = [start], visited = {};
      visited[start.id()] = true;
      while (queue.length) {
        var n = queue.shift();
        (dir === 'up' ? n.incomers('edge') : n.outgoers('edge')).forEach(function (e) {
          if (e.data('kind') === 'wrap' || e.hasClass('cf-hidden')) { return; }
          keep.push(e);
          var other = dir === 'up' ? e.source() : e.target();
          if (!visited[other.id()]) { visited[other.id()] = true; queue.push(other); }
          if (!seen[other.id()]) { seen[other.id()] = true; keep.push(other); }
        });
      }
    });
    return cy.collection(keep);
  }

  function applyPathOnly() {
    cy.elements('.cf-offpath').removeClass('cf-offpath');
    if (!state.pathOnly) { return; }
    var start = cy.getElementById(state.selected);
    if (start.empty()) { state.pathOnly = false; updateButtons(); return; }
    cy.elements().not(lineage(start)).addClass('cf-offpath');
  }

  // Upstream is whatever leads here in the index, not only what happens to be on the graph:
  // pull in callers / registrations / containers level by level (bounded), then show the lineage.
  var UP_DEPTH = 12, UP_CAP = 120;

  function loadUpstream(id) {
    var added = 0, seen = {};
    function level(ids, depth) {
      ids = ids.filter(function (x) { return !seen[x]; });
      if (!ids.length || depth >= UP_DEPTH || added >= UP_CAP) { return Promise.resolve(); }
      ids.forEach(function (x) { seen[x] = true; });
      return Promise.all(ids.map(function (nid) {
        return api('/api/node', { platform: state.platform, node: nid }).then(function (r) { return r.node; }).catch(function () { return null; });
      })).then(function (nodes) {
        var next = [];
        cy.batch(function () {
          nodes.forEach(function (n) {
            if (!n) { return; }
            var target = cy.getElementById(n.id), at = target.position();
            (n.incoming || []).forEach(function (e, i) {
              if (added >= UP_CAP && cy.getElementById(e.node.id).empty()) { return; }
              if (cy.getElementById(e.node.id).empty()) {
                addNode(e.node, n.id).position({ x: at.x + (i - 2) * 90, y: at.y - 110 }).data('placed', true);
                added++;
              }
              addEdge({ src: e.node.id, dst: n.id, kind: e.kind, confidence: e.confidence, at: e.at, code: e.code });
              next.push(e.node.id);
            });
            // Phase -> module comes from the dispatch order, not from an edge, so add it here: the chain
            // then ends at the boot phase that runs this module.
            if (n.kind === 'module' && n.phase && PHASES.indexOf(n.phase) >= 0) {
              var pid = 'phase:' + n.phase;
              if (cy.getElementById(pid).empty()) {
                addNode({ id: pid, kind: 'phase', name: n.phase }).position({ x: at.x, y: at.y - 110 }).data('placed', true);
              }
              addEdge({ src: pid, dst: n.id, kind: 'contains', confidence: 'exact' });
            }
          });
        });
        return level(next, depth + 1);
      });
    }
    return level([id], 0).then(function () {
      if (added >= UP_CAP) { toast('上游很多，只先載入 ' + UP_CAP + ' 個；可以選其中一個再看它的上游。'); }
    });
  }

  function showLineage(id) {
    return loadUpstream(id).then(function () {
      applyFilters();
      applyPathOnly();
      layout(true);
    }).catch(showError);
  }

  function togglePathOnly() {
    if (!state.pathOnly && (!state.selected || cy.getElementById(state.selected).empty())) {
      toast('先點一個節點，再按「只看上下游」。');
      return;
    }
    remember();
    state.pathOnly = !state.pathOnly;
    updateButtons();
    if (state.pathOnly) { showLineage(state.selected); return; }
    applyPathOnly();
    layout(true);
  }

  function onTap(node) {
    var d = node.data();
    if (d.kind === 'more') {
      expand(d.pageOf, d.offset);
      return;
    }
    if (d.kind === 'mark') { showLast(d.lastOf); return; }
    if (d.id !== state.selected) { select(d.id); }
    if (state.expanded[d.id]) { collapse(d.id); } else { expand(d.id); }
  }

  function select(id) {
    var node = cy.getElementById(id);
    if (!cy.boxSelectionEnabled() || !node.selected()) { cy.elements().unselect(); }
    node.select();
    state.selected = id;
    updatePath(id);
    if (state.pathOnly) { remember(); showLineage(id); }
    api('/api/node', { platform: state.platform, node: id }).then(function (r) { renderDetail(r.node); }).catch(showError);
  }

  function updatePath(id) {
    var chain = [id], cur = id, guard = 0;
    while (state.expandedBy[cur] && state.expandedBy[cur][0] && guard++ < 30) {
      cur = state.expandedBy[cur][0];
      chain.unshift(cur);
    }
    state.path = chain;
    renderCrumbs();
  }

  function renderCrumbs() {
    var el = $('crumbs');
    if (!state.path.length) { el.textContent = '單擊節點看細節，雙擊展開／收合（▸ 未展開、▾ 已展開）。'; return; }
    el.innerHTML = state.path.map(function (id) {
      var n = cy.getElementById(id);
      return '<button type="button" data-id="' + esc(id) + '">' + esc(n.nonempty() ? n.data('name') : id) + '</button>';
    }).join(' › ');
  }

  function renderDetail(n) {
    var html = '<span class="cf-kind cf-k-' + esc(n.kind) + '">' +
      esc(KIND_LABEL[n.kind] || n.kind) + '</span>';
    html += '<h2>' + esc(n.name) + '</h2>';
    var pos = [n.phase, n.module].filter(Boolean).join(' › ');
    if (pos) { html += '<div class="cf-pos">' + esc(pos) + '</div>'; }
    if (n.at) { html += '<div class="cf-at">' + esc(n.at) + '</div>'; }
    if (n.attrs) {
      html += '<dl class="cf-attrs">';
      Object.keys(n.attrs).forEach(function (k) {
        var v = n.attrs[k];
        if (v === '' || v == null || (Array.isArray(v) && !v.length)) { return; }
        html += '<dt>' + esc(k) + '</dt><dd>' + esc(Array.isArray(v) ? v.join(', ') : v) + '</dd>';
      });
      if (n.otherCopies != null) { html += '<dt>其他副本</dt><dd>' + esc(n.otherCopies) + ' 份（未建置）</dd>'; }
      html += '</dl>';
    }
    html += '<div class="cf-actions">';
    html += '<button class="tb-btn tb-btn--sm" data-act="callers" type="button">誰會走到這裡</button>';
    if (n.at) { html += '<button class="tb-btn tb-btn--sm" data-act="code" type="button">看程式碼</button>'; }
    html += '<button class="tb-btn tb-btn--sm" data-act="copy" type="button">複製 id</button>';
    html += '</div><div id="code-box"></div>';
    html += edgeList('往外', n.outgoing, n.outgoingMore) + edgeList('往內', n.incoming, n.incomingMore);
    var box = $('detail');
    box.innerHTML = html;
    box.dataset.id = n.id;
    if (n.kind === 'function') { showCode(n.id); }
  }

  function edgeList(title, edges, more) {
    if (!edges || !edges.length) { return ''; }
    return '<div class="cf-section"><div class="cf-section__title">' + esc(title) + '（' + edges.length + (more ? '+' : '') +
      '）</div><ul class="cf-edges">' + edges.map(function (e) {
        return '<li data-id="' + esc(e.node.id) + '" class="' + (e.confidence === 'guess' ? 'cf-guess' : '') + '" title="' +
          esc((e.at || '') + (e.code ? '\n' + e.code : '')) + '"><span class="cf-ek">' + esc(EDGE_LABEL[e.kind] || e.kind) +
          (e.confidence !== 'exact' ? '·' + esc(e.confidence) : '') + '</span>' + esc(e.node.name) +
          (e.node.module ? ' <span class="tb-muted">(' + esc(e.node.module) + ')</span>' : '') + '</li>';
      }).join('') + '</ul></div>';
  }

  function showCode(id) {
    api('/api/code', { platform: state.platform, node: id }).then(function (r) {
      var box = $('code-box');
      if (box) { box.innerHTML = '<div class="cf-at">' + esc(r.file) + '</div><pre class="cf-code">' + esc(r.lines.join('\n')) + '</pre>'; }
    }).catch(function () { /* 不是每個節點都有原始碼 */ });
  }

  function addCallers(id) {
    api('/api/node', { platform: state.platform, node: id }).then(function (r) {
      var incoming = (r.node.incoming || []).filter(function (e) { return e.kind !== 'contains'; });
      if (!incoming.length) { toast('索引裡沒有找到誰會走到這裡。'); return; }
      remember();
      cy.batch(function () {
        incoming.forEach(function (e) {
          addNode(e.node, id);
          addEdge({ src: e.node.id, dst: id, kind: e.kind, confidence: e.confidence, at: e.at, code: e.code });
        });
      });
      applyFilters();
      applyPathOnly();
      layout(false);
    }).catch(showError);
  }

  function focusNode(n) {
    if (cy.getElementById(n.id).empty()) { remember(); addNode(n); layout(false); }
    var ele = cy.getElementById(n.id);
    cy.animate({ center: { eles: ele }, zoom: Math.max(cy.zoom(), 1) }, { duration: 250 });
    select(n.id);
  }

  function applyFilters() {
    cy.edges().forEach(function (e) {
      var hide = state.hiddenKinds[e.data('kind')] || state.hiddenConf[e.data('confidence')];
      e.toggleClass('cf-hidden', !!hide);
    });
  }

  function buildFilters() {
    $('kind-filter').innerHTML = FILTER_KINDS.map(function (k) {
      return '<label><input type="checkbox" data-kind="' + k + '" checked>' + esc(EDGE_LABEL[k]) + '</label>';
    }).join('');
    $('conf-filter').innerHTML = [['exact', '確定'], ['rule', '規則推得'], ['guess', '推測']].map(function (c) {
      return '<label><input type="checkbox" data-conf="' + c[0] + '" checked>' + c[1] + '</label>';
    }).join('');
    $('kind-filter').addEventListener('change', function (ev) { state.hiddenKinds[ev.target.dataset.kind] = !ev.target.checked; applyFilters(); });
    $('conf-filter').addEventListener('change', function (ev) { state.hiddenConf[ev.target.dataset.conf] = !ev.target.checked; applyFilters(); });
  }

  function buildLegend() {
    var html = ['module', 'library', 'function', 'protocol', 'ppi', 'event', 'smi', 'pcd'].map(function (k) {
      return '<span><span class="cf-swatch cf-k-' + k + '"></span>' + esc(KIND_LABEL[k]) + '</span>';
    }).join('');
    html += '<span><span class="cf-line"></span>確定</span><span><span class="cf-line cf-line--rule"></span>規則推得</span>' +
      '<span><span class="cf-line cf-line--guess"></span>推測（要驗證）</span>';
    $('legend').innerHTML = html;
  }

  var searchTimer = null;
  function search() {
    var q = $('q').value.trim();
    clearTimeout(searchTimer);
    if (q.length < 2 || !state.platform) { $('results').innerHTML = ''; return; }
    searchTimer = setTimeout(function () {
      api('/api/search', { platform: state.platform, q: q }).then(function (r) {
        $('results').innerHTML = r.results.map(function (n, i) {
          return '<li tabindex="0" data-i="' + i + '"><span class="cf-kind cf-k-' + esc(n.kind) + '">' +
            esc(KIND_LABEL[n.kind] || n.kind) + '</span> ' + esc(n.name) + '<span class="cf-sub">' +
            esc(n.string || [n.phase, n.module].filter(Boolean).join(' › ') || n.at || '') + '</span></li>';
        }).join('') || '<li class="tb-muted">找不到</li>';
        $('results').onclick = $('results').onkeydown = function (ev) {
          if (ev.type === 'keydown' && ev.key !== 'Enter') { return; }
          var li = ev.target.closest('li[data-i]');
          if (li) { focusNode(r.results[+li.dataset.i]); }
        };
      }).catch(showError);
    }, 250);
  }

  function download(name, href) {
    var a = document.createElement('a');
    a.href = href; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
  }

  function exportJson() {
    var payload = { tool: 'code-flow', platform: state.platform, expanded: state.expanded, expandedBy: state.expandedBy,
      childOrder: state.childOrder, phase: state.phase, span: state.span,
      elements: cy.elements().map(function (e) { return { group: e.group(), data: e.data(), position: e.position() }; }) };
    var blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    download('code-flow-' + state.platform + '.json', URL.createObjectURL(blob));
  }

  function importJson(file) {
    file.text().then(function (text) {
      var j = JSON.parse(text);
      if (j.tool !== 'code-flow' || !Array.isArray(j.elements)) { throw new Error('不是 Code Flow 匯出的 JSON。'); }
      remember();
      resetGraph();
      cy.add(j.elements.map(function (e) { return { group: e.group, data: e.data, position: e.position }; }));
      state.expanded = j.expanded || {}; state.expandedBy = j.expandedBy || {}; state.childOrder = j.childOrder || {};
      state.span = j.span || {}; state.phase = j.phase || '';
      applyFilters();
      updateButtons();
      cy.fit(undefined, 30);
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

  function loadPlatforms(select) {
    return api('/api/platforms').then(function (r) {
      var sel = $('platform');
      sel.innerHTML = r.platforms.map(function (p) {
        return '<option value="' + esc(p.name) + '">' + esc(p.name) + (p.indexed ? '' : '（未索引）') + '</option>';
      }).join('');
      var saved = select || (function () { try { return localStorage.getItem('cf.platform'); } catch (e) { return null; } })();
      if (saved && r.platforms.some(function (p) { return p.name === saved; })) { sel.value = saved; }
      state.platform = sel.value;
      showJob(r.job);
      var current = r.platforms.filter(function (p) { return p.name === state.platform; })[0];
      var empty = $('empty');
      if (!r.platforms.length) {
        empty.innerHTML = '還沒有平台。按右上角「新增平台」，填 repo 與 Build 輸出資料夾。';
        empty.classList.remove('tb-hidden');
      } else if (current && !current.indexed) {
        empty.innerHTML = '這個平台還沒有索引，按「重建索引」。';
        empty.classList.remove('tb-hidden');
      } else {
        empty.classList.add('tb-hidden');
      }
      history = [];
      showView(current && current.indexed ? state.phase : '', true);
    });
  }

  var jobTimer = null;
  function showJob(job) {
    var el = $('job');
    if (!job || job.state === 'idle') { el.textContent = ''; return; }
    if (job.state === 'running') {
      el.textContent = '索引中（' + job.platform + '）：' + (job.message || job.stage || '');
      clearTimeout(jobTimer);
      jobTimer = setTimeout(function () { api('/api/job').then(function (r) { showJob(r.job); if (r.job.state === 'done') { loadPlatforms(state.platform); } }); }, 1500);
    } else if (job.state === 'done') {
      el.textContent = '索引完成（' + job.platform + '，' + job.seconds + ' 秒）';
    } else if (job.state === 'failed') {
      el.textContent = '索引失敗：' + (job.error && job.error.message);
    }
  }

  function startIndex(name) {
    api('/api/index', null, { platform: name }).then(function (r) { showJob(r.job); }).catch(showError);
  }

  function pref(key, value) {
    try {
      if (value === undefined) { return localStorage.getItem(key); }
      localStorage.setItem(key, value);
    } catch (e) { /* 私密視窗等情況 */ }
    return null;
  }

  function togglePanel(cls, btn) {
    var on = document.body.classList.toggle(cls);
    $(btn).setAttribute('aria-pressed', on ? 'true' : 'false');
    pref('cf.' + cls, on ? '1' : '0');
  }

  function setMax(on) {
    document.body.classList.toggle('cf-max', on);
    $('btn-max').setAttribute('aria-pressed', on ? 'true' : 'false');
    $('btn-max').querySelector('span').textContent = on ? '離開全視窗' : '全視窗';
  }

  function restorePrefs() {
    [['cf-no-left', 'btn-left'], ['cf-no-right', 'btn-right']].forEach(function (p) {
      if (pref('cf.' + p[0]) === '1') { togglePanel(p[0], p[1]); }
    });
    var size = pref('cf.pageSize');
    if (size != null && $('page-size').querySelector('option[value="' + size + '"]')) { $('page-size').value = size; }
    state.pageSize = +$('page-size').value;
    if (pref('cf.mode') === 'graph') { setMode('graph'); }
    setPointer(pref('cf.pointer') === 'select' ? 'select' : 'pan');
    var phase = pref('cf.phase');
    if (phase && PHASES.indexOf(phase) >= 0) { state.phase = phase; }
  }

  function init() {
    cy = cytoscape({ container: $('graph'), style: graphStyle(), minZoom: 0.1, maxZoom: 3,
      boxSelectionEnabled: false });
    // One click shows details, a double-click expands or collapses. Markers ("load more", "end") act on one click.
    cy.on('tap', 'node', function (ev) {
      var kind = ev.target.data('kind');
      if (kind === 'more' || kind === 'mark') { onTap(ev.target); }
      else if (ev.target.id() !== state.selected) { select(ev.target.id()); }
    });
    cy.on('dbltap', 'node', function (ev) {
      var kind = ev.target.data('kind');
      if (kind !== 'more' && kind !== 'mark') { onTap(ev.target); }
    });
    buildFilters();
    buildLegend();
    document.addEventListener('tb-theme-change', function () { cy.style(graphStyle()); buildLegend(); });

    $('platform').addEventListener('change', function () {
      state.platform = this.value;
      try { localStorage.setItem('cf.platform', state.platform); } catch (e) { /* ignore */ }
      loadPlatforms(state.platform);
    });
    // Re-indexing takes minutes on a real platform, so ask first (the button sits next to the platform picker).
    $('btn-index').addEventListener('click', function () {
      if (!state.platform) { return; }
      $('index-msg').textContent = '平台「' + state.platform + '」會重新掃描整個建置集，大型平台要幾分鐘。重建期間舊索引照常可以查。';
      $('dlg-index').returnValue = '';
      $('dlg-index').showModal();
    });
    $('dlg-index').addEventListener('close', function () {
      if (this.returnValue === 'ok' && state.platform) { startIndex(state.platform); }
    });
    $('phase-pick').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-phase]');
      if (b && state.platform) { showView(b.dataset.phase); }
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
    $('btn-collapse-all').addEventListener('click', collapseAll);
    $('btn-path').addEventListener('click', togglePathOnly);
    $('page-size').addEventListener('change', function () {
      state.pageSize = +this.value;
      pref('cf.pageSize', this.value);
    });
    $('btn-left').addEventListener('click', function () { togglePanel('cf-no-left', 'btn-left'); });
    $('btn-right').addEventListener('click', function () { togglePanel('cf-no-right', 'btn-right'); });
    $('btn-max').addEventListener('click', function () { setMax(!document.body.classList.contains('cf-max')); });
    $('btn-full').addEventListener('click', function () {
      if (document.fullscreenElement) { document.exitFullscreen(); }
      else if (document.documentElement.requestFullscreen) { document.documentElement.requestFullscreen().catch(showError); }
    });
    document.addEventListener('fullscreenchange', function () {
      var on = !!document.fullscreenElement;
      $('btn-full').setAttribute('aria-pressed', on ? 'true' : 'false');
      $('btn-full').querySelector('span').textContent = on ? '離開全螢幕' : '全螢幕';
    });
    document.addEventListener('keydown', function (ev) {
      var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.tagName);
      if (ev.key === 'Escape' && document.body.classList.contains('cf-max') && !document.fullscreenElement) { setMax(false); }
      if (!typing && (ev.ctrlKey || ev.metaKey) && !ev.shiftKey && ev.key.toLowerCase() === 'z') { ev.preventDefault(); undo(); }
    });
    if (window.ResizeObserver) { new ResizeObserver(function () { cy.resize(); }).observe($('graph')); }
    restorePrefs();
    $('btn-fit').addEventListener('click', function () { cy.fit(undefined, 30); });
    $('btn-relayout').addEventListener('click', function () { layout(true); });
    $('btn-png').addEventListener('click', function () {
      download('code-flow-' + state.platform + '.png', cy.png({ full: true, scale: 2, bg: cssVar('--tb-bg') }));
    });
    $('btn-json').addEventListener('click', exportJson);
    $('file-json').addEventListener('change', function () { if (this.files[0]) { importJson(this.files[0]); } this.value = ''; });
    $('q').addEventListener('input', search);
    $('crumbs').addEventListener('click', function (ev) {
      var b = ev.target.closest('button[data-id]');
      if (b) { focusNode(cy.getElementById(b.dataset.id).data()); }
    });
    $('detail').addEventListener('click', function (ev) {
      var id = this.dataset.id;
      var act = ev.target.closest('[data-act]');
      if (act && act.dataset.act === 'callers') { addCallers(id); }
      if (act && act.dataset.act === 'code') { showCode(id); }
      if (act && act.dataset.act === 'copy' && navigator.clipboard) { navigator.clipboard.writeText(id).then(function () { toast('已複製'); }); }
      var li = ev.target.closest('li[data-id]');
      if (li) {
        var target = li.dataset.id;
        if (cy.getElementById(target).empty()) {
          api('/api/node', { platform: state.platform, node: target }).then(function (r) {
            remember();
            addNode(r.node, id);
            var e = (r.node.incoming || []).concat(r.node.outgoing || []).filter(function (x) { return x.node.id === id; })[0];
            if (e) {
              var out = (r.node.incoming || []).indexOf(e) >= 0;
              addEdge({ src: out ? id : target, dst: out ? target : id, kind: e.kind, confidence: e.confidence });
            }
            applyFilters(); applyPathOnly(); layout(false); focusNode(r.node);
          }).catch(showError);
        } else {
          focusNode(cy.getElementById(target).data());
        }
      }
    });
    var theme = $('theme-toggle');
    if (theme && window.TbTheme) {
      theme.addEventListener('click', function () {
        var cur = TbTheme.get().resolved;
        TbTheme.set(cur === 'dark' ? 'light' : 'dark');
      });
    }
    $('btn-add').addEventListener('click', function () { $('add-error').textContent = ''; $('dlg-add').showModal(); });
    $('form-add').addEventListener('submit', function (ev) {
      if (ev.submitter && ev.submitter.value !== 'ok') { return; }
      ev.preventDefault();
      var body = { name: $('f-name').value.trim(), repo: $('f-repo').value.trim(), buildDir: $('f-build').value.trim(),
        fdf: $('f-fdf').value.trim(), infList: $('f-inf').value.trim() };
      api('/api/platforms', null, body).then(function () {
        $('dlg-add').close();
        return loadPlatforms(body.name).then(function () { startIndex(body.name); });
      }).catch(function (err) { $('add-error').textContent = err.message; });
    });
    loadPlatforms().catch(showError);
  }

  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
