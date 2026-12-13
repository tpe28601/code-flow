/* Code Flow 0.6.0：頁首分頁、說明、「平台與索引」頁（平台清單、索引狀態、編輯／刪除、開機順序、MCP 設定）。
 * 流程圖本身在 app.js；兩邊用 window.CodeFlow 和 cf-platforms／cf-job 事件溝通。 */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function icon(name, size) { return '<i data-tb-icon="' + name + '"' + (size ? ' data-size="' + size + '"' : '') + '></i>'; }
  function paintIcons(root) { if (window.TbIcons && TbIcons.render) { TbIcons.render(root); } }
  function num(n) { return n == null ? '—' : Number(n).toLocaleString('en-US'); }
  function api(path, params, body) {
    var url = path + (params ? '?' + new URLSearchParams(params).toString() : '');
    var opts = body ? { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Toolbox-Request': '1' },
      body: JSON.stringify(body) } : {};
    return fetch(url, opts).then(function (r) {
      return r.json().then(function (j) {
        if (!r.ok || j.ok === false) {
          var err = new Error((j.error && j.error.message) || ('HTTP ' + r.status));
          err.code = j.error && j.error.code;
          err.status = r.status;
          throw err;
        }
        return j;
      });
    });
  }
  function toast(msg, kind) {
    if (window.tbToast) { tbToast(msg, { kind: kind || 'info' }); } else if (window.CodeFlow) { CodeFlow.toast(msg, kind); }
  }
  function fail(err) { toast(err.message || String(err), 'danger'); }
  function confirmBox(o) {
    if (window.tbConfirm) { return tbConfirm(o); }
    return Promise.resolve(window.confirm(o.message));  // ui-kit 沒載入時的退路
  }
  function shortTime(text) {
    // "2026-12-12 14:10:03" -> "12/12 14:10"
    var m = /^\d{4}-(\d{2})-(\d{2})[ T](\d{2}:\d{2})/.exec(text || '');
    return m ? (+m[1]) + '/' + (+m[2]) + ' ' + m[3] : (text || '');
  }

  var rows = [], current = '', picked = '', job = null, info = {}, stats = {}, statsFor = '', wasRunning = {};

  /* ---------- 分頁與說明 ---------- */
  var pages = null;
  function initTabs() {
    if (window.tbTabs) {
      pages = tbTabs('#page-tabs', { key: 'cf.page' });
    } else {
      // 沒有 ui-kit 4.0 時只顯示流程圖
      $('pg-plat').hidden = true;
    }
    document.addEventListener('click', function (ev) {
      var go = ev.target.closest('[data-go]');
      if (go && pages) { pages.select(go.dataset.go); }
    });
    $('btn-help').addEventListener('click', function () { $('dlg-help').showModal(); });
  }
  function showPage(id) { if (pages) { pages.select(id); } }

  /* ---------- 頁首：目前平台的燈號與索引膠囊 ---------- */
  function state(p) {
    if (!p) { return { dot: '', badge: '', label: '' }; }
    if (p.error) { return { dot: 'danger', badge: 'danger', label: '設定壞了' }; }
    if (p.indexing || (job && job.state === 'running' && job.platform === p.name)) { return { dot: 'busy', badge: 'running', label: '索引中' }; }
    if (!p.indexed) { return { dot: '', badge: '', label: '未索引' }; }
    if (p.stale || p.settingsChanged) { return { dot: 'warn', badge: 'warn', label: '舊了' }; }
    return { dot: 'ok', badge: 'ok', label: '最新' };
  }
  function row(name) { return rows.filter(function (p) { return p.name === name; })[0]; }
  function renderHeader() {
    var p = row(current), st = state(p);
    $('platform-dot').className = 'tb-dot' + (st.dot ? ' tb-dot--' + st.dot : '');
    var pill = $('index-pill');
    pill.hidden = !p;
    if (!p) { return; }
    var text;
    if (p.error) { text = '平台設定讀不出來'; }
    else if (st.label === '索引中') { text = '索引中…'; }
    else if (!p.indexed) { text = '還沒有索引'; }
    else {
      text = '索引 ' + shortTime(p.index && p.index.createdAt) + ' · ' + num(p.index && p.index.counts && p.index.counts.modules) + ' 模組';
      if (p.stale) { text += ' · 舊了'; }
    }
    $('index-pill-text').textContent = text;
    pill.classList.toggle('cf-pill--warn', st.dot === 'warn' || st.dot === 'danger');
  }

  /* ---------- 平台清單 ---------- */
  function renderList() {
    var list = $('plat-list');
    if (!rows.length) {
      list.innerHTML = '<div class="tb-empty cf-plat-empty"><b>還沒有平台</b><span class="tb-small tb-muted">按右上角「新增平台」，填 repo 和 Build 輸出資料夾就能建立索引。</span></div>';
      return;
    }
    list.innerHTML = rows.map(function (p) {
      var st = state(p), sub;
      if (p.error) { sub = p.error.message; }
      else if (st.label === '索引中') { sub = '正在建立索引…'; }
      else if (!p.indexed) { sub = '還沒建立索引'; }
      else {
        sub = shortTime(p.index && p.index.createdAt) + ' 建立' + (p.index && p.index.seconds ? ' · ' + p.index.seconds + ' 秒' : '');
        if (p.stale) { sub += p.behind ? ' · repo 之後有 ' + p.behind + ' 個 commit' : ' · repo 的 commit 變了'; }
        else if (p.settingsChanged) { sub += ' · 設定改過'; }
      }
      return '<button type="button" class="cf-platitem' + (p.name === picked ? ' is-active' : '') + '" data-name="' + esc(p.name) +
        '" aria-pressed="' + String(p.name === picked) + '"><span class="tb-dot' + (st.dot ? ' tb-dot--' + st.dot : '') + '"></span>' +
        '<span class="cf-grow"><b>' + esc(p.name) + (p.name === current ? ' <span class="tb-small tb-muted">（目前）</span>' : '') +
        '</b><span class="tb-small tb-muted cf-ellip">' + esc(sub) + '</span></span>' +
        (st.badge ? '<span class="tb-badge tb-badge--' + st.badge + '">' + st.label + '</span>' : '<span class="tb-badge">' + st.label + '</span>') +
        '</button>';
    }).join('');
  }

  /* ---------- 平台細節 ---------- */
  var ORDER_LABEL = {
    bootlog: '來自匯入的 DEBUG 開機 log（實際載入順序）',
    image: '來自映像內容報告（FV 內的排列順序，不一定是實際執行順序）',
    fdf: '來自 FDF 檔（FV 內的排列順序，不一定是實際執行順序）',
    name: '沒有順序資料，依名稱排列'
  };
  function kvRow(label, value, mono) {
    return '<dt>' + esc(label) + '</dt><dd' + (mono ? ' class="tb-mono"' : '') + '>' + value + '</dd>';
  }
  function renderDetail() {
    var box = $('plat-detail'), p = row(picked);
    if (!p) { box.innerHTML = ''; return; }
    var st = state(p), running = job && job.state === 'running' && job.platform === p.name;
    var html = '<div class="tb-card tb-stack"><div class="tb-row cf-plat-head"><h2 class="tb-card__title">' + esc(p.name) + '</h2>' +
      (st.badge ? '<span class="tb-badge tb-badge--' + st.badge + '">' : '<span class="tb-badge">') +
      (st.label === '最新' ? '索引最新' : st.label === '舊了' ? '索引舊了' : st.label) + '</span><span class="tb-spacer"></span>' +
      (p.name !== current && !p.error ? '<button type="button" class="tb-btn tb-btn--sm" data-act="use">' + icon('workflow') + '在流程圖使用</button>' : '') +
      '<button type="button" class="tb-btn tb-btn--sm" data-act="edit"' + (p.error ? ' disabled' : '') + '>' + icon('pencil') + '編輯路徑</button>' +
      '<button type="button" class="tb-btn tb-btn--sm tb-btn--primary" data-act="index"' + (running || p.error || (job && job.state === 'running') ? ' disabled' : '') + '>' +
      icon('refresh-cw') + (p.indexed ? '重建索引' : '建立索引') + '</button>' +
      '<button type="button" class="tb-btn tb-btn--ghost tb-btn--icon tb-btn--sm" data-act="remove" title="刪除這個平台" aria-label="刪除這個平台"' +
      (running ? ' disabled' : '') + '>' + icon('trash-2') + '</button></div>';

    if (running) {
      html += '<div class="cf-job"><div class="tb-row"><span class="tb-dot tb-dot--busy"></span><b>' + (job.stopping ? '正在停止…' : '建立索引中') +
        '</b><span class="tb-small tb-muted cf-ellip" id="plat-job-msg">' + esc(job.message || job.stage || '準備中') + '</span><span class="tb-spacer"></span>' +
        '<button type="button" class="tb-btn tb-btn--sm tb-btn--danger" data-act="stop"' + (job.stopping ? ' disabled' : '') + '>' + icon('square') + '停止</button></div>' +
        '<div class="tb-progress tb-progress--indeterminate"><div class="tb-progress__bar"></div></div>' +
        '<div class="tb-small tb-muted">建立期間流程圖照樣能用（用原本的索引），完成後會提示套用。停止的話原本的索引不會變。</div></div>';
    } else if (job && job.platform === p.name && wasRunning[job.id] && (job.state === 'failed' || job.state === 'stopped')) {
      html += '<div class="cf-job cf-job--' + job.state + '"><div class="tb-row"><span class="tb-dot tb-dot--' + (job.state === 'failed' ? 'danger' : 'warn') + '"></span><b>' +
        (job.state === 'failed' ? '上次建立索引失敗' : '上次建立索引已停止') + '</b></div><div class="tb-small">' +
        esc(job.state === 'failed' ? (job.error && job.error.message) : '原本的索引沒有變。') + '</div></div>';
    }

    if (p.error) {
      html += '<p class="cf-error">' + esc(p.error.message) + '</p><p class="tb-small tb-muted">可以刪掉這個平台再重新新增，或手動修好資料夾裡的 platform.json。</p></div>';
      box.innerHTML = html;
      paintIcons(box);
      return;
    }

    if (p.indexed) {
      var c = (p.index && p.index.counts) || {}, s = statsFor === p.name ? stats : null;
      var phases = s && s.phases ? Object.keys(s.phases).map(function (k) { return k + ' ' + num(s.phases[k].modules); }).join(' · ') : '';
      html += '<div class="tb-metrics cf-metrics">' +
        '<div class="tb-metric"><span class="tb-metric__label">模組</span><span class="tb-metric__value">' + num(c.modules) + '</span><span class="tb-metric__sub">' + esc(phases) + '</span></div>' +
        '<div class="tb-metric"><span class="tb-metric__label">函式</span><span class="tb-metric__value">' + num(c.functions) + '</span><span class="tb-metric__sub">有原始碼的函式</span></div>' +
        '<div class="tb-metric"><span class="tb-metric__label">連線</span><span class="tb-metric__value">' + num(c.edges) + '</span><span class="tb-metric__sub">呼叫、Protocol、PPI、Event…</span></div>' +
        '<div class="tb-metric' + (c.unresolved ? ' tb-metric--warn' : '') + '"><span class="tb-metric__label">斷點</span><span class="tb-metric__value">' + num(c.unresolved) +
        '</span><span class="tb-metric__sub">找不到呼叫對象的地方</span></div></div>';
    } else if (!running) {
      html += '<div class="tb-empty cf-plat-empty"><b>這個平台還沒有索引</b><span class="tb-small tb-muted">按「建立索引」掃描建置集，大型平台要幾分鐘。</span></div>';
    }

    html += '<dl class="tb-kv cf-kv">' + kvRow('repo 根目錄', esc(p.repo), true) +
      (p.buildDir ? kvRow('Build 輸出', esc(p.buildDir), true) : '') +
      (p.infList ? kvRow('INF 清單', esc(p.infList), true) : '') +
      (p.fdf ? kvRow('FDF', esc(p.fdf), true) : '') +
      kvRow('映像內容報告', p.imageReport ? esc(p.imageReport) : (p.buildDir ? '<span class="tb-muted">沒指定（有的話會在 Build 輸出資料夾自動找）</span>' : '<span class="tb-muted">沒有</span>'), !!p.imageReport) +
      (p.packagesPath && p.packagesPath.length ? kvRow('PACKAGES_PATH', esc(p.packagesPath.join(';')), true) : '') +
      (p.dsc ? kvRow('DSC', esc(p.dsc), true) : '') +
      (p.defines && Object.keys(p.defines).length ? kvRow('Build 定義', esc(Object.keys(p.defines).map(function (k) { return k + '=' + p.defines[k]; }).join('  ')), true) : '');
    if (p.indexed) {
      var built = (p.index && p.index.gitHead || '').slice(0, 7), head = (p.currentHead || '').slice(0, 7);
      var commit = built ? '<span class="tb-mono">' + esc(built) + '</span>' : '<span class="tb-muted">不是 git repo，或讀不到</span>';
      if (p.stale) {
        commit += ' <span class="tb-badge tb-badge--warn">repo 現在是 ' + esc(head) + (p.behind ? '，之後有 ' + p.behind + ' 個 commit' : '') + '</span>';
      }
      html += kvRow('建立時間', esc(p.index && p.index.createdAt || '') + (p.index && p.index.seconds ? '（' + p.index.seconds + ' 秒）' : ''), false) +
        '<dt>建立時的 commit</dt><dd>' + commit + '</dd>';
      if (p.settingsChanged) { html += kvRow('設定', '<span class="tb-badge tb-badge--warn">建立索引之後改過路徑，重建後才會生效</span>', false); }
      var src = p.index && p.index.orderSource;
      html += '<dt>開機順序</dt><dd class="cf-order">' + esc(ORDER_LABEL[src] || '—') +
        (p.bootlog ? '<span class="tb-small tb-muted">已匯入：' + esc(p.bootlog.name || 'log') + '（' + num(p.bootlog.modules) + ' 個模組，' + esc(shortTime(p.bootlog.importedAt)) + '）</span>' : '') +
        '<span class="cf-order-btns"><button type="button" class="tb-btn tb-btn--sm" data-act="bootlog"' + (running ? ' disabled' : '') + '>' + icon('file-up') +
        (p.bootlog ? '換一份 log' : '用開機 log 決定順序') + '</button>' +
        (p.bootlog ? '<button type="button" class="tb-btn tb-btn--ghost tb-btn--sm" data-act="bootlog-clear"' + (running ? ' disabled' : '') + '>改回不用 log</button>' : '') +
        '</span></dd>';
    }
    html += '</dl></div>';

    // 索引警告
    var warns = statsFor === p.name && stats.warnings ? stats.warnings : [];
    if (p.indexed && warns.length) {
      html += '<div class="tb-card tb-stack"><div class="tb-row"><h2 class="tb-card__title">' + icon('triangle-alert') + '索引警告</h2><span class="tb-badge tb-badge--warn">' +
        (p.index && p.index.warnings || warns.length) + '</span></div><ul class="cf-warns">' +
        warns.map(function (w) { return '<li>' + esc(w) + '</li>'; }).join('') + '</ul>' +
        ((p.index && p.index.warnings > warns.length) ? '<div class="tb-small tb-muted">只列前 ' + warns.length + ' 則。</div>' : '') + '</div>';
    }

    // MCP
    var bat = (info.root ? info.root.replace(/[\\/]+$/, '') + (info.root.indexOf('\\') >= 0 ? '\\' : '/') : '<Code-Flow 資料夾>\\') + 'Run-MCP.bat';
    var snippet = '"code-flow": {\n  "type": "local",\n  "command": [' + JSON.stringify(bat) + ', "--platform", ' + JSON.stringify(p.name) + '],\n  "enabled": true\n}';
    html += '<div class="tb-card tb-stack"><div class="tb-row"><h2 class="tb-card__title">' + icon('bot') + '給 code agent（MCP）</h2>' +
      (p.indexed ? '<span class="tb-badge tb-badge--ok">可以用</span>' : '<span class="tb-badge">建好索引後可用</span>') + '</div>' +
      '<div class="tb-small tb-muted">OpenCode 等 agent 透過 MCP 查同一份索引（搜尋、上下游、追到開機、對照 log）。在 agent 設定的 mcp 區塊加這一段：</div>' +
      '<pre class="cf-snippet" id="mcp-snippet">' + esc(snippet) + '</pre>' +
      '<div class="tb-row"><button type="button" class="tb-btn tb-btn--sm" data-act="copy">' + icon('copy') + '複製設定</button>' +
      '<span class="tb-small tb-muted">也可以用 opencode mcp add 加；工具參數可以另外指定 platform。</span></div></div>';

    box.innerHTML = html;
    paintIcons(box);
  }

  function loadStats(name) {
    var p = row(name);
    if (!p || !p.indexed || p.error) { return; }
    api('/api/stats', { platform: name }).then(function (r) {
      stats = r.stats || {};
      statsFor = name;
      if (picked === name) { renderDetail(); }
    }).catch(function () { /* 舊索引讀不到就不顯示警告 */ });
  }

  function pick(name) {
    picked = name;
    renderList();
    renderDetail();
    if (statsFor !== name) { loadStats(name); }
  }

  /* ---------- 新增／編輯 ---------- */
  var editing = null;
  function openForm(p) {
    editing = p || null;
    var f = function (id, v) { $(id).value = v || ''; };
    f('f-name', p && p.name);
    f('f-repo', p && p.repo);
    f('f-build', p && p.buildDir);
    f('f-fdf', p && p.fdf);
    f('f-image', p && p.imageReport);
    f('f-inf', p && p.infList);
    f('f-pkg', p && p.packagesPath && p.packagesPath.join(';'));
    f('f-dsc', p && p.dsc);
    f('f-def', p && p.defines && Object.keys(p.defines).map(function (k) { return k + '=' + p.defines[k]; }).join('\n'));
    $('f-name').readOnly = !!p;
    $('add-title').textContent = p ? '編輯「' + p.name + '」' : '新增平台';
    $('add-ok').textContent = p ? '儲存並重建索引' : '新增並建立索引';
    $('add-save').hidden = !p;
    $('add-foot').textContent = p ? '路徑改了要重建索引才會生效；名稱不能改。' : '建立索引大約要幾分鐘，期間可以繼續用別的平台。';
    $('add-adv').open = !!(p && (p.fdf || p.imageReport || p.infList || (p.packagesPath && p.packagesPath.length) || p.dsc || (p.defines && Object.keys(p.defines).length)));
    $('add-error').textContent = '';
    $('dlg-add').showModal();
    (p ? $('f-repo') : $('f-name')).focus();
  }
  function formBody() {
    var defs = $('f-def').value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
    return { name: $('f-name').value.trim(), repo: $('f-repo').value.trim(), buildDir: $('f-build').value.trim(),
      fdf: $('f-fdf').value.trim(), infList: $('f-inf').value.trim(), imageReport: $('f-image').value.trim(),
      packagesPath: $('f-pkg').value.trim(), dsc: $('f-dsc').value.trim(), defines: defs.length ? defs : null };
  }
  function submitForm(index) {
    var body = formBody();
    if (!body.name || !body.repo) { $('add-error').textContent = '名稱和 repo 根目錄一定要填。'; return; }
    if (!body.buildDir && !body.infList) { $('add-error').textContent = '需要 Build 輸出資料夾，或在「進階」填 INF 清單。'; return; }
    if (editing) { body.confirm = true; }
    $('add-ok').disabled = $('add-save').disabled = true;
    function send(b) {
      return api('/api/platforms', null, b).catch(function (err) {
        if (err.code !== 'CONFIRM_REQUIRED') { throw err; }
        return confirmBox({ title: '覆蓋平台設定', message: err.message.replace(/（CLI 加 --yes）/, ''), accept: '覆蓋', danger: true }).then(function (ok) {
          if (!ok) { var stop = new Error(''); stop.quiet = true; throw stop; }
          return api('/api/platforms', null, Object.assign({}, b, { confirm: true }));
        });
      });
    }
    send(body).then(function () {
      $('dlg-add').close();
      picked = body.name;
      var first = !current;
      return (first ? CodeFlow.reload(body.name) : CodeFlow.refresh()).then(function () {
        toast(editing ? '已儲存「' + body.name + '」的設定。' : '已新增平台「' + body.name + '」。', 'success');
        if (index) { return CodeFlow.startIndex(body.name); }
      });
    }).catch(function (err) {
      if (!err.quiet) { $('add-error').textContent = err.message; }
    }).finally(function () { $('add-ok').disabled = $('add-save').disabled = false; });
  }

  /* ---------- 動作 ---------- */
  function reindex(p) {
    if (!p.indexed) { CodeFlow.startIndex(p.name); return; }
    confirmBox({ title: '重建索引', message: '平台「' + p.name + '」會重新掃描整個建置集，大型平台要幾分鐘。重建期間舊索引照常可以查，也可以中途停止。', accept: '重建' })
      .then(function (ok) { if (ok) { CodeFlow.startIndex(p.name); } });
  }
  function remove(p) {
    confirmBox({ title: '刪除平台', danger: true, accept: '刪除',
      message: '刪除「' + p.name + '」的設定和索引？只會刪 Code Flow 自己的資料，repo 和 Build 輸出不會動。' }).then(function (ok) {
      if (!ok) { return; }
      return api('/api/platforms/remove', null, { name: p.name, confirm: true }).then(function () {
        toast('已刪除平台「' + p.name + '」。', 'success');
        if (picked === p.name) { picked = ''; }
        return p.name === current ? CodeFlow.reload(null) : CodeFlow.refresh();
      });
    }).catch(fail);
  }
  function stopJob() {
    api('/api/index/stop', null, {}).then(function (r) { CodeFlow.watchJob(r.job); }).catch(fail);
  }
  function importBootlog(p) {
    var input = document.createElement('input');
    input.type = 'file';
    input.accept = '.log,.txt,text/plain';
    input.addEventListener('change', function () {
      var file = input.files && input.files[0];
      if (!file) { return; }
      if (file.size > 64 * 1024 * 1024) { toast('log 太大（上限 64 MB）。', 'danger'); return; }
      file.text().then(function (text) {
        toast('正在用「' + file.name + '」重排開機順序…');
        return api('/api/bootlog', null, { platform: p.name, text: text, name: file.name });
      }).then(function (r) {
        toast('開機順序已改用 log：log 裡有 ' + num(r.logModules) + ' 個模組，對到 ' + num(r.matched) + ' 個。', 'success');
        statsFor = '';
        return CodeFlow.refresh();
      }).catch(fail);
    });
    input.click();
  }
  function clearBootlog(p) {
    api('/api/bootlog', null, { platform: p.name, clear: true }).then(function () {
      toast('已改回不用開機 log 的順序。', 'success');
      statsFor = '';
      return CodeFlow.refresh();
    }).catch(fail);
  }
  function copySnippet() {
    var text = $('mcp-snippet').textContent;
    var done = function () { toast('已複製 MCP 設定。', 'success'); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { selectSnippet(); });
    } else { selectSnippet(); }
  }
  function selectSnippet() {
    var range = document.createRange();
    range.selectNodeContents($('mcp-snippet'));
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
    toast('瀏覽器不讓網頁直接複製，已選取設定，按 Ctrl+C 複製。');
  }

  /* ---------- 事件 ---------- */
  function init() {
    initTabs();
    // Log 統計文字在窄的時候會被截成「…」：滑鼠移上去看全文
    var stats = $('log-stats');
    if (stats && window.MutationObserver) {
      new MutationObserver(function () { stats.title = stats.textContent; }).observe(stats, { childList: true, characterData: true, subtree: true });
    }
    api('/api/info').then(function (r) {
      info = r || {};
      $('app-ver').textContent = info.version || '';
      if (picked) { renderDetail(); }
    }).catch(function () {});

    document.addEventListener('cf-platforms', function (ev) {
      rows = ev.detail.platforms || [];
      current = ev.detail.current || '';
      if (!row(picked)) { picked = current || (rows[0] && rows[0].name) || ''; statsFor = ''; }
      renderHeader();
      renderList();
      renderDetail();
      if (picked) { loadStats(picked); }
    });
    document.addEventListener('cf-job', function (ev) {
      var j = ev.detail.job;
      var before = job;
      job = j;
      if (j && j.state === 'running') { wasRunning[j.id] = true; }
      var ended = before && before.state === 'running' && j && j.id === before.id && j.state !== 'running';
      if (ended && j.state === 'failed') { CodeFlow.refresh().catch(function () {}); }
      if (ended) { statsFor = ''; }
      if (running(j) && running(before) && j.id === before.id && $('plat-job-msg') && !j.stopping === !before.stopping) {
        $('plat-job-msg').textContent = j.message || j.stage || '準備中';  // 只更新文字，按鈕不閃
      } else {
        renderHeader();
        renderList();
        renderDetail();
      }
    });
    document.addEventListener('cf-add-platform', function () { showPage('pg-plat'); openForm(null); });

    $('plat-list').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-name]');
      if (b) { pick(b.dataset.name); }
    });
    $('plat-detail').addEventListener('click', function (ev) {
      var b = ev.target.closest('[data-act]'), p = row(picked);
      if (!b || !p) { return; }
      switch (b.dataset.act) {
        case 'use': CodeFlow.use(p.name).then(function () { showPage('pg-flow'); }).catch(fail); break;
        case 'edit': openForm(p); break;
        case 'index': reindex(p); break;
        case 'remove': remove(p); break;
        case 'stop': stopJob(); break;
        case 'bootlog': importBootlog(p); break;
        case 'bootlog-clear': clearBootlog(p); break;
        case 'copy': copySnippet(); break;
      }
    });
    $('btn-add').addEventListener('click', function () { openForm(null); });
    $('form-add').addEventListener('submit', function (ev) {
      var how = ev.submitter && ev.submitter.value;
      if (how !== 'ok' && how !== 'save') { return; }
      ev.preventDefault();
      submitForm(how === 'ok');
    });
  }
  function running(j) { return !!(j && j.state === 'running'); }

  if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', init); } else { init(); }
})();
