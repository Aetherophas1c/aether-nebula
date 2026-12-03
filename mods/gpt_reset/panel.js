(function () {
  if (!window.NebulaMods || typeof window.NebulaMods.register !== 'function') return;

  const SESSION_BADGES = {
    valid: ['有效', 'badge-emerald'],
    expired: ['已过期', 'badge-rose'],
    deactivated: ['已停用', 'badge-rose'],
    challenge: ['需人机验证', 'badge-amber'],
    rate_limited: ['限流', 'badge-amber'],
    service_error: ['服务异常', 'badge-amber'],
    network_error: ['网络异常', 'badge-amber']
  };
  const ACTION_LABELS = { session: '检测会话', usage: '读取用量', reset: '重置', keepalive: '保活' };
  const ARM_MS = 5000;
  const KA_REFRESH_MS = 60000;

  function esc(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  const pad = (n) => String(n).padStart(2, '0');

  function toDate(iso) {
    const d = iso ? new Date(iso) : null;
    return d && !isNaN(d.getTime()) ? d : null;
  }

  function fmtTime(iso) {
    const d = toDate(iso);
    return d ? pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) : '-';
  }

  function fmtDate(iso) {
    const d = toDate(iso);
    return d ? d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) : '-';
  }

  function fmtSpan(seconds) {
    const s = Math.max(0, Math.floor(seconds));
    const days = Math.floor(s / 86400);
    const hours = Math.floor((s % 86400) / 3600);
    const minutes = Math.floor((s % 3600) / 60);
    if (days) return days + '天' + hours + '小时';
    if (hours) return hours + '小时' + minutes + '分';
    return minutes + '分';
  }

  function secondsUntil(iso) {
    const d = toDate(iso);
    return d ? (d.getTime() - Date.now()) / 1000 : null;
  }

  function fmtLeft(iso) {
    const s = secondsUntil(iso);
    if (s == null) return '-';
    return s <= 0 ? '已到期' : fmtSpan(s);
  }

  function fmtPct(n) {
    const v = Number(n);
    return isNaN(v) ? '-' : String(Math.round(v * 10) / 10);
  }

  function zoneTime(iso, tz) {
    const d = toDate(iso);
    if (!d || !tz) return '';
    try {
      return new Intl.DateTimeFormat('zh-CN', {
        timeZone: tz, month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
      }).format(d);
    } catch (e) {
      return '';
    }
  }

  // UTC offset (minutes) of an IANA zone right now; the backend may lack tzdata.
  function zoneOffset(tz) {
    if (!tz) return null;
    try {
      const now = new Date();
      const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit'
      }).formatToParts(now);
      const get = (type) => Number((parts.find((p) => p.type === type) || {}).value);
      const asUtc = Date.UTC(get('year'), get('month') - 1, get('day'), get('hour'), get('minute'), get('second'));
      return Math.round((asUtc - now.getTime()) / 60000);
    } catch (e) {
      return null;
    }
  }

  function usableCards(usage) {
    const rc = usage && usage.reset_cards;
    if (!rc) return [];
    return (rc.cards || []).filter((c) => {
      if (!c || !c.usable) return false;
      if (c.expires_at) {
        const left = secondsUntil(c.expires_at);
        if (left != null && left <= 0) return false;
      }
      return true;
    });
  }

  window.NebulaMods.register('gpt_reset', function mountGptReset(container, bridge) {
    const $ = (sel) => container.querySelector(sel);
    const $$ = (sel) => Array.from(container.querySelectorAll(sel));
    let destroyed = false;
    const ctxProfile = bridge.context && bridge.context.profile_id ? Number(bridge.context.profile_id) : null;
    const state = {
      tab: 'status',
      profiles: [],
      results: {},
      ka: null,
      busy: new Set(),
      serverBusy: new Set(),
      selected: new Set(),
      search: '',
      scopeId: ctxProfile,
      armedReset: null,
      armedTimer: null,
      batch: null,
      kaTimer: null
    };

    // ---------------------------------------------------------------- status cells

    function sessionCell(entry) {
      const s = entry && entry.session;
      if (!s) return '<span class="badge badge-slate">未检测</span>';
      const badge = SESSION_BADGES[s.status] || ['未知', 'badge-slate'];
      let html = '<span class="badge ' + badge[1] + '">' + esc(badge[0]) + '</span>';
      if (s.email) {
        html += '<div class="gptr-sub">' + esc(s.email) + (s.plan_type ? ' · ' + esc(s.plan_type) : '') + '</div>';
      }
      if (s.valid && s.session_expires) {
        html += '<div class="gptr-sub gptr-muted">会话至 ' + esc(fmtDate(s.session_expires)) + '</div>';
      } else if (!s.valid && s.message) {
        html += '<div class="gptr-sub gptr-warn">' + esc(s.message) + '</div>';
      }
      html += '<div class="gptr-sub gptr-muted">检测于 ' + esc(fmtTime(s.checked_at)) + '</div>';
      return html;
    }

    function windowCell(entry, kind) {
      const usage = entry && entry.usage;
      const w = usage && (usage.windows || []).find((x) => x.kind === kind);
      if (!w) return '<span class="gptr-muted">-</span>';
      const left = Math.max(0, Math.min(100, Number(w.left_percent) || 0));
      const tone = left <= 0 ? 'is-empty' : left < 20 ? 'is-low' : 'is-ok';
      let html =
        '<div class="gptr-meter ' + tone + '"><i style="width:' + left + '%"></i></div>' +
        '<div class="gptr-meter-text mono">剩 ' + esc(fmtPct(left)) + '%</div>';
      if (w.reset_at) {
        const s = secondsUntil(w.reset_at);
        html += s != null && s > 0
          ? '<div class="gptr-sub gptr-reset-in">' + esc(fmtSpan(s)) + '后重置</div>'
          : '<div class="gptr-sub gptr-muted">已到重置时间，重新读取看最新</div>';
        html += '<div class="gptr-sub gptr-muted">' + esc(fmtTime(w.reset_at)) + '</div>';
      }
      return html;
    }

    function cardsCell(entry) {
      const usage = entry && entry.usage;
      const rc = usage && usage.reset_cards;
      if (!rc) return '<span class="gptr-muted">-</span>';
      const cards = usableCards(usage);
      let html = '<div class="gptr-cards-head"><strong class="mono">' + cards.length + '</strong> 张可用</div>';
      if (cards.length) {
        html += '<ol class="gptr-cards">' + cards.map((c, i) => (
          '<li class="' + (i === 0 ? 'is-next' : '') + '" title="' + esc(c.title || '') + '">' +
            '<span class="mono">' + esc(fmtTime(c.expires_at)) + '</span> 到期' +
            '<span class="gptr-muted"> · 剩 ' + esc(fmtLeft(c.expires_at)) + '</span>' +
            (i === 0 ? ' <span class="badge badge-amber gptr-mini">最早</span>' : '') +
          '</li>'
        )).join('') + '</ol>';
      }
      if (usage.read_at) html += '<div class="gptr-sub gptr-muted">读取于 ' + esc(fmtTime(usage.read_at)) + '</div>';
      return html;
    }

    function lastCell(entry) {
      const last = entry && entry.last;
      if (!last) return '<span class="gptr-muted">-</span>';
      let html =
        '<div class="gptr-last ' + (last.ok ? 'is-ok' : 'is-err') + '">' + esc(last.message || '') + '</div>' +
        '<div class="gptr-sub gptr-muted">' + esc(fmtTime(last.at)) + ' · ' + esc(ACTION_LABELS[last.action] || last.action || '') + '</div>';
      const lr = entry.last_reset;
      if (lr && lr.at !== last.at) {
        html +=
          '<div class="gptr-sub ' + (lr.ok ? 'gptr-good' : 'gptr-warn') + '">上次重置（' + esc(fmtTime(lr.at)) + '）：' +
          esc(lr.message || '') + '</div>';
      }
      return html;
    }

    function isBusy(id) {
      return state.busy.has(id) || state.serverBusy.has(id);
    }

    function envCell(p) {
      return (
        '<div class="gptr-env">' +
          '<span class="mono gptr-code">' + esc(p.code || '#' + p.id) + '</span>' +
          (p.is_running ? '<span class="badge badge-amber gptr-mini">运行中</span>' : '') +
          (p.node_id == null ? '<span class="badge badge-rose gptr-mini">未绑节点</span>' : '') +
        '</div>' +
        '<div class="gptr-sub">' + esc(p.name || '') + '</div>' +
        (p.notes && p.notes !== p.name ? '<div class="gptr-sub gptr-muted">' + esc(p.notes) + '</div>' : '')
      );
    }

    function opsCell(p) {
      const busy = isBusy(p.id);
      const armed = state.armedReset === p.id;
      const dis = busy || state.batch ? ' disabled' : '';
      return (
        '<div class="gptr-ops">' +
          '<button type="button" class="btn btn-xs" data-row="session" data-id="' + p.id + '"' + dis + '>检测会话</button>' +
          '<button type="button" class="btn btn-xs btn-sky" data-row="usage" data-id="' + p.id + '"' + dis + '>读取用量</button>' +
          '<button type="button" class="btn btn-xs ' + (armed ? 'btn-danger' : 'btn-amber') + '" data-row="reset" data-id="' + p.id + '"' + dis + '>' +
            (armed ? '确认重置？' : '一键重置') +
          '</button>' +
        '</div>' +
        (busy ? '<div class="gptr-sub gptr-busy">执行中…</div>' : '')
      );
    }

    function statusRow(p) {
      const entry = state.results[String(p.id)] || null;
      return (
        '<tr data-pid="' + p.id + '" class="' + (isBusy(p.id) ? 'is-busy' : '') + '">' +
          '<td class="gptr-col-check"><input type="checkbox" data-check="' + p.id + '"' + (state.selected.has(p.id) ? ' checked' : '') + '></td>' +
          '<td class="gptr-col-env">' + envCell(p) + '</td>' +
          '<td>' + sessionCell(entry) + '</td>' +
          '<td>' + windowCell(entry, 'five_hour') + '</td>' +
          '<td>' + windowCell(entry, 'weekly') + '</td>' +
          '<td>' + cardsCell(entry) + '</td>' +
          '<td class="gptr-col-last">' + lastCell(entry) + '</td>' +
          '<td class="gptr-col-ops">' + opsCell(p) + '</td>' +
        '</tr>'
      );
    }

    // ---------------------------------------------------------------- keep-alive cells

    function kaEntry(id) {
      return (state.ka && state.ka.profiles && state.ka.profiles[String(id)]) || {};
    }

    function kaRow(p) {
      const e = kaEntry(p.id);
      const busy = isBusy(p.id);
      const enabled = Boolean(e.enabled);
      let next = '<span class="gptr-muted">-</span>';
      if (enabled && e.next_run_at) {
        const s = secondsUntil(e.next_run_at);
        const zt = zoneTime(e.next_run_at, p.timezone);
        next =
          '<div class="mono">' + esc(fmtTime(e.next_run_at)) + '</div>' +
          '<div class="gptr-sub gptr-muted">' + (s != null && s > 0 ? esc(fmtSpan(s)) + '后' : '等待执行') +
          (zt ? ' · 环境时间 ' + esc(zt) : '') + '</div>';
      } else if (enabled) {
        next = '<span class="gptr-muted">待排期</span>';
      }
      const last = e.last;
      let lastHtml = '<span class="gptr-muted">-</span>';
      let qa = '<span class="gptr-muted">-</span>';
      if (last) {
        lastHtml =
          '<div class="gptr-last ' + (last.ok ? 'is-ok' : 'is-err') + '">' + esc(last.message || '') + '</div>' +
          '<div class="gptr-sub gptr-muted">' + esc(fmtTime(last.at)) + (last.manual ? ' · 手动' : ' · 自动') +
          ' · 已用 ' + esc(e.used_count || 0) + ' 题</div>';
        qa =
          '<div class="gptr-qa-q" title="' + esc(last.prompt || '') + '">' + esc(last.prompt || '') + '</div>' +
          (last.reply ? '<div class="gptr-qa-a" title="' + esc(last.reply) + '">→ ' + esc(last.reply) + '</div>' : '');
      }
      return (
        '<tr data-ka-pid="' + p.id + '" class="' + (busy ? 'is-busy' : '') + '">' +
          '<td class="gptr-col-check"><input type="checkbox" data-ka-toggle="' + p.id + '"' + (enabled ? ' checked' : '') +
            (p.node_id == null ? ' disabled title="没有绑定代理节点，不能自动保活"' : '') + '></td>' +
          '<td class="gptr-col-env">' + envCell(p) + '</td>' +
          '<td>' + next + '</td>' +
          '<td class="gptr-col-last">' + lastHtml + '</td>' +
          '<td class="gptr-col-qa">' + qa + '</td>' +
          '<td class="gptr-col-ops"><div class="gptr-ops">' +
            '<button type="button" class="btn btn-xs btn-emerald" data-row="keepalive" data-id="' + p.id + '"' +
            (busy || state.batch ? ' disabled' : '') + '>立即保活</button></div>' +
            (busy ? '<div class="gptr-sub gptr-busy">执行中…</div>' : '') +
          '</td>' +
        '</tr>'
      );
    }

    function renderKaPanel() {
      if (destroyed) return;
      const ka = state.ka;
      const liveIds = new Set(state.profiles.map((p) => String(p.id)));
      const enabledCount = ka
        ? Object.entries(ka.profiles || {}).filter(([pid, e]) => e && e.enabled && liveIds.has(String(pid))).length
        : 0;
      $('[data-ka-count]').textContent = String(enabledCount);
      if (!ka) return;
      const cfg = ka.config || {};
      const sched = ka.scheduler || {};
      let status;
      if (!cfg.enabled) status = '<span class="badge badge-slate">总开关关闭</span>';
      else if (!sched.alive) status = '<span class="badge badge-amber">调度器未运行（热重载 Mods 或重新打开工作区）</span>';
      else status = '<span class="badge badge-emerald">运行中</span>';
      if (sched.next) {
        const p = state.profiles.find((x) => x.id === sched.next.profile_id);
        status += ' 下一次：' + esc(p ? p.code || '#' + p.id : '#' + sched.next.profile_id) + ' · ' + esc(fmtTime(sched.next.at));
      }
      if (sched.last_error) status += ' <span class="gptr-warn">' + esc(sched.last_error) + '</span>';
      $('[data-ka-status]').innerHTML = status;
      const custom = cfg.custom_prompts || [];
      $('[data-ka-custom-count]').textContent = custom.length ? '（' + custom.length + ' 条）' : '';
      $('[data-ka-bank]').textContent =
        '题库：' + (ka.bank_size || 0) + ' 道困难题（数学 / 理科 / 逻辑，中英文）+ ' + (ka.natural_size || 0) +
        ' 道日常问题' + (custom.length ? ' + ' + custom.length + ' 条自定义' : '') +
        '；每次随机选中文或英文，同一账号不重复；只在临时聊天（隐私模式）发送。';

      const list = visibleProfiles();
      $('[data-ka-rows]').innerHTML = list.length
        ? list.map(kaRow).join('')
        : '<tr><td colspan="6" class="gptr-empty">没有匹配的环境</td></tr>';
      const log = ka.log || [];
      $('[data-ka-log]').innerHTML = log.length
        ? log.slice(0, 30).map((l) => (
          '<li><span class="mono gptr-muted">' + esc(fmtTime(l.at)) + '</span> ' +
            '<span class="mono">' + esc(l.code || l.profile_id) + '</span> ' +
            '<span class="badge ' + (l.ok ? 'badge-emerald' : 'badge-rose') + ' gptr-mini">' + (l.ok ? '成功' : '失败') + '</span> ' +
            '<span class="gptr-log-q" title="' + esc(l.prompt || '') + '">' + esc((l.prompt || '').replace(/\s+/g, ' ').slice(0, 70)) + '</span>' +
            (l.ok ? '' : ' <span class="gptr-warn">' + esc(l.message || '') + '</span>') +
          '</li>'
        )).join('')
        : '<li class="gptr-muted">还没有记录</li>';
    }

    function fillKaForm() {
      if (destroyed) return;
      const cfg = (state.ka && state.ka.config) || {};
      $('[data-ka-enabled]').checked = Boolean(cfg.enabled);
      $('[data-ka-min]').value = cfg.min_hours != null ? cfg.min_hours : 24;
      $('[data-ka-max]').value = cfg.max_hours != null ? cfg.max_hours : 48;
      $('[data-ka-start]').value = cfg.active_start || '09:00';
      $('[data-ka-end]').value = cfg.active_end || '22:30';
      $('[data-ka-custom]').value = (cfg.custom_prompts || []).join('\n');
    }

    // ---------------------------------------------------------------- view

    function visibleProfiles() {
      let list = state.profiles;
      if (state.scopeId) list = list.filter((p) => p.id === state.scopeId);
      const q = state.search.toLowerCase();
      if (q) {
        list = list.filter((p) => [p.code, p.name, p.notes, p.group_name].some((v) => String(v || '').toLowerCase().includes(q)));
      }
      return list;
    }

    function render() {
      if (destroyed) return;
      $$('[data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === state.tab));
      $$('[data-view]').forEach((v) => { v.hidden = v.dataset.view !== state.tab; });
      $$('[data-view-only]').forEach((v) => { v.hidden = v.dataset.viewOnly !== state.tab; });

      const list = visibleProfiles();
      $('[data-rows]').innerHTML = list.length
        ? list.map(statusRow).join('')
        : '<tr><td colspan="8" class="gptr-empty">' + (state.profiles.length ? '没有匹配的环境' : '还没有 Nebula 环境') + '</td></tr>';
      $('[data-check-all]').checked = list.length > 0 && list.every((p) => state.selected.has(p.id));
      renderKaPanel();

      const scope = $('[data-scope]');
      scope.hidden = !state.scopeId;
      if (state.scopeId) {
        const p = state.profiles.find((x) => x.id === state.scopeId);
        $('[data-scope-text]').textContent = '只显示环境 ' + (p ? (p.code || '#' + p.id) + ' · ' + (p.name || '') : '#' + state.scopeId);
      }

      $('[data-act="stop"]').hidden = !state.batch;
      ['refresh', 'batch-session', 'batch-usage'].forEach((act) => {
        $('[data-act="' + act + '"]').disabled = Boolean(state.batch);
      });
      const progress = $('[data-progress]');
      progress.hidden = !state.batch;
      if (state.batch) progress.textContent = state.batch.done + '/' + state.batch.total + ' ' + state.batch.label;
    }

    function showResult(kind, title, detail) {
      if (destroyed) return;
      const box = $('[data-result]');
      box.hidden = false;
      box.className = 'gptr-result is-' + kind;
      box.innerHTML =
        '<div class="gptr-result-title">' + esc(title) + '</div>' +
        (detail ? '<div class="gptr-result-detail">' + esc(detail) + '</div>' : '');
    }

    async function load() {
      try {
        const data = await bridge.invoke('overview', {});
        if (destroyed) return;
        state.profiles = data.profiles || [];
        const liveSet = new Set(state.profiles.map((p) => p.id));
        for (const sid of Array.from(state.selected)) {
          if (!liveSet.has(sid)) state.selected.delete(sid);
        }
        state.results = data.results || {};
        state.serverBusy = new Set(data.busy || []);
        render();
      } catch (err) {
        if (!destroyed) bridge.toast('加载失败：' + err.message, 'error');
      }
    }

    async function loadKa(fillForm) {
      try {
        const ka = await bridge.invoke('ka_state', {});
        if (destroyed) return;
        state.ka = ka;
        if (fillForm) fillKaForm();
        render();
      } catch (err) {
        if (!destroyed) bridge.toast('读取保活设置失败：' + err.message, 'error');
      }
    }

    // ---------------------------------------------------------------- actions

    async function allowDirectFor(p, inBatch) {
      if (p.node_id != null) return { ok: true, allowDirect: false };
      if (inBatch) return { ok: false, reason: '没有绑定代理节点，批量模式已跳过' };
      let choice = false;
      if (typeof bridge.confirmDirectProfile === 'function') {
        choice = await bridge.confirmDirectProfile(p, { scene: 'launch', confirmText: '继续直连' });
      } else {
        choice = window.confirm('环境 ' + (p.code || p.id) + ' 没有绑定代理节点，继续会用本机 IP 直连 ChatGPT，确定吗？');
      }
      const ok = choice === true || choice === 'confirm';
      return { ok, allowDirect: ok, reason: ok ? '' : '已取消直连' };
    }

    async function runOne(action, id, inBatch) {
      const p = state.profiles.find((x) => x.id === id);
      if (!p) return { ok: false };
      const direct = await allowDirectFor(p, inBatch);
      if (!direct.ok) return { ok: false, message: direct.reason };
      state.busy.add(id);
      render();
      const options = {
        profile_id: id,
        close_after: $('[data-opt-close]').checked,
        force_restart: $('[data-opt-restart]').checked,
        allow_direct: direct.allowDirect
      };
      try {
        const res = await bridge.invoke(action === 'keepalive' ? 'ka_run' : action, options);
        if (res.entry) state.results[String(id)] = res.entry;
        if (res.state) state.ka = res.state;
        const r = res.result || {};
        const code = res.profile_code || p.code || '#' + p.id;
        if (!inBatch) {
          const failKind = action === 'reset' ? 'err' : 'warn';
          let detail = res.browser_note || '';
          if (action === 'keepalive' && r.prompt) detail = '问题：' + r.prompt.replace(/\s+/g, ' ').slice(0, 120) + (detail ? ' · ' + detail : '');
          showResult(r.ok ? 'ok' : failKind, code + ' · ' + (r.message || ''), detail);
          bridge.toast(code + '：' + (r.message || ''), r.ok ? 'success' : (action === 'reset' ? 'error' : 'warning'));
        }
        if (action === 'keepalive') load();
        return { ok: Boolean(r.ok), message: r.message };
      } catch (err) {
        if (!inBatch) {
          showResult('err', (p.code || '#' + p.id) + ' · ' + ACTION_LABELS[action] + '失败', err.message);
          bridge.toast(err.message, 'error');
        }
        load();  // the backend recorded why nothing ran; show it on the row
        return { ok: false, message: err.message };
      } finally {
        state.busy.delete(id);
        state.serverBusy.delete(id);
        render();
        if (typeof bridge.refreshProfiles === 'function') {
          Promise.resolve(bridge.refreshProfiles()).catch(() => {});
        }
      }
    }

    async function runBatch(action) {
      const list = visibleProfiles();
      const picked = state.selected.size ? list.filter((p) => state.selected.has(p.id)) : list;
      if (!picked.length) {
        bridge.toast('列表里没有环境', 'warning');
        return;
      }
      state.batch = { total: picked.length, done: 0, ok: 0, failed: [], stop: false, label: '' };
      render();
      for (const p of picked) {
        if (state.batch.stop) break;
        state.batch.label = ACTION_LABELS[action] + ' ' + (p.code || '#' + p.id) + '…';
        render();
        const res = await runOne(action, p.id, true);
        if (res.ok) state.batch.ok += 1;
        else state.batch.failed.push((p.code || '#' + p.id) + (res.message ? '：' + res.message : ''));
        state.batch.done += 1;
      }
      const b = state.batch;
      state.batch = null;
      render();
      showResult(
        b.failed.length ? 'warn' : 'ok',
        '批量' + ACTION_LABELS[action] + '完成：成功 ' + b.ok + '，失败 ' + b.failed.length + (b.stop ? '（已手动停止）' : ''),
        b.failed.slice(0, 6).join('；')
      );
      bridge.toast('批量' + ACTION_LABELS[action] + '完成', b.failed.length ? 'warning' : 'success');
    }

    function onResetClick(id) {
      if (state.armedReset !== id) {
        clearTimeout(state.armedTimer);
        state.armedReset = id;
        state.armedTimer = setTimeout(() => {
          state.armedReset = null;
          render();
        }, ARM_MS);
        render();
        const entry = state.results[String(id)];
        const next = usableCards(entry && entry.usage)[0];
        showResult(
          'warn',
          '再点一次「确认重置？」才会真正执行重置',
          next
            ? '按最近一次读取，将用掉 ' + fmtTime(next.expires_at) + ' 到期的那张卡；执行时会先实时读取，以当时最早到期的卡为准'
            : '执行时会先实时读取重置卡，再用掉最早到期的那张'
        );
        return;
      }
      clearTimeout(state.armedTimer);
      state.armedReset = null;
      runOne('reset', id, false);
    }

    async function saveKaConfig() {
      const config = {
        enabled: $('[data-ka-enabled]').checked,
        min_hours: Number($('[data-ka-min]').value),
        max_hours: Number($('[data-ka-max]').value),
        active_start: $('[data-ka-start]').value,
        active_end: $('[data-ka-end]').value,
        custom_prompts: $('[data-ka-custom]').value
      };
      try {
        state.ka = await bridge.invoke('ka_config', { config });
        fillKaForm();
        render();
        bridge.toast(config.enabled ? '保活设置已保存，自动保活已开启' : '保活设置已保存（总开关关闭）', 'success');
      } catch (err) {
        bridge.toast('保存失败：' + err.message, 'error');
      }
    }

    async function toggleKa(id, enabled, checkbox) {
      const p = state.profiles.find((x) => x.id === id);
      try {
        state.ka = await bridge.invoke('ka_toggle', {
          profile_id: id,
          enabled,
          utc_offset_min: p ? zoneOffset(p.timezone) : null
        });
        render();
      } catch (err) {
        if (checkbox) checkbox.checked = !enabled;
        bridge.toast('设置失败：' + err.message, 'error');
      }
    }

    // ---------------------------------------------------------------- events

    container.addEventListener('click', (e) => {
      const tabBtn = e.target.closest('[data-tab]');
      if (tabBtn) {
        state.tab = tabBtn.dataset.tab;
        render();
        if (state.tab === 'keepalive') loadKa(false);
        return;
      }
      const actBtn = e.target.closest('[data-act]');
      if (actBtn && !actBtn.disabled) {
        const act = actBtn.dataset.act;
        if (act === 'refresh') {
          load();
          loadKa(false);
        } else if (act === 'batch-session') runBatch('session');
        else if (act === 'batch-usage') runBatch('usage');
        else if (act === 'ka-save') saveKaConfig();
        else if (act === 'stop' && state.batch) {
          state.batch.stop = true;
          bridge.toast('当前环境完成后停止', 'info');
        } else if (act === 'show-all') {
          state.scopeId = null;
          render();
        }
        return;
      }
      const rowBtn = e.target.closest('[data-row]');
      if (rowBtn && !rowBtn.disabled) {
        const id = Number(rowBtn.dataset.id);
        if (rowBtn.dataset.row === 'reset') onResetClick(id);
        else runOne(rowBtn.dataset.row, id, false);
      }
    });

    container.addEventListener('change', (e) => {
      if (e.target.matches('[data-check]')) {
        const id = Number(e.target.dataset.check);
        if (e.target.checked) state.selected.add(id);
        else state.selected.delete(id);
        render();
      } else if (e.target.matches('[data-check-all]')) {
        visibleProfiles().forEach((p) => {
          if (e.target.checked) state.selected.add(p.id);
          else state.selected.delete(p.id);
        });
        render();
      } else if (e.target.matches('[data-ka-toggle]')) {
        toggleKa(Number(e.target.dataset.kaToggle), e.target.checked, e.target);
      }
    });

    container.addEventListener('input', (e) => {
      if (e.target.matches('[data-search]')) {
        state.search = e.target.value.trim();
        render();
      }
    });

    state.kaTimer = setInterval(() => {
      if (state.tab === 'keepalive') loadKa(false);
      else render();  // keep the "X天X小时后重置" countdowns fresh
    }, KA_REFRESH_MS);

    load();
    loadKa(true);

    return {
      onHostProfilesChanged() {
        load();
      },
      destroy() {
        destroyed = true;
        clearTimeout(state.armedTimer);
        clearInterval(state.kaTimer);
        if (state.batch) state.batch.stop = true;
      }
    };
  });
})();
