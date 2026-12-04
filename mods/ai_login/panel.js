(function () {
  if (!window.NebulaMods || typeof window.NebulaMods.register !== 'function') return;

  const STATUS_MAP = {
    valid: { text: '有效', cls: 'badge-emerald' },
    invalid: { text: '已失效', cls: 'badge-rose' },
    challenge: { text: '需验证', cls: 'badge-amber' },
    stale: { text: '待检查', cls: 'badge-amber' },
    rate_limited: { text: '限流', cls: 'badge-amber' },
    network_error: { text: '代理异常', cls: 'badge-rose' },
    service_error: { text: '服务异常', cls: 'badge-amber' },
    unchecked: { text: '未检测', cls: 'badge-slate' }
  };

  const PLAT_LABELS = {
    chatgpt: 'ChatGPT',
    grok: 'Grok',
    claude: 'Claude',
    gemini: 'Gemini'
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  window.NebulaMods.register('ai_login', function mountAiLogin(container, bridge) {
    const state = {
      view: 'workbench',
      platform: 'chatgpt',
      filterPlatform: 'all',
      search: '',
      platformsMeta: {},
      profiles: [],
      accounts: [],
      selectedProfileId: bridge.context && bridge.context.profile_id ? String(bridge.context.profile_id) : '',
      busy: false
    };

    const $ = (sel) => container.querySelector(sel);
    const $$ = (sel) => Array.from(container.querySelectorAll(sel));

    function setBusy(flag) {
      state.busy = flag;
      $$('button[data-action]').forEach((btn) => { btn.disabled = flag; });
    }

    function showResult(kind, title, detail, warnings) {
      const box = $('[data-result-box]');
      if (!box) return;
      box.hidden = false;
      box.className = 'ailogin-result is-' + kind;
      let html = '<div class="ailogin-result-title">' + esc(title) + '</div>';
      if (detail) {
        html += '<div class="ailogin-result-detail">' + esc(detail) + '</div>';
      }
      if (Array.isArray(warnings) && warnings.length) {
        html += '<ul class="ailogin-result-warn">' + warnings.map((w) => '<li>' + esc(w) + '</li>').join('') + '</ul>';
      }
      box.innerHTML = html;
    }

    function hideResult() {
      const box = $('[data-result-box]');
      if (box) box.hidden = true;
    }

    function renderPlatformMeta() {
      const meta = state.platformsMeta[state.platform] || {};
      const lbl = $('[data-input-label]');
      const hint = $('[data-input-hint]');
      if (lbl) lbl.textContent = meta.input_label || '凭据内容';
      if (hint) hint.textContent = meta.hint || '';
      $$('[data-plat]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.plat === state.platform);
      });
    }

    function profileOptionLabel(p) {
      const baseName = p.name || '未命名';
      const title = p.notes ? (baseName + '（' + p.notes + '）') : baseName;
      const parts = [p.code || ('#' + p.id), title];
      if (p.node_name) {
        parts.push('[' + p.node_name + (p.node_country ? '/' + p.node_country : '') + ']');
      } else {
        parts.push('[未绑定节点]');
      }
      if (p.is_running) parts.push('(运行中)');
      return parts.join(' · ');
    }

    function renderProfileSelect() {
      const sel = $('[data-profile-select]');
      if (!sel) return;
      if (!state.profiles.length) {
        sel.innerHTML = '<option value="">暂无 Nebula 环境，请先在主界面新建环境</option>';
        state.selectedProfileId = '';
        renderProfileMeta();
        return;
      }
      const prev = state.selectedProfileId;
      sel.innerHTML = state.profiles.map((p) => (
        '<option value="' + esc(p.id) + '">' + esc(profileOptionLabel(p)) + '</option>'
      )).join('');
      if (prev && state.profiles.some((p) => String(p.id) === String(prev))) {
        sel.value = String(prev);
      } else {
        const firstBound = state.profiles.find((p) => p.node_id && p.local_port) || state.profiles[0];
        sel.value = String(firstBound.id);
        state.selectedProfileId = String(firstBound.id);
      }
      renderProfileMeta();
    }

    function renderProfileMeta() {
      const box = $('[data-profile-meta]');
      if (!box) return;
      const p = state.profiles.find((x) => String(x.id) === String(state.selectedProfileId));
      if (!p) {
        box.innerHTML = '<span class="text-muted">请选择一个目标指纹环境</span>';
        return;
      }
      const hasProxy = Boolean(p.node_id && p.local_port);
      const runBadge = p.is_running
        ? '<span class="badge badge-amber">运行中</span>'
        : '<span class="badge badge-slate">未启动</span>';
      const notesHtml = p.notes
        ? '<div class="ailogin-acc-sub" style="margin-top:4px;">环境备注：' + esc(p.notes) + '</div>'
        : '';
      const renameBtn = (typeof bridge.quickEditProfileMeta === 'function')
        ? ' <button type="button" class="btn btn-xs" data-action="edit-selected-profile-meta">改名/备注</button>'
        : '';
      box.innerHTML = (hasProxy
        ? '<span class="badge badge-emerald">代理就绪</span> <span class="mono">127.0.0.1:' + esc(p.local_port) + '</span> · ' + runBadge + renameBtn
        : '<span class="badge badge-amber">未绑定代理节点（操作时将先警告确认）</span> ' +
          '<button type="button" class="btn btn-xs" data-action="bind-selected-profile">去绑定节点</button> · ' + runBadge + renameBtn
      ) + notesHtml;
    }

    async function ensureDirectPermission(profileId, scene, confirmText) {
      const p = state.profiles.find((x) => String(x.id) === String(profileId));
      if (!p || p.node_id) {
        return { allowed: true, allowDirect: false };
      }
      let choice = 'cancel';
      if (typeof bridge.confirmDirectProfile === 'function') {
        choice = await bridge.confirmDirectProfile(p, {
          scene: scene,
          confirmText: confirmText
        });
      } else {
        const label = p.code || ('#' + p.id);
        choice = window.confirm('环境 ' + label + ' 尚未绑定代理节点，是否继续使用本机网络直连执行？')
          ? 'confirm'
          : 'cancel';
      }
      if (choice === 'confirm') {
        return { allowed: true, allowDirect: true };
      }
      return { allowed: false, allowDirect: false };
    }

    function switchView(view) {
      state.view = view;
      $$('[data-view-tab]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.viewTab === view);
      });
      $$('[data-view-panel]').forEach((sec) => {
        sec.hidden = sec.dataset.viewPanel !== view;
      });
      if (view === 'vault') {
        loadAccounts();
      }
    }

    function updateTotalCount(counts) {
      const el = $('[data-total-count]');
      if (el && counts) el.textContent = String(counts.total || 0);
    }

    async function loadOverview() {
      try {
        const data = await bridge.invoke('get_overview', {});
        (data.platforms || []).forEach((m) => { state.platformsMeta[m.id] = m; });
        state.profiles = data.profiles || [];
        updateTotalCount(data.counts);
        renderPlatformMeta();
        renderProfileSelect();
      } catch (err) {
        bridge.toast('加载 AI 上号面板失败: ' + err.message, 'error');
      }
    }

    function renderAccounts() {
      const tbody = $('[data-accounts-tbody]');
      if (!tbody) return;
      if (!state.accounts.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="ailogin-empty">账号库为空，可在「快速校验 & 注入上号」页校验后保存。</td></tr>';
        return;
      }
      tbody.innerHTML = state.accounts.map((acc) => {
        const st = STATUS_MAP[acc.status] || STATUS_MAP.unchecked;
        const profOpts = ['<option value="">未绑定</option>'].concat(
          state.profiles.map((p) => (
            '<option value="' + esc(p.id) + '"' + (String(acc.bound_profile_id || '') === String(p.id) ? ' selected' : '') + '>' +
            esc((p.code || ('#' + p.id)) + ' · ' + (p.name || '') + (p.notes ? '（' + p.notes + '）' : '')) +
            '</option>'
          ))
        ).join('');
        return (
          '<tr data-acc-id="' + esc(acc.id) + '">' +
            '<td><span class="badge badge-sky">' + esc(PLAT_LABELS[acc.platform] || acc.platform) + '</span></td>' +
            '<td>' +
              '<div class="ailogin-acc-label">' + esc(acc.label) + '</div>' +
              (acc.notes ? '<div class="ailogin-acc-sub">' + esc(acc.notes) + '</div>' : '') +
              (acc.expires_at ? '<div class="ailogin-acc-sub mono">到期声明: ' + esc(acc.expires_at.slice(0, 10)) + '</div>' : '') +
            '</td>' +
            '<td class="mono ailogin-masked">' + esc(acc.credential_masked || '******') + '</td>' +
            '<td>' +
              '<span class="badge ' + st.cls + '" title="' + esc(acc.status_message || '') + '">' + esc(st.text) + '</span>' +
            '</td>' +
            '<td><select class="select ailogin-row-select" data-bind-select="' + esc(acc.id) + '">' + profOpts + '</select></td>' +
            '<td>' +
              '<div class="ailogin-row-ops">' +
                '<button type="button" class="btn btn-xs btn-emerald" data-row-op="inject" data-id="' + esc(acc.id) + '">一键上号</button>' +
                '<button type="button" class="btn btn-xs btn-sky" data-row-op="check" data-id="' + esc(acc.id) + '">验活</button>' +
                '<button type="button" class="btn btn-xs btn-danger" data-row-op="delete" data-id="' + esc(acc.id) + '">删除</button>' +
              '</div>' +
            '</td>' +
          '</tr>'
        );
      }).join('');
    }

    async function loadAccounts() {
      try {
        const data = await bridge.invoke('list_accounts', {
          platform: state.filterPlatform,
          search: state.search
        });
        state.accounts = data.items || [];
        updateTotalCount(data.counts);
        renderAccounts();
      } catch (err) {
        bridge.toast('读取账号库失败: ' + err.message, 'error');
      }
    }

    function currentFormPayload() {
      return {
        platform: state.platform,
        credential: ($('[data-cred-input]')?.value || '').trim(),
        label: ($('[data-label-input]')?.value || '').trim(),
        notes: ($('[data-notes-input]')?.value || '').trim(),
        profile_id: state.selectedProfileId ? Number(state.selectedProfileId) : null,
        clean_reopen: Boolean($('[data-opt-clean-reopen]')?.checked),
        verify_in_page: Boolean($('[data-opt-verify]')?.checked),
        force_restart_if_running: Boolean($('[data-opt-force-restart]')?.checked),
        save_to_vault: Boolean($('[data-opt-save-on-login]')?.checked)
      };
    }

    async function handleValidate(online) {
      const form = currentFormPayload();
      if (!form.credential) {
        bridge.toast('请先粘贴凭据内容', 'warning');
        return;
      }
      let allowDirect = false;
      if (online) {
        if (!form.profile_id) {
          bridge.toast('请先选择一个目标 Nebula 指纹环境', 'warning');
          return;
        }
        const perm = await ensureDirectPermission(form.profile_id, 'mod_verify', '继续直连验活');
        if (!perm.allowed) return;
        allowDirect = perm.allowDirect;
      }
      setBusy(true);
      try {
        const res = await bridge.invoke('validate_token', {
          platform: form.platform,
          credential: form.credential,
          online_check: online,
          profile_id: form.profile_id,
          allow_direct: allowDirect
        });
        if (online && res.online) {
          const ok = Boolean(res.online.ok);
          showResult(
            ok ? 'ok' : 'warn',
            (res.email ? res.email + ' · ' : '') + res.online.message,
            '本地格式通过 · ' + (allowDirect ? '本机直连验活 · ' : '') + '凭据摘要: ' + res.credential_masked,
            res.warnings
          );
          bridge.toast(res.online.message, ok ? 'success' : 'warning');
        } else {
          showResult(
            res.local_expiry_stale ? 'warn' : 'ok',
            (res.email ? res.email + ' · ' : '') + res.message,
            '将写入 ' + res.cookie_count + ' 条 Cookie · 凭据摘要: ' + res.credential_masked,
            res.warnings
          );
          bridge.toast(res.message, 'success');
        }
      } catch (err) {
        showResult('err', '校验失败', err.message, []);
        bridge.toast(err.message, 'error');
      } finally {
        setBusy(false);
      }
    }

    async function handleSaveAccount() {
      const form = currentFormPayload();
      if (!form.credential) {
        bridge.toast('请先粘贴凭据内容', 'warning');
        return;
      }
      setBusy(true);
      try {
        const res = await bridge.invoke('save_account', {
          platform: form.platform,
          credential: form.credential,
          label: form.label,
          notes: form.notes,
          bound_profile_id: form.profile_id
        });
        updateTotalCount(res.counts);
        showResult('ok', '已存入加密盘账号库', '账号标识: ' + res.account.label, []);
        bridge.toast('已保存到账号库: ' + res.account.label, 'success');
      } catch (err) {
        showResult('err', '保存失败', err.message, []);
        bridge.toast(err.message, 'error');
      } finally {
        setBusy(false);
      }
    }

    async function handleInject(accountId) {
      const form = currentFormPayload();
      const payload = accountId
        ? {
            account_id: Number(accountId),
            profile_id: null,
            clean_reopen: form.clean_reopen,
            verify_in_page: form.verify_in_page,
            force_restart_if_running: form.force_restart_if_running
          }
        : form;

      if (accountId) {
        const rowSel = container.querySelector('[data-bind-select="' + accountId + '"]');
        const chosen = rowSel ? rowSel.value : '';
        if (!chosen) {
          bridge.toast('请先在该账号行选择要绑定的目标指纹环境（防串号）', 'warning');
          return;
        }
        payload.profile_id = Number(chosen);
      } else if (!form.credential) {
        bridge.toast('请先粘贴凭据内容', 'warning');
        return;
      }

      if (!payload.profile_id) {
        bridge.toast('请先选择一个目标 Nebula 指纹环境', 'warning');
        return;
      }

      const perm = await ensureDirectPermission(payload.profile_id, 'mod_inject', '继续直连上号');
      if (!perm.allowed) return;
      payload.allow_direct = perm.allowDirect;

      setBusy(true);
      bridge.toast(
        perm.allowDirect
          ? '正在以模拟裸连模式启动指纹环境并注入 Cookie，请稍候...'
          : '正在启动指纹环境并注入 Cookie，请稍候...',
        perm.allowDirect ? 'warning' : 'info'
      );
      try {
        const res = await bridge.invoke('inject_login', payload);
        updateTotalCount(res.counts);
        const probe = res.probe || {};
        const modeTip = res.reopened_clean ? '已以纯净模式重开（无 CDP 端口）' : '已保留调试注入窗口';
        const routeTip = res.direct_mode ? ' · 本机直连模式' : '';
        const title = (probe.message || 'Cookie 注入完成') + ' [' + res.profile_code + ']';
        showResult(
          probe.ok ? 'ok' : 'warn',
          title,
          '写入 ' + res.injected_cookies + ' 条 Cookie · ' + modeTip + routeTip + ' · PID ' + (res.pid || '-'),
          []
        );
        bridge.toast(title + routeTip, (probe.ok && !res.direct_mode) ? 'success' : 'warning');
        await bridge.refreshProfiles();
        await loadOverview();
        if (state.view === 'vault') await loadAccounts();
      } catch (err) {
        showResult('err', '注入上号失败', err.message, []);
        bridge.toast('注入上号失败: ' + err.message, 'error');
      } finally {
        setBusy(false);
      }
    }

    async function handleRowCheck(accountId) {
      const rowSel = container.querySelector('[data-bind-select="' + accountId + '"]');
      const chosen = rowSel && rowSel.value ? Number(rowSel.value) : null;
      if (!chosen) {
        bridge.toast('请先在该账号行选择目标指纹环境再验活（防串号）', 'warning');
        return;
      }
      const perm = await ensureDirectPermission(chosen, 'mod_verify', '继续直连验活');
      if (!perm.allowed) return;
      setBusy(true);
      try {
        const res = await bridge.invoke('check_account_online', {
          account_id: Number(accountId),
          profile_id: chosen,
          allow_direct: perm.allowDirect
        });
        const online = res.online || {};
        bridge.toast(online.message || '验活完成', (online.ok && !perm.allowDirect) ? 'success' : 'warning');
        await loadAccounts();
      } catch (err) {
        bridge.toast('验活失败: ' + err.message, 'error');
      } finally {
        setBusy(false);
      }
    }

    async function handleRowDelete(accountId) {
      setBusy(true);
      try {
        const res = await bridge.invoke('delete_account', { account_id: Number(accountId) });
        updateTotalCount(res.counts);
        bridge.toast('已删除账号记录', 'success');
        await loadAccounts();
      } catch (err) {
        bridge.toast('删除失败: ' + err.message, 'error');
      } finally {
        setBusy(false);
      }
    }

    // Event delegation inside container
    container.addEventListener('click', (e) => {
      const tabBtn = e.target.closest('[data-view-tab]');
      if (tabBtn) {
        switchView(tabBtn.dataset.viewTab);
        return;
      }
      const platBtn = e.target.closest('[data-plat]');
      if (platBtn) {
        state.platform = platBtn.dataset.plat;
        hideResult();
        renderPlatformMeta();
        return;
      }
      const filterBtn = e.target.closest('[data-filter-plat]');
      if (filterBtn) {
        state.filterPlatform = filterBtn.dataset.filterPlat;
        $$('[data-filter-plat]').forEach((b) => b.classList.toggle('active', b === filterBtn));
        loadAccounts();
        return;
      }
      const actionBtn = e.target.closest('[data-action]');
      if (actionBtn) {
        const act = actionBtn.dataset.action;
        if (act === 'clear-input') {
          if ($('[data-cred-input]')) $('[data-cred-input]').value = '';
          if ($('[data-label-input]')) $('[data-label-input]').value = '';
          if ($('[data-notes-input]')) $('[data-notes-input]').value = '';
          hideResult();
        } else if (act === 'validate-local') {
          handleValidate(false);
        } else if (act === 'validate-online') {
          handleValidate(true);
        } else if (act === 'save-account') {
          handleSaveAccount();
        } else if (act === 'inject-now') {
          handleInject(null);
        } else if (act === 'reload-profiles') {
          loadOverview();
        } else if (act === 'bind-selected-profile') {
          if (state.selectedProfileId && typeof bridge.openBindProfile === 'function') {
            bridge.openBindProfile(Number(state.selectedProfileId));
          }
        } else if (act === 'edit-selected-profile-meta') {
          if (state.selectedProfileId && typeof bridge.quickEditProfileMeta === 'function') {
            bridge.quickEditProfileMeta(Number(state.selectedProfileId));
          }
        } else if (act === 'refresh-accounts') {
          loadAccounts();
        }
        return;
      }
      const rowOpBtn = e.target.closest('[data-row-op]');
      if (rowOpBtn) {
        const op = rowOpBtn.dataset.rowOp;
        const id = rowOpBtn.dataset.id;
        if (op === 'inject') handleInject(id);
        else if (op === 'check') handleRowCheck(id);
        else if (op === 'delete') handleRowDelete(id);
      }
    });

    container.addEventListener('change', async (e) => {
      if (e.target.matches('[data-profile-select]')) {
        state.selectedProfileId = e.target.value;
        renderProfileMeta();
        return;
      }
      if (e.target.matches('[data-bind-select]')) {
        const accId = Number(e.target.dataset.bindSelect);
        const pid = e.target.value ? Number(e.target.value) : null;
        try {
          await bridge.invoke('update_account', { account_id: accId, bound_profile_id: pid });
          bridge.toast('已更新绑定环境', 'success');
        } catch (err) {
          bridge.toast('更新绑定失败: ' + err.message, 'error');
        }
      }
    });

    let searchTimer = null;
    container.addEventListener('input', (e) => {
      if (e.target.matches('[data-vault-search]')) {
        state.search = e.target.value.trim();
        clearTimeout(searchTimer);
        searchTimer = setTimeout(() => loadAccounts(), 220);
      }
    });

    // Initial load
    loadOverview();

    return {
      onHostProfilesChanged() {
        loadOverview().then(() => {
          if (state.view === 'vault') loadAccounts();
        });
      },
      destroy() {
        clearTimeout(searchTimer);
      }
    };
  });
})();
