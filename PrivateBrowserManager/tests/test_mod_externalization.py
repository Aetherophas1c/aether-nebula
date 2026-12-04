"""Automated tests for externalized Mod host protocol, permissions, and ai_login v1.1."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
from unittest.mock import MagicMock, patch

from PrivateBrowserManager.api import ManagerAPI


PKG_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_ROOT.parent
AI_LOGIN_SRC_DIR = REPO_ROOT / "mods" / "ai_login"
SAMPLE_VLESS = (
    "vless://11111111-2222-3333-4444-555555555551@203.0.113.10:443"
    "?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome"
    "&pbk=testPublicKey1234567890123456789012345678901&sid=1a2b&type=tcp#US-Node"
)


def _setup_api(tmp_path: Path, *, copy_ai_login: bool = True) -> tuple[ManagerAPI, Path, Path]:
    base_dir = tmp_path / "app"
    base_dir.mkdir()
    if copy_ai_login:
        shutil.copytree(AI_LOGIN_SRC_DIR, base_dir / "mods" / "ai_login")
    vault_root = tmp_path / "vault"
    vault_root.mkdir()
    cfg = base_dir / "config.local.json"
    cfg.write_text(
        json.dumps(
            {
                "vault_root": str(vault_root),
                "chrome_exe": "bin/chromium/chrome.exe",
                "xray_exe": "bin/xray.exe",
                "port_start": 27001,
                "port_end": 27999,
            }
        ),
        encoding="utf-8",
    )
    api = ManagerAPI(config_path=cfg, base_dir=base_dir, auto_start_xray=False)
    return api, base_dir, vault_root


def test_ai_login_externalized_manifest_columns_notes_and_quick_actions(tmp_path: Path) -> None:
    api, _, _ = _setup_api(tmp_path, copy_ai_login=True)
    try:
        mods = api.list_mods()["data"]
        ai = next(m for m in mods if m["id"] == "ai_login")
        ui = ai["ui"]
        assert ui["inline_panel"] is True
        assert any(c["id"] == "ai_account" for c in ui["profile_table_columns"])
        assert {a["action"] for a in ui["profile_row_actions"]} >= {
            "quick_probe_profile",
            "quick_inject_profile",
        }
        assert any(a["action"] == "batch_probe_bound" for a in ui["toolbar_actions"])

        # Create one proxy-bound profile with custom name & notes, plus one unbound profile
        imp = api.import_nodes_batch(SAMPLE_VLESS, auto_create_profiles=True)
        p1_id = int(imp["data"]["profiles"][0]["id"])
        api.quick_update_profile_meta(p1_id, {"name": "主工作台", "notes": "Team VIP 备注"})
        p2_id = int(api.create_profile({"name": "无节点测试", "notes": "仅测试"})["data"]["id"])

        # Overview must include notes on every compact profile
        ov = api.invoke_mod("ai_login", "get_overview", {})["data"]
        prof_by_id = {int(p["id"]): p for p in ov["profiles"]}
        assert prof_by_id[p1_id]["notes"] == "Team VIP 备注"
        assert prof_by_id[p2_id]["notes"] == "仅测试"

        # Before binding an account, quick_probe_profile asks UI to open modal
        unbound_probe = api.invoke_mod("ai_login", "quick_probe_profile", {"profile_id": p1_id})
        assert unbound_probe["ok"] is True
        assert unbound_probe["data"]["needs_binding"] is True
        assert unbound_probe["data"]["open_modal"] is True

        # Save an account bound to p1 and another bound to p2 (no proxy)
        cred_json = json.dumps(
            {
                "sessionToken": "st_sample_token_abcdef1234567890",
                "accessToken": "at_sample_123456",
                "expires": "2099-01-01T00:00:00.000Z",
                "user": {"email": "team@example.com"},
            }
        )
        api.invoke_mod(
            "ai_login",
            "save_account",
            {
                "platform": "chatgpt",
                "credential": cred_json,
                "bound_profile_id": p1_id,
                "notes": "Plus",
            },
        )
        api.invoke_mod(
            "ai_login",
            "save_account",
            {
                "platform": "claude",
                "credential": "sk-ant-sid01-ValidSessionKey_99999",
                "bound_profile_id": p2_id,
            },
        )

        # Collect externalized profile columns via ManagerAPI
        cols_resp = api.get_mod_profile_columns([p1_id, p2_id])
        assert cols_resp["ok"] is True
        ai_cols = cols_resp["data"]["ai_login"]
        assert "team@example.com" in ai_cols[str(p1_id)]["ai_account"]["text"]
        assert ai_cols[str(p1_id)]["ai_account"]["badge"] == "未检"
        assert "Claude" in ai_cols[str(p2_id)]["ai_account"]["text"]

        # Mock proxy HTTP client for quick_probe_profile and batch_probe_bound
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {
            "accounts": {"acc-001": {"account": {"account_id": "acc-001", "plan_type": "plus"}}}
        }
        fake_client = MagicMock()
        fake_client.__enter__.return_value = fake_client
        fake_client.__exit__.return_value = False
        fake_client.get.return_value = fake_resp

        assert api._mod_manager is not None
        ai_ctx = api._mod_manager._mods["ai_login"].context
        assert ai_ctx is not None

        with (
            patch.object(ai_ctx, "ensure_profile_gateway", return_value={"id": p1_id, "local_port": 27001}),
            patch.object(ai_ctx, "create_proxy_http_client", return_value=fake_client),
        ):
            qp = api.invoke_mod("ai_login", "quick_probe_profile", {"profile_id": p1_id})
            assert qp["ok"] is True
            assert qp["data"]["ok"] is True
            assert qp["data"]["online"]["status"] == "valid"

            # Batch probe checks p1 and safely skips p2 (unbound node, no leak!)
            bp = api.invoke_mod("ai_login", "batch_probe_bound", {})
            assert bp["ok"] is True
            assert bp["data"]["total"] == 2
            assert bp["data"]["valid"] == 1
            assert bp["data"]["skipped"] == 1

        # Column now reflects valid status
        cols_after = api.get_mod_profile_columns([p1_id])["data"]["ai_login"]
        assert cols_after[str(p1_id)]["ai_account"]["badge"] == "有效"
        assert cols_after[str(p1_id)]["ai_account"]["tone"] == "emerald"
    finally:
        api.safe_shutdown_all()


def test_mod_profiles_write_permission_and_column_error_isolation(tmp_path: Path) -> None:
    api, base_dir, _ = _setup_api(tmp_path, copy_ai_login=False)
    try:
        # Legacy mod without externalized UI fields + without profiles_write
        legacy_dir = base_dir / "mods" / "legacy_ro"
        legacy_dir.mkdir(parents=True)
        (legacy_dir / "mod.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "id": "legacy_ro",
                    "name": "Legacy ReadOnly",
                    "permissions": ["profiles_read"],
                    "ui": {"mount_points": ["topbar"]},
                }
            ),
            encoding="utf-8",
        )
        (legacy_dir / "backend.py").write_text(
            "class M:\n"
            "  def __init__(self, ctx): self.ctx = ctx\n"
            "  def handle_action(self, action, payload):\n"
            "    if action == 'try_write':\n"
            "      return self.ctx.update_profile_meta(payload['profile_id'], name='Hacked')\n"
            "    return {'ok': True}\n"
            "def create_mod(ctx): return M(ctx)\n",
            encoding="utf-8",
        )

        # Writer mod with profiles_write + externalized column + another broken column mod
        writer_dir = base_dir / "mods" / "meta_writer"
        writer_dir.mkdir(parents=True)
        (writer_dir / "mod.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "id": "meta_writer",
                    "name": "Meta Writer",
                    "permissions": ["profiles_read", "profiles_write"],
                    "ui": {
                        "profile_table_columns": [{"id": "tag", "label": "标签"}],
                    },
                }
            ),
            encoding="utf-8",
        )
        (writer_dir / "backend.py").write_text(
            "class M:\n"
            "  def __init__(self, ctx): self.ctx = ctx\n"
            "  def get_profile_columns(self, pids):\n"
            "    return {str(pid): {'tag': {'text': f'OK-{pid}', 'tone': 'emerald'}} for pid in pids}\n"
            "  def handle_action(self, action, payload):\n"
            "    if action == 'rename':\n"
            "      return self.ctx.update_profile_meta(payload['profile_id'], name=payload['name'], notes=payload['notes'])\n"
            "    return {}\n"
            "def create_mod(ctx): return M(ctx)\n",
            encoding="utf-8",
        )

        broken_dir = base_dir / "mods" / "broken_col"
        broken_dir.mkdir(parents=True)
        (broken_dir / "mod.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "id": "broken_col",
                    "name": "Broken Col",
                    "permissions": [],
                    "ui": {
                        "profile_table_columns": [{"id": "boom", "label": "Boom"}],
                    },
                }
            ),
            encoding="utf-8",
        )
        (broken_dir / "backend.py").write_text(
            "class M:\n"
            "  def __init__(self, ctx): self.ctx = ctx\n"
            "  def get_profile_columns(self, pids): raise RuntimeError('boom')\n"
            "  def handle_action(self, a, p): return {}\n"
            "def create_mod(ctx): return M(ctx)\n",
            encoding="utf-8",
        )

        reloaded = api.reload_mods()["data"]
        legacy_meta = next(m for m in reloaded if m["id"] == "legacy_ro")
        assert legacy_meta["ui"]["profile_row_actions"] == []
        assert legacy_meta["ui"]["profile_table_columns"] == []
        assert legacy_meta["ui"]["toolbar_actions"] == []
        assert legacy_meta["ui"]["inline_panel"] is False

        pid = int(api.create_profile({"name": "Init"})["data"]["id"])

        # Permission denied on legacy_ro
        denied = api.invoke_mod("legacy_ro", "try_write", {"profile_id": pid})
        assert denied["ok"] is False
        assert "profiles_write" in (denied["error"] or "")

        # Allowed on meta_writer
        ok_wr = api.invoke_mod(
            "meta_writer",
            "rename",
            {"profile_id": pid, "name": "RenamedByMod", "notes": "NoteByMod"},
        )
        assert ok_wr["ok"] is True
        assert ok_wr["data"]["name"] == "RenamedByMod"
        assert ok_wr["data"]["notes"] == "NoteByMod"

        # Broken column mod is isolated; meta_writer column still succeeds
        cols = api.get_mod_profile_columns([pid])
        assert cols["ok"] is True
        assert cols["data"]["meta_writer"][str(pid)]["tag"]["text"] == f"OK-{pid}"
        assert cols["data"]["broken_col"] == {}
    finally:
        api.safe_shutdown_all()


def test_ui_row_actions_default_layout_custom_pin_toggles_and_dedup() -> None:
    """Quick actions column must default to 打开/关闭 + 测速 + 编辑 + 更多 ▾,
    keep Mod row actions in 更多 ▾ unless explicitly pinned, and deduplicate dynamically."""
    html = (PKG_ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    css = (PKG_ROOT / "assets" / "styles.css").read_text(encoding="utf-8")

    # 1. Persistent custom row-action preferences default to probe + edit only (no Mod actions)
    assert "_ROW_ACTIONS_STORAGE_KEY = 'nebula_row_actions_v1'" in html
    assert "const defaults = { probe: true, edit: true };" in html
    assert "if (key === 'probe' || key === 'edit') return true;" in html
    assert "externalModRowActions().slice(0, 2)" not in html
    assert "externalModRowActions().filter(act => this.isRowActionPinned('mod:' + act.key))" in html
    assert "externalModRowActions().filter(act => !this.isRowActionPinned('mod:' + act.key))" in html

    # 2. Inline .col-actions exposes 打开/关闭, 测速 (with exact tooltip), 编辑, optional pinned Mod actions, 更多 ▾
    actions_start = html.index("<!-- Compact Quick Actions -->")
    actions_end = html.index("<!-- Empty State -->", actions_start)
    actions_block = html[actions_start:actions_end]
    assert 'launchProfile(p)' in actions_block
    assert 'stopProfile(p)' in actions_block
    assert "x-show=\"isRowActionPinned('probe')\"" in actions_block
    assert '@click="probeProfile(p)"' in actions_block
    assert 'title="测速/同步时区与语言"' in actions_block
    assert "x-show=\"isRowActionPinned('edit')\"" in actions_block
    assert '@click="openEditProfile(p)"' in actions_block
    assert 'pinnedModRowActions()' in actions_block
    assert 'openRowMenu($event, p)' in actions_block
    assert actions_block.index('probeProfile(p)') < actions_block.index('openEditProfile(p)') < actions_block.index('openRowMenu($event, p)')

    # 3. rowMenuPopover deduplicates probe/edit when pinned and houses unpinned Mod row actions
    pop_start = html.index('x-ref="rowMenuPopover"')
    pop_end = html.index('<!-- ==================== LIGHTWEIGHT INPUT CONTEXT MENU', pop_start)
    pop_block = html[pop_start:pop_end]
    assert "x-show=\"!isRowActionPinned('probe')\"" in pop_block
    assert "x-show=\"!isRowActionPinned('edit')\"" in pop_block
    assert '扩展面板与操作' in pop_block
    assert 'overflowModRowActions()' in pop_block

    # 4. Column picker dropdown contains 行内快捷按钮 section & reset restores both
    picker_start = html.index('class="col-picker-menu"')
    picker_end = html.index('<!-- Collapsible Inline Mod Workspace Drawer -->', picker_start)
    picker_block = html[picker_start:picker_end]
    assert '行内快捷按钮' in picker_block
    assert 'standardRowActions' in picker_block
    assert "toggleRowActionPinned(sa.key)" in picker_block
    assert "toggleRowActionPinned('mod:' + act.key)" in picker_block
    assert "this.pinnedRowActions = { probe: true, edit: true };" in html

    # 5. CSS keeps default 4 buttons compact on a single line and wraps gracefully on extra pins
    assert ".profiles-table th.col-actions," in css
    assert "min-width: 224px;" in css
    assert ".profiles-table .row-actions.has-extra-pins" in css
    assert "flex-wrap: wrap;" in css
