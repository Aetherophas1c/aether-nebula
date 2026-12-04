"""Comprehensive tests for offline Chromium 158 browsing footprint generator."""

from __future__ import annotations

from datetime import datetime, timezone as dt_timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import uuid
from zoneinfo import ZoneInfo

import pytest

from PrivateBrowserManager.footprint_generator import (
    ALLOWED_INTENSITIES,
    ALLOWED_STYLES,
    BOOKMARK_BAR_UUID,
    MAX_BOOKMARK_BAR_DIRECT_URLS,
    MAX_BOOKMARK_FOLDER_ITEMS,
    MOBILE_BOOKMARKS_UUID,
    OTHER_BOOKMARKS_UUID,
    SUPPORTED_REGIONS,
    SiteEntry,
    TRANSITION_AUTO_BOOKMARK,
    TRANSITION_GENERATED,
    TRANSITION_LINK,
    TRANSITION_TYPED,
    WEBKIT_EPOCH_OFFSET_SECONDS,
    _REGIONAL_SEARCH_QUERIES,
    _REGIONAL_SITES,
    _STYLE_SEARCH_QUERIES,
    _STYLE_SITES,
    _derive_short_title,
    _short_label_for_site,
    compute_bookmarks_checksum,
    detect_region,
    generate_browser_footprint,
    unix_to_webkit_micros,
)


EXPECTED_HISTORY_TABLES = {
    "meta",
    "urls",
    "visits",
    "visit_source",
    "visited_links",
    "keyword_search_terms",
    "segments",
    "segment_usage",
    "downloads",
    "downloads_slices",
    "downloads_url_chains",
    "content_annotations",
    "context_annotations",
    "clusters",
    "clusters_and_visits",
    "cluster_keywords",
    "cluster_visit_duplicates",
    "history_sync_metadata",
    "journeys",
    "journey_collections",
    "journey_collection_items",
    "journey_history_entries",
    "journey_continuation_queries",
    "journey_sync_metadata",
}

EXPECTED_HISTORY_INDEXES = {
    "urls_url_index",
    "visits_url_index",
    "visits_from_index",
    "visits_time_index",
    "visits_originator_id_index",
    "keyword_search_terms_index1",
    "keyword_search_terms_index2",
    "keyword_search_terms_index3",
    "segments_name",
    "segments_url_id",
    "segment_usage_time_slot_segment_id",
    "segments_usage_seg_id",
    "visited_links_index",
    "cluster_keywords_cluster_id_index",
    "clusters_for_visit",
    "journeys_creation_time_idx",
    "journey_history_entries_timestamp_idx",
    "journey_continuation_queries_journey_id_idx",
}


def _collect_bookmark_urls(roots: dict) -> list[str]:
    urls: list[str] = []

    def _walk(node: dict) -> None:
        if node.get("type") == "url":
            urls.append(node["url"])
        for child in node.get("children", []):
            _walk(child)

    for key in ("bookmark_bar", "other", "synced"):
        _walk(roots[key])
    return urls


def _collect_bookmark_nodes(roots: dict) -> list[dict]:
    nodes: list[dict] = []

    def _walk(node: dict) -> None:
        nodes.append(node)
        for child in node.get("children", []):
            _walk(child)

    for key in ("bookmark_bar", "other", "synced"):
        _walk(roots[key])
    return nodes


class TestHelpersAndRegionDetection:
    def test_unix_to_webkit_micros(self) -> None:
        assert unix_to_webkit_micros(0) == WEBKIT_EPOCH_OFFSET_SECONDS * 1_000_000
        assert unix_to_webkit_micros(1700000000) == (1700000000 + 11644473600) * 1_000_000

    @pytest.mark.parametrize(
        ("lang", "tz", "expected"),
        [
            ("en-US", "America/Los_Angeles", "us"),
            ("en-GB", "Europe/London", "gb"),
            ("en-SG", "Asia/Singapore", "sg"),
            ("en-HK", "Asia/Hong_Kong", "hk"),
            ("en-CA", "America/Toronto", "ca"),
            ("en-AU", "Australia/Sydney", "au"),
            ("ja-JP", "Asia/Tokyo", "jp"),
            ("de-DE", "Europe/Berlin", "de"),
            ("fr-FR", "Europe/Paris", "fr"),
            ("zh-TW", "Asia/Taipei", "tw"),
            ("zh-HK", "Asia/Hong_Kong", "tw"),
            ("ko-KR", "Asia/Seoul", "kr"),
            ("en", "Asia/Tokyo", "jp"),
            ("en", "Europe/London", "gb"),
            ("en", "Asia/Singapore", "sg"),
            ("en", "Asia/Hong_Kong", "hk"),
            ("", "Asia/Hong_Kong", "hk"),
            ("en", "America/Vancouver", "ca"),
            ("en", "Australia/Melbourne", "au"),
            ("en", "Europe/Berlin", "de"),
            ("en", "Europe/Paris", "fr"),
            ("en", "Asia/Taipei", "tw"),
            ("en", "Asia/Seoul", "kr"),
            ("", "America/New_York", "us"),
            ("en-NL", "Europe/Amsterdam", "intl"),
            ("en-IE", "Europe/Dublin", "intl"),
            ("en-NZ", "Pacific/Auckland", "intl"),
            ("en", "UTC", "intl"),
            ("en", "Asia/Bangkok", "intl"),
            ("", "", "intl"),
        ],
    )
    def test_detect_region(self, lang: str, tz: str, expected: str) -> None:
        assert detect_region(lang, tz) == expected


class TestChromium158Schemas:
    def test_history_and_top_sites_exact_schema_and_data(self, tmp_path: Path) -> None:
        profile_dir = tmp_path / "prof_us"
        res = generate_browser_footprint(
            profile_dir,
            lang="en-US",
            timezone="America/Los_Angeles",
            fingerprint_seed=10001,
            profile_code="US-01",
            style="dev",
            intensity="standard",
            days=30,
            mode="replace",
            nonce=42,
        )

        assert res["region"] == "us"
        assert res["style"] == "dev"
        assert res["intensity"] == "standard"
        assert 70 <= res["history_visits_added"] <= 110
        assert res["history_urls_added"] >= 10
        assert res["search_terms_added"] >= 1
        assert 10 <= res["bookmarks_added"] <= 14
        assert res["shortcuts_written"] == 6

        history_db = profile_dir / "Default" / "History"
        assert history_db.is_file()
        conn = sqlite3.connect(str(history_db))
        try:
            meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            assert meta["version"] == "70"
            assert meta["last_compatible_version"] == "16"
            assert meta["mmap_status"] == "-1"

            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                if r[0] != "sqlite_sequence"
            }
            assert EXPECTED_HISTORY_TABLES.issubset(tables)

            indexes = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
            }
            assert EXPECTED_HISTORY_INDEXES.issubset(indexes)

            url_cols = [r[1] for r in conn.execute("PRAGMA table_info(urls)").fetchall()]
            assert url_cols == ["id", "url", "title", "visit_count", "typed_count", "last_visit_time", "hidden"]

            visit_cols = [r[1] for r in conn.execute("PRAGMA table_info(visits)").fetchall()]
            assert visit_cols == [
                "id",
                "url",
                "visit_time",
                "from_visit",
                "external_referrer_url",
                "transition",
                "segment_id",
                "visit_duration",
                "incremented_omnibox_typed_score",
                "opener_visit",
                "originator_cache_guid",
                "originator_visit_id",
                "originator_from_visit",
                "originator_opener_visit",
                "is_known_to_sync",
                "consider_for_ntp_most_visited",
                "visited_link_id",
                "app_id",
            ]

            kw_cols = [r[1] for r in conn.execute("PRAGMA table_info(keyword_search_terms)").fetchall()]
            assert kw_cols == ["keyword_id", "url_id", "term", "normalized_term"]

            valid_transitions = {
                TRANSITION_LINK,
                TRANSITION_TYPED,
                TRANSITION_AUTO_BOOKMARK,
                TRANSITION_GENERATED,
            }
            visits = conn.execute(
                "SELECT id, visit_time, transition, consider_for_ntp_most_visited FROM visits ORDER BY id ASC"
            ).fetchall()
            assert len(visits) == res["history_visits_added"]
            now_webkit = unix_to_webkit_micros(datetime.now(dt_timezone.utc).timestamp())
            prev_t = 0
            ntp_flagged = 0
            for _vid, vtime, trans, consider_ntp in visits:
                assert trans in valid_transitions
                assert vtime > prev_t
                assert vtime <= now_webkit
                prev_t = vtime
                if consider_ntp:
                    ntp_flagged += 1
            assert ntp_flagged >= 5

            # visit_source populated with source=0
            vs_rows = conn.execute("SELECT source FROM visit_source").fetchall()
            assert len(vs_rows) == len(visits)
            assert all(r[0] == 0 for r in vs_rows)

            # segments & segment_usage populated
            assert conn.execute("SELECT COUNT(*) FROM segments").fetchone()[0] >= 3
            assert conn.execute("SELECT COUNT(*) FROM segment_usage").fetchone()[0] >= 3

            # keyword_search_terms populated with lowercase normalized_term
            kw_rows = conn.execute("SELECT term, normalized_term FROM keyword_search_terms").fetchall()
            assert len(kw_rows) == res["search_terms_added"]
            for term, norm in kw_rows:
                assert norm == term.strip().lower()
        finally:
            conn.close()

        # Verify Top Sites schema & rows
        top_db = profile_dir / "Default" / "Top Sites"
        assert top_db.is_file()
        tconn = sqlite3.connect(str(top_db))
        try:
            tmeta = dict(tconn.execute("SELECT key, value FROM meta").fetchall())
            assert tmeta["version"] == "5"
            assert tmeta["last_compatible_version"] == "5"
            assert tmeta["mmap_status"] == "-1"

            tcols = [r[1] for r in tconn.execute("PRAGMA table_info(top_sites)").fetchall()]
            assert tcols == ["url", "url_rank", "title"]

            trows = tconn.execute("SELECT url, url_rank, title FROM top_sites ORDER BY url_rank ASC").fetchall()
            assert 4 <= len(trows) <= 8
            assert [r[1] for r in trows] == list(range(len(trows)))
        finally:
            tconn.close()


class TestBookmarksAndPreferences:
    def test_bookmarks_checksum_unicode_and_structure(self, tmp_path: Path) -> None:
        profile_dir = tmp_path / "prof_jp"
        generate_browser_footprint(
            profile_dir,
            lang="ja-JP",
            timezone="Asia/Tokyo",
            fingerprint_seed=777,
            profile_code="JP-01",
            style="general",
            intensity="standard",
            mode="replace",
            nonce=99,
        )
        bm_path = profile_dir / "Default" / "Bookmarks"
        doc = json.loads(bm_path.read_text(encoding="utf-8"))
        assert doc["version"] == 1
        roots = doc["roots"]
        assert roots["bookmark_bar"]["guid"] == BOOKMARK_BAR_UUID
        assert roots["other"]["guid"] == OTHER_BOOKMARKS_UUID
        assert roots["synced"]["guid"] == MOBILE_BOOKMARKS_UUID

        # Independent Chromium MD5 checksum recomputation (UTF-16LE title)
        md5 = hashlib.md5()

        def walk(node: dict) -> None:
            md5.update(node["id"].encode("utf-8"))
            md5.update(node["name"].encode("utf-16-le"))
            if node["type"] == "url":
                md5.update(b"url")
                md5.update(node["url"].encode("utf-8"))
            else:
                md5.update(b"folder")
                for c in node.get("children", []):
                    walk(c)

        for k in ("bookmark_bar", "other", "synced"):
            walk(roots[k])
        assert doc["checksum"] == md5.hexdigest()
        assert doc["checksum"] == compute_bookmarks_checksum(roots)

        # Sequential unique string IDs & valid UUIDs & nested folders
        nodes = _collect_bookmark_nodes(roots)
        ids = [n["id"] for n in nodes]
        assert len(ids) == len(set(ids))
        for n in nodes:
            assert int(n["id"]) >= 1
            parsed_uuid = uuid.UUID(n["guid"])
            assert str(parsed_uuid) == n["guid"]

        bar_folders = [c for c in roots["bookmark_bar"]["children"] if c["type"] == "folder"]
        assert len(bar_folders) >= 1

    def test_preferences_safe_merge_preserves_existing_keys(self, tmp_path: Path) -> None:
        profile_dir = tmp_path / "prof_prefs"
        default_dir = profile_dir / "Default"
        default_dir.mkdir(parents=True, exist_ok=True)
        (default_dir / "Preferences").write_text(
            json.dumps(
                {
                    "intl": {
                        "accept_languages": "ja-JP,ja",
                        "selected_languages": "ja-JP,ja",
                    },
                    "spellcheck": {"dictionaries": ["ja-JP"]},
                    "profile": {"name": "KeepMe"},
                }
            ),
            encoding="utf-8",
        )

        generate_browser_footprint(
            profile_dir,
            lang="ja-JP",
            timezone="Asia/Tokyo",
            fingerprint_seed=555,
            profile_code="JP-PREF",
            intensity="rich",
            mode="replace",
            nonce=7,
        )

        prefs = json.loads((default_dir / "Preferences").read_text(encoding="utf-8"))
        assert prefs["intl"]["accept_languages"] == "ja-JP,ja"
        assert prefs["intl"]["selected_languages"] == "ja-JP,ja"
        assert prefs["spellcheck"]["dictionaries"] == ["ja-JP"]
        assert prefs["profile"]["name"] == "KeepMe"
        assert prefs["bookmark_bar"]["show_on_all_tabs"] is True
        assert prefs["custom_links"]["initialized"] is True
        assert len(prefs["custom_links"]["list"]) == 8
        for item in prefs["custom_links"]["list"]:
            assert item["isMostVisited"] is False
            assert item["url"].startswith("https://")
            assert item["title"]


class TestDiurnalUniquenessAndModes:
    def test_timezone_aware_diurnal_curve_no_3am_spikes(self, tmp_path: Path) -> None:
        tz_name = "Asia/Tokyo"
        profile_dir = tmp_path / "prof_diurnal"
        generate_browser_footprint(
            profile_dir,
            lang="ja-JP",
            timezone=tz_name,
            fingerprint_seed=2026,
            profile_code="JP-DIURNAL",
            intensity="rich",
            days=30,
            mode="replace",
            nonce=12345,
        )

        conn = sqlite3.connect(str(profile_dir / "Default" / "History"))
        try:
            times = [r[0] for r in conn.execute("SELECT visit_time FROM visits").fetchall()]
        finally:
            conn.close()

        assert len(times) >= 160
        tz = ZoneInfo(tz_name)
        hours = [
            datetime.fromtimestamp(t / 1_000_000 - WEBKIT_EPOCH_OFFSET_SECONDS, tz=dt_timezone.utc)
            .astimezone(tz)
            .hour
            for t in times
        ]
        # Zero robotic 00:00-06:59 local-time spikes
        late_night = [h for h in hours if 0 <= h <= 6]
        assert len(late_night) == 0
        # Majority cluster in local daytime/evening windows (09-23)
        active = [h for h in hours if 9 <= h <= 23]
        assert len(active) / len(hours) >= 0.9

    def test_per_profile_uniqueness_and_determinism(self, tmp_path: Path) -> None:
        p1 = tmp_path / "batch_1"
        p2 = tmp_path / "batch_2"
        generate_browser_footprint(p1, fingerprint_seed=1001, profile_code="P01", style="ai", intensity="standard")
        generate_browser_footprint(p2, fingerprint_seed=1002, profile_code="P02", style="ai", intensity="standard")

        bm1 = _collect_bookmark_urls(json.loads((p1 / "Default" / "Bookmarks").read_text(encoding="utf-8"))["roots"])
        bm2 = _collect_bookmark_urls(json.loads((p2 / "Default" / "Bookmarks").read_text(encoding="utf-8"))["roots"])
        assert bm1 != bm2

        sc1 = [
            x["url"]
            for x in json.loads((p1 / "Default" / "Preferences").read_text(encoding="utf-8"))["custom_links"]["list"]
        ]
        sc2 = [
            x["url"]
            for x in json.loads((p2 / "Default" / "Preferences").read_text(encoding="utf-8"))["custom_links"]["list"]
        ]
        assert sc1 != sc2

        # Same seed + code + explicit nonce -> identical bookmark list
        d1 = tmp_path / "det_1"
        d2 = tmp_path / "det_2"
        generate_browser_footprint(d1, fingerprint_seed=88, profile_code="DET", nonce=999, mode="replace")
        generate_browser_footprint(d2, fingerprint_seed=88, profile_code="DET", nonce=999, mode="replace")
        dbm1 = _collect_bookmark_urls(json.loads((d1 / "Default" / "Bookmarks").read_text(encoding="utf-8"))["roots"])
        dbm2 = _collect_bookmark_urls(json.loads((d2 / "Default" / "Bookmarks").read_text(encoding="utf-8"))["roots"])
        assert dbm1 == dbm2

    def test_append_vs_replace_modes(self, tmp_path: Path) -> None:
        profile_dir = tmp_path / "prof_modes"
        r1 = generate_browser_footprint(
            profile_dir,
            lang="en-US",
            timezone="America/New_York",
            fingerprint_seed=11,
            profile_code="M1",
            intensity="light",
            mode="replace",
            nonce=1,
        )
        bm_first = _collect_bookmark_urls(
            json.loads((profile_dir / "Default" / "Bookmarks").read_text(encoding="utf-8"))["roots"]
        )

        # Append mode keeps all previous bookmarks & history visits and adds new ones without duplicating URLs
        r2 = generate_browser_footprint(
            profile_dir,
            lang="en-US",
            timezone="America/New_York",
            fingerprint_seed=11,
            profile_code="M1",
            style="dev",
            intensity="light",
            mode="append",
            nonce=2,
        )
        bm_after_append = _collect_bookmark_urls(
            json.loads((profile_dir / "Default" / "Bookmarks").read_text(encoding="utf-8"))["roots"]
        )
        assert set(bm_first).issubset(set(bm_after_append))
        assert len(bm_after_append) == len(set(bm_after_append))
        assert len(bm_after_append) > len(bm_first)

        conn = sqlite3.connect(str(profile_dir / "Default" / "History"))
        try:
            total_visits = conn.execute("SELECT COUNT(*) FROM visits").fetchone()[0]
        finally:
            conn.close()
        assert total_visits == r1["history_visits_added"] + r2["history_visits_added"]

        # Replace mode cleanly rebuilds history & bookmarks
        r3 = generate_browser_footprint(
            profile_dir,
            lang="de-DE",
            timezone="Europe/Berlin",
            fingerprint_seed=22,
            profile_code="M1",
            style="commerce",
            intensity="light",
            mode="replace",
            nonce=3,
        )
        conn2 = sqlite3.connect(str(profile_dir / "Default" / "History"))
        try:
            replaced_visits = conn2.execute("SELECT COUNT(*) FROM visits").fetchone()[0]
        finally:
            conn2.close()
        assert replaced_visits == r3["history_visits_added"]
        assert r3["region"] == "de"

    def test_all_regions_styles_intensities_and_validation(self, tmp_path: Path) -> None:
        region_pairs = [
            ("en-US", "America/Los_Angeles", "us"),
            ("en-GB", "Europe/London", "gb"),
            ("en-SG", "Asia/Singapore", "sg"),
            ("en-HK", "Asia/Hong_Kong", "hk"),
            ("en-CA", "America/Toronto", "ca"),
            ("en-AU", "Australia/Sydney", "au"),
            ("ja-JP", "Asia/Tokyo", "jp"),
            ("de-DE", "Europe/Berlin", "de"),
            ("fr-FR", "Europe/Paris", "fr"),
            ("zh-TW", "Asia/Taipei", "tw"),
            ("ko-KR", "Asia/Seoul", "kr"),
            ("en-NL", "Europe/Amsterdam", "intl"),
        ]
        assert {r[2] for r in region_pairs} == set(SUPPORTED_REGIONS)

        for idx, (lang, tz, exp_region) in enumerate(region_pairs):
            style = ALLOWED_STYLES[idx % len(ALLOWED_STYLES)]
            intensity = ALLOWED_INTENSITIES[idx % len(ALLOWED_INTENSITIES)]
            out = generate_browser_footprint(
                tmp_path / f"reg_{exp_region}",
                lang=lang,
                timezone=tz,
                fingerprint_seed=100 + idx,
                profile_code=f"R-{exp_region}",
                style=style,
                intensity=intensity,
                days=14,
                mode="replace",
                nonce=idx + 10,
            )
            assert out["region"] == exp_region
            assert out["history_visits_added"] >= 25
            assert out["bookmarks_added"] >= 6
            assert out["shortcuts_written"] in (4, 6, 8)
            assert out["top_sites_written"] == out["shortcuts_written"]

        # Clamping & invalid parameters
        clamped = generate_browser_footprint(
            tmp_path / "clamped",
            days=999,
            include_history=False,
            include_bookmarks=False,
            include_shortcuts=True,
            nonce=5,
        )
        assert clamped["days"] == 180
        assert clamped["history_visits_added"] == 0
        assert clamped["bookmarks_added"] == 0
        assert clamped["shortcuts_written"] == 6
        assert clamped["top_sites_written"] == 6
        assert not (tmp_path / "clamped" / "Default" / "History").exists()
        assert not (tmp_path / "clamped" / "Default" / "Bookmarks").exists()
        assert (tmp_path / "clamped" / "Default" / "Top Sites").is_file()

        with pytest.raises(ValueError):
            generate_browser_footprint(tmp_path / "bad1", style="invalid")
        with pytest.raises(ValueError):
            generate_browser_footprint(tmp_path / "bad2", intensity="extreme")
        with pytest.raises(ValueError):
            generate_browser_footprint(tmp_path / "bad3", mode="overwrite")


class TestOverhaulInvariants:
    @pytest.mark.parametrize(
        ("intensity", "direct_bounds", "folder_bounds"),
        [
            ("light", (3, 4), (0, 1)),
            ("standard", (4, 5), (1, 2)),
            ("rich", (5, 6), (2, 3)),
        ],
    )
    def test_bookmark_bar_no_single_item_folders_and_bounded_counts(
        self,
        tmp_path: Path,
        intensity: str,
        direct_bounds: tuple[int, int],
        folder_bounds: tuple[int, int],
    ) -> None:
        # Stress across multiple seeds and styles
        for idx, style in enumerate(ALLOWED_STYLES):
            for seed_offset in range(4):
                pdir = tmp_path / f"bar_{intensity}_{style}_{seed_offset}"
                generate_browser_footprint(
                    pdir,
                    lang="en-US",
                    timezone="America/Los_Angeles",
                    fingerprint_seed=500 + idx * 10 + seed_offset,
                    profile_code=f"B-{intensity}-{idx}-{seed_offset}",
                    style=style,
                    intensity=intensity,
                    days=30,
                    mode="replace",
                    nonce=100 + idx * 10 + seed_offset,
                )
                doc = json.loads((pdir / "Default" / "Bookmarks").read_text(encoding="utf-8"))
                assert doc["checksum"] == compute_bookmarks_checksum(doc["roots"])

                bar_children = doc["roots"]["bookmark_bar"]["children"]
                direct_urls = [c for c in bar_children if c["type"] == "url"]
                bar_folders = [c for c in bar_children if c["type"] == "folder"]

                assert direct_bounds[0] <= len(direct_urls) <= direct_bounds[1]
                assert folder_bounds[0] <= len(bar_folders) <= folder_bounds[1]
                for folder in bar_folders:
                    assert len(folder["children"]) >= 2, (
                        f"Single-item folder created: {folder['name']} ({intensity}/{style})"
                    )
                    assert len(folder["children"]) <= MAX_BOOKMARK_FOLDER_ITEMS

    @pytest.mark.parametrize(
        ("intensity", "max_folders"),
        [("light", 1), ("standard", 2), ("rich", 3)],
    )
    def test_repeated_append_never_explodes_bookmark_bar(
        self,
        tmp_path: Path,
        intensity: str,
        max_folders: int,
    ) -> None:
        pdir = tmp_path / f"rep_append_{intensity}"
        for step, style in enumerate(["general", "dev", "ai", "commerce", "general"]):
            generate_browser_footprint(
                pdir,
                lang="en-SG",
                timezone="Asia/Singapore",
                fingerprint_seed=300 + step,
                profile_code=f"REP-{intensity}",
                style=style,
                intensity=intensity,
                days=30,
                mode="append",
                nonce=700 + step,
            )
            doc = json.loads((pdir / "Default" / "Bookmarks").read_text(encoding="utf-8"))
            assert doc["checksum"] == compute_bookmarks_checksum(doc["roots"])

            bar_children = doc["roots"]["bookmark_bar"]["children"]
            direct_urls = [c for c in bar_children if c["type"] == "url"]
            bar_folders = [c for c in bar_children if c["type"] == "folder"]

            assert len(direct_urls) <= MAX_BOOKMARK_BAR_DIRECT_URLS
            assert len(bar_folders) <= max_folders
            for folder in bar_folders:
                assert 2 <= len(folder["children"]) <= MAX_BOOKMARK_FOLDER_ITEMS

            all_urls = _collect_bookmark_urls(doc["roots"])
            assert len(all_urls) == len(set(all_urls))

    def test_short_titles_catalog_and_surface_separation(self, tmp_path: Path) -> None:
        # Every SiteEntry in all regional & style catalogs has a clean short_title <= 20 chars
        for region, entries in _REGIONAL_SITES.items():
            assert len(entries) >= 15, f"Region {region} pool too small"
            for entry in entries:
                assert entry.short_title, f"Missing short_title for {region}:{entry.url}"
                assert len(entry.short_title) <= 20, f"Too long short_title: {entry.short_title!r}"
                assert _short_label_for_site(entry) == entry.short_title

        for style, entries in _STYLE_SITES.items():
            for entry in entries:
                assert entry.short_title, f"Missing short_title for {style}:{entry.url}"
                assert len(entry.short_title) <= 20, f"Too long short_title: {entry.short_title!r}"
                assert _short_label_for_site(entry) == entry.short_title

        # Fallback derivation strips trailing subtitles cleanly
        assert _derive_short_title("The New York Times - Breaking News, World", "https://www.nytimes.com/") == "The New York Times"
        assert _derive_short_title("Best Buy | Official Online Store", "https://www.bestbuy.com/") == "Best Buy"
        assert _derive_short_title("Target : Expect More. Pay Less.", "https://www.target.com/") == "Target"
        assert _derive_short_title("Zenn｜エンジニアのための情報共有コミュニティ", "https://zenn.dev/") == "Zenn"
        assert _derive_short_title("Home - BBC News", "https://www.bbc.co.uk/news") == "BBC News"
        assert _derive_short_title("", "https://www.example.org/docs") == "example.org"
        fallback_entry = SiteEntry("https://example.com/", "Example Site — Full Subtitle Here", "tools")
        assert _short_label_for_site(fallback_entry) == "Example Site"

        # Verify History keeps full titles while Bookmarks, Top Sites & custom_links use short titles
        pdir = tmp_path / "short_vs_full"
        generate_browser_footprint(
            pdir,
            lang="en-US",
            timezone="America/Los_Angeles",
            fingerprint_seed=4242,
            profile_code="SHORT-01",
            style="dev",
            intensity="rich",
            days=30,
            mode="replace",
            nonce=888,
        )

        # Build map of catalog URL -> (full_title, short_title)
        catalog_map: dict[str, tuple[str, str]] = {}
        for group in (_REGIONAL_SITES["us"], _STYLE_SITES["dev"]):
            for e in group:
                catalog_map[e.url.rstrip("/").lower()] = (e.title, e.short_title)

        # History MUST retain full authentic entry.title
        hconn = sqlite3.connect(str(pdir / "Default" / "History"))
        try:
            hrows = hconn.execute("SELECT url, title FROM urls").fetchall()
        finally:
            hconn.close()
        matched_long_history = 0
        for url, title in hrows:
            norm = url.rstrip("/").lower()
            if norm in catalog_map:
                full_t, short_t = catalog_map[norm]
                assert title == full_t
                if full_t != short_t:
                    matched_long_history += 1
        assert matched_long_history >= 5

        # Bookmarks MUST use concise short_title
        bdoc = json.loads((pdir / "Default" / "Bookmarks").read_text(encoding="utf-8"))
        url_nodes = [n for n in _collect_bookmark_nodes(bdoc["roots"]) if n["type"] == "url"]
        assert url_nodes
        for node in url_nodes:
            assert len(node["name"]) <= 22
            norm = node["url"].rstrip("/").lower()
            if norm in catalog_map:
                assert node["name"] == catalog_map[norm][1]

        # Top Sites MUST use concise short_title
        tconn = sqlite3.connect(str(pdir / "Default" / "Top Sites"))
        try:
            trows = tconn.execute("SELECT url, title FROM top_sites ORDER BY url_rank ASC").fetchall()
        finally:
            tconn.close()
        assert len(trows) == 8
        for url, title in trows:
            assert len(title) <= 22
            norm = url.rstrip("/").lower()
            if norm in catalog_map:
                assert title == catalog_map[norm][1]

        # Preferences custom_links.list MUST use concise short_title
        prefs = json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))
        assert len(prefs["custom_links"]["list"]) == 8
        for item in prefs["custom_links"]["list"]:
            assert len(item["title"]) <= 22
            norm = item["url"].rstrip("/").lower()
            if norm in catalog_map:
                assert item["title"] == catalog_map[norm][1]

    def test_bookmark_causality_history_coupling_unvisited_and_bak_cleanup(self, tmp_path: Path) -> None:
        pdir = tmp_path / "causality"
        default_dir = pdir / "Default"
        default_dir.mkdir(parents=True, exist_ok=True)
        stale_bak = default_dir / "Bookmarks.bak"
        stale_bak.write_text('{"stale": true}', encoding="utf-8")

        before_us = unix_to_webkit_micros(datetime.now(dt_timezone.utc).timestamp())
        generate_browser_footprint(
            pdir,
            lang="en-US",
            timezone="America/New_York",
            fingerprint_seed=9001,
            profile_code="CAUSAL-1",
            style="ai",
            intensity="rich",
            days=30,
            mode="replace",
            nonce=321,
        )
        after_us = unix_to_webkit_micros(datetime.now(dt_timezone.utc).timestamp())

        # Stale Bookmarks.bak MUST be deleted in replace mode
        assert not stale_bak.exists()

        # Load History min/max visit times per normalized URL
        hconn = sqlite3.connect(str(default_dir / "History"))
        try:
            history_bounds: dict[str, tuple[int, int]] = {}
            for url, min_t, max_t in hconn.execute(
                """
                SELECT u.url, MIN(v.visit_time), MAX(v.visit_time)
                FROM urls u JOIN visits v ON v.url = u.id
                GROUP BY u.id
                """
            ).fetchall():
                history_bounds[str(url).rstrip("/").lower()] = (int(min_t), int(max_t))
        finally:
            hconn.close()

        doc = json.loads((default_dir / "Bookmarks").read_text(encoding="utf-8"))
        roots = doc["roots"]

        # Check strict causality on every subfolder and non-empty root
        for root_key in ("bookmark_bar", "other"):
            root = roots[root_key]
            children = root["children"]
            if not children:
                continue
            r_added = int(root["date_added"])
            r_mod = int(root["date_modified"])
            assert r_added <= min(int(c["date_added"]) for c in children)
            assert r_mod < before_us  # never blindly overwritten with now_utc
            max_child_ts = max(
                max(int(c["date_added"]), int(c.get("date_modified") or "0"))
                for c in children
            )
            assert r_mod == max(r_added, max_child_ts)

        bar_folders = [c for c in roots["bookmark_bar"]["children"] if c["type"] == "folder"]
        assert len(bar_folders) >= 2
        for folder in bar_folders:
            f_added = int(folder["date_added"])
            f_mod = int(folder["date_modified"])
            c_added_vals = [int(c["date_added"]) for c in folder["children"]]
            assert f_added <= min(c_added_vals)
            assert f_mod == max(f_added, max(c_added_vals))
            assert f_mod < before_us

        # Check History coupling & timestamp alignment on visited bookmarks
        url_nodes = [n for n in _collect_bookmark_nodes(roots) if n["type"] == "url"]
        visited_bm_count = 0
        for node in url_nodes:
            norm = node["url"].rstrip("/").lower()
            n_added = int(node["date_added"])
            n_used = int(node["date_last_used"])
            if norm in history_bounds:
                visited_bm_count += 1
                _earliest_v, latest_v = history_bounds[norm]
                assert n_added <= latest_v
                assert n_used == latest_v
                assert n_added <= n_used <= after_us
        assert visited_bm_count >= len(url_nodes) // 2

        # Unvisited bookmarks (include_history=False): ~50% keep date_last_used == "0",
        # others have date_added <= date_last_used < now
        unvisited_dir = tmp_path / "unvisited_bm"
        now_before_unv = unix_to_webkit_micros(datetime.now(dt_timezone.utc).timestamp())
        generate_browser_footprint(
            unvisited_dir,
            lang="en-GB",
            timezone="Europe/London",
            fingerprint_seed=717,
            profile_code="UNV-1",
            style="general",
            intensity="rich",
            days=30,
            include_history=False,
            include_bookmarks=True,
            include_shortcuts=False,
            mode="replace",
            nonce=55,
        )
        udoc = json.loads((unvisited_dir / "Default" / "Bookmarks").read_text(encoding="utf-8"))
        u_nodes = [n for n in _collect_bookmark_nodes(udoc["roots"]) if n["type"] == "url"]
        zero_used = [n for n in u_nodes if n["date_last_used"] == "0"]
        nonzero_used = [n for n in u_nodes if n["date_last_used"] != "0"]
        assert len(zero_used) >= 1
        assert len(nonzero_used) >= 1
        zero_ratio = len(zero_used) / len(u_nodes)
        assert 0.30 <= zero_ratio <= 0.70
        for node in nonzero_used:
            assert int(node["date_added"]) <= int(node["date_last_used"]) < now_before_unv

        # Zero-addition append call MUST NOT mutate date_modified on roots or folders
        # First exhaust all bookmarkable URLs for a single region+style by appending twice with rich
        exhaust_dir = tmp_path / "exhaust_append"
        for step in range(4):
            generate_browser_footprint(
                exhaust_dir,
                lang="en-GB",
                timezone="Europe/London",
                fingerprint_seed=606,
                profile_code="EXH",
                style="general",
                intensity="rich",
                include_history=False,
                include_bookmarks=True,
                include_shortcuts=False,
                mode="append",
                nonce=10 + step,
            )
        before_doc = json.loads((exhaust_dir / "Default" / "Bookmarks").read_text(encoding="utf-8"))
        res_zero = generate_browser_footprint(
            exhaust_dir,
            lang="en-GB",
            timezone="Europe/London",
            fingerprint_seed=606,
            profile_code="EXH",
            style="general",
            intensity="rich",
            include_history=False,
            include_bookmarks=True,
            include_shortcuts=False,
            mode="append",
            nonce=999,
        )
        assert res_zero["bookmarks_added"] == 0
        after_doc = json.loads((exhaust_dir / "Default" / "Bookmarks").read_text(encoding="utf-8"))
        assert after_doc["roots"]["bookmark_bar"]["date_modified"] == before_doc["roots"]["bookmark_bar"]["date_modified"]
        assert after_doc["roots"]["other"]["date_modified"] == before_doc["roots"]["other"]["date_modified"]
        assert after_doc == before_doc

    def test_top_sites_decoupling_ntp_prefs_and_show_bookmark_bar(self, tmp_path: Path) -> None:
        # Case 1: include_history=False, include_shortcuts=True -> Top Sites + NTP prefs created
        p_sc_only = tmp_path / "shortcuts_only"
        res1 = generate_browser_footprint(
            p_sc_only,
            lang="en-CA",
            timezone="America/Toronto",
            fingerprint_seed=1234,
            profile_code="SC-1",
            style="general",
            intensity="standard",
            include_history=False,
            include_bookmarks=False,
            include_shortcuts=True,
            mode="replace",
            nonce=12,
        )
        assert res1["region"] == "ca"
        assert res1["shortcuts_written"] == 6
        assert res1["top_sites_written"] == 6
        assert res1["show_bookmark_bar"] is None
        assert not (p_sc_only / "Default" / "History").exists()
        assert not (p_sc_only / "Default" / "Bookmarks").exists()
        assert (p_sc_only / "Default" / "Top Sites").is_file()

        tconn = sqlite3.connect(str(p_sc_only / "Default" / "Top Sites"))
        try:
            trows = tconn.execute("SELECT url, url_rank, title FROM top_sites ORDER BY url_rank ASC").fetchall()
        finally:
            tconn.close()
        assert len(trows) == 6
        assert [r[1] for r in trows] == list(range(6))
        assert all(len(r[2]) <= 22 for r in trows)

        prefs1 = json.loads((p_sc_only / "Default" / "Preferences").read_text(encoding="utf-8"))
        assert "bookmark_bar" not in prefs1
        assert prefs1["custom_links"]["initialized"] is True
        assert len(prefs1["custom_links"]["list"]) == 6
        assert prefs1["ntp"]["shortcust_visible"] is True
        assert prefs1["ntp"]["custom_links_visible"] is True
        assert prefs1["ntp"]["personal_shortcuts_visible"] is True
        assert prefs1["ntp"]["enterprise_shortcuts_visible"] is False

        # Case 2: include_shortcuts=False -> Top Sites NOT created & custom_links/ntp NOT written
        p_no_sc = tmp_path / "no_shortcuts"
        res2 = generate_browser_footprint(
            p_no_sc,
            lang="en-AU",
            timezone="Australia/Sydney",
            fingerprint_seed=1235,
            profile_code="NOSC-1",
            style="dev",
            intensity="standard",
            include_history=True,
            include_bookmarks=True,
            include_shortcuts=False,
            mode="replace",
            nonce=13,
        )
        assert res2["region"] == "au"
        assert res2["shortcuts_written"] == 0
        assert res2["top_sites_written"] == 0
        assert res2["show_bookmark_bar"] is True
        assert (p_no_sc / "Default" / "History").is_file()
        assert (p_no_sc / "Default" / "Bookmarks").is_file()
        assert not (p_no_sc / "Default" / "Top Sites").exists()
        prefs2 = json.loads((p_no_sc / "Default" / "Preferences").read_text(encoding="utf-8"))
        assert prefs2["bookmark_bar"]["show_on_all_tabs"] is True
        assert "custom_links" not in prefs2
        assert "ntp" not in prefs2

        # Case 3: show_bookmark_bar=False overrides even when include_bookmarks=True
        p_hide_bar = tmp_path / "hide_bar"
        res3 = generate_browser_footprint(
            p_hide_bar,
            lang="en-US",
            timezone="America/Los_Angeles",
            fingerprint_seed=1236,
            profile_code="HIDE-1",
            include_history=False,
            include_bookmarks=True,
            include_shortcuts=False,
            show_bookmark_bar=False,
            mode="replace",
            nonce=14,
        )
        assert res3["show_bookmark_bar"] is False
        prefs3 = json.loads((p_hide_bar / "Default" / "Preferences").read_text(encoding="utf-8"))
        assert prefs3["bookmark_bar"]["show_on_all_tabs"] is False

    def test_expanded_regions_no_us_only_leakage_and_no_stale_static_text(self, tmp_path: Path) -> None:
        us_only_domains = ("target.com", "bestbuy.com", "zillow.com", "costco.com")
        us_only_names = ("target", "best buy", "zillow", "costco")

        non_us_cases = [
            ("en-SG", "Asia/Singapore", "sg"),
            ("en-HK", "Asia/Hong_Kong", "hk"),
            ("en-CA", "America/Toronto", "ca"),
            ("en-AU", "Australia/Sydney", "au"),
            ("en-NL", "Europe/Amsterdam", "intl"),
        ]
        for idx, (lang, tz, exp_region) in enumerate(non_us_cases):
            assert detect_region(lang, tz) == exp_region
            # Verify regional catalog itself has zero US-only domains/names
            for entry in _REGIONAL_SITES[exp_region]:
                url_l = entry.url.lower()
                title_l = entry.title.lower()
                short_l = entry.short_title.lower()
                assert not any(d in url_l for d in us_only_domains)
                assert not any(n in title_l or n in short_l for n in us_only_names)

            # Verify full generated footprint has zero US-only domains
            pdir = tmp_path / f"no_us_{exp_region}"
            res = generate_browser_footprint(
                pdir,
                lang=lang,
                timezone=tz,
                fingerprint_seed=800 + idx,
                profile_code=f"NOUS-{exp_region}",
                style="general",
                intensity="rich",
                days=30,
                mode="replace",
                nonce=80 + idx,
            )
            assert res["region"] == exp_region

            hconn = sqlite3.connect(str(pdir / "Default" / "History"))
            try:
                hist_urls = [r[0].lower() for r in hconn.execute("SELECT url FROM urls").fetchall()]
            finally:
                hconn.close()
            bm_urls = [
                u.lower()
                for u in _collect_bookmark_urls(
                    json.loads((pdir / "Default" / "Bookmarks").read_text(encoding="utf-8"))["roots"]
                )
            ]
            sc_urls = [
                x["url"].lower()
                for x in json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))["custom_links"]["list"]
            ]
            for url in hist_urls + bm_urls + sc_urls:
                assert not any(d in url for d in us_only_domains), (
                    f"US-only domain leaked into region {exp_region}: {url}"
                )

        # No hardcoded "2026" in search query templates; {year} formats dynamically
        for region, queries in _REGIONAL_SEARCH_QUERIES.items():
            for q in queries:
                assert "2026" not in q, f"Hardcoded 2026 in _REGIONAL_SEARCH_QUERIES[{region!r}]: {q!r}"
        for style, queries in _STYLE_SEARCH_QUERIES.items():
            for q in queries:
                assert "2026" not in q, f"Hardcoded 2026 in _STYLE_SEARCH_QUERIES[{style!r}]: {q!r}"

        # No stale "3.12 Documentation" anywhere in site catalogs
        for group in (_REGIONAL_SITES, _STYLE_SITES):
            for entries in group.values():
                for entry in entries:
                    assert "3.12 Documentation" not in entry.title
                    for _su, st in entry.subpages:
                        assert "3.12 Documentation" not in st
        py_entries = [e for e in _STYLE_SITES["dev"] if e.url == "https://docs.python.org/3/"]
        assert len(py_entries) == 1
        assert py_entries[0].title == "Python Documentation"
        assert py_entries[0].short_title == "Python Docs"

        # Verify dynamic current-year formatting in generated History keyword_search_terms
        p_year = tmp_path / "dyn_year"
        generate_browser_footprint(
            p_year,
            lang="en-US",
            timezone="America/Los_Angeles",
            fingerprint_seed=7777,
            profile_code="YR-1",
            style="general",
            intensity="rich",
            days=30,
            mode="replace",
            nonce=404,
        )
        yconn = sqlite3.connect(str(p_year / "Default" / "History"))
        try:
            terms = [r[0] for r in yconn.execute("SELECT term FROM keyword_search_terms").fetchall()]
        finally:
            yconn.close()
        assert terms
        assert all("{year}" not in t for t in terms)
        current_year = str(datetime.now(dt_timezone.utc).year)
        year_terms = [t for t in terms if current_year in t]
        assert len(year_terms) >= 1
