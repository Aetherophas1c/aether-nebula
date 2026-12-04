"""Pure offline realistic Chromium 158 browsing footprint generator.

Synthesizes natural browsing history (``Default/History``), Top Sites
(``Default/Top Sites``), structured Bookmarks with verified Chromium MD5
checksums (``Default/Bookmarks``), and NTP shortcuts / bookmark-bar preferences
(``Default/Preferences``) strictly aligned to Chromium ``158.0.8127.36`` SQLite
schemas without making any network requests.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as dt_timezone
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import sqlite3
from typing import Any
from urllib.parse import quote_plus, urlsplit
import uuid
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


WEBKIT_EPOCH_OFFSET_SECONDS: int = 11644473600

# Chromium PageTransition core types + CHAIN_START (0x10000000) | CHAIN_END (0x20000000)
TRANSITION_CHAIN_START: int = 0x10000000
TRANSITION_CHAIN_END: int = 0x20000000
TRANSITION_CHAIN_MASK: int = TRANSITION_CHAIN_START | TRANSITION_CHAIN_END
TRANSITION_LINK: int = 0 | TRANSITION_CHAIN_MASK           # 805306368
TRANSITION_TYPED: int = 1 | TRANSITION_CHAIN_MASK          # 805306369
TRANSITION_AUTO_BOOKMARK: int = 2 | TRANSITION_CHAIN_MASK  # 805306370
TRANSITION_GENERATED: int = 5 | TRANSITION_CHAIN_MASK      # 805306373

# Permanent Chromium bookmark root UUIDs (components/bookmarks/browser/bookmark_uuids.cc)
BOOKMARK_BAR_UUID: str = "0bc5d13f-2cba-5d74-951f-3f233fe6c908"
OTHER_BOOKMARKS_UUID: str = "82b081ec-3dd3-529c-8475-ab6c344590dd"
MOBILE_BOOKMARKS_UUID: str = "4cf2e351-0e85-532b-bb37-df045d8f8d0f"

ALLOWED_STYLES: tuple[str, ...] = ("general", "dev", "ai", "commerce")
ALLOWED_INTENSITIES: tuple[str, ...] = ("light", "standard", "rich")
ALLOWED_MODES: tuple[str, ...] = ("append", "replace")
SUPPORTED_REGIONS: tuple[str, ...] = (
    "us",
    "gb",
    "sg",
    "hk",
    "ca",
    "au",
    "jp",
    "de",
    "fr",
    "tw",
    "kr",
    "intl",
)

_INTENSITY_CONFIG: dict[str, dict[str, tuple[int, int] | int]] = {
    "light": {
        "visits": (25, 40),
        "bookmarks": (6, 8),
        "shortcuts": 4,
        "bar_direct": (3, 4),
        "bar_folders": (0, 1),
    },
    "standard": {
        "visits": (70, 110),
        "bookmarks": (10, 14),
        "shortcuts": 6,
        "bar_direct": (4, 5),
        "bar_folders": (1, 2),
    },
    "rich": {
        "visits": (160, 240),
        "bookmarks": (16, 22),
        "shortcuts": 8,
        "bar_direct": (5, 6),
        "bar_folders": (2, 3),
    },
}

MAX_BOOKMARK_BAR_DIRECT_URLS: int = 6
MAX_BOOKMARK_FOLDER_ITEMS: int = 8

# Verbatim Chromium 158.0.8127.36 Default/History SQLite schema (version=70)
HISTORY_SCHEMA_SQL: str = """
CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE IF NOT EXISTS urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE IF NOT EXISTS visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER,originator_from_visit INTEGER,originator_opener_visit INTEGER,is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,consider_for_ntp_most_visited BOOLEAN DEFAULT FALSE NOT NULL,visited_link_id INTEGER DEFAULT 0 NOT NULL,app_id TEXT);
CREATE TABLE IF NOT EXISTS visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS visits_url_index ON visits (url);
CREATE INDEX IF NOT EXISTS visits_from_index ON visits (from_visit);
CREATE INDEX IF NOT EXISTS visits_time_index ON visits (visit_time);
CREATE INDEX IF NOT EXISTS visits_originator_id_index ON visits (originator_visit_id);
CREATE TABLE IF NOT EXISTS keyword_search_terms (keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL);
CREATE INDEX IF NOT EXISTS keyword_search_terms_index1 ON keyword_search_terms (keyword_id, normalized_term);
CREATE INDEX IF NOT EXISTS keyword_search_terms_index2 ON keyword_search_terms (url_id);
CREATE INDEX IF NOT EXISTS keyword_search_terms_index3 ON keyword_search_terms (term);
CREATE TABLE IF NOT EXISTS downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,embedder_download_data VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,by_web_app_id VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE IF NOT EXISTS downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index) );
CREATE TABLE IF NOT EXISTS downloads_slices (download_id INTEGER NOT NULL,offset INTEGER NOT NULL,received_bytes INTEGER NOT NULL,finished INTEGER NOT NULL DEFAULT 0,PRIMARY KEY (download_id, offset) );
CREATE TABLE IF NOT EXISTS segments (id INTEGER PRIMARY KEY,name VARCHAR,url_id INTEGER NON NULL);
CREATE INDEX IF NOT EXISTS segments_name ON segments(name);
CREATE INDEX IF NOT EXISTS segments_url_id ON segments(url_id);
CREATE TABLE IF NOT EXISTS segment_usage (id INTEGER PRIMARY KEY,segment_id INTEGER NOT NULL,time_slot INTEGER NOT NULL,visit_count INTEGER DEFAULT 0 NOT NULL);
CREATE INDEX IF NOT EXISTS segment_usage_time_slot_segment_id ON segment_usage(time_slot, segment_id);
CREATE INDEX IF NOT EXISTS segments_usage_seg_id ON segment_usage(segment_id);
CREATE TABLE IF NOT EXISTS content_annotations(visit_id INTEGER PRIMARY KEY,visibility_score NUMERIC,floc_protected_score NUMERIC,categories VARCHAR,page_topics_model_version INTEGER,annotation_flags INTEGER NOT NULL,entities VARCHAR,related_searches VARCHAR,search_normalized_url VARCHAR,search_terms LONGVARCHAR,alternative_title VARCHAR,page_language VARCHAR,password_state INTEGER DEFAULT 0 NOT NULL,has_url_keyed_image BOOLEAN NOT NULL);
CREATE TABLE IF NOT EXISTS context_annotations(visit_id INTEGER PRIMARY KEY,context_annotation_flags INTEGER NOT NULL,duration_since_last_visit INTEGER,page_end_reason INTEGER,total_foreground_duration INTEGER,browser_type INTEGER DEFAULT 0 NOT NULL,window_id INTEGER DEFAULT -1 NOT NULL,tab_id INTEGER DEFAULT -1 NOT NULL,task_id INTEGER DEFAULT -1 NOT NULL,root_task_id INTEGER DEFAULT -1 NOT NULL,parent_task_id INTEGER DEFAULT -1 NOT NULL,response_code INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE IF NOT EXISTS clusters(cluster_id INTEGER PRIMARY KEY AUTOINCREMENT,should_show_on_prominent_ui_surfaces BOOLEAN NOT NULL,label VARCHAR NOT NULL,raw_label VARCHAR NOT NULL,triggerability_calculated BOOLEAN NOT NULL,originator_cache_guid TEXT NOT NULL,originator_cluster_id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS clusters_and_visits(cluster_id INTEGER NOT NULL,visit_id INTEGER NOT NULL,score NUMERIC DEFAULT 0 NOT NULL,engagement_score NUMERIC DEFAULT 0 NOT NULL,url_for_deduping LONGVARCHAR NOT NULL,normalized_url LONGVARCHAR NOT NULL,url_for_display LONGVARCHAR NOT NULL,interaction_state INTEGER DEFAULT 0 NOT NULL,PRIMARY KEY(cluster_id,visit_id))WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS clusters_for_visit ON clusters_and_visits(visit_id);
CREATE TABLE IF NOT EXISTS cluster_keywords(cluster_id INTEGER NOT NULL,keyword VARCHAR NOT NULL,type INTEGER NOT NULL,score NUMERIC NOT NULL,collections VARCHAR NOT NULL);
CREATE INDEX IF NOT EXISTS cluster_keywords_cluster_id_index ON cluster_keywords(cluster_id);
CREATE TABLE IF NOT EXISTS cluster_visit_duplicates(visit_id INTEGER NOT NULL,duplicate_visit_id INTEGER NOT NULL,PRIMARY KEY(visit_id,duplicate_visit_id))WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS visited_links(id INTEGER PRIMARY KEY AUTOINCREMENT,link_url_id INTEGER NOT NULL,top_level_url LONGVARCHAR NOT NULL,frame_url LONGVARCHAR NOT NULL,visit_count INTEGER DEFAULT 0 NOT NULL);
CREATE INDEX IF NOT EXISTS visited_links_index ON visited_links (link_url_id, top_level_url, frame_url);
CREATE TABLE IF NOT EXISTS history_sync_metadata (storage_key INTEGER PRIMARY KEY NOT NULL, value BLOB);
CREATE TABLE IF NOT EXISTS journeys (journey_id TEXT PRIMARY KEY NOT NULL, title TEXT NOT NULL, emoji TEXT, overview TEXT, short_overview TEXT, creation_time_micros INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS journeys_creation_time_idx ON journeys (creation_time_micros);
CREATE TABLE IF NOT EXISTS journey_history_entries (journey_id TEXT NOT NULL, visit_timestamp_micros INTEGER NOT NULL, PRIMARY KEY (journey_id, visit_timestamp_micros)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS journey_history_entries_timestamp_idx ON journey_history_entries (visit_timestamp_micros);
CREATE TABLE IF NOT EXISTS journey_continuation_queries (id INTEGER PRIMARY KEY, journey_id TEXT NOT NULL, title TEXT NOT NULL, prompt TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS journey_continuation_queries_journey_id_idx ON journey_continuation_queries (journey_id);
CREATE TABLE IF NOT EXISTS journey_collections (journey_id TEXT NOT NULL, position INTEGER NOT NULL, title TEXT NOT NULL, PRIMARY KEY (journey_id, position)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS journey_collection_items (journey_id TEXT NOT NULL, collection_position INTEGER NOT NULL, item_position INTEGER NOT NULL, visit_timestamp_micros INTEGER NOT NULL, PRIMARY KEY (journey_id, collection_position, item_position)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS journey_sync_metadata (storage_key TEXT PRIMARY KEY NOT NULL, value BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS urls_url_index ON urls (url);
"""

# Verbatim Chromium 158.0.8127.36 Default/Top Sites SQLite schema (version=5)
TOP_SITES_SCHEMA_SQL: str = """
CREATE TABLE IF NOT EXISTS meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE IF NOT EXISTS top_sites(url TEXT NOT NULL PRIMARY KEY,url_rank INTEGER NOT NULL,title TEXT NOT NULL);
"""


@dataclass(frozen=True)
class SiteEntry:
    """Offline catalog entry representing a realistic website and optional subpages."""

    url: str
    title: str
    category: str  # "work", "tools", "news", "shopping", "dev", "ai", "life"
    subpages: tuple[tuple[str, str], ...] = ()
    bookmarkable: bool = True
    shortcut_eligible: bool = True
    short_title: str = ""


_TITLE_SUBTITLE_SEPARATORS: tuple[str, ...] = (
    " - ",
    " | ",
    " : ",
    " — ",
    " – ",
    "｜",
    " · ",
    "――",
    ": ",
)
_GENERIC_TITLE_PREFIXES: frozenset[str] = frozenset({"home", "index", "welcome", "main", "top"})


def _derive_short_title(title: str, url: str = "") -> str:
    """Derive a concise UI label (<= 20 chars) by stripping subtitles or falling back to host."""
    cleaned = " ".join(str(title or "").strip().split())
    if cleaned:
        best = cleaned
        for sep in _TITLE_SUBTITLE_SEPARATORS:
            if sep in best:
                left, right = best.split(sep, 1)
                left_s = left.strip(" 【】[]()·-:|—–")
                right_s = right.strip(" 【】[]()·-:|—–")
                if left_s and left_s.lower() not in _GENERIC_TITLE_PREFIXES:
                    best = left_s
                elif right_s:
                    best = right_s
        if len(best) > 20 and ", " in best:
            candidate = best.split(", ", 1)[0].strip()
            if candidate:
                best = candidate
        if len(best) > 20 and ". " in best:
            candidate = best.split(". ", 1)[0].strip()
            if candidate:
                best = candidate
        if len(best) > 20:
            words = best.split()
            if len(words) > 1:
                acc = words[0]
                for word in words[1:]:
                    if len(acc) + 1 + len(word) <= 20:
                        acc = f"{acc} {word}"
                    else:
                        break
                best = acc
            if len(best) > 20:
                best = best[:20].rstrip(" -:|—–,.")
        if best:
            return best

    parsed = urlsplit(str(url or ""))
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host:
        return host[:20]
    return "Site"


def _short_label_for_site(entry: SiteEntry) -> str:
    """Return the concise short label for a ``SiteEntry``."""
    explicit = str(entry.short_title or "").strip()
    if explicit:
        return explicit
    return _derive_short_title(entry.title, entry.url)


_EN_FOLDER_LABELS: dict[str, str] = {
    "work": "Work",
    "tools": "Tools",
    "news": "News & Reading",
    "shopping": "Shopping",
    "dev": "Dev & Docs",
    "ai": "AI & Research",
    "life": "Daily",
}

# Localized bookmark category folder labels per region
_FOLDER_LABELS: dict[str, dict[str, str]] = {
    "us": dict(_EN_FOLDER_LABELS),
    "gb": dict(_EN_FOLDER_LABELS),
    "sg": dict(_EN_FOLDER_LABELS),
    "hk": dict(_EN_FOLDER_LABELS),
    "ca": dict(_EN_FOLDER_LABELS),
    "au": dict(_EN_FOLDER_LABELS),
    "intl": dict(_EN_FOLDER_LABELS),
    "jp": {
        "work": "仕事",
        "tools": "ツール",
        "news": "ニュース・読み物",
        "shopping": "ショッピング",
        "dev": "開発・技術",
        "ai": "AI・リサーチ",
        "life": "日常",
    },
    "de": {
        "work": "Arbeit",
        "tools": "Werkzeuge",
        "news": "Nachrichten",
        "shopping": "Einkaufen",
        "dev": "Entwicklung",
        "ai": "KI & Forschung",
        "life": "Alltag",
    },
    "fr": {
        "work": "Travail",
        "tools": "Outils",
        "news": "Actualités",
        "shopping": "Achats",
        "dev": "Développement",
        "ai": "IA & Recherche",
        "life": "Quotidien",
    },
    "tw": {
        "work": "工作",
        "tools": "常用工具",
        "news": "新聞資訊",
        "shopping": "購物比價",
        "dev": "開發文件",
        "ai": "AI 效率",
        "life": "日常生活",
    },
    "kr": {
        "work": "업무",
        "tools": "도구",
        "news": "뉴스",
        "shopping": "쇼핑",
        "dev": "개발 문서",
        "ai": "AI 도구",
        "life": "일상",
    },
}

# Regional search engine templates: (url_template_with_{q}, title_template_with_{q})
_REGIONAL_SEARCH_ENGINES: dict[str, tuple[tuple[str, str], ...]] = {
    "us": (
        ("https://www.google.com/search?q={q}", "{q} - Google Search"),
        ("https://www.bing.com/search?q={q}", "{q} - Search"),
    ),
    "gb": (
        ("https://www.google.co.uk/search?q={q}", "{q} - Google Search"),
        ("https://www.google.com/search?q={q}", "{q} - Google Search"),
    ),
    "sg": (
        ("https://www.google.com.sg/search?q={q}", "{q} - Google Search"),
        ("https://www.google.com/search?q={q}", "{q} - Google Search"),
    ),
    "hk": (
        ("https://www.google.com.hk/search?q={q}", "{q} - Google Search"),
        ("https://www.google.com/search?q={q}", "{q} - Google Search"),
    ),
    "ca": (
        ("https://www.google.ca/search?q={q}", "{q} - Google Search"),
        ("https://www.google.com/search?q={q}", "{q} - Google Search"),
    ),
    "au": (
        ("https://www.google.com.au/search?q={q}", "{q} - Google Search"),
        ("https://www.google.com/search?q={q}", "{q} - Google Search"),
    ),
    "intl": (
        ("https://www.google.com/search?q={q}", "{q} - Google Search"),
        ("https://duckduckgo.com/?q={q}", "{q} at DuckDuckGo"),
    ),
    "jp": (
        ("https://www.google.co.jp/search?q={q}", "{q} - Google 検索"),
        ("https://search.yahoo.co.jp/search?p={q}", "「{q}」の検索結果 - Yahoo!検索"),
    ),
    "de": (
        ("https://www.google.de/search?q={q}", "{q} - Google Suche"),
        ("https://duckduckgo.com/?q={q}", "{q} at DuckDuckGo"),
    ),
    "fr": (
        ("https://www.google.fr/search?q={q}", "{q} - Recherche Google"),
        ("https://www.qwant.com/?q={q}", "{q} - Qwant"),
    ),
    "tw": (
        ("https://www.google.com.tw/search?q={q}", "{q} - Google 搜尋"),
        ("https://www.google.com/search?q={q}", "{q} - Google 搜尋"),
    ),
    "kr": (
        ("https://search.naver.com/search.naver?query={q}", "{q} : 네이버 통합검색"),
        ("https://www.google.co.kr/search?q={q}", "{q} - Google 검색"),
    ),
}

# Regional website catalogs
_REGIONAL_SITES: dict[str, tuple[SiteEntry, ...]] = {
    "us": (
        SiteEntry("https://www.google.com/", "Google", "tools", short_title="Google"),
        SiteEntry(
            "https://www.youtube.com/",
            "YouTube",
            "life",
            subpages=(
                ("https://www.youtube.com/feed/subscriptions", "Subscriptions - YouTube"),
                ("https://www.youtube.com/feed/trending", "Trending - YouTube"),
            ),
            short_title="YouTube",
        ),
        SiteEntry(
            "https://en.wikipedia.org/wiki/Main_Page",
            "Wikipedia, the free encyclopedia",
            "news",
            subpages=(
                ("https://en.wikipedia.org/wiki/Portal:Current_events", "Portal:Current events - Wikipedia"),
                ("https://en.wikipedia.org/wiki/List_of_time_zones_by_country", "List of time zones - Wikipedia"),
            ),
            short_title="Wikipedia",
        ),
        SiteEntry(
            "https://www.nytimes.com/",
            "The New York Times - Breaking News, US News, World News",
            "news",
            subpages=(
                ("https://www.nytimes.com/section/technology", "Technology - The New York Times"),
                ("https://www.nytimes.com/section/business", "Business - The New York Times"),
            ),
            short_title="NYTimes",
        ),
        SiteEntry(
            "https://www.theverge.com/",
            "The Verge",
            "news",
            subpages=(("https://www.theverge.com/tech", "Tech - The Verge"),),
            short_title="The Verge",
        ),
        SiteEntry(
            "https://www.reddit.com/",
            "Reddit - Dive into anything",
            "life",
            subpages=(
                ("https://www.reddit.com/r/technology/", "r/technology"),
                ("https://www.reddit.com/r/productivity/", "r/productivity"),
            ),
            short_title="Reddit",
        ),
        SiteEntry(
            "https://www.amazon.com/",
            "Amazon.com. Spend less. Smile more.",
            "shopping",
            subpages=(
                ("https://www.amazon.com/gp/goldbox", "Today's Deals - Amazon.com"),
                ("https://www.amazon.com/gp/bestsellers", "Amazon Best Sellers"),
            ),
            short_title="Amazon",
        ),
        SiteEntry("https://www.target.com/", "Target : Expect More. Pay Less.", "shopping", short_title="Target"),
        SiteEntry("https://www.bestbuy.com/", "Best Buy | Official Online Store", "shopping", short_title="Best Buy"),
        SiteEntry("https://weather.com/", "National and Local Weather Radar - weather.com", "life", short_title="Weather.com"),
        SiteEntry("https://www.espn.com/", "ESPN - Serving Sports Fans. Anytime. Anywhere.", "life", short_title="ESPN"),
        SiteEntry("https://www.npr.org/", "NPR : National Public Radio", "news", short_title="NPR"),
        SiteEntry("https://www.wsj.com/", "The Wall Street Journal - Breaking News", "news", short_title="WSJ"),
        SiteEntry("https://www.linkedin.com/", "LinkedIn: Log In or Sign Up", "work", short_title="LinkedIn"),
        SiteEntry("https://calendar.google.com/", "Google Calendar", "work", short_title="Google Calendar"),
        SiteEntry("https://drive.google.com/", "Google Drive", "work", short_title="Google Drive"),
        SiteEntry("https://maps.google.com/", "Google Maps", "tools", short_title="Google Maps"),
        SiteEntry("https://www.yelp.com/", "Yelp - Local Businesses & Reviews", "life", shortcut_eligible=False, short_title="Yelp"),
        SiteEntry("https://www.zillow.com/", "Zillow: Real Estate, Apartments, Mortgages", "life", shortcut_eligible=False, short_title="Zillow"),
        SiteEntry("https://www.costco.com/", "Welcome to Costco Wholesale", "shopping", shortcut_eligible=False, short_title="Costco"),
    ),
    "gb": (
        SiteEntry("https://www.google.co.uk/", "Google", "tools", short_title="Google"),
        SiteEntry(
            "https://www.bbc.co.uk/news",
            "Home - BBC News",
            "news",
            subpages=(
                ("https://www.bbc.co.uk/news/technology", "Technology - BBC News"),
                ("https://www.bbc.co.uk/weather", "BBC Weather"),
            ),
            short_title="BBC News",
        ),
        SiteEntry(
            "https://www.theguardian.com/uk",
            "News, sport and opinion from the Guardian's UK edition",
            "news",
            subpages=(("https://www.theguardian.com/uk/technology", "Technology | The Guardian"),),
            short_title="The Guardian",
        ),
        SiteEntry("https://www.ft.com/", "Financial Times", "news", short_title="Financial Times"),
        SiteEntry(
            "https://www.amazon.co.uk/",
            "Amazon.co.uk: Low Prices in Electronics, Books, Sports Equipment & more",
            "shopping",
            subpages=(("https://www.amazon.co.uk/deals", "Today's Deals - Amazon.co.uk"),),
            short_title="Amazon UK",
        ),
        SiteEntry("https://www.argos.co.uk/", "Argos | Order online today for fast delivery", "shopping", short_title="Argos"),
        SiteEntry("https://www.johnlewis.com/", "John Lewis & Partners | Department Store", "shopping", short_title="John Lewis"),
        SiteEntry("https://www.currys.co.uk/", "Currys | TVs, Washing Machines, Laptops", "shopping", short_title="Currys"),
        SiteEntry("https://www.gov.uk/", "Welcome to GOV.UK", "tools", short_title="GOV.UK"),
        SiteEntry("https://tfl.gov.uk/", "Keeping London moving - Transport for London", "life", short_title="TfL"),
        SiteEntry("https://www.nationalrail.co.uk/", "National Rail Enquiries", "life", short_title="National Rail"),
        SiteEntry("https://www.rightmove.co.uk/", "Rightmove - UK's number one property website", "life", shortcut_eligible=False, short_title="Rightmove"),
        SiteEntry("https://www.metoffice.gov.uk/", "Weather and climate change - Met Office", "life", short_title="Met Office"),
        SiteEntry("https://www.youtube.com/", "YouTube", "life", short_title="YouTube"),
        SiteEntry("https://en.wikipedia.org/wiki/Main_Page", "Wikipedia, the free encyclopedia", "news", short_title="Wikipedia"),
        SiteEntry("https://www.reddit.com/r/AskUK/", "r/AskUK", "life", shortcut_eligible=False, short_title="r/AskUK"),
        SiteEntry("https://www.linkedin.com/", "LinkedIn", "work", short_title="LinkedIn"),
        SiteEntry("https://maps.google.co.uk/", "Google Maps", "tools", short_title="Google Maps"),
        SiteEntry("https://drive.google.com/", "Google Drive", "work", short_title="Google Drive"),
        SiteEntry("https://www.tesco.com/", "Tesco Groceries", "shopping", shortcut_eligible=False, short_title="Tesco"),
    ),
    "sg": (
        SiteEntry("https://www.google.com.sg/", "Google", "tools", short_title="Google"),
        SiteEntry(
            "https://www.straitstimes.com/",
            "The Straits Times - Breaking news, Singapore news, Asia and world news",
            "news",
            subpages=(
                ("https://www.straitstimes.com/singapore", "Singapore News - The Straits Times"),
                ("https://www.straitstimes.com/tech", "Tech News - The Straits Times"),
            ),
            short_title="Straits Times",
        ),
        SiteEntry(
            "https://www.channelnewsasia.com/",
            "CNA: Breaking News, Singapore News, World and Asia",
            "news",
            subpages=(
                ("https://www.channelnewsasia.com/singapore", "Singapore - CNA"),
                ("https://www.channelnewsasia.com/business", "Business - CNA"),
            ),
            short_title="CNA",
        ),
        SiteEntry("https://www.businesstimes.com.sg/", "The Business Times - Singapore Business News", "news", short_title="Business Times"),
        SiteEntry("https://mothership.sg/", "Mothership.SG - News from Singapore, Asia and around the world", "news", short_title="Mothership"),
        SiteEntry(
            "https://shopee.sg/",
            "Shopee Singapore | Buy Everything on Shopee",
            "shopping",
            subpages=(("https://shopee.sg/flash_deals", "Flash Deals - Shopee Singapore"),),
            short_title="Shopee SG",
        ),
        SiteEntry(
            "https://www.lazada.sg/",
            "Lazada Singapore: Online Shopping for Electronics, Fashion & Groceries",
            "shopping",
            subpages=(("https://www.lazada.sg/shop-flash-sale/", "Flash Sale - Lazada Singapore"),),
            short_title="Lazada SG",
        ),
        SiteEntry("https://www.amazon.sg/", "Amazon.sg: Shop Online for Electronics, Computers, Books & more", "shopping", short_title="Amazon SG"),
        SiteEntry("https://www.fairprice.com.sg/", "FairPrice Online Grocery Shopping Singapore", "shopping", short_title="FairPrice"),
        SiteEntry("https://www.carousell.sg/", "Carousell Singapore - Buy & Sell Online", "shopping", shortcut_eligible=False, short_title="Carousell"),
        SiteEntry("https://www.gov.sg/", "Gov.sg | A Singapore Government Agency Website", "tools", short_title="Gov.sg"),
        SiteEntry("https://www.nea.gov.sg/weather", "Weather Forecast - National Environment Agency", "life", short_title="NEA Weather"),
        SiteEntry("https://www.lta.gov.sg/", "Land Transport Authority (LTA) Singapore", "tools", short_title="LTA Singapore"),
        SiteEntry("https://www.propertyguru.com.sg/", "PropertyGuru Singapore: Property for Sale & Rent", "life", shortcut_eligible=False, short_title="PropertyGuru"),
        SiteEntry(
            "https://www.youtube.com/",
            "YouTube",
            "life",
            subpages=(("https://www.youtube.com/feed/subscriptions", "Subscriptions - YouTube"),),
            short_title="YouTube",
        ),
        SiteEntry("https://en.wikipedia.org/wiki/Main_Page", "Wikipedia, the free encyclopedia", "news", short_title="Wikipedia"),
        SiteEntry("https://www.linkedin.com/", "LinkedIn: Log In or Sign Up", "work", short_title="LinkedIn"),
        SiteEntry("https://drive.google.com/", "Google Drive", "work", short_title="Google Drive"),
        SiteEntry("https://maps.google.com.sg/", "Google Maps", "tools", short_title="Google Maps"),
        SiteEntry("https://www.reddit.com/r/singapore/", "r/singapore", "life", shortcut_eligible=False, short_title="r/singapore"),
    ),
    "hk": (
        SiteEntry("https://www.google.com.hk/", "Google", "tools", short_title="Google"),
        SiteEntry(
            "https://www.scmp.com/",
            "South China Morning Post - Hong Kong, China & Asia News",
            "news",
            subpages=(
                ("https://www.scmp.com/news/hong-kong", "Hong Kong News - SCMP"),
                ("https://www.scmp.com/tech", "Tech - SCMP"),
            ),
            short_title="SCMP",
        ),
        SiteEntry("https://news.rthk.hk/rthk/en/", "RTHK News - Hong Kong", "news", short_title="RTHK News"),
        SiteEntry("https://hongkongfp.com/", "Hong Kong Free Press HKFP", "news", short_title="HKFP"),
        SiteEntry("https://www.thestandard.com.hk/", "The Standard - Hong Kong's English Newspaper", "news", short_title="The Standard"),
        SiteEntry(
            "https://www.hktvmall.com/hktv/en/",
            "HKTVmall Online Shopping",
            "shopping",
            subpages=(("https://www.hktvmall.com/hktv/en/flashsale", "Flash Sale - HKTVmall"),),
            short_title="HKTVmall",
        ),
        SiteEntry("https://www.price.com.hk/", "Price.com.hk - Hong Kong Price Comparison", "shopping", short_title="Price.com.hk"),
        SiteEntry("https://www.fortress.com.hk/en", "Fortress Hong Kong | Electronics & Appliances", "shopping", short_title="Fortress"),
        SiteEntry("https://www.zalora.com.hk/", "ZALORA Hong Kong: Online Fashion Shopping", "shopping", short_title="ZALORA HK"),
        SiteEntry("https://www.carousell.com.hk/", "Carousell Hong Kong - Buy & Sell", "shopping", shortcut_eligible=False, short_title="Carousell HK"),
        SiteEntry("https://www.hko.gov.hk/en/", "Hong Kong Observatory | Weather & Climate", "life", short_title="HK Observatory"),
        SiteEntry("https://www.mtr.com.hk/en/customer/main/index.html", "MTR > Home", "tools", short_title="MTR"),
        SiteEntry("https://www.gov.hk/en/residents/", "GovHK: Hong Kong Government Portal", "tools", short_title="GovHK"),
        SiteEntry("https://www.openrice.com/en/hongkong", "OpenRice Hong Kong - Restaurant Guide & Reviews", "life", short_title="OpenRice"),
        SiteEntry("https://www.hkex.com.hk/?sc_lang=en", "HKEX - Hong Kong Exchanges and Clearing", "work", short_title="HKEX"),
        SiteEntry(
            "https://www.youtube.com/",
            "YouTube",
            "life",
            subpages=(("https://www.youtube.com/feed/subscriptions", "Subscriptions - YouTube"),),
            short_title="YouTube",
        ),
        SiteEntry("https://en.wikipedia.org/wiki/Main_Page", "Wikipedia, the free encyclopedia", "news", short_title="Wikipedia"),
        SiteEntry("https://www.linkedin.com/", "LinkedIn: Log In or Sign Up", "work", short_title="LinkedIn"),
        SiteEntry("https://drive.google.com/", "Google Drive", "work", short_title="Google Drive"),
        SiteEntry("https://maps.google.com.hk/", "Google Maps", "tools", short_title="Google Maps"),
    ),
    "ca": (
        SiteEntry("https://www.google.ca/", "Google", "tools", short_title="Google"),
        SiteEntry(
            "https://www.cbc.ca/news",
            "CBC News - Latest Canada, World, Entertainment and Business News",
            "news",
            subpages=(
                ("https://www.cbc.ca/news/canada", "Canada - CBC News"),
                ("https://www.cbc.ca/news/technology", "Technology - CBC News"),
            ),
            short_title="CBC News",
        ),
        SiteEntry(
            "https://www.theglobeandmail.com/",
            "The Globe and Mail: Canadian, World, Politics and Business News",
            "news",
            subpages=(("https://www.theglobeandmail.com/business/", "Business - The Globe and Mail"),),
            short_title="Globe and Mail",
        ),
        SiteEntry("https://www.thestar.com/", "Toronto Star - Breaking News, GTA, Ontario & Canada", "news", short_title="Toronto Star"),
        SiteEntry("https://nationalpost.com/", "National Post | Canadian News, Comment & Analysis", "news", short_title="National Post"),
        SiteEntry(
            "https://www.amazon.ca/",
            "Amazon.ca: Low Prices – Fast Shipping – Millions of Items",
            "shopping",
            subpages=(("https://www.amazon.ca/deals", "Today's Deals - Amazon.ca"),),
            short_title="Amazon CA",
        ),
        SiteEntry("https://www.canadiantire.ca/en.html", "Canadian Tire | Auto, Tools, Home, Sports & Outdoor", "shopping", short_title="Canadian Tire"),
        SiteEntry("https://www.indigo.ca/", "Indigo: Books, Gifts, Lifestyle & Reading", "shopping", short_title="Indigo"),
        SiteEntry("https://www.mec.ca/en", "MEC | Outdoor Gear, Clothing & Footwear", "shopping", short_title="MEC"),
        SiteEntry("https://www.canadacomputers.com/", "Canada Computers & Electronics", "shopping", short_title="Canada Computers"),
        SiteEntry("https://www.canada.ca/en.html", "Canada.ca - Government of Canada", "tools", short_title="Canada.ca"),
        SiteEntry("https://www.theweathernetwork.com/en", "The Weather Network - Canada Weather Forecasts", "life", short_title="Weather Network"),
        SiteEntry("https://www.realtor.ca/", "REALTOR.ca - Canadian Real Estate & MLS Listings", "life", shortcut_eligible=False, short_title="REALTOR.ca"),
        SiteEntry("https://www.tsn.ca/", "TSN - Canada's Sports Leader", "life", short_title="TSN"),
        SiteEntry(
            "https://www.youtube.com/",
            "YouTube",
            "life",
            subpages=(("https://www.youtube.com/feed/subscriptions", "Subscriptions - YouTube"),),
            short_title="YouTube",
        ),
        SiteEntry("https://en.wikipedia.org/wiki/Main_Page", "Wikipedia, the free encyclopedia", "news", short_title="Wikipedia"),
        SiteEntry("https://www.linkedin.com/", "LinkedIn: Log In or Sign Up", "work", short_title="LinkedIn"),
        SiteEntry("https://drive.google.com/", "Google Drive", "work", short_title="Google Drive"),
        SiteEntry("https://maps.google.ca/", "Google Maps", "tools", short_title="Google Maps"),
        SiteEntry("https://www.reddit.com/r/canada/", "r/canada", "life", shortcut_eligible=False, short_title="r/canada"),
    ),
    "au": (
        SiteEntry("https://www.google.com.au/", "Google", "tools", short_title="Google"),
        SiteEntry(
            "https://www.abc.net.au/news",
            "ABC News - Trusted Source of Latest News & Headlines",
            "news",
            subpages=(
                ("https://www.abc.net.au/news/justin", "Just In - ABC News"),
                ("https://www.abc.net.au/news/science", "Science - ABC News"),
            ),
            short_title="ABC News AU",
        ),
        SiteEntry(
            "https://www.smh.com.au/",
            "The Sydney Morning Herald - Breaking News & World News",
            "news",
            subpages=(("https://www.smh.com.au/technology", "Technology - SMH"),),
            short_title="SMH",
        ),
        SiteEntry("https://www.afr.com/", "Australian Financial Review - Business & Finance News", "news", short_title="AFR"),
        SiteEntry("https://www.theguardian.com/au", "News, sport and opinion from the Guardian's Australia edition", "news", short_title="Guardian AU"),
        SiteEntry(
            "https://www.amazon.com.au/",
            "Amazon.com.au: Shop online for Electronics, Apparel, Toys & Books",
            "shopping",
            subpages=(("https://www.amazon.com.au/deals", "Today's Deals - Amazon.com.au"),),
            short_title="Amazon AU",
        ),
        SiteEntry("https://www.jbhifi.com.au/", "JB Hi-Fi - Australia's Largest Home Entertainment Retailer", "shopping", short_title="JB Hi-Fi"),
        SiteEntry("https://www.bunnings.com.au/", "Bunnings Warehouse | Australia's DIY, Garden & Hardware Store", "shopping", short_title="Bunnings"),
        SiteEntry("https://www.officeworks.com.au/", "Officeworks | Stationery, Tech, Furniture & Print", "shopping", short_title="Officeworks"),
        SiteEntry("https://www.woolworths.com.au/", "Woolworths Supermarket - Buy Groceries Online", "shopping", shortcut_eligible=False, short_title="Woolworths"),
        SiteEntry("https://www.bom.gov.au/", "Bureau of Meteorology - Australia Weather Forecasts", "life", short_title="BOM Weather"),
        SiteEntry("https://www.realestate.com.au/", "realestate.com.au - Australia's No.1 Property Site", "life", shortcut_eligible=False, short_title="realestate.com.au"),
        SiteEntry("https://www.seek.com.au/", "SEEK - Australia's No. 1 Jobs & Employment Site", "work", short_title="SEEK"),
        SiteEntry("https://www.my.gov.au/", "myGov - Australian Government Services", "tools", short_title="myGov"),
        SiteEntry("https://www.ozbargain.com.au/", "OzBargain - Deals, Coupons, Vouchers & Freebies", "shopping", shortcut_eligible=False, short_title="OzBargain"),
        SiteEntry(
            "https://www.youtube.com/",
            "YouTube",
            "life",
            subpages=(("https://www.youtube.com/feed/subscriptions", "Subscriptions - YouTube"),),
            short_title="YouTube",
        ),
        SiteEntry("https://en.wikipedia.org/wiki/Main_Page", "Wikipedia, the free encyclopedia", "news", short_title="Wikipedia"),
        SiteEntry("https://www.linkedin.com/", "LinkedIn: Log In or Sign Up", "work", short_title="LinkedIn"),
        SiteEntry("https://drive.google.com/", "Google Drive", "work", short_title="Google Drive"),
        SiteEntry("https://maps.google.com.au/", "Google Maps", "tools", short_title="Google Maps"),
    ),
    "intl": (
        SiteEntry("https://www.google.com/", "Google", "tools", short_title="Google"),
        SiteEntry(
            "https://www.youtube.com/",
            "YouTube",
            "life",
            subpages=(
                ("https://www.youtube.com/feed/subscriptions", "Subscriptions - YouTube"),
                ("https://www.youtube.com/feed/trending", "Trending - YouTube"),
            ),
            short_title="YouTube",
        ),
        SiteEntry(
            "https://en.wikipedia.org/wiki/Main_Page",
            "Wikipedia, the free encyclopedia",
            "news",
            subpages=(
                ("https://en.wikipedia.org/wiki/Portal:Current_events", "Portal:Current events - Wikipedia"),
                ("https://en.wikipedia.org/wiki/List_of_time_zones_by_country", "List of time zones - Wikipedia"),
            ),
            short_title="Wikipedia",
        ),
        SiteEntry(
            "https://www.reuters.com/",
            "Reuters | Breaking International News & Views",
            "news",
            subpages=(
                ("https://www.reuters.com/technology/", "Technology News - Reuters"),
                ("https://www.reuters.com/world/", "World News - Reuters"),
            ),
            short_title="Reuters",
        ),
        SiteEntry(
            "https://www.bbc.com/news",
            "BBC News - Breaking News, World News & Analysis",
            "news",
            subpages=(("https://www.bbc.com/news/technology", "Technology - BBC News"),),
            short_title="BBC News",
        ),
        SiteEntry("https://apnews.com/", "AP News - Associated Press International News", "news", short_title="AP News"),
        SiteEntry("https://www.economist.com/", "The Economist - World News, Politics, Economics & Business", "news", short_title="The Economist"),
        SiteEntry("https://arstechnica.com/", "Ars Technica - Technology News & Analysis", "news", short_title="Ars Technica"),
        SiteEntry(
            "https://www.reddit.com/",
            "Reddit - Dive into anything",
            "life",
            subpages=(
                ("https://www.reddit.com/r/technology/", "r/technology"),
                ("https://www.reddit.com/r/productivity/", "r/productivity"),
            ),
            short_title="Reddit",
        ),
        SiteEntry("https://www.linkedin.com/", "LinkedIn: Log In or Sign Up", "work", short_title="LinkedIn"),
        SiteEntry("https://calendar.google.com/", "Google Calendar", "work", short_title="Google Calendar"),
        SiteEntry("https://drive.google.com/", "Google Drive", "work", short_title="Google Drive"),
        SiteEntry("https://maps.google.com/", "Google Maps", "tools", short_title="Google Maps"),
        SiteEntry("https://www.deepl.com/translator", "DeepL Translate: The world's most accurate translator", "tools", short_title="DeepL"),
        SiteEntry("https://www.timeanddate.com/", "timeanddate.com - World Clock, Time Zones & Weather", "tools", short_title="Time and Date"),
        SiteEntry("https://www.ikea.com/", "IKEA - Home Furnishings & Ideas", "shopping", short_title="IKEA"),
        SiteEntry("https://www.apple.com/", "Apple", "shopping", short_title="Apple"),
        SiteEntry("https://www.decathlon.com/", "Decathlon | Sporting Goods & Outdoor Gear", "shopping", short_title="Decathlon"),
        SiteEntry("https://www.accuweather.com/", "AccuWeather - Local & International Weather Forecasts", "life", shortcut_eligible=False, short_title="AccuWeather"),
        SiteEntry("https://www.tripadvisor.com/", "Tripadvisor: Over a billion reviews & contributions", "life", shortcut_eligible=False, short_title="Tripadvisor"),
    ),
    "jp": (
        SiteEntry("https://www.yahoo.co.jp/", "Yahoo! JAPAN", "news",
                  subpages=(
                      ("https://news.yahoo.co.jp/", "Yahoo!ニュース"),
                      ("https://weather.yahoo.co.jp/weather/", "Yahoo!天気・災害"),
                  ),
                  short_title="Yahoo! JAPAN"),
        SiteEntry("https://www.google.co.jp/", "Google", "tools", short_title="Google"),
        SiteEntry("https://www.amazon.co.jp/", "Amazon.co.jp | 本, ファッション, 家電から食品まで", "shopping",
                  subpages=(("https://www.amazon.co.jp/gp/goldbox", "タイムセール - Amazon.co.jp"),),
                  short_title="Amazon.co.jp"),
        SiteEntry("https://www.rakuten.co.jp/", "【楽天市場】Shopping is Entertainment!", "shopping",
                  subpages=(("https://ranking.rakuten.co.jp/", "楽天市場ランキング"),),
                  short_title="楽天市場"),
        SiteEntry("https://www.nikkei.com/", "日本経済新聞", "news",
                  subpages=(("https://www.nikkei.com/technology/", "テクノロジー - 日本経済新聞"),),
                  short_title="日経新聞"),
        SiteEntry("https://www3.nhk.or.jp/news/", "NHK NEWS WEB", "news", short_title="NHK NEWS"),
        SiteEntry("https://www.itmedia.co.jp/", "ITmedia NEWS", "news", short_title="ITmedia"),
        SiteEntry("https://qiita.com/", "Qiita - エンジニアに関する知識を記録・共有するためのサービス", "dev", short_title="Qiita"),
        SiteEntry("https://zenn.dev/", "Zenn｜エンジニアのための情報共有コミュニティ", "dev", short_title="Zenn"),
        SiteEntry("https://note.com/", "note ――つくる、つながる、とどける。", "life", short_title="note"),
        SiteEntry("https://tabelog.com/", "食べログ - ランキングと口コミで探せるグルメサイト", "life", short_title="食べログ"),
        SiteEntry("https://transit.yahoo.co.jp/", "Yahoo!路線情報 - 乗換案内", "tools", short_title="Yahoo!路線情報"),
        SiteEntry("https://www.mercari.com/jp/", "メルカリ 日本最大のフリマサービス", "shopping", short_title="メルカリ"),
        SiteEntry("https://kakaku.com/", "価格.com - 買ってよかったをすべてのひとに。", "shopping", short_title="価格.com"),
        SiteEntry("https://www.yodobashi.com/", "ヨドバシ.com", "shopping", shortcut_eligible=False, short_title="ヨドバシ.com"),
        SiteEntry("https://www.youtube.com/", "YouTube", "life", short_title="YouTube"),
        SiteEntry("https://ja.wikipedia.org/wiki/%E3%83%A1%E3%82%A4%E3%83%B3%E3%83%9A%E3%83%BC%E3%82%B8", "Wikipedia", "news", short_title="Wikipedia"),
        SiteEntry("https://www.deepl.com/ja/translator", "DeepL翻訳", "tools", short_title="DeepL翻訳"),
        SiteEntry("https://maps.google.co.jp/", "Google マップ", "tools", short_title="Google マップ"),
        SiteEntry("https://tenki.jp/", "tenki.jp - 日本気象協会", "life", shortcut_eligible=False, short_title="tenki.jp"),
    ),
    "de": (
        SiteEntry("https://www.google.de/", "Google", "tools", short_title="Google"),
        SiteEntry("https://www.spiegel.de/", "DER SPIEGEL | Online-Nachrichten", "news",
                  subpages=(("https://www.spiegel.de/netzwelt/", "Netzwelt - DER SPIEGEL"),),
                  short_title="DER SPIEGEL"),
        SiteEntry("https://www.tagesschau.de/", "tagesschau.de - die erste Adresse für Nachrichten", "news", short_title="tagesschau"),
        SiteEntry("https://www.zeit.de/index", "ZEIT ONLINE | Nachrichten, Hintergründe und Debatten", "news", short_title="ZEIT ONLINE"),
        SiteEntry("https://www.heise.de/", "heise online - IT-News, Nachrichten und Hintergründe", "dev",
                  subpages=(("https://www.heise.de/newsticker/", "heise online Newsticker"),),
                  short_title="heise online"),
        SiteEntry("https://www.golem.de/", "Golem.de: IT-News für Profis", "dev", short_title="Golem.de"),
        SiteEntry("https://www.amazon.de/", "Amazon.de: Günstige Preise für Elektronik & Foto", "shopping",
                  subpages=(("https://www.amazon.de/deals", "Angebote - Amazon.de"),),
                  short_title="Amazon.de"),
        SiteEntry("https://www.idealo.de/", "idealo - die Nr. 1 im Preisvergleich", "shopping", short_title="idealo"),
        SiteEntry("https://www.otto.de/", "OTTO - Mode, Möbel & Technik", "shopping", short_title="OTTO"),
        SiteEntry("https://www.mediamarkt.de/", "MediaMarkt | Elektronik, Technik & Trends", "shopping", short_title="MediaMarkt"),
        SiteEntry("https://www.zalando.de/", "Zalando: Schuhe & Mode online kaufen", "shopping", shortcut_eligible=False, short_title="Zalando"),
        SiteEntry("https://www.bahn.de/", "Deutsche Bahn: bahn.de - Fahrplan & Tickets", "tools", short_title="Deutsche Bahn"),
        SiteEntry("https://www.wetter.com/", "Wetter, Wettervorhersage & Wetterbericht | wetter.com", "life", short_title="wetter.com"),
        SiteEntry("https://www.deepl.com/de/translator", "DeepL Übersetzer", "tools", short_title="DeepL"),
        SiteEntry("https://de.wikipedia.org/wiki/Wikipedia:Hauptseite", "Wikipedia – Die freie Enzyklopädie", "news", short_title="Wikipedia"),
        SiteEntry("https://www.youtube.com/", "YouTube", "life", short_title="YouTube"),
        SiteEntry("https://www.xing.com/", "XING – Für ein besseres Arbeitsleben", "work", short_title="XING"),
        SiteEntry("https://www.kleinanzeigen.de/", "Kleinanzeigen | Kostenlos. Einfach. Lokal.", "shopping", shortcut_eligible=False, short_title="Kleinanzeigen"),
        SiteEntry("https://maps.google.de/", "Google Maps", "tools", short_title="Google Maps"),
        SiteEntry("https://www.duden.de/", "Duden | Rechtschreibung, Bedeutung, Definition", "tools", shortcut_eligible=False, short_title="Duden"),
    ),
    "fr": (
        SiteEntry("https://www.google.fr/", "Google", "tools", short_title="Google"),
        SiteEntry("https://www.lemonde.fr/", "Le Monde.fr - Actualités et Infos en France et dans le monde", "news",
                  subpages=(("https://www.lemonde.fr/pixels/", "Pixels - Le Monde"),),
                  short_title="Le Monde"),
        SiteEntry("https://www.lefigaro.fr/", "Le Figaro - Actualité en direct et informations en continu", "news", short_title="Le Figaro"),
        SiteEntry("https://www.francetvinfo.fr/", "Franceinfo - Actualités en temps réel", "news", short_title="Franceinfo"),
        SiteEntry("https://www.numerama.com/", "Numerama — L'actualité tech et culture numérique", "news", short_title="Numerama"),
        SiteEntry("https://www.amazon.fr/", "Amazon.fr : livres, DVD, jeux vidéo, musique, high-tech", "shopping",
                  subpages=(("https://www.amazon.fr/deals", "Ventes Flash - Amazon.fr"),),
                  short_title="Amazon.fr"),
        SiteEntry("https://www.fnac.com/", "Fnac : Informatique, jeux vidéo, livres, photos", "shopping", short_title="Fnac"),
        SiteEntry("https://www.cdiscount.com/", "Cdiscount.com - N°1 du e-commerce en France", "shopping", short_title="Cdiscount"),
        SiteEntry("https://www.ldlc.com/", "LDLC.com - High-Tech Expérience", "shopping", short_title="LDLC"),
        SiteEntry("https://www.leboncoin.fr/", "leboncoin, site de petites annonces gratuites", "shopping", shortcut_eligible=False, short_title="leboncoin"),
        SiteEntry("https://www.sncf-connect.com/", "SNCF Connect : Réservez vos billets de train", "tools", short_title="SNCF Connect"),
        SiteEntry("https://meteofrance.com/", "Météo-France - Prévisions météo", "life", short_title="Météo-France"),
        SiteEntry("https://www.service-public.fr/", "Service-Public.fr : Le site officiel de l'administration française", "tools", short_title="Service-Public"),
        SiteEntry("https://fr.wikipedia.org/wiki/Wikip%C3%A9dia:Accueil_principal", "Wikipédia, l'encyclopédie libre", "news", short_title="Wikipédia"),
        SiteEntry("https://www.deepl.com/fr/translator", "DeepL Traducteur", "tools", short_title="DeepL"),
        SiteEntry("https://www.youtube.com/", "YouTube", "life", short_title="YouTube"),
        SiteEntry("https://www.doctolib.fr/", "Doctolib : Prenez rendez-vous en ligne", "life", shortcut_eligible=False, short_title="Doctolib"),
        SiteEntry("https://maps.google.fr/", "Google Maps", "tools", short_title="Google Maps"),
        SiteEntry("https://www.linkedin.com/", "LinkedIn", "work", short_title="LinkedIn"),
        SiteEntry("https://www.marmiton.org/", "Marmiton : Recettes de cuisine", "life", shortcut_eligible=False, short_title="Marmiton"),
    ),
    "tw": (
        SiteEntry("https://www.google.com.tw/", "Google", "tools", short_title="Google"),
        SiteEntry("https://tw.yahoo.com/", "Yahoo奇摩", "news",
                  subpages=(("https://tw.news.yahoo.com/", "Yahoo奇摩新聞"),),
                  short_title="Yahoo奇摩"),
        SiteEntry("https://www.cna.com.tw/", "中央社 CNA", "news", short_title="中央社 CNA"),
        SiteEntry("https://udn.com/news/index", "聯合新聞網", "news", short_title="聯合新聞網"),
        SiteEntry("https://www.ithome.com.tw/", "iThome | 企業IT專業媒體", "dev",
                  subpages=(("https://www.ithome.com.tw/news", "新聞 - iThome"),),
                  short_title="iThome"),
        SiteEntry("https://technews.tw/", "TechNews 科技新報", "news", short_title="TechNews"),
        SiteEntry("https://www.bnext.com.tw/", "數位時代 BusinessNext", "news", short_title="數位時代"),
        SiteEntry("https://24h.pchome.com.tw/", "PChome 24h購物", "shopping",
                  subpages=(("https://24h.pchome.com.tw/onsale/", "整點特賣 - PChome 24h購物"),),
                  short_title="PChome 24h"),
        SiteEntry("https://www.momoshop.com.tw/main/Main.jsp", "momo購物網", "shopping", short_title="momo購物網"),
        SiteEntry("https://shopee.tw/", "蝦皮購物 | 花得更少買得更好", "shopping", short_title="蝦皮購物"),
        SiteEntry("https://www.books.com.tw/", "博客來", "shopping", short_title="博客來"),
        SiteEntry("https://www.mobile01.com/", "Mobile01", "life", short_title="Mobile01"),
        SiteEntry("https://www.dcard.tw/f", "Dcard", "life", short_title="Dcard"),
        SiteEntry("https://www.cwa.gov.tw/V8/C/", "交通部中央氣象署", "life", short_title="中央氣象署"),
        SiteEntry("https://www.thsrc.com.tw/", "台灣高鐵 Taiwan High Speed Rail", "tools", short_title="台灣高鐵"),
        SiteEntry("https://www.youtube.com/", "YouTube", "life", short_title="YouTube"),
        SiteEntry("https://zh.wikipedia.org/zh-tw/Wikipedia:%E9%A6%96%E9%A1%B5", "維基百科，自由的百科全書", "news", short_title="維基百科"),
        SiteEntry("https://maps.google.com.tw/", "Google 地圖", "tools", short_title="Google 地圖"),
        SiteEntry("https://drive.google.com/", "Google 雲端硬碟", "work", short_title="Google 雲端硬碟"),
        SiteEntry("https://www.104.com.tw/", "104人力銀行", "work", shortcut_eligible=False, short_title="104人力銀行"),
    ),
    "kr": (
        SiteEntry("https://www.naver.com/", "NAVER", "news",
                  subpages=(
                      ("https://news.naver.com/", "네이버 뉴스"),
                      ("https://weather.naver.com/", "네이버 날씨"),
                  ),
                  short_title="NAVER"),
        SiteEntry("https://www.daum.net/", "Daum", "news", short_title="Daum"),
        SiteEntry("https://www.google.co.kr/", "Google", "tools", short_title="Google"),
        SiteEntry("https://www.coupang.com/", "쿠팡!", "shopping",
                  subpages=(("https://www.coupang.com/np/goldbox", "골드박스 - 쿠팡"),),
                  short_title="쿠팡"),
        SiteEntry("https://www.gmarket.co.kr/", "G마켓 - 쇼핑을 바꾸는 쇼핑", "shopping", short_title="G마켓"),
        SiteEntry("https://www.11st.co.kr/", "11번가 - 일일히 찾지 않아도", "shopping", short_title="11번가"),
        SiteEntry("https://www.musinsa.com/", "무신사(MUSINSA)", "shopping", short_title="무신사"),
        SiteEntry("https://www.danawa.com/", "다나와 - 가격비교 사이트", "shopping", short_title="다나와"),
        SiteEntry("https://www.yonhapnewstv.co.kr/", "연합뉴스TV", "news", short_title="연합뉴스TV"),
        SiteEntry("https://zdnet.co.kr/", "ZDNET Korea", "dev", short_title="ZDNET Korea"),
        SiteEntry("https://velog.io/", "velog", "dev", short_title="velog"),
        SiteEntry("https://www.tistory.com/", "티스토리", "life", short_title="티스토리"),
        SiteEntry("https://map.kakao.com/", "카카오맵", "tools", short_title="카카오맵"),
        SiteEntry("https://papago.naver.com/", "Papago - 네이버 파파고", "tools", short_title="Papago"),
        SiteEntry("https://www.youtube.com/", "YouTube", "life", short_title="YouTube"),
        SiteEntry("https://ko.wikipedia.org/wiki/%EC%9C%84%ED%82%A4%EB%B0%B1%EA%B3%BC:%EB%8C%80%EB%AC%B8", "위키백과", "news", short_title="위키백과"),
        SiteEntry("https://www.wanted.co.kr/", "원티드 - 나다운 일의 시작", "work", short_title="원티드"),
        SiteEntry("https://www.kyobobook.co.kr/", "교보문고", "shopping", shortcut_eligible=False, short_title="교보문고"),
        SiteEntry("https://www.yes24.com/", "예스24", "shopping", shortcut_eligible=False, short_title="예스24"),
        SiteEntry("https://www.kma.go.kr/", "기상청 날씨누리", "life", shortcut_eligible=False, short_title="기상청 날씨"),
    ),
}

# Persona-specific catalogs blended with regional pools
_STYLE_SITES: dict[str, tuple[SiteEntry, ...]] = {
    "general": (
        SiteEntry("https://mail.google.com/", "Gmail", "work", short_title="Gmail"),
        SiteEntry("https://www.notion.so/", "Notion – Your connected workspace", "work", short_title="Notion"),
        SiteEntry("https://translate.google.com/", "Google Translate", "tools", short_title="Google Translate"),
        SiteEntry("https://open.spotify.com/", "Spotify – Web Player", "life", short_title="Spotify"),
        SiteEntry("https://www.imdb.com/", "IMDb: Ratings, Reviews, and Where to Watch", "life", short_title="IMDb"),
        SiteEntry("https://www.goodreads.com/", "Goodreads | Meet your next favorite book", "life", short_title="Goodreads"),
        SiteEntry("https://www.booking.com/", "Booking.com | Official site", "life", shortcut_eligible=False, short_title="Booking.com"),
        SiteEntry("https://www.speedtest.net/", "Speedtest by Ookla", "tools", short_title="Speedtest"),
        SiteEntry("https://www.canva.com/", "Canva: Visual Suite for Everyone", "tools", short_title="Canva"),
        SiteEntry("https://docs.google.com/", "Google Docs", "work", short_title="Google Docs"),
        SiteEntry("https://www.dropbox.com/", "Dropbox", "work", short_title="Dropbox"),
        SiteEntry("https://www.pinterest.com/", "Pinterest", "life", shortcut_eligible=False, short_title="Pinterest"),
    ),
    "dev": (
        SiteEntry(
            "https://github.com/",
            "GitHub: Let's build from here",
            "dev",
            subpages=(
                ("https://github.com/trending", "Trending repositories on GitHub"),
                ("https://github.com/explore", "Explore GitHub"),
            ),
            short_title="GitHub",
        ),
        SiteEntry(
            "https://stackoverflow.com/",
            "Stack Overflow - Where Developers Learn, Share, & Build Careers",
            "dev",
            subpages=(
                ("https://stackoverflow.com/questions?tab=Votes", "Highest scored questions - Stack Overflow"),
            ),
            short_title="Stack Overflow",
        ),
        SiteEntry(
            "https://developer.mozilla.org/en-US/",
            "MDN Web Docs",
            "dev",
            subpages=(
                ("https://developer.mozilla.org/en-US/docs/Web/JavaScript", "JavaScript | MDN"),
                ("https://developer.mozilla.org/en-US/docs/Web/HTTP", "HTTP | MDN"),
            ),
            short_title="MDN",
        ),
        SiteEntry(
            "https://docs.python.org/3/",
            "Python Documentation",
            "dev",
            subpages=(("https://docs.python.org/3/library/index.html", "The Python Standard Library"),),
            short_title="Python Docs",
        ),
        SiteEntry("https://news.ycombinator.com/", "Hacker News", "news", short_title="Hacker News"),
        SiteEntry("https://www.npmjs.com/", "npm | Home", "dev", short_title="npm"),
        SiteEntry("https://pypi.org/", "PyPI · The Python Package Index", "dev", short_title="PyPI"),
        SiteEntry("https://hub.docker.com/", "Docker Hub Container Image Library", "dev", short_title="Docker Hub"),
        SiteEntry("https://www.cloudflare.com/", "Cloudflare - The Web Performance & Security Company", "work", short_title="Cloudflare"),
        SiteEntry("https://vercel.com/", "Vercel: Build and deploy the best web experiences", "dev", short_title="Vercel"),
        SiteEntry("https://linear.app/", "Linear – Plan and build products", "work", short_title="Linear"),
        SiteEntry("https://www.figma.com/", "Figma: The Collaborative Interface Design Tool", "work", short_title="Figma"),
        SiteEntry("https://regex101.com/", "regex101: build, test, and debug regex", "tools", short_title="regex101"),
        SiteEntry("https://caniuse.com/", "Can I use... Support tables for HTML5, CSS3, etc", "tools", short_title="Can I use"),
        SiteEntry("https://www.typescriptlang.org/docs/", "TypeScript Documentation", "dev", short_title="TypeScript Docs"),
        SiteEntry("https://doc.rust-lang.org/book/", "The Rust Programming Language", "dev", shortcut_eligible=False, short_title="Rust Book"),
    ),
    "ai": (
        SiteEntry("https://chatgpt.com/", "ChatGPT", "ai", short_title="ChatGPT"),
        SiteEntry("https://claude.ai/", "Claude", "ai", short_title="Claude"),
        SiteEntry("https://gemini.google.com/", "Gemini", "ai", short_title="Gemini"),
        SiteEntry("https://www.perplexity.ai/", "Perplexity", "ai", short_title="Perplexity"),
        SiteEntry(
            "https://huggingface.co/",
            "Hugging Face – The AI community building the future.",
            "ai",
            subpages=(
                ("https://huggingface.co/models", "Models - Hugging Face"),
                ("https://huggingface.co/papers", "Daily Papers - Hugging Face"),
            ),
            short_title="Hugging Face",
        ),
        SiteEntry(
            "https://arxiv.org/list/cs.AI/recent",
            "Artificial Intelligence - arXiv",
            "ai",
            subpages=(("https://arxiv.org/list/cs.CL/recent", "Computation and Language - arXiv"),),
            short_title="arXiv AI",
        ),
        SiteEntry("https://platform.openai.com/docs/overview", "OpenAI Platform Documentation", "ai", short_title="OpenAI Docs"),
        SiteEntry("https://docs.anthropic.com/", "Anthropic Documentation", "ai", short_title="Anthropic Docs"),
        SiteEntry("https://aistudio.google.com/", "Google AI Studio", "ai", short_title="AI Studio"),
        SiteEntry("https://www.kaggle.com/", "Kaggle: Your Machine Learning and Data Science Community", "ai", short_title="Kaggle"),
        SiteEntry("https://github.com/trending", "Trending repositories on GitHub", "dev", short_title="GitHub Trending"),
        SiteEntry("https://paperswithcode.com/", "Papers with Code - The latest in Machine Learning", "ai", short_title="Papers with Code"),
        SiteEntry("https://www.notion.so/", "Notion – Connected Workspace", "work", short_title="Notion"),
        SiteEntry("https://colab.research.google.com/", "Google Colaboratory", "ai", short_title="Google Colab"),
        SiteEntry("https://ollama.com/library", "Ollama Model Library", "ai", shortcut_eligible=False, short_title="Ollama"),
        SiteEntry("https://lmarena.ai/", "Chatbot Arena", "ai", shortcut_eligible=False, short_title="Chatbot Arena"),
    ),
    "commerce": (
        SiteEntry("https://www.ebay.com/", "Electronics, Cars, Fashion, Collectibles & More | eBay", "shopping", short_title="eBay"),
        SiteEntry("https://www.etsy.com/", "Etsy - Shop for handmade, vintage, custom, and unique gifts", "shopping", short_title="Etsy"),
        SiteEntry("https://www.shopify.com/", "Shopify — Start and grow your e-commerce business", "work", short_title="Shopify"),
        SiteEntry("https://www.stripe.com/", "Stripe | Financial Infrastructure for the Internet", "work", short_title="Stripe"),
        SiteEntry("https://www.paypal.com/", "PayPal | Digital Wallets & Online Payments", "work", short_title="PayPal"),
        SiteEntry("https://www.bloomberg.com/", "Bloomberg - Business & Financial News", "news", short_title="Bloomberg"),
        SiteEntry("https://www.reuters.com/", "Reuters | Breaking International News & Views", "news", short_title="Reuters"),
        SiteEntry("https://www.cnbc.com/", "CNBC: Stock Markets, Business News, Financials", "news", short_title="CNBC"),
        SiteEntry("https://finance.yahoo.com/", "Yahoo Finance - Stock Market Live, Quotes, News", "news", short_title="Yahoo Finance"),
        SiteEntry("https://www.nike.com/", "Nike. Just Do It.", "shopping", short_title="Nike"),
        SiteEntry("https://www.apple.com/shop", "Apple Store Online", "shopping", short_title="Apple Store"),
        SiteEntry("https://www.ikea.com/", "IKEA - Affordable home furnishings", "shopping", short_title="IKEA"),
        SiteEntry("https://www.trustpilot.com/", "Trustpilot Reviews", "tools", short_title="Trustpilot"),
        SiteEntry("https://www.xe.com/currencyconverter/", "Xe Currency Converter", "tools", short_title="Xe Converter"),
        SiteEntry("https://trends.google.com/trends/", "Google Trends", "work", short_title="Google Trends"),
        SiteEntry("https://www.similarweb.com/", "Similarweb - Digital Intelligence", "work", shortcut_eligible=False, short_title="Similarweb"),
    ),
}

# Precomputed normalized-URL -> concise short_title lookup across all catalog pools
_CATALOG_SHORT_TITLES: dict[str, str] = {}
for _catalog_group in (_REGIONAL_SITES, _STYLE_SITES):
    for _entries in _catalog_group.values():
        for _site_entry in _entries:
            _CATALOG_SHORT_TITLES.setdefault(
                _site_entry.url.rstrip("/").lower(),
                _short_label_for_site(_site_entry),
            )

# Localized search queries per region + style (``{year}`` formatted dynamically via ``now_utc.year``)
_REGIONAL_SEARCH_QUERIES: dict[str, tuple[str, ...]] = {
    "us": (
        "weather forecast this week",
        "best noise cancelling headphones review",
        "coffee shops near me",
        "flight status tracker",
        "healthy meal prep ideas",
        "national park reservations",
        "home office ergonomic chair",
        "usd to eur exchange rate",
        "best carry on luggage {year}",
        "sourdough bread recipe",
    ),
    "gb": (
        "london weather weekend",
        "national rail live departures",
        "best broadband deals uk",
        "sunday roast recipes",
        "gbp to usd exchange rate",
        "bank holidays uk {year}",
        "best walking boots review",
        "bbc iplayer schedule",
        "train tickets london to edinburgh",
        "coffee beans subscription uk",
    ),
    "sg": (
        "singapore weather forecast today",
        "mrt map singapore route planner",
        "sgd to usd exchange rate",
        "public holidays singapore {year}",
        "best hawker food singapore",
        "changi airport flight arrivals",
        "best noise cancelling headphones singapore",
        "weekend events singapore",
        "specialty coffee cafes singapore",
        "ergonomic office chair singapore",
    ),
    "hk": (
        "hong kong weather observatory 9 day forecast",
        "mtr journey planner hong kong",
        "hkd to usd exchange rate",
        "public holidays hong kong {year}",
        "best dim sum central hong kong",
        "hong kong international airport departures",
        "hiking trails hong kong weekend",
        "best coffee shops sheung wan",
        "wireless earbuds price hong kong",
        "airport express schedule hong kong",
    ),
    "ca": (
        "toronto weather 7 day forecast",
        "cad to usd exchange rate",
        "statutory holidays canada {year}",
        "via rail train schedule",
        "best winter jacket review canada",
        "banff national park pass",
        "specialty coffee roasters vancouver",
        "canada post tracking",
        "best noise cancelling headphones review",
        "ergonomic desk chair canada",
    ),
    "au": (
        "sydney weather bom radar",
        "aud to usd exchange rate",
        "public holidays australia {year}",
        "best coffee beans melbourne",
        "australia post parcel tracking",
        "great ocean road itinerary",
        "best noise cancelling headphones australia",
        "nbn broadband plans comparison",
        "sydney trains timetable",
        "ergonomic office chair review australia",
    ),
    "intl": (
        "world clock time zone converter",
        "best noise cancelling headphones review",
        "eur to usd exchange rate",
        "flight status tracker",
        "healthy meal prep ideas",
        "best carry on luggage {year}",
        "home office ergonomic chair comparison",
        "specialty coffee brewing guide",
        "international plug adapter guide",
        "sourdough bread recipe",
    ),
    "jp": (
        "東京 天気 週間",
        "新幹線 予約 スマートEX",
        "おすすめ ワイヤレスイヤホン レビュー",
        "東京 ランチ おすすめ",
        "為替 レート ドル 円",
        "ふるさと納税 ランキング",
        "コーヒーメーカー 人気",
        "映画 上映スケジュール",
        "週末 イベント 東京",
        "ノートパソコン 軽量 おすすめ",
    ),
    "de": (
        "wetter berlin 14 tage",
        "deutsche bahn fahrplanauskunft",
        "kaffeevollautomat test",
        "wechselkurs euro dollar",
        "feiertage deutschland {year}",
        "beste kopfhörer noise cancelling",
        "schnelle abendessen rezepte",
        "fahrrad routenplaner",
        "ergonomischer bürostuhl vergleich",
        "wochenendausflug tipps",
    ),
    "fr": (
        "météo paris 10 jours",
        "horaires train sncf",
        "meilleur casque réduction de bruit",
        "recette quiche lorraine facile",
        "taux de change euro dollar",
        "jours fériés france {year}",
        "exposition paris ce week-end",
        "comparatif ordinateur portable",
        "meilleur café en grain",
        "idées randonnée week-end",
    ),
    "tw": (
        "台北 天氣 一週預報",
        "高鐵 時刻表 訂票",
        "降噪耳機 推薦 比較",
        "匯率 美金 台幣",
        "台北 早午餐 推薦",
        "筆電 輕薄 推薦 {year}",
        "日本 旅遊 行程 規劃",
        "手沖咖啡 豆子 推薦",
        "電影 時刻表 台北",
        "人體工學椅 評測",
    ),
    "kr": (
        "서울 주간 날씨",
        "노이즈 캔슬링 헤드폰 추천",
        "달러 환율 실시간",
        "서울 맛집 추천",
        "KTX 시간표 예매",
        "가벼운 노트북 추천 {year}",
        "주말 전시회 서울",
        "원두 커피 추천",
        "인체공학 의자 비교",
        "영화 상영 시간표",
    ),
}

_STYLE_SEARCH_QUERIES: dict[str, tuple[str, ...]] = {
    "general": (
        "calendar productivity tips",
        "how to organize bookmarks",
        "pdf merge online",
        "time zone converter",
        "best podcasts {year}",
    ),
    "dev": (
        "python asyncio gather timeout",
        "sqlite wal mode concurrency",
        "git rebase interactive squash",
        "typescript discriminated unions",
        "docker compose healthcheck example",
        "http3 quic performance benchmark",
        "css grid auto fit minmax",
        "pytest parametrize fixtures",
    ),
    "ai": (
        "transformer attention kv cache optimization",
        "rag hybrid search reranking",
        "structured output json schema llm",
        "local llm quantization gguf benchmark",
        "python pydantic v2 validation",
        "agentic workflow evaluation metrics",
        "prompt caching latency reduction",
    ),
    "commerce": (
        "ecommerce conversion rate benchmark",
        "cross border shipping duty calculator",
        "shopify checkout optimization",
        "stripe webhook idempotency best practices",
        "supply chain inventory forecasting",
        "product photography lighting setup",
        "seasonal retail sales calendar",
    ),
}


def unix_to_webkit_micros(unix_seconds: float) -> int:
    """Convert Unix epoch seconds to Chromium WebKit microseconds since 1601-01-01 UTC."""
    return int(round(float(unix_seconds) * 1_000_000)) + (WEBKIT_EPOCH_OFFSET_SECONDS * 1_000_000)


def detect_region(lang: str = "en-US", timezone: str = "America/Los_Angeles") -> str:
    """Auto-select a regional pool code from ``lang`` & ``timezone`` (fallback: ``intl``)."""
    norm_lang = str(lang or "").strip().lower().replace("_", "-")
    norm_tz = str(timezone or "").strip().lower()

    if norm_lang:
        if norm_lang.startswith("ja") or "-jp" in norm_lang:
            return "jp"
        if norm_lang.startswith("ko") or "-kr" in norm_lang:
            return "kr"
        if norm_lang.startswith("de") or any(tag in norm_lang for tag in ("-de", "-at", "-ch")):
            return "de"
        if norm_lang.startswith("fr") or "-fr" in norm_lang:
            return "fr"
        if any(
            norm_lang.startswith(prefix)
            for prefix in ("zh-tw", "zh-hk", "zh-mo", "zh-hant")
        ):
            return "tw"
        if norm_lang.startswith("en-sg") or "-sg" in norm_lang:
            return "sg"
        if norm_lang.startswith("en-hk") or "-hk" in norm_lang:
            return "hk"
        if norm_lang.startswith("en-ca") or "-ca" in norm_lang:
            return "ca"
        if norm_lang.startswith("en-au") or "-au" in norm_lang:
            return "au"
        if norm_lang.startswith("en-gb") or "-gb" in norm_lang or "-uk" in norm_lang:
            return "gb"
        if norm_lang.startswith("en-us") or "-us" in norm_lang:
            return "us"

    if norm_tz:
        if "tokyo" in norm_tz or "japan" in norm_tz:
            return "jp"
        if "seoul" in norm_tz or "korea" in norm_tz:
            return "kr"
        if "singapore" in norm_tz:
            return "sg"
        if "hong_kong" in norm_tz:
            return "hk"
        if any(city in norm_tz for city in ("taipei", "macau")):
            return "tw"
        if any(city in norm_tz for city in ("london", "belfast", "edinburgh", "europe/gb")):
            return "gb"
        if any(city in norm_tz for city in ("berlin", "vienna", "zurich", "munich", "frankfurt")):
            return "de"
        if "paris" in norm_tz:
            return "fr"
        if norm_tz.startswith("australia/") or any(
            city in norm_tz
            for city in (
                "sydney",
                "melbourne",
                "brisbane",
                "perth",
                "adelaide",
                "hobart",
                "darwin",
                "canberra",
            )
        ):
            return "au"
        if norm_tz.startswith("canada/") or any(
            city in norm_tz
            for city in (
                "toronto",
                "vancouver",
                "montreal",
                "edmonton",
                "winnipeg",
                "halifax",
                "calgary",
                "ottawa",
                "st_johns",
                "regina",
            )
        ):
            return "ca"
        if norm_tz.startswith("us/") or any(
            city in norm_tz
            for city in (
                "new_york",
                "los_angeles",
                "chicago",
                "denver",
                "phoenix",
                "anchorage",
                "detroit",
                "indiana",
                "kentucky",
                "boise",
                "honolulu",
                "adak",
                "juneau",
                "nome",
                "sitka",
                "yakutat",
                "menominee",
                "north_dakota",
            )
        ):
            return "us"

    return "intl"


def _resolve_zoneinfo(tz_name: str) -> ZoneInfo | dt_timezone:
    cleaned = str(tz_name or "").strip()
    if cleaned:
        try:
            return ZoneInfo(cleaned)
        except (ZoneInfoNotFoundError, KeyError, ValueError):
            pass
    return dt_timezone.utc


def _make_profile_rng(
    fingerprint_seed: int,
    profile_code: str,
    nonce: int | None,
) -> tuple[random.Random, int]:
    effective_nonce = int(nonce) if nonce is not None else secrets.randbits(64)
    material = f"{int(fingerprint_seed)}|{str(profile_code)}|{effective_nonce}".encode("utf-8")
    digest = hashlib.sha256(material).digest()
    seed_int = int.from_bytes(digest, "big")
    return random.Random(seed_int), effective_nonce


def _seeded_uuid4(rng: random.Random) -> str:
    raw = bytearray(rng.getrandbits(8) for _ in range(16))
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


def compute_bookmarks_checksum(roots: dict[str, Any]) -> str:
    """Compute Chromium's exact ``BookmarkCodec`` MD5 checksum over ``roots``."""
    md5 = hashlib.md5()

    def _walk(node: dict[str, Any]) -> None:
        node_id = str(node.get("id") or "")
        name = str(node.get("name") or "")
        node_type = str(node.get("type") or "")
        md5.update(node_id.encode("utf-8"))
        md5.update(name.encode("utf-16-le"))
        if node_type == "url":
            md5.update(b"url")
            md5.update(str(node.get("url") or "").encode("utf-8"))
        else:
            md5.update(b"folder")
            children = node.get("children")
            if isinstance(children, list):
                for child in children:
                    if isinstance(child, dict):
                        _walk(child)

    for root_key in ("bookmark_bar", "other", "synced"):
        root_node = roots.get(root_key)
        if isinstance(root_node, dict):
            _walk(root_node)

    return md5.hexdigest()


def _build_site_pool(region: str, style: str, rng: random.Random) -> list[SiteEntry]:
    regional = list(_REGIONAL_SITES.get(region, _REGIONAL_SITES["intl"]))
    styled = list(_STYLE_SITES.get(style, _STYLE_SITES["general"]))

    # Deduplicate by normalized URL while blending persona + regional pools
    seen_urls: set[str] = set()
    pool: list[SiteEntry] = []
    # Prioritize persona sites alongside core regional sites
    rng.shuffle(regional)
    rng.shuffle(styled)

    for entry in styled + regional:
        key = entry.url.rstrip("/").lower()
        if key not in seen_urls:
            seen_urls.add(key)
            pool.append(entry)
    return pool


def _sample_diurnal_local_hour_minute(rng: random.Random) -> tuple[int, int, int]:
    """Sample realistic local time-of-day (daytime & evening peaks, zero 00:00–06:59 spikes)."""
    r = rng.random()
    if r < 0.35:
        # Morning: 09:00 - 12:29
        minute_of_day = rng.randint(9 * 60, 12 * 60 + 29)
    elif r < 0.70:
        # Afternoon: 14:00 - 18:29
        minute_of_day = rng.randint(14 * 60, 18 * 60 + 29)
    elif r < 0.94:
        # Evening: 20:00 - 23:29
        minute_of_day = rng.randint(20 * 60, 23 * 60 + 29)
    else:
        # Transition windows: 07:30-08:59, 12:30-13:59, 18:30-19:59
        bucket = rng.choice(((7 * 60 + 30, 8 * 60 + 59), (12 * 60 + 30, 13 * 60 + 59), (18 * 60 + 30, 19 * 60 + 59)))
        minute_of_day = rng.randint(bucket[0], bucket[1])
    hour, minute = divmod(minute_of_day, 60)
    second = rng.randint(0, 59)
    return hour, minute, second


def _generate_visit_timestamps(
    rng: random.Random,
    *,
    total_visits: int,
    days: int,
    tz: ZoneInfo | dt_timezone,
    now_utc: datetime,
) -> list[tuple[float, bool]]:
    """Generate sorted ``(unix_ts, is_session_start)`` clustered by timezone diurnal curves."""
    now_local = now_utc.astimezone(tz)
    now_ts = now_utc.timestamp()
    earliest_ts = (now_utc - timedelta(days=days)).timestamp()

    timestamps: list[tuple[float, bool]] = []
    remaining = total_visits

    while remaining > 0:
        # Pick a day offset with gentle recency bias (sqrt distribution)
        day_offset = int((rng.random() ** 1.35) * days)
        day_offset = min(max(day_offset, 0), max(days - 1, 0))
        target_date = (now_local - timedelta(days=day_offset)).date()

        hour, minute, second = _sample_diurnal_local_hour_minute(rng)
        session_start_local = datetime(
            target_date.year,
            target_date.month,
            target_date.day,
            hour,
            minute,
            second,
            tzinfo=tz,
        )
        session_ts = session_start_local.timestamp()

        # Clamp if sampled time today is in the future
        if session_ts >= now_ts - 90:
            # Shift back into an earlier valid daytime slot (1..days ago)
            fallback_days = rng.randint(1, max(1, days))
            fallback_date = (now_local - timedelta(days=fallback_days)).date()
            session_start_local = datetime(
                fallback_date.year,
                fallback_date.month,
                fallback_date.day,
                hour,
                minute,
                second,
                tzinfo=tz,
            )
            session_ts = session_start_local.timestamp()
            if session_ts < earliest_ts or session_ts >= now_ts - 90:
                session_ts = max(earliest_ts + 60, now_ts - rng.randint(600, 7200))
                session_ts = min(session_ts, now_ts - 120)

        session_len = min(remaining, rng.randint(2, 6))
        cur_ts = session_ts
        for idx in range(session_len):
            if idx > 0:
                cur_ts += rng.uniform(18.0, 260.0)
            if cur_ts >= now_ts - 15:
                break
            timestamps.append((cur_ts, idx == 0))
            remaining -= 1
            if remaining <= 0:
                break

    timestamps.sort(key=lambda item: item[0])
    # Guarantee strictly increasing timestamps (Chromium visits_time_index expects distinct times)
    deduped: list[tuple[float, bool]] = []
    last_ts = 0.0
    for ts, is_start in timestamps:
        if ts <= last_ts:
            ts = last_ts + rng.uniform(0.35, 2.5)
            if ts >= now_ts - 5:
                ts = last_ts + 0.01
        deduped.append((ts, is_start))
        last_ts = ts
    return deduped


def _segment_name_for_url(url: str) -> str:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "https").lower()
    if host.startswith("www."):
        host = host[4:]
    return f"{scheme}://{host}/" if host else url


def _day_slot_webkit_micros(unix_ts: float, tz: ZoneInfo | dt_timezone) -> int:
    local_dt = datetime.fromtimestamp(unix_ts, tz=tz)
    midnight = datetime(local_dt.year, local_dt.month, local_dt.day, 0, 0, 0, tzinfo=tz)
    return unix_to_webkit_micros(midnight.timestamp())


def _remove_sqlite_sidecars(db_path: Path) -> None:
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            try:
                sidecar.unlink()
            except OSError:
                pass


def _init_history_db(conn: sqlite3.Connection) -> None:
    conn.executescript(HISTORY_SCHEMA_SQL)
    conn.executemany(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
        (
            ("version", "70"),
            ("last_compatible_version", "16"),
            ("mmap_status", "-1"),
        ),
    )


def _init_top_sites_db(conn: sqlite3.Connection) -> None:
    conn.executescript(TOP_SITES_SCHEMA_SQL)
    conn.executemany(
        "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
        (
            ("version", "5"),
            ("last_compatible_version", "5"),
            ("mmap_status", "-1"),
        ),
    )


def _webkit_micros_to_unix(webkit_us: int) -> float:
    """Convert Chromium WebKit microseconds since 1601-01-01 UTC back to Unix seconds."""
    return (int(webkit_us) - WEBKIT_EPOCH_OFFSET_SECONDS * 1_000_000) / 1_000_000.0


def _write_history(
    default_dir: Path,
    *,
    region: str,
    style: str,
    pool: list[SiteEntry],
    core_sites: list[SiteEntry] | None,
    total_visits: int,
    days: int,
    tz: ZoneInfo | dt_timezone,
    rng: random.Random,
    mode: str,
    now_utc: datetime,
) -> tuple[int, int, int, list[tuple[str, str]], dict[str, tuple[float, float, int]]]:
    """Populate ``Default/History`` with verified Chromium 158 schema and return visit stats."""
    history_path = default_dir / "History"

    timestamps = _generate_visit_timestamps(
        rng,
        total_visits=total_visits,
        days=days,
        tz=tz,
        now_utc=now_utc,
    )

    search_engines = _REGIONAL_SEARCH_ENGINES.get(region, _REGIONAL_SEARCH_ENGINES["intl"])
    year = now_utc.year
    raw_queries = list(_REGIONAL_SEARCH_QUERIES.get(region, _REGIONAL_SEARCH_QUERIES["intl"])) + list(
        _STYLE_SEARCH_QUERIES.get(style, _STYLE_SEARCH_QUERIES["general"])
    )
    search_pool = [q.format(year=year) for q in raw_queries]
    rng.shuffle(search_pool)

    # Pick a core set of favorite sites visited more frequently (Zipf-like natural curve)
    if core_sites:
        active_core_sites = list(core_sites)
        core_keys = {s.url.rstrip("/").lower() for s in active_core_sites}
        secondary_sites = [s for s in pool if s.url.rstrip("/").lower() not in core_keys] or pool
    else:
        core_count = min(len(pool), rng.randint(6, 10))
        active_core_sites = pool[:core_count]
        secondary_sites = pool[core_count:] or pool

    # Build synthetic visit event stream
    visit_events: list[dict[str, Any]] = []
    search_idx = 0
    prev_was_search = False
    prev_site: SiteEntry | None = None

    for _idx, (unix_ts, is_session_start) in enumerate(timestamps):
        roll = rng.random()
        if is_session_start and roll < 0.22 and search_pool:
            # Omnibox / search query visit
            term = search_pool[search_idx % len(search_pool)]
            search_idx += 1
            tpl_url, tpl_title = rng.choice(search_engines)
            encoded_q = quote_plus(term)
            url = tpl_url.format(q=encoded_q)
            title = tpl_title.format(q=term)
            visit_events.append(
                {
                    "url": url,
                    "title": title,
                    "unix_ts": unix_ts,
                    "transition": TRANSITION_GENERATED,
                    "duration_us": rng.randint(10_000_000, 95_000_000),
                    "link_from_prev": False,
                    "search_term": term,
                    "consider_ntp": False,
                }
            )
            prev_was_search = True
            prev_site = None
            continue

        if (not is_session_start) and prev_site is not None and prev_site.subpages and roll < 0.45:
            # Follow internal link to subpage on the current site
            sub_url, sub_title = rng.choice(prev_site.subpages)
            visit_events.append(
                {
                    "url": sub_url,
                    "title": sub_title,
                    "unix_ts": unix_ts,
                    "transition": TRANSITION_LINK,
                    "duration_us": rng.randint(25_000_000, 320_000_000),
                    "link_from_prev": True,
                    "search_term": None,
                    "consider_ntp": False,
                }
            )
            prev_was_search = False
            continue

        # Choose core vs secondary site
        if rng.random() < 0.62:
            site = rng.choice(active_core_sites)
            is_core = True
        else:
            site = rng.choice(secondary_sites)
            is_core = False

        if prev_was_search and not is_session_start:
            transition = TRANSITION_LINK
            link_from_prev = True
            consider_ntp = False
        elif is_session_start and rng.random() < 0.55:
            transition = TRANSITION_TYPED
            link_from_prev = False
            consider_ntp = True
        elif rng.random() < 0.28:
            transition = TRANSITION_AUTO_BOOKMARK
            link_from_prev = False
            consider_ntp = is_core
        else:
            transition = TRANSITION_LINK
            link_from_prev = False
            consider_ntp = is_core and rng.random() < 0.5

        visit_events.append(
            {
                "url": site.url,
                "title": site.title,
                "unix_ts": unix_ts,
                "transition": transition,
                "duration_us": rng.randint(15_000_000, 420_000_000),
                "link_from_prev": link_from_prev,
                "search_term": None,
                "consider_ntp": consider_ntp,
            }
        )
        prev_was_search = False
        prev_site = site

    # Prepare target History database path (atomic swap for replace mode, in-place for append)
    if mode == "replace":
        tmp_history = default_dir / f".History.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        db_target = tmp_history
    else:
        tmp_history = None
        db_target = history_path

    urls_added = 0
    visits_added = 0
    search_terms_added = 0
    top_sites_list: list[tuple[str, str]] = []
    history_visit_stats: dict[str, tuple[float, float, int]] = {}

    conn = sqlite3.connect(str(db_target))
    try:
        _init_history_db(conn)
        cur = conn.cursor()

        # Load existing URLs & segments in append mode
        url_id_map: dict[str, int] = {}
        for row in cur.execute("SELECT id, url FROM urls"):
            url_id_map[str(row[1])] = int(row[0])

        segment_id_map: dict[str, int] = {}
        for row in cur.execute("SELECT id, name FROM segments"):
            if row[1] is not None:
                segment_id_map[str(row[1])] = int(row[0])

        # Aggregate segment usage increments: (segment_id, time_slot) -> count
        seg_usage_counts: dict[tuple[int, int], int] = {}
        prev_visit_id = 0

        for ev in visit_events:
            url = ev["url"]
            title = ev["title"]
            visit_time = unix_to_webkit_micros(ev["unix_ts"])
            transition = ev["transition"]
            is_typed = 1 if transition == TRANSITION_TYPED else 0

            url_id = url_id_map.get(url)
            if url_id is None:
                cur.execute(
                    """
                    INSERT INTO urls(url, title, visit_count, typed_count, last_visit_time, hidden)
                    VALUES (?, ?, 1, ?, ?, 0)
                    """,
                    (url, title, is_typed, visit_time),
                )
                url_id = int(cur.lastrowid)
                url_id_map[url] = url_id
                urls_added += 1
            else:
                cur.execute(
                    """
                    UPDATE urls
                    SET visit_count = visit_count + 1,
                        typed_count = typed_count + ?,
                        last_visit_time = MAX(last_visit_time, ?),
                        title = CASE WHEN title = '' THEN ? ELSE title END
                    WHERE id = ?
                    """,
                    (is_typed, visit_time, title, url_id),
                )

            segment_id = 0
            if ev["consider_ntp"] or transition in (TRANSITION_TYPED, TRANSITION_AUTO_BOOKMARK):
                seg_name = _segment_name_for_url(url)
                existing_seg = segment_id_map.get(seg_name)
                if existing_seg is None:
                    cur.execute(
                        "INSERT INTO segments(name, url_id) VALUES (?, ?)",
                        (seg_name, url_id),
                    )
                    existing_seg = int(cur.lastrowid)
                    segment_id_map[seg_name] = existing_seg
                segment_id = existing_seg
                slot = _day_slot_webkit_micros(ev["unix_ts"], tz)
                seg_usage_counts[(segment_id, slot)] = seg_usage_counts.get((segment_id, slot), 0) + 1

            from_visit = prev_visit_id if (ev["link_from_prev"] and prev_visit_id > 0) else 0
            cur.execute(
                """
                INSERT INTO visits(
                    url, visit_time, from_visit, external_referrer_url, transition,
                    segment_id, visit_duration, incremented_omnibox_typed_score,
                    opener_visit, originator_cache_guid, originator_visit_id,
                    originator_from_visit, originator_opener_visit,
                    is_known_to_sync, consider_for_ntp_most_visited,
                    visited_link_id, app_id
                )
                VALUES (?, ?, ?, '', ?, ?, ?, ?, 0, '', 0, 0, 0, 0, ?, 0, NULL)
                """,
                (
                    url_id,
                    visit_time,
                    from_visit,
                    transition,
                    segment_id,
                    ev["duration_us"],
                    is_typed,
                    1 if ev["consider_ntp"] else 0,
                ),
            )
            visit_id = int(cur.lastrowid)
            prev_visit_id = visit_id
            visits_added += 1

            cur.execute(
                "INSERT OR IGNORE INTO visit_source(id, source) VALUES (?, 0)",
                (visit_id,),
            )

            if ev["search_term"]:
                term = str(ev["search_term"]).strip()
                cur.execute(
                    """
                    INSERT INTO keyword_search_terms(keyword_id, url_id, term, normalized_term)
                    VALUES (?, ?, ?, ?)
                    """,
                    (2, url_id, term, term.lower()),
                )
                search_terms_added += 1

        for (seg_id, time_slot), delta in sorted(seg_usage_counts.items()):
            existing_row = cur.execute(
                "SELECT id FROM segment_usage WHERE segment_id = ? AND time_slot = ?",
                (seg_id, time_slot),
            ).fetchone()
            if existing_row is not None:
                cur.execute(
                    "UPDATE segment_usage SET visit_count = visit_count + ? WHERE id = ?",
                    (delta, int(existing_row[0])),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO segment_usage(segment_id, time_slot, visit_count)
                    VALUES (?, ?, ?)
                    """,
                    (seg_id, time_slot, delta),
                )

        # Compute top visited non-search sites for shortcut/Top Sites candidates
        top_rows = cur.execute(
            """
            SELECT url, title
            FROM urls
            WHERE url NOT LIKE '%/search?%' AND url NOT LIKE '%search.naver%'
            ORDER BY typed_count DESC, visit_count DESC, last_visit_time DESC
            LIMIT 8
            """
        ).fetchall()
        top_sites_list = [(str(r[0]), str(r[1])) for r in top_rows]

        # Collect per-URL visit statistics (earliest_unix, latest_unix, visit_count)
        stats_rows = cur.execute(
            """
            SELECT u.url, MIN(v.visit_time), MAX(v.visit_time), COUNT(v.id)
            FROM urls u
            JOIN visits v ON v.url = u.id
            GROUP BY u.id
            """
        ).fetchall()
        for url_str, min_us, max_us, v_count in stats_rows:
            norm_key = str(url_str).rstrip("/").lower()
            earliest_unix = _webkit_micros_to_unix(int(min_us))
            latest_unix = _webkit_micros_to_unix(int(max_us))
            count_int = int(v_count)
            prev = history_visit_stats.get(norm_key)
            if prev is None:
                history_visit_stats[norm_key] = (earliest_unix, latest_unix, count_int)
            else:
                history_visit_stats[norm_key] = (
                    min(prev[0], earliest_unix),
                    max(prev[1], latest_unix),
                    prev[2] + count_int,
                )

        conn.commit()
    finally:
        conn.close()

    if tmp_history is not None:
        _remove_sqlite_sidecars(history_path)
        os.replace(tmp_history, history_path)

    return urls_added, visits_added, search_terms_added, top_sites_list, history_visit_stats


def _write_top_sites_db(
    top_sites_path: Path,
    top_sites_list: list[tuple[str, str]],
    *,
    mode: str,
) -> int:
    if mode == "replace":
        tmp_path = top_sites_path.parent / f".TopSites.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        target = tmp_path
    else:
        tmp_path = None
        target = top_sites_path

    merged: list[tuple[str, str]] = []
    conn = sqlite3.connect(str(target))
    try:
        _init_top_sites_db(conn)
        cur = conn.cursor()
        existing: list[tuple[str, str]] = []
        if mode == "append":
            for row in cur.execute("SELECT url, title FROM top_sites ORDER BY url_rank ASC"):
                existing.append((str(row[0]), str(row[1])))

        seen: set[str] = set()
        for url, title in existing + top_sites_list:
            key = url.rstrip("/").lower()
            if key in seen:
                continue
            seen.add(key)
            merged.append((url, title))
            if len(merged) >= 8:
                break

        cur.execute("DELETE FROM top_sites")
        for rank, (url, title) in enumerate(merged):
            cur.execute(
                "INSERT INTO top_sites(url, url_rank, title) VALUES (?, ?, ?)",
                (url, rank, title),
            )
        conn.commit()
    finally:
        conn.close()

    if tmp_path is not None:
        _remove_sqlite_sidecars(top_sites_path)
        os.replace(tmp_path, top_sites_path)

    return len(merged)


def _collect_existing_bookmarks_state(
    roots: dict[str, Any],
) -> tuple[int, set[str]]:
    max_id = 3
    existing_urls: set[str] = set()

    def _walk(node: dict[str, Any]) -> None:
        nonlocal max_id
        try:
            nid = int(str(node.get("id") or "0"))
            if nid > max_id:
                max_id = nid
        except ValueError:
            pass
        if node.get("type") == "url" and isinstance(node.get("url"), str):
            existing_urls.add(node["url"].rstrip("/").lower())
        children = node.get("children")
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict):
                    _walk(child)

    for key in ("bookmark_bar", "other", "synced"):
        root_node = roots.get(key)
        if isinstance(root_node, dict):
            _walk(root_node)
    return max_id, existing_urls


def _make_empty_bookmark_roots(base_time_us: int) -> dict[str, Any]:
    ts_str = str(base_time_us)
    return {
        "bookmark_bar": {
            "children": [],
            "date_added": ts_str,
            "date_last_used": "0",
            "date_modified": ts_str,
            "guid": BOOKMARK_BAR_UUID,
            "id": "1",
            "name": "Bookmarks bar",
            "type": "folder",
        },
        "other": {
            "children": [],
            "date_added": ts_str,
            "date_last_used": "0",
            "date_modified": ts_str,
            "guid": OTHER_BOOKMARKS_UUID,
            "id": "2",
            "name": "Other bookmarks",
            "type": "folder",
        },
        "synced": {
            "children": [],
            "date_added": ts_str,
            "date_last_used": "0",
            "date_modified": ts_str,
            "guid": MOBILE_BOOKMARKS_UUID,
            "id": "3",
            "name": "Mobile bookmarks",
            "type": "folder",
        },
    }


def _rebalance_for_folder_groups(
    direct_entries: list[SiteEntry],
    rest_entries: list[SiteEntry],
    *,
    folder_labels: dict[str, str],
    existing_folder_names: set[str],
    min_groups_needed: int,
) -> tuple[list[SiteEntry], list[SiteEntry]]:
    """Swap at most a few items between direct bar and rest so multi-item folders can form."""
    if min_groups_needed <= 0 or not direct_entries or not rest_entries:
        return direct_entries, rest_entries

    def _label_of(entry: SiteEntry) -> str:
        return folder_labels.get(entry.category, folder_labels["tools"])

    direct = list(direct_entries)
    rest = list(rest_entries)

    def _count_valid_groups(entries: list[SiteEntry]) -> tuple[int, dict[str, int]]:
        counts: dict[str, int] = {}
        for item in entries:
            lbl = _label_of(item)
            if lbl in existing_folder_names:
                continue
            counts[lbl] = counts.get(lbl, 0) + 1
        valid = sum(1 for c in counts.values() if c >= 2)
        return valid, counts

    for _ in range(min_groups_needed):
        valid_groups, rest_counts = _count_valid_groups(rest)
        if valid_groups >= min_groups_needed:
            break
        # Find a direct item whose label currently has count == 1 in rest (upgrading it to 2)
        swap_pair: tuple[int, int] | None = None
        for d_idx in range(len(direct) - 1, -1, -1):
            d_label = _label_of(direct[d_idx])
            if d_label in existing_folder_names or rest_counts.get(d_label, 0) != 1:
                continue
            # Swap with a singleton in rest of a different label
            for r_idx, r_item in enumerate(rest):
                r_label = _label_of(r_item)
                if r_label != d_label and (r_label in existing_folder_names or rest_counts.get(r_label, 0) == 1):
                    swap_pair = (d_idx, r_idx)
                    break
            if swap_pair is not None:
                break
        if swap_pair is None:
            break
        d_idx, r_idx = swap_pair
        direct[d_idx], rest[r_idx] = rest[r_idx], direct[d_idx]

    return direct, rest


def _write_bookmarks(
    default_dir: Path,
    *,
    region: str,
    intensity: str,
    pool: list[SiteEntry],
    target_count: int,
    days: int,
    rng: random.Random,
    mode: str,
    now_utc: datetime,
    history_visit_stats: dict[str, tuple[float, float, int]] | None = None,
    core_sites: list[SiteEntry] | None = None,
) -> int:
    """Create or merge ``Default/Bookmarks`` with grouped folders, strict causality & valid Chrome MD5."""
    bookmarks_path = default_dir / "Bookmarks"
    visit_stats = history_visit_stats or {}
    now_ts = now_utc.timestamp()
    now_us = unix_to_webkit_micros(now_ts)
    base_unix = (now_utc - timedelta(days=days + rng.randint(2, 14))).timestamp()
    base_time_us = unix_to_webkit_micros(base_unix)

    roots: dict[str, Any] | None = None
    loaded_from_disk = False
    if mode == "append" and bookmarks_path.is_file():
        try:
            loaded = json.loads(bookmarks_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict) and isinstance(loaded.get("roots"), dict):
                loaded_roots = loaded["roots"]
                if all(isinstance(loaded_roots.get(k), dict) for k in ("bookmark_bar", "other", "synced")):
                    roots = loaded_roots
                    loaded_from_disk = True
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            roots = None

    if roots is None:
        roots = _make_empty_bookmark_roots(base_time_us)

    next_id, existing_urls = _collect_existing_bookmarks_state(roots)

    def _alloc_id() -> str:
        nonlocal next_id
        next_id += 1
        return str(next_id)

    # Prioritize visited core sites, then other visited sites, then unvisited pool candidates
    core_keys = {s.url.rstrip("/").lower() for s in (core_sites or [])}
    tier1_core_visited: list[tuple[int, float, SiteEntry]] = []
    tier2_other_visited: list[tuple[int, float, SiteEntry]] = []
    tier3_unvisited: list[SiteEntry] = []

    for site in pool:
        if not site.bookmarkable:
            continue
        norm = site.url.rstrip("/").lower()
        if norm in existing_urls:
            continue
        stat = visit_stats.get(norm)
        if stat is not None:
            vcount = int(stat[2])
            if norm in core_keys:
                tier1_core_visited.append((vcount, rng.random(), site))
            else:
                tier2_other_visited.append((vcount, rng.random(), site))
        else:
            tier3_unvisited.append(site)

    tier1_core_visited.sort(key=lambda item: (-item[0], item[1]))
    tier2_other_visited.sort(key=lambda item: (-item[0], item[1]))
    rng.shuffle(tier3_unvisited)

    ordered_candidates: list[SiteEntry] = (
        [item[2] for item in tier1_core_visited]
        + [item[2] for item in tier2_other_visited]
        + tier3_unvisited
    )
    selected = ordered_candidates[:target_count]

    # If appending to an existing valid Bookmarks file and 0 new bookmarks can be added,
    # return early without mutating any folder date_modified timestamps.
    if loaded_from_disk and not selected:
        return 0

    # Pre-plan unvisited bookmarks so ~50% naturally keep date_last_used = "0"
    unvisited_selected_norms = [
        e.url.rstrip("/").lower()
        for e in selected
        if e.url.rstrip("/").lower() not in visit_stats
    ]
    unvisited_zero_used: set[str] = set()
    if len(unvisited_selected_norms) == 1:
        if rng.random() < 0.5:
            unvisited_zero_used.add(unvisited_selected_norms[0])
    elif len(unvisited_selected_norms) >= 2:
        shuffled_unvisited = list(unvisited_selected_norms)
        rng.shuffle(shuffled_unvisited)
        zero_k = max(
            1,
            min(
                len(shuffled_unvisited) - 1,
                int(round(len(shuffled_unvisited) * rng.uniform(0.45, 0.55))),
            ),
        )
        unvisited_zero_used.update(shuffled_unvisited[:zero_k])

    def _make_url_node(entry: SiteEntry) -> dict[str, Any]:
        norm = entry.url.rstrip("/").lower()
        stat = visit_stats.get(norm)
        if stat is not None:
            earliest_ts, latest_ts, _vcount = stat
            latest_us = min(now_us, unix_to_webkit_micros(latest_ts))
            earliest_us = min(latest_us, unix_to_webkit_micros(earliest_ts))
            if rng.random() < 0.70 or earliest_ts >= latest_ts:
                # Added slightly before or around the earliest visit
                max_back = min(3 * 86400.0, max(120.0, (earliest_ts - base_unix) * 0.45))
                added_ts = max(base_unix + 60.0, earliest_ts - rng.uniform(0.0, max_back))
                added_us = min(earliest_us, unix_to_webkit_micros(added_ts))
            else:
                # Bookmarked shortly after earliest visit, strictly <= latest visit
                span = min(2 * 86400.0, max(0.0, latest_ts - earliest_ts))
                added_ts = earliest_ts + rng.uniform(0.0, span)
                added_us = min(latest_us, unix_to_webkit_micros(added_ts))
            used_us = max(added_us, latest_us)
            used_str = str(min(now_us, used_us))
        else:
            added_ts = (now_utc - timedelta(days=rng.uniform(0.5, max(1.0, float(days))))).timestamp()
            added_ts = min(added_ts, now_ts - 120.0)
            added_us = unix_to_webkit_micros(added_ts)
            if norm in unvisited_zero_used:
                used_str = "0"
            else:
                max_forward = max(60.0, min(5 * 86400.0, (now_ts - 60.0) - added_ts))
                used_ts = min(now_ts - 60.0, added_ts + rng.uniform(30.0, max_forward))
                used_us = max(added_us, min(now_us - 1_000_000, unix_to_webkit_micros(used_ts)))
                used_str = str(used_us)

        return {
            "date_added": str(added_us),
            "date_last_used": used_str,
            "guid": _seeded_uuid4(rng),
            "id": _alloc_id(),
            "name": _short_label_for_site(entry),
            "type": "url",
            "url": entry.url,
        }

    preset = _INTENSITY_CONFIG.get(intensity, _INTENSITY_CONFIG["standard"])
    direct_lo, direct_hi = preset["bar_direct"]  # type: ignore[misc]
    folder_lo, folder_hi = preset["bar_folders"]  # type: ignore[misc]
    max_bar_folders = int(folder_hi)

    folder_labels = _FOLDER_LABELS.get(region, _FOLDER_LABELS["intl"])
    bar_children: list[dict[str, Any]] = roots["bookmark_bar"].setdefault("children", [])
    other_children: list[dict[str, Any]] = roots["other"].setdefault("children", [])

    existing_direct_count = sum(
        1 for c in bar_children if isinstance(c, dict) and c.get("type") == "url"
    )
    existing_folders: dict[str, dict[str, Any]] = {}
    for child in bar_children:
        if isinstance(child, dict) and child.get("type") == "folder" and isinstance(child.get("name"), str):
            existing_folders[child["name"]] = child
    existing_folder_count = len(existing_folders)

    is_fresh_bar = existing_direct_count == 0 and existing_folder_count == 0
    if is_fresh_bar:
        direct_target = min(len(selected), rng.randint(direct_lo, direct_hi))
        direct_cap = direct_target
        max_new_folders = max_bar_folders
        desired_new_folders = rng.randint(folder_lo, folder_hi)
    else:
        direct_cap = MAX_BOOKMARK_BAR_DIRECT_URLS
        remaining_direct = max(0, direct_cap - existing_direct_count)
        direct_target = min(len(selected), remaining_direct, rng.randint(1, 2)) if remaining_direct > 0 else 0
        max_new_folders = max(0, max_bar_folders - existing_folder_count)
        desired_new_folders = min(max_new_folders, rng.randint(folder_lo, folder_hi))

    direct_entries = selected[:direct_target]
    rest_entries = selected[direct_target:]

    # Ensure multi-item folder candidates exist when fresh standard/rich bars expect folders
    if is_fresh_bar and desired_new_folders > 0 and rest_entries:
        min_groups_needed = min(folder_lo, max_new_folders)
        direct_entries, rest_entries = _rebalance_for_folder_groups(
            direct_entries,
            rest_entries,
            folder_labels=folder_labels,
            existing_folder_names=set(existing_folders.keys()),
            min_groups_needed=min_groups_needed,
        )

    added = 0
    bar_mutated = False
    other_mutated = False
    mutated_existing_folders: list[dict[str, Any]] = []

    # 1. Place direct bookmark-bar URLs
    current_direct_count = existing_direct_count
    for entry in direct_entries:
        bar_children.append(_make_url_node(entry))
        existing_urls.add(entry.url.rstrip("/").lower())
        current_direct_count += 1
        added += 1
        bar_mutated = True

    # 2. In append mode, route matching entries into existing bookmark-bar folders with < 8 items
    unplaced_for_folders: list[SiteEntry] = []
    for entry in rest_entries:
        label = folder_labels.get(entry.category, folder_labels["tools"])
        existing_folder = existing_folders.get(label)
        if existing_folder is not None:
            f_children = existing_folder.setdefault("children", [])
            if len(f_children) < MAX_BOOKMARK_FOLDER_ITEMS:
                f_children.append(_make_url_node(entry))
                existing_urls.add(entry.url.rstrip("/").lower())
                added += 1
                bar_mutated = True
                if existing_folder not in mutated_existing_folders:
                    mutated_existing_folders.append(existing_folder)
                continue
        unplaced_for_folders.append(entry)

    # 3. Group remaining candidates by folder label BEFORE creating any new folder
    grouped_candidates: dict[str, list[SiteEntry]] = {}
    overflow_entries: list[SiteEntry] = []
    for entry in unplaced_for_folders:
        label = folder_labels.get(entry.category, folder_labels["tools"])
        if label in existing_folders:
            # Existing folder with this label is already at capacity (>= 8); do not duplicate
            overflow_entries.append(entry)
        else:
            grouped_candidates.setdefault(label, []).append(entry)

    # STRICT INVARIANT: only groups with >= 2 bookmarks may become new folders
    eligible_groups: list[tuple[str, list[SiteEntry]]] = []
    for label, group_items in grouped_candidates.items():
        if len(group_items) >= 2:
            eligible_groups.append((label, group_items))
        else:
            overflow_entries.extend(group_items)

    # Prefer larger natural category groups, tie-broken deterministically via RNG
    rng.shuffle(eligible_groups)
    eligible_groups.sort(key=lambda pair: -len(pair[1]))

    new_folder_budget = min(desired_new_folders, max_new_folders, len(eligible_groups))
    chosen_groups = eligible_groups[:new_folder_budget]
    unchosen_groups = eligible_groups[new_folder_budget:]
    for _lbl, extra_items in unchosen_groups:
        overflow_entries.extend(extra_items)

    # 4. Create new bookmark-bar folders (guaranteed >= 2 children, strict timestamp causality)
    for label, group_items in chosen_groups:
        folder_items = group_items[:MAX_BOOKMARK_FOLDER_ITEMS]
        if len(group_items) > MAX_BOOKMARK_FOLDER_ITEMS:
            overflow_entries.extend(group_items[MAX_BOOKMARK_FOLDER_ITEMS:])
        child_nodes = [_make_url_node(item) for item in folder_items]
        for item in folder_items:
            existing_urls.add(item.url.rstrip("/").lower())
            added += 1

        min_child_added = min(int(c["date_added"]) for c in child_nodes)
        max_child_added = max(int(c["date_added"]) for c in child_nodes)
        folder_added_us = max(1, min_child_added - rng.randint(60_000_000, 3_600_000_000))
        folder_modified_us = max(folder_added_us, max_child_added)

        folder_node = {
            "children": child_nodes,
            "date_added": str(folder_added_us),
            "date_last_used": "0",
            "date_modified": str(folder_modified_us),
            "guid": _seeded_uuid4(rng),
            "id": _alloc_id(),
            "name": label,
            "type": "folder",
        }
        bar_children.append(folder_node)
        existing_folders[label] = folder_node
        bar_mutated = True

    # Update timestamps of any existing folders that received new items (strict causality)
    for folder_node in mutated_existing_folders:
        f_children = folder_node.get("children", [])
        if not f_children:
            continue
        min_child_added = min(int(c["date_added"]) for c in f_children)
        max_child_added = max(int(c["date_added"]) for c in f_children)
        cur_added = int(str(folder_node.get("date_added") or str(min_child_added)))
        if cur_added > min_child_added:
            cur_added = max(1, min_child_added - rng.randint(60_000_000, 600_000_000))
            folder_node["date_added"] = str(cur_added)
        folder_node["date_modified"] = str(max(cur_added, max_child_added))

    # 5. Overflow / singleton bookmarks top up remaining direct bar slots within cap, then go to "other"
    for entry in overflow_entries:
        if current_direct_count < direct_cap:
            bar_children.append(_make_url_node(entry))
            current_direct_count += 1
            bar_mutated = True
        else:
            other_children.append(_make_url_node(entry))
            other_mutated = True
        existing_urls.add(entry.url.rstrip("/").lower())
        added += 1

    # 6. Finalize root timestamps with strict causality (NEVER overwrite with now_utc;
    #    do NOT mutate date_modified if 0 items were added to that root in append mode)
    def _finalize_root(root_node: dict[str, Any], *, mutated: bool) -> None:
        if not mutated:
            return
        children = root_node.get("children", [])
        if not children:
            return
        min_child_added = min(int(c["date_added"]) for c in children)
        max_child_ts = max(
            max(int(c["date_added"]), int(str(c.get("date_modified") or "0")))
            for c in children
        )
        cur_added = int(str(root_node.get("date_added") or str(min_child_added)))
        if cur_added > min_child_added:
            cur_added = max(1, min_child_added - rng.randint(60_000_000, 3_600_000_000))
            root_node["date_added"] = str(cur_added)
        existing_mod = int(str(root_node.get("date_modified") or "0")) if loaded_from_disk else 0
        root_node["date_modified"] = str(max(cur_added, existing_mod, max_child_ts))

    _finalize_root(roots["bookmark_bar"], mutated=bar_mutated)
    _finalize_root(roots["other"], mutated=other_mutated)

    checksum = compute_bookmarks_checksum(roots)
    doc = {
        "checksum": checksum,
        "roots": roots,
        "version": 1,
    }

    tmp_path = default_dir / f".Bookmarks.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        tmp_path.write_text(
            json.dumps(doc, ensure_ascii=False, indent=3),
            encoding="utf-8",
        )
        os.replace(tmp_path, bookmarks_path)
    except OSError:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    if mode == "replace":
        bak_path = default_dir / "Bookmarks.bak"
        if bak_path.exists():
            try:
                bak_path.unlink()
            except OSError:
                pass

    return added


def _merge_preferences_footprint(
    default_dir: Path,
    *,
    show_bookmark_bar: bool | None,
    include_shortcuts: bool,
    shortcut_entries: list[tuple[str, str]],
    mode: str,
) -> int:
    """Safely merge bookmark_bar, NTP visibility flags and custom_links into ``Default/Preferences``."""
    prefs_path = default_dir / "Preferences"
    data: dict[str, Any] = {}
    if prefs_path.is_file():
        try:
            loaded = json.loads(prefs_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            data = {}

    if show_bookmark_bar is not None:
        bb = data.get("bookmark_bar")
        if not isinstance(bb, dict):
            bb = {}
            data["bookmark_bar"] = bb
        bb["show_on_all_tabs"] = bool(show_bookmark_bar)

    shortcuts_written = 0
    if include_shortcuts:
        cl = data.get("custom_links")
        if not isinstance(cl, dict):
            cl = {}
            data["custom_links"] = cl
        cl["initialized"] = True

        existing_list: list[dict[str, Any]] = []
        if mode == "append" and isinstance(cl.get("list"), list):
            for item in cl["list"]:
                if isinstance(item, dict) and isinstance(item.get("url"), str):
                    existing_list.append(item)

        seen_urls = {str(item["url"]).rstrip("/").lower() for item in existing_list}
        merged_list = list(existing_list)
        for url, title in shortcut_entries:
            norm = url.rstrip("/").lower()
            if norm in seen_urls:
                continue
            seen_urls.add(norm)
            merged_list.append(
                {
                    "isMostVisited": False,
                    "title": title,
                    "url": url,
                }
            )
            if len(merged_list) >= 8:
                break

        cl["list"] = merged_list
        shortcuts_written = len(merged_list)

        # Chromium 158 NTP shortcuts visibility prefs (chrome/browser/new_tab_page/prefs/ntp_pref_names.h)
        ntp = data.get("ntp")
        if not isinstance(ntp, dict):
            ntp = {}
            data["ntp"] = ntp
        ntp["shortcust_visible"] = True
        ntp["custom_links_visible"] = True
        ntp["personal_shortcuts_visible"] = True
        ntp["enterprise_shortcuts_visible"] = False

    default_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = default_dir / f".Preferences.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        tmp_path.write_text(
            json.dumps(data, ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8",
        )
        os.replace(tmp_path, prefs_path)
    except OSError:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    return shortcuts_written


def generate_browser_footprint(
    profile_dir: Path,
    *,
    lang: str = "en-US",
    timezone: str = "America/Los_Angeles",
    fingerprint_seed: int = 1,
    profile_code: str = "",
    style: str = "general",
    intensity: str = "standard",
    days: int = 30,
    include_history: bool = True,
    include_bookmarks: bool = True,
    include_shortcuts: bool = True,
    show_bookmark_bar: bool | None = None,
    mode: str = "append",
    nonce: int | None = None,
) -> dict[str, Any]:
    """Generate realistic offline Chromium 158 footprint files inside ``profile_dir/Default``."""
    norm_style = str(style or "general").strip().lower()
    if norm_style not in ALLOWED_STYLES:
        raise ValueError(
            f"不支持的画像风格 (style): {style!r}，允许值: {', '.join(ALLOWED_STYLES)}"
        )

    norm_intensity = str(intensity or "standard").strip().lower()
    if norm_intensity not in ALLOWED_INTENSITIES:
        raise ValueError(
            f"不支持的生成强度 (intensity): {intensity!r}，允许值: {', '.join(ALLOWED_INTENSITIES)}"
        )

    norm_mode = str(mode or "append").strip().lower()
    if norm_mode not in ALLOWED_MODES:
        raise ValueError(
            f"不支持的写入模式 (mode): {mode!r}，允许值: {', '.join(ALLOWED_MODES)}"
        )

    clamped_days = max(1, min(180, int(days)))
    region = detect_region(lang, timezone)
    tz = _resolve_zoneinfo(timezone)
    rng, effective_nonce = _make_profile_rng(fingerprint_seed, profile_code, nonce)
    now_utc = datetime.now(dt_timezone.utc)

    default_dir = Path(profile_dir) / "Default"
    default_dir.mkdir(parents=True, exist_ok=True)

    preset = _INTENSITY_CONFIG[norm_intensity]
    visit_lo, visit_hi = preset["visits"]  # type: ignore[misc]
    bm_lo, bm_hi = preset["bookmarks"]  # type: ignore[misc]
    target_shortcuts = int(preset["shortcuts"])  # type: ignore[arg-type]

    target_visits = rng.randint(visit_lo, visit_hi)
    target_bookmarks = rng.randint(bm_lo, bm_hi)
    pool = _build_site_pool(region, norm_style, rng)

    history_urls_added = 0
    history_visits_added = 0
    search_terms_added = 0
    top_sites_list: list[tuple[str, str]] = []
    history_visit_stats: dict[str, tuple[float, float, int]] = {}
    core_sites: list[SiteEntry] = []

    if include_history:
        core_count = min(len(pool), rng.randint(6, 10))
        core_sites = pool[:core_count]
        (
            history_urls_added,
            history_visits_added,
            search_terms_added,
            top_sites_list,
            history_visit_stats,
        ) = _write_history(
            default_dir,
            region=region,
            style=norm_style,
            pool=pool,
            core_sites=core_sites,
            total_visits=target_visits,
            days=clamped_days,
            tz=tz,
            rng=rng,
            mode=norm_mode,
            now_utc=now_utc,
        )

    bookmarks_added = 0
    if include_bookmarks:
        bookmarks_added = _write_bookmarks(
            default_dir,
            region=region,
            intensity=norm_intensity,
            pool=pool,
            target_count=target_bookmarks,
            days=clamped_days,
            rng=rng,
            mode=norm_mode,
            now_utc=now_utc,
            history_visit_stats=history_visit_stats,
            core_sites=core_sites,
        )

    shortcut_candidates: list[tuple[str, str]] = []
    top_sites_written = 0
    if include_shortcuts:
        pool_short_titles = {
            s.url.rstrip("/").lower(): _short_label_for_site(s) for s in pool
        }
        seen_sc: set[str] = set()
        # Blend top-visited sites and shortcut-eligible pool items using concise short titles
        eligible_pool = [s for s in pool if s.shortcut_eligible]
        rng.shuffle(eligible_pool)
        for url, title in top_sites_list:
            key = url.rstrip("/").lower()
            if key not in seen_sc:
                seen_sc.add(key)
                short_title = (
                    pool_short_titles.get(key)
                    or _CATALOG_SHORT_TITLES.get(key)
                    or _derive_short_title(title, url)
                )
                shortcut_candidates.append((url, short_title))
        for entry in eligible_pool:
            key = entry.url.rstrip("/").lower()
            if key not in seen_sc:
                seen_sc.add(key)
                shortcut_candidates.append((entry.url, _short_label_for_site(entry)))
        shortcut_candidates = shortcut_candidates[:target_shortcuts]

        top_sites_written = _write_top_sites_db(
            default_dir / "Top Sites",
            shortcut_candidates,
            mode=norm_mode,
        )

    resolved_show_bookmark_bar: bool | None
    if show_bookmark_bar is None:
        resolved_show_bookmark_bar = True if include_bookmarks else None
    else:
        resolved_show_bookmark_bar = bool(show_bookmark_bar)

    shortcuts_written = 0
    if resolved_show_bookmark_bar is not None or include_shortcuts:
        shortcuts_written = _merge_preferences_footprint(
            default_dir,
            show_bookmark_bar=resolved_show_bookmark_bar,
            include_shortcuts=include_shortcuts,
            shortcut_entries=shortcut_candidates,
            mode=norm_mode,
        )

    return {
        "region": region,
        "style": norm_style,
        "intensity": norm_intensity,
        "days": clamped_days,
        "mode": norm_mode,
        "nonce": effective_nonce,
        "history_urls_added": history_urls_added,
        "history_visits_added": history_visits_added,
        "search_terms_added": search_terms_added,
        "bookmarks_added": bookmarks_added,
        "shortcuts_written": shortcuts_written,
        "top_sites_written": top_sites_written,
        "show_bookmark_bar": resolved_show_bookmark_bar,
    }


__all__ = [
    "ALLOWED_INTENSITIES",
    "ALLOWED_MODES",
    "ALLOWED_STYLES",
    "BOOKMARK_BAR_UUID",
    "HISTORY_SCHEMA_SQL",
    "MAX_BOOKMARK_BAR_DIRECT_URLS",
    "MAX_BOOKMARK_FOLDER_ITEMS",
    "MOBILE_BOOKMARKS_UUID",
    "OTHER_BOOKMARKS_UUID",
    "SUPPORTED_REGIONS",
    "SiteEntry",
    "TOP_SITES_SCHEMA_SQL",
    "TRANSITION_AUTO_BOOKMARK",
    "TRANSITION_GENERATED",
    "TRANSITION_LINK",
    "TRANSITION_TYPED",
    "WEBKIT_EPOCH_OFFSET_SECONDS",
    "compute_bookmarks_checksum",
    "detect_region",
    "generate_browser_footprint",
    "unix_to_webkit_micros",
]
