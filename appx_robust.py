"""Robust Appx course extractor.

This is the fix for the "only 21 links" problem.  The legacy ``appex_v4`` flow
picked *one* of two hierarchies based on whether ``course_by_id`` happened to
return ``data`` (which it almost always does), so folder-wise courses were
silently routed to the subject/topic path and most of their content was lost.

This module instead **always traverses both** structures and merges them:

* Subject/topic path:
  ``allsubjectfrmlivecourseclass`` → ``alltopicfrmlivecourseclass`` →
  ``livecourseclassbycoursesubtopconceptapiv3``
* Folder path (recursively, with depth protection):
  ``folder_contentsv2``

It also:

* fetches ``get_mpd_drm_links`` for encrypted video IDs (and marks them),
* collects every material type (VIDEO / PDF / TEST / IMAGE / document),
* deduplicates by normalized URL, so separate assets attached to one item
  (for example a video plus its PDF) are both retained,
* adds safe per-endpoint diagnostic logging (status / page / counts; secrets
  masked) so an "only 21 links" outcome now explains itself,
* uses bounded retries, timeouts and bounded concurrency,
* returns an :class:`ExtractionSummary` the bot can show the user.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import aiohttp

from appx_crypto import decrypt_appx, decode_base64_safe
import logging
LOGGER = logging.getLogger("appx_robust")
import html
import re

def clean_url(url: str) -> str:
    if not url:
        return ""
    value = html.unescape(str(url).strip())
    value = re.sub(r"\s+", "", value)
    return value.strip("\\\"'\u0060,;")


# Hard ceiling on nested-folder recursion to prevent pathological loops.
MAX_FOLDER_DEPTH = 12
# Bound the number of in-flight detail requests so the event loop stays live.
DEFAULT_CONCURRENCY = 10
# Per-request retry budget (bounded, never infinite).
DEFAULT_RETRIES = 3
DEFAULT_TIMEOUT = 30

Material = Dict[str, Any]


@dataclass
class ExtractionSummary:
    """Diagnostic + content summary returned to the bot layer."""

    lines: List[str] = field(default_factory=list)
    subjects: int = 0
    topics: int = 0
    folders: int = 0
    videos: int = 0
    pdfs: int = 0
    images: int = 0
    others: int = 0
    api_items_scanned: int = 0
    duplicates_removed: int = 0
    failed: List[str] = field(default_factory=list)
    endpoints_hit: int = 0
    non200: List[str] = field(default_factory=list)
    subject_path_used: bool = False
    folder_path_used: bool = False

    def render_user_report(self) -> str:
        """Plain-text summary suitable for a Telegram reply."""
        protected = sum(1 for line in self.lines if "*" in line)
        return (
            "📊 <b>Extraction Summary</b>\n"
            "━━━━━━━━━━━━━━━━━━━━━\n"
            f"├─ 📚 Subjects scanned: <b>{self.subjects}</b>\n"
            f"├─ 🧩 Topics scanned: <b>{self.topics}</b>\n"
            f"├─ 📁 Folders scanned: <b>{self.folders}</b>\n"
            f"├─ 🔎 API items scanned: <b>{self.api_items_scanned}</b>\n"
            f"├─ 🎬 Videos: <b>{self.videos}</b>\n"
            f"├─ 📄 PDFs/Notes: <b>{self.pdfs}</b>\n"
            f"├─ 🖼 Images: <b>{self.images}</b>\n"
            f"├─ 🔗 Other resources: <b>{self.others}</b>\n"
            f"├─ 🔐 DRM/keyed items: <b>{protected}</b>\n"
            f"├─ ♻️ Duplicates removed: <b>{self.duplicates_removed}</b>\n"
            f"├─ ⚠️ Failed/skipped sections: <b>{len(self.failed)}</b>\n"
            f"└─ 🧭 Endpoints queried: <b>{self.endpoints_hit}</b>\n"
            "━━━━━━━━━━━━━━━━━━━━━"
        )


def _material_type(item: Material) -> str:
    return str(item.get("material_type") or "").upper()


def _strip_title(title: Any) -> str:
    return str(title or "Untitled").replace("\n", " ").strip() or "Untitled"


def _looks_like_url(value: str) -> bool:
    return value.startswith(("http://", "https://"))


class AppxExtractor:
    """Traverse an Appx course fully and dedup the result."""

    def __init__(
        self,
        api_base: str,
        headers: Dict[str, str],
        course_id: str,
        *,
        concurrency: int = DEFAULT_CONCURRENCY,
        retries: int = DEFAULT_RETRIES,
        timeout: int = DEFAULT_TIMEOUT,
        loop: Optional[asyncio.AbstractEventLoop] = None,
        max_pages: int = 200,
    ):
        self.api_base = api_base.rstrip("/")
        self.headers = dict(headers or {})
        self.course_id = str(course_id)
        self.retries = retries
        self.timeout = timeout
        self.max_pages = max(1, max_pages)
        self.semaphore = asyncio.Semaphore(max(1, concurrency))
        self.loop = loop
        self.summary = ExtractionSummary()
        # Stable dedup keys: video_id first, else normalized URL.
        self._seen_ids: set[str] = set()
        self._seen_urls: set[str] = set()

    # ------------------------------------------------------------------
    # HTTP + diagnostics
    # ------------------------------------------------------------------

    async def _get_json(
        self,
        session: aiohttp.ClientSession,
        url: str,
        *,
        endpoint_name: str,
        page: Optional[int] = None,
    ) -> Optional[dict]:
        """Bounded-retry JSON GET with safe diagnostic logging."""
        last_exc: Optional[BaseException] = None
        for attempt in range(1, self.retries + 1):
            try:
                async with self.semaphore:
                    async with session.get(
                        url,
                        headers=self.headers,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                    ) as resp:
                        status = resp.status
                        self.summary.endpoints_hit += 1
                        if status == 429:
                            retry_after = int(resp.headers.get("Retry-After", "5"))
                            LOGGER.warning(
                                "[appx:%s] HTTP 429 page=%s retry_after=%ss",
                                endpoint_name, page, retry_after,
                            )
                            await asyncio.sleep(min(retry_after, 20))
                            last_exc = RuntimeError("429")
                            continue
                        if status >= 400:
                            LOGGER.warning(
                                "[appx:%s] HTTP %s page=%s url=%s",
                                endpoint_name, status, page,
                                _safe_url_for_log(url),
                            )
                            self.summary.non200.append(
                                f"{endpoint_name}:{status}"
                            )
                            # 4xx are not retried (auth/expiry), 5xx are.
                            if 500 <= status < 600 and attempt < self.retries:
                                await asyncio.sleep(2 ** attempt)
                                continue
                            return None
                        payload = await _read_json(resp, url)
                        _log_diag(endpoint_name, status, page, payload)
                        return payload
            except asyncio.TimeoutError:
                last_exc = TimeoutError(endpoint_name)
                LOGGER.warning(
                    "[appx:%s] timeout page=%s attempt=%s/%s",
                    endpoint_name, page, attempt, self.retries,
                )
            except aiohttp.ClientError as exc:
                last_exc = exc
                LOGGER.warning(
                    "[appx:%s] client error page=%s attempt=%s/%s: %s",
                    endpoint_name, page, attempt, self.retries, exc,
                )
            if attempt < self.retries:
                await asyncio.sleep(min(2 ** attempt, 8))
        self.summary.failed.append(endpoint_name)
        LOGGER.error("[appx:%s] giving up after %s attempts: %s",
                     endpoint_name, self.retries, last_exc)
        return None

    async def _get_json_paginated(
        self,
        session: aiohttp.ClientSession,
        url: str,
        *,
        endpoint_name: str,
    ) -> List[Material]:
        """Fetch a list endpoint, following pagination markers and merging.

        Handles the common Appx style (``start=-1`` returns everything, so a
        single fetch suffices) *and* variants that paginate via ``page`` /
        ``start`` / ``offset`` params or ``hasNext`` / ``nextPage`` / ``total``
        markers.  Merges all ``data`` items.  Bound by ``max_pages`` so a buggy
        endpoint can never cause an infinite loop.
        """
        merged: List[Material] = []
        current_url = url
        for page in range(self.max_pages):
            payload = await self._get_json(
                session, current_url, endpoint_name=endpoint_name, page=page
            )
            if not payload or not isinstance(payload, dict):
                break
            data = payload.get("data")
            if isinstance(data, list):
                merged.extend(data)
            next_url = _next_page_url(url, payload, page)
            if not next_url:
                break
            current_url = next_url
        return merged

    # ------------------------------------------------------------------
    # Dedup
    # ------------------------------------------------------------------

    def _dedup_key(self, content_id: Optional[str], url: str) -> bool:
        """Return True if this (id/url) is new; record and return False if dup."""
        # A single Appx item may expose both a video and an attached PDF.
        # Deduplicate by normalized URL so one asset never suppresses another.
        normalized = _normalize_url(url)
        if normalized:
            if normalized in self._seen_urls:
                return False
            self._seen_urls.add(normalized)
        return True

    def _add_line(
        self,
        title: str,
        url: str,
        *,
        content_id: Optional[str] = None,
        key: Optional[str] = None,
        kind: str = "other",
    ) -> bool:
        url = clean_url(url)
        if not url:
            return False
        if not self._dedup_key(content_id, url):
            self.summary.duplicates_removed += 1
            return False
        suffix = f"*{key}" if key else ""
        self.summary.lines.append(f"{title}:{url}{suffix}\n")
        self._bump_count(kind)
        return True

    def _bump_count(self, kind: str) -> None:
        if kind == "video":
            self.summary.videos += 1
        elif kind == "pdf":
            self.summary.pdfs += 1
        elif kind == "image":
            self.summary.images += 1
        else:
            self.summary.others += 1

    # ------------------------------------------------------------------
    # Item processing
    # ------------------------------------------------------------------

    async def _fetch_video_details(
        self,
        session: aiohttp.ClientSession,
        video_id: str,
        ytflag: Any,
        folder_wise_course: Any,
    ) -> Optional[dict]:
        url = (
            f"{self.api_base}/get/fetchVideoDetailsById?course_id={self.course_id}"
            f"&folder_wise_course={folder_wise_course}&ytflag={ytflag}&video_id={video_id}"
        )
        return await self._get_json(
            session, url, endpoint_name="fetchVideoDetailsById"
        )

    async def _fetch_drm_links(
        self,
        session: aiohttp.ClientSession,
        video_id: str,
        folder_wise_course: Any,
    ) -> Optional[dict]:
        url = (
            f"{self.api_base}/get/get_mpd_drm_links?videoid={video_id}"
            f"&folder_wise_course={folder_wise_course}"
        )
        return await self._get_json(session, url, endpoint_name="get_mpd_drm_links")

    def _record_video_detail(
        self, data: dict, fallback_title: str, content_id: Optional[str]
    ) -> None:
        """Decode one fetchVideoDetailsById payload and record its assets."""
        title = _strip_title(data.get("Title", fallback_title))
        self.summary.api_items_scanned += 1

        # Direct download link (decrypted).  Skip bare pdfs handled below.
        download_link = decrypt_appx(data.get("download_link") or "")
        if download_link and ".pdf" not in download_link.lower():
            self._add_line(title, download_link, content_id=content_id, kind="video")

        # Encrypted_links block (HLS/DASH path + optional key).
        if not download_link:
            for link in data.get("encrypted_links", []) or []:
                path = link.get("path") if isinstance(link, dict) else None
                key_enc = link.get("key") if isinstance(link, dict) else None
                decoded_path = decrypt_appx(path) if path else ""
                if not decoded_path:
                    continue
                key_plain = decode_base64_safe(decrypt_appx(key_enc)) if key_enc else ""
                self._add_line(
                    title,
                    decoded_path,
                    content_id=content_id,
                    key=key_plain or None,
                    kind="video",
                )
                break  # first usable link only

        # DRM / mpd link via the dedicated endpoint (decrypted).
        drm_paths = data.get("_drm_paths") or []
        for dp in drm_paths:
            self._add_line(title, dp, content_id=content_id, kind="video")

        # PDFs / notes attached to the video item.
        for pdf_slot in self._pdf_slots(data):
            link, key = pdf_slot
            if link:
                self._add_line(
                    title, link, content_id=content_id, key=key, kind="pdf"
                )

    @staticmethod
    def _pdf_slots(data: dict):
        """Yield ``(decrypted_link, key_or_None)`` for the 1/2 pdf slots."""
        for idx in (1, 2):
            link_key = "pdf_link" if idx == 1 else f"pdf_link{idx}"
            enc_key = "pdf_encryption_key" if idx == 1 else (
                data.get(f"pdf{idx}_encryption_key")
                or data.get("pdf2_encryption_key")
                or ""
            )
            enc_link = data.get(link_key) or ""
            if not enc_link:
                continue
            decoded = decrypt_appx(enc_link)
            if not decoded:
                continue
            # Only treat as pdf when it actually looks like one.
            if ".pdf" not in decoded.lower():
                continue
            key_plain = ""
            if enc_key:
                decrypted_key = decrypt_appx(enc_key)
                key_plain = decrypted_key if decrypted_key not in ("", "abcdefg") else ""
            yield decoded, (key_plain or None)

    async def _process_material_item(
        self,
        session: aiohttp.ClientSession,
        item: Material,
        *,
        folder_wise_course: Any,
    ) -> None:
        """Dispatch a single material-type item (PDF/TEST/IMAGE/VIDEO/doc)."""
        mtype = _material_type(item)
        title = _strip_title(item.get("Title"))
        self.summary.api_items_scanned += 1

        if mtype == "VIDEO":
            video_id = item.get("id")
            ytflag = item.get("ytFlag", 0)
            if not video_id:
                return
            details = await self._fetch_video_details(
                session, video_id, ytflag, folder_wise_course
            )
            data = (details or {}).get("data") if isinstance(details, dict) else None
            if data:
                drm_payload = await self._fetch_drm_links(
                    session, video_id, folder_wise_course
                )
                drm_data = (drm_payload or {}).get("data") if isinstance(drm_payload, dict) else None
                if isinstance(drm_data, list) and drm_data:
                    first = drm_data[0] if isinstance(drm_data[0], dict) else {}
                    drm_path = decrypt_appx(first.get("path") or "")
                    if drm_path:
                        data["_drm_paths"] = [drm_path]
                self._record_video_detail(data, title, content_id=str(video_id))
            return

        if mtype in ("PDF", "TEST", "DOC", "DOCUMENT", "NOTE", "NOTES"):
            # PDFs/tests are listed inline; decode the link slots directly.
            for decoded, key in self._pdf_slots(item):
                self._add_line(title, decoded, content_id=str(item.get("id")), key=key, kind="pdf")
            return

        if mtype == "IMAGE":
            thumb = item.get("thumbnail") or ""
            if thumb:
                self._add_line(
                    title, thumb, content_id=str(item.get("id")), kind="image"
                )
            return

        # Fallback: anything with a usable link.
        for field_name in ("pdf_link", "download_link", "path", "thumbnail"):
            raw = item.get(field_name)
            if not raw:
                continue
            decoded = decrypt_appx(raw)
            if decoded and _looks_like_url(decoded):
                kind = "pdf" if ".pdf" in decoded.lower() else "other"
                self._add_line(title, decoded, content_id=str(item.get("id")), kind=kind)

    # ------------------------------------------------------------------
    # Subject / topic hierarchy (folder_wise_course = 0 path)
    # ------------------------------------------------------------------

    async def extract_subject_topic(
        self, session: aiohttp.ClientSession
    ) -> None:
        """Course → Subject → Topic → Lesson/Material."""
        self.summary.subject_path_used = True
        subjects_url = (
            f"{self.api_base}/get/allsubjectfrmlivecourseclass"
            f"?courseid={self.course_id}&start=-1"
        )
        subjects = await self._get_json_paginated(
            session, subjects_url, endpoint_name="allsubjectfrmlivecourseclass"
        )
        self.summary.subjects += len(subjects)

        for subject in subjects:
            si = subject.get("subjectid")
            if not si:
                continue
            topics_url = (
                f"{self.api_base}/get/alltopicfrmlivecourseclass"
                f"?courseid={self.course_id}&subjectid={si}&start=-1"
            )
            topics = await self._get_json_paginated(
                session, topics_url, endpoint_name="alltopicfrmlivecourseclass"
            )
            self.summary.topics += len(topics)

            for topic in topics:
                ti = topic.get("topicid")
                if not ti:
                    continue
                lessons_url = (
                    f"{self.api_base}/get/livecourseclassbycoursesubtopconceptapiv3"
                    f"?courseid={self.course_id}&subjectid={si}&topicid={ti}"
                    f"&conceptid=&start=-1"
                )
                lessons = await self._get_json_paginated(
                    session, lessons_url, endpoint_name="livecourseclass"
                )
                self.summary.api_items_scanned += len(lessons)
                if not lessons:
                    continue
                await self._process_items(
                    session, lessons, folder_wise_course=0
                )
        return self.summary

    # ------------------------------------------------------------------
    # Folder hierarchy (folder_wise_course = 1 path)
    # ------------------------------------------------------------------

    async def extract_folder(
        self, session: aiohttp.ClientSession, depth: int = 0
    ) -> None:
        """Recursively walk folder_contentsv2 from the course root."""
        self.summary.folder_path_used = True
        await self._fetch_folder(session, -1, depth)
        return self.summary

    async def _fetch_folder(
        self,
        session: aiohttp.ClientSession,
        folder_id: Any,
        depth: int,
    ) -> None:
        if depth > MAX_FOLDER_DEPTH:
            LOGGER.warning(
                "[appx:folder_contentsv2] max depth %s reached at folder=%s; stopping",
                MAX_FOLDER_DEPTH, folder_id,
            )
            self.summary.failed.append(f"folder_depth_exceeded:{folder_id}")
            return
        if depth == 0:
            self.summary.folders += 1
        url = (
            f"{self.api_base}/get/folder_contentsv2"
            f"?course_id={self.course_id}&parent_id={folder_id}"
        )
        items = await self._get_json_paginated(
            session, url, endpoint_name="folder_contentsv2"
        )
        if not items:
            return
        # Folders may contain nested folders – collect them to recurse into.
        nested: List[Material] = []
        leaf: List[Material] = []
        for item in items:
            if _material_type(item) == "FOLDER":
                nested.append(item)
                self.summary.folders += 1
            else:
                leaf.append(item)
        await self._process_items(session, leaf, folder_wise_course=1)
        for sub in nested:
            sub_id = sub.get("id")
            if sub_id is None:
                continue
            await self._fetch_folder(session, sub_id, depth + 1)

    async def _process_items(
        self,
        session: aiohttp.ClientSession,
        items: List[Material],
        *,
        folder_wise_course: Any,
    ) -> None:
        """Process a batch of items with bounded concurrency (no silent drops)."""
        if not items:
            return
        tasks: List[Awaitable] = [
            self._process_material_item(
                session, item, folder_wise_course=folder_wise_course
            )
            for item in items
            if isinstance(item, dict)
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for item, result in zip(items, results):
            if isinstance(result, Exception):
                cid = item.get("id") if isinstance(item, dict) else "?"
                LOGGER.error(
                    "[appx] item processing failed for id=%s: %s", cid, result
                )
                self.summary.failed.append(f"item:{cid}")

    # ------------------------------------------------------------------
    # Orchestration
    # ------------------------------------------------------------------

    async def extract(
        self,
        session: Optional[aiohttp.ClientSession] = None,
        *,
        folder_wise_course: Any = None,
    ) -> ExtractionSummary:
        """Run both hierarchies, merge, and return the summary.

        ``folder_wise_course`` may be ``0`` (subject/topic only), ``1`` (folders
        only) or unknown/None (run both and merge – the safe default).
        """
        owns_session = session is None
        if owns_session:
            session = aiohttp.ClientSession()
        assert session is not None
        try:
            run_subject = folder_wise_course != 1
            run_folder = folder_wise_course != 0
            # When the flag is known we honor it; otherwise we run both and the
            # stable dedup guarantees no double-counting.
            if run_subject:
                try:
                    await self.extract_subject_topic(session)
                except Exception as exc:  # pragma: no cover - defensive
                    LOGGER.error("[appx] subject/topic path failed: %s", exc)
                    self.summary.failed.append("subject_topic_path")
            if run_folder:
                try:
                    await self.extract_folder(session)
                except Exception as exc:  # pragma: no cover - defensive
                    LOGGER.error("[appx] folder path failed: %s", exc)
                    self.summary.failed.append("folder_path")
        finally:
            if owns_session:
                await session.close()
        return self.summary


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _normalize_url(url: str) -> str:
    """Stable comparison key for dedup (ignore trailing whitespace/fragments)."""
    url = clean_url(url)
    # Drop the URL fragment – it does not change the asset.
    url = url.split("#", 1)[0]
    return url.lower()


def _safe_url_for_log(url: str) -> str:
    """Strip signed query values before logging a URL."""
    if "?" not in url:
        return url
    base, query = url.split("?", 1)
    return f"{base}?<{query.count('=') or 1} params masked>"


async def _read_json(resp: aiohttp.ClientResponse, url: str) -> dict:
    """Read JSON tolerantly (Appx sometimes wraps JSON in HTML)."""
    try:
        return await resp.json()
    except Exception:
        text = await resp.text()
        text = text.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            # Extract the first balanced {"status": ... } block.
            start = text.find('{"status"')
            if start == -1:
                start = text.find("{")
            if start == -1:
                LOGGER.debug("[appx] non-JSON body for %s: %.120s",
                             _safe_url_for_log(url), text)
                return {}
            depth = 0
            for idx in range(start, len(text)):
                if text[idx] == "{":
                    depth += 1
                elif text[idx] == "}":
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(text[start:idx + 1])
                        except json.JSONDecodeError:
                            break
            return {}


def _log_diag(endpoint: str, status: int, page: Optional[int], payload: dict) -> None:
    """Safe per-endpoint diagnostic log (no secrets)."""
    data = payload.get("data") if isinstance(payload, dict) else None
    received = len(data) if isinstance(data, list) else (1 if data else 0)
    total = payload.get("total") if isinstance(payload, dict) else None
    next_page = _detect_next_page(payload)
    LOGGER.info(
        "[appx:%s] ok status=%s page=%s received=%s total=%s next_page=%s",
        endpoint, status, page, received, total, next_page,
    )


def _detect_next_page(payload: dict) -> Optional[bool]:
    """Inspect common pagination/cursor fields (defensive – Appx uses start=-1)."""
    if not isinstance(payload, dict):
        return None
    for key in ("hasNext", "has_next", "nextPage", "next_page", "more", "has_more"):
        if key in payload:
            return bool(payload[key])
    return None


def _next_page_url(base_url: str, payload: dict, current_page: int) -> Optional[str]:
    """Return the URL of the next page, or ``None`` if there is no more data.

    Supports cursor/URL styles (``next_cursor``, ``next_url``), explicit flags
    (``hasNext``/``nextPage``/``more``), and offset/page-numeric styles where the
    advertised ``total`` exceeds what has been returned so far.  When the base
    URL already uses ``start=-1`` (the Appx "return everything" convention) and
    no pagination marker is present, returns ``None`` (no more pages).
    """
    if not isinstance(payload, dict):
        return None
    parsed = urlsplit(base_url)

    # 1) Explicit cursor / next URL.
    for key in ("next_cursor", "nextCursor", "cursor"):
        cursor = payload.get(key)
        if cursor:
            return _with_query_param(base_url, "cursor", str(cursor))
    next_url = payload.get("next_url") or payload.get("nextUrl") or payload.get("next")
    if isinstance(next_url, str) and next_url.startswith("http"):
        return next_url

    # 2) Boolean "more" flags.
    has_more = None
    for key in ("hasNext", "has_next", "nextPage", "next_page", "more", "has_more"):
        if key in payload:
            has_more = bool(payload[key])
            break

    # 3) total vs received comparison.
    data = payload.get("data")
    received = len(data) if isinstance(data, list) else 0
    total = payload.get("total") or payload.get("totalCount") or payload.get("count")
    if not isinstance(total, int):
        try:
            total = int(total) if total is not None else None
        except (TypeError, ValueError):
            total = None

    # start=-1 with no markers means "everything already returned".
    if "start=-1" in parsed.query and has_more is None and total is None:
        return None

    more_indicated = bool(has_more) if has_more is not None else False
    if total is not None and received and received < total:
        more_indicated = True

    if not more_indicated:
        return None

    # Pick the paging param style already present, else default to "page".
    next_page = current_page + 1
    if "page=" in parsed.query:
        return _replace_query_param(base_url, "page", str(next_page))
    if "start=" in parsed.query and "start=-1" not in parsed.query:
        return _replace_query_param(base_url, "start", str(next_page))
    if "offset=" in parsed.query:
        return _replace_query_param(base_url, "offset", str(next_page))
    if "p=" in parsed.query:
        return _replace_query_param(base_url, "p", str(next_page))
    return _with_query_param(base_url, "page", str(next_page))


def _replace_query_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))


def _with_query_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))
