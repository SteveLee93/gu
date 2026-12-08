"""Official Gersang client version reader, patch note fetcher, and CDN patcher.

Uses only the public Gersang patch CDN endpoints and Python's standard library
(`urllib.request`, `zipfile`, `struct`, `winreg`). Supports single-client and
multi-client simultaneous patching with strict zip-slip containment checks.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from typing import Callable, Sequence

logger = logging.getLogger(__name__)

DEFAULT_CDN_BASE = "https://akgersang.xdn.kinxcdn.com/Gersang/Patch"
DEFAULT_USER_AGENT = "GersangPacketUtility/1.0"
_JOYON_REG_PATH = r"SOFTWARE\JOYON\Gersang\Korean"

_README_BLOCK_RE = re.compile(
    r"-(?P<date>\d{4}\.\d{2}\.\d{2})-\s*\r?\n"
    r"\[거상\s*패치\s*V(?P<version>\d+)\]\s*\r?\n"
    r"(?P<body>.*?)(?=(?:\r?\n-\d{4}\.\d{2}\.\d{2}-)|\Z)",
    re.S,
)


class PatchError(RuntimeError):
    """Raised when a patch operation fails at any stage."""


class PatchCancelledError(PatchError):
    """Raised when the user cancels an active patch run."""


@dataclass(frozen=True, slots=True)
class ServerSpec:
    key: str
    name: str
    web_param: str
    cdn_dir: str
    registry_value: str
    default_folder: str
    ini_name: str


SERVERS: dict[str, ServerSpec] = {
    "main": ServerSpec(
        key="main",
        name="본섭",
        web_param="main",
        cdn_dir="Gersang_Server",
        registry_value="InstallPath",
        default_folder=r"C:\AKInteractive\Gersang",
        ini_name="GerSangKR.ini",
    ),
    "test": ServerSpec(
        key="test",
        name="테섭",
        web_param="test",
        cdn_dir="Test_Server",
        registry_value="TestPath",
        default_folder=r"C:\AKInteractive\GerTest",
        ini_name="GerSangKRTest.ini",
    ),
    "inak": ServerSpec(
        key="inak",
        name="천라섭",
        web_param="inak",
        cdn_dir="RnD_Server",
        registry_value="RNDPath",
        default_folder=r"C:\AKInteractive\CheonRa",
        ini_name="GerSangKRTest.ini",
    ),
}


def get_server_spec(server: str) -> ServerSpec:
    key = (server or "main").strip().lower()
    if key not in SERVERS:
        raise ValueError(f"지원하지 않는 서버입니다: {server!r}")
    return SERVERS[key]


def build_readme_url(server: str, *, cdn_base: str = DEFAULT_CDN_BASE) -> str:
    spec = get_server_spec(server)
    base = cdn_base.rstrip("/")
    return f"{base}/{spec.cdn_dir}/Client_Readme/readme.txt"


def build_version_info_url(
    server: str, version: int, *, cdn_base: str = DEFAULT_CDN_BASE
) -> str:
    spec = get_server_spec(server)
    base = cdn_base.rstrip("/")
    return f"{base}/{spec.cdn_dir}/Client_info_File/{int(version)}"


def build_patch_archive_url(
    server: str, relative_dir: str, zip_file_name: str, *, cdn_base: str = DEFAULT_CDN_BASE
) -> str:
    spec = get_server_spec(server)
    base = cdn_base.rstrip("/")
    norm_dir = normalize_relative_dir_for_url(relative_dir)
    zip_name = zip_file_name.strip().lstrip("/\\")
    parts = [p for p in norm_dir.split("/") if p] + [zip_name]
    encoded = "/".join(urllib.parse.quote(seg, safe="._-()") for seg in parts)
    return f"{base}/{spec.cdn_dir}/Client_Patch_File/{encoded}"


def normalize_relative_dir_for_url(relative_dir: str) -> str:
    if not relative_dir:
        return ""
    cleaned = relative_dir.replace("\\", "/").strip().strip("/")
    segments = [seg for seg in cleaned.split("/") if seg and seg != "."]
    return "/".join(segments)


def normalize_relative_dir_for_path(relative_dir: str) -> Path:
    norm = normalize_relative_dir_for_url(relative_dir)
    if not norm:
        return Path()
    return Path(*norm.split("/"))


def ensure_contained_path(base_dir: str | Path, target_path: str | Path) -> Path:
    """Resolve `target_path` and verify it stays strictly inside `base_dir`."""
    base = Path(base_dir).resolve()
    target = Path(target_path).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise PatchError(
            f"안전하지 않은 패치 경로가 감지되어 중단했습니다: {target} (기준: {base})"
        ) from exc
    return target


def detect_install_path(server: str) -> str:
    """Read the official Gersang install path from HKCU registry on Windows."""
    spec = get_server_spec(server)
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _JOYON_REG_PATH) as key:
                val, _ = winreg.QueryValueEx(key, spec.registry_value)
                path_str = str(val or "").strip()
                if path_str and Path(path_str).exists():
                    return path_str
        except OSError:
            pass

    if Path(spec.default_folder).exists():
        return spec.default_folder
    return ""


def validate_client_dir(client_dir: str | Path) -> tuple[bool, str]:
    """Validate that `client_dir` looks like a Gersang client installation."""
    if not str(client_dir or "").strip():
        return False, "클라이언트 폴더가 지정되지 않았습니다."
    root = Path(client_dir)
    if not root.is_dir():
        return False, f"폴더를 찾을 수 없습니다: {root}"
    vsn = root / "Online" / "vsn.dat"
    run_exe = root / "Run.exe"
    if not vsn.is_file() and not run_exe.is_file():
        return False, "거상 설치 폴더가 아닙니다 (Online\\vsn.dat 또는 Run.exe 없음)."
    return True, "정상"


def decode_vsn_bytes(raw: bytes) -> int:
    """Decode `Online/vsn.dat` (4-byte LE signed int, 1's complement)."""
    if len(raw) < 4:
        raise PatchError(f"vsn.dat 파일 크기가 너무 작습니다 ({len(raw)} bytes).")
    raw_int = struct.unpack("<i", raw[:4])[0]
    return -(raw_int + 1)


def encode_vsn_bytes(version: int) -> bytes:
    """Encode a client version integer into `Online/vsn.dat` 4-byte format."""
    raw_int = -(int(version) + 1)
    return struct.pack("<i", raw_int)


def read_client_version(client_dir: str | Path) -> int | None:
    """Read client version from `{client_dir}/Online/vsn.dat`, or None if missing."""
    if not str(client_dir or "").strip():
        return None
    vsn_path = Path(client_dir) / "Online" / "vsn.dat"
    if not vsn_path.is_file():
        return None
    try:
        return decode_vsn_bytes(vsn_path.read_bytes())
    except Exception as exc:
        logger.warning("Failed to read vsn.dat from %s: %s", vsn_path, exc)
        return None


def write_client_version(client_dir: str | Path, version: int) -> Path:
    """Write `Online/vsn.dat` for `client_dir` (creates `Online` folder if needed)."""
    vsn_path = Path(client_dir) / "Online" / "vsn.dat"
    vsn_path.parent.mkdir(parents=True, exist_ok=True)
    vsn_path.write_bytes(encode_vsn_bytes(version))
    return vsn_path


@dataclass(frozen=True, slots=True)
class PatchNoteEntry:
    date: str
    version: int
    body: str


def parse_patch_readme(text: str) -> list[PatchNoteEntry]:
    """Parse Gersang CP949 `readme.txt` patch notes into structured entries."""
    entries: list[PatchNoteEntry] = []
    for match in _README_BLOCK_RE.finditer(text or ""):
        date_str = match.group("date").strip()
        try:
            ver = int(match.group("version"))
        except ValueError:
            continue
        body = match.group("body").strip()
        entries.append(PatchNoteEntry(date=date_str, version=ver, body=body))
    return entries


def _http_get_bytes(url: str, *, timeout: float = 15.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_patch_notes(
    server: str,
    *,
    cdn_base: str = DEFAULT_CDN_BASE,
    timeout: float = 15.0,
) -> list[PatchNoteEntry]:
    url = build_readme_url(server, cdn_base=cdn_base)
    try:
        raw = _http_get_bytes(url, timeout=timeout)
    except Exception as exc:
        raise PatchError(f"패치노트(readme.txt) 다운로드 실패: {exc}") from exc
    text = raw.decode("cp949", errors="replace")
    return parse_patch_readme(text)


def fetch_latest_server_version(
    server: str,
    *,
    cdn_base: str = DEFAULT_CDN_BASE,
    timeout: float = 15.0,
    max_candidates: int = 5,
) -> tuple[int, list[PatchNoteEntry]]:
    """Return `(published_latest_version, patch_notes)` by probing top readme candidates."""
    notes = fetch_patch_notes(server, cdn_base=cdn_base, timeout=timeout)
    if not notes:
        raise PatchError("패치노트에서 버전 정보를 찾지 못했습니다.")

    candidates = sorted({n.version for n in notes}, reverse=True)[:max_candidates]
    for ver in candidates:
        info_url = build_version_info_url(server, ver, cdn_base=cdn_base)
        req = urllib.request.Request(info_url, headers={"User-Agent": DEFAULT_USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if getattr(resp, "status", 200) == 200:
                    return ver, notes
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            raise PatchError(
                f"버전 정보 조회 오류 (V{ver}, HTTP {exc.code}): {exc.reason}"
            ) from exc
        except Exception as exc:
            raise PatchError(f"버전 정보 조회 실패 (V{ver}): {exc}") from exc

    raise PatchError(
        f"CDN에 게시된 패치 버전 정보를 찾지 못했습니다 (후보: {', '.join(map(str, candidates))})."
    )


@dataclass(frozen=True, slots=True)
class VersionInfoRow:
    index: int
    zip_file_name: str
    file_name_after_unzip: str
    relative_dir: str
    zip_checksum: str = ""
    origin_checksum: str = ""
    zip_crc: str = ""
    file_option: int = 0


def parse_version_info(version: int, source_text: str) -> list[VersionInfoRow]:
    """Parse tab-separated `Client_info_File/{version}` text."""
    rows: list[VersionInfoRow] = []
    for raw_line in (source_text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        cols = raw_line.split("\t")
        if len(cols) < 4:
            continue
        try:
            idx = int(cols[0].strip()) if cols[0].strip() else 0
            zip_name = cols[1].strip()
            unzip_name = cols[2].strip()
            rel_dir = cols[3].strip()
            zip_cs = cols[4].strip() if len(cols) > 4 else ""
            orig_cs = cols[5].strip() if len(cols) > 5 else ""
            zip_crc = cols[6].strip() if len(cols) > 6 else ""
            file_opt = int(cols[7].strip()) if len(cols) > 7 and cols[7].strip() else 0
        except ValueError as exc:
            raise PatchError(f"버전 정보 파싱 오류 (V{version}): {line!r}") from exc

        if not zip_name:
            continue
        rows.append(
            VersionInfoRow(
                index=idx,
                zip_file_name=zip_name,
                file_name_after_unzip=unzip_name or zip_name,
                relative_dir=rel_dir,
                zip_checksum=zip_cs,
                origin_checksum=orig_cs,
                zip_crc=zip_crc,
                file_option=file_opt,
            )
        )
    return rows


def fetch_version_info(
    server: str,
    version: int,
    *,
    cdn_base: str = DEFAULT_CDN_BASE,
    timeout: float = 15.0,
) -> list[VersionInfoRow] | None:
    """Download and parse `Client_info_File/{version}`. Returns None on HTTP 404."""
    url = build_version_info_url(server, version, cdn_base=cdn_base)
    try:
        raw = _http_get_bytes(url, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise PatchError(f"버전 정보 다운로드 실패 (V{version}, HTTP {exc.code})") from exc
    except Exception as exc:
        raise PatchError(f"버전 정보 다운로드 실패 (V{version}): {exc}") from exc

    text = raw.decode("cp949", errors="replace")
    return parse_version_info(version, text)


@dataclass(frozen=True, slots=True)
class PatchItem:
    file_name: str
    download_url: str
    download_dest: Path
    extract_dirs: tuple[Path, ...]
    is_vsn: bool = False


def build_patch_items(
    server: str,
    current_version: int,
    latest_version: int,
    target_dirs: Sequence[str | Path],
    temp_dir: str | Path,
    *,
    cdn_base: str = DEFAULT_CDN_BASE,
    timeout: float = 15.0,
    cancel_event: threading.Event | None = None,
) -> list[PatchItem]:
    """Collect deduplicated patch archive items from `current_version + 1 .. latest_version`.

    `Online/vsn.dat.gsz` is always ordered last so an interrupted patch can resume cleanly.
    """
    if not target_dirs:
        raise PatchError("패치 대상 클라이언트 폴더가 없습니다.")

    roots = [Path(d).resolve() for d in target_dirs]
    temp_root = Path(temp_dir).resolve()
    seen_urls: set[str] = set()
    items: list[PatchItem] = []

    for ver in range(int(current_version) + 1, int(latest_version) + 1):
        if cancel_event is not None and cancel_event.is_set():
            raise PatchCancelledError("패치가 사용자에 의해 중단되었습니다.")

        rows = fetch_version_info(server, ver, cdn_base=cdn_base, timeout=timeout)
        if not rows:
            continue

        for row in rows:
            url = build_patch_archive_url(
                server, row.relative_dir, row.zip_file_name, cdn_base=cdn_base
            )
            url_key = url.lower()
            if url_key in seen_urls:
                continue
            seen_urls.add(url_key)

            rel_path = normalize_relative_dir_for_path(row.relative_dir)
            dl_dest = ensure_contained_path(temp_root, temp_root / rel_path / row.zip_file_name)

            extract_dirs: list[Path] = []
            for root in roots:
                dest = ensure_contained_path(root, root / rel_path)
                extract_dirs.append(dest)

            norm_url_path = urllib.parse.urlparse(url).path.lower()
            is_vsn = norm_url_path.endswith("/online/vsn.dat.gsz")
            items.append(
                PatchItem(
                    file_name=row.file_name_after_unzip or row.zip_file_name,
                    download_url=url,
                    download_dest=dl_dest,
                    extract_dirs=tuple(extract_dirs),
                    is_vsn=is_vsn,
                )
            )

    items.sort(key=lambda it: it.is_vsn)
    return items


def find_running_game_dirs(target_dirs: Sequence[str | Path]) -> list[str]:
    """Return any target directories where `Gersang.exe` or `Run.exe` is currently running."""
    if not target_dirs:
        return []
    try:
        import psutil
    except ImportError:
        return []

    normalized_targets = {
        os.path.normcase(str(Path(d).resolve())): str(Path(d)) for d in target_dirs if str(d).strip()
    }
    conflicts: set[str] = set()
    for proc in psutil.process_iter(["name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name not in ("gersang.exe", "run.exe"):
                continue
            exe = proc.info.get("exe") or ""
            if not exe:
                continue
            exe_norm = os.path.normcase(str(Path(exe).resolve()))
            for target_norm, original in normalized_targets.items():
                prefix = target_norm.rstrip("\\/") + os.sep
                if exe_norm.startswith(prefix) or os.path.normcase(str(Path(exe).parent.resolve())) == target_norm:
                    conflicts.add(original)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return sorted(conflicts)


def safe_extract_zip(archive_path: Path, dest_dirs: Sequence[Path]) -> None:
    """Extract a `.gsz` (standard ZIP) archive safely to one or more directories."""
    if not archive_path.is_file():
        raise PatchError(f"압축 파일이 존재하지 않습니다: {archive_path}")

    with zipfile.ZipFile(archive_path, "r") as zf:
        members = zf.infolist()
        for dest in dest_dirs:
            dest_resolved = dest.resolve()
            dest_resolved.mkdir(parents=True, exist_ok=True)
            for info in members:
                if info.is_dir():
                    target_dir = ensure_contained_path(dest_resolved, dest_resolved / info.filename)
                    target_dir.mkdir(parents=True, exist_ok=True)
                    continue
                target_file = ensure_contained_path(dest_resolved, dest_resolved / info.filename)
                target_file.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target_file.open("wb") as dst:
                    shutil.copyfileobj(src, dst, length=65536)


def _download_file(
    url: str,
    dest_path: Path,
    *,
    timeout: float = 30.0,
    cancel_event: threading.Event | None = None,
    on_chunk_progress: Callable[[float], None] | None = None,
) -> None:
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.with_suffix(dest_path.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_USER_AGENT})

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        total_header = resp.headers.get("Content-Length")
        total_bytes = int(total_header) if total_header and total_header.isdigit() else 0
        downloaded = 0
        with tmp_path.open("wb") as fp:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise PatchCancelledError("패치가 사용자에 의해 중단되었습니다.")
                chunk = resp.read(65536)
                if not chunk:
                    break
                fp.write(chunk)
                downloaded += len(chunk)
                if on_chunk_progress is not None and total_bytes > 0:
                    on_chunk_progress(min(100.0, downloaded * 100.0 / total_bytes))

    tmp_path.replace(dest_path)


@dataclass(slots=True)
class PatchProgress:
    stage: str  # "check", "plan", "download", "extract", "cleanup", "done"
    current_index: int = 0
    total_count: int = 0
    current_file: str = ""
    file_percent: float = 0.0
    overall_percent: float = 0.0
    message: str = ""


@dataclass(slots=True)
class PatchResult:
    server: str
    previous_version: int
    latest_version: int
    applied_files: int
    target_dirs: list[str] = field(default_factory=list)
    already_up_to_date: bool = False


def run_patch(
    server: str,
    target_dirs: Sequence[str | Path],
    *,
    latest_version: int | None = None,
    delete_temp: bool = True,
    cdn_base: str = DEFAULT_CDN_BASE,
    timeout: float = 30.0,
    max_retries: int = 3,
    cancel_event: threading.Event | None = None,
    on_progress: Callable[[PatchProgress], None] | None = None,
    check_running: bool = True,
) -> PatchResult:
    """Run an end-to-end client patch across 1 or more Gersang client directories."""
    clean_dirs: list[Path] = []
    seen_norm: set[str] = set()
    for d in target_dirs:
        if not str(d or "").strip():
            continue
        resolved = Path(d).resolve()
        key = os.path.normcase(str(resolved))
        if key not in seen_norm:
            seen_norm.add(key)
            clean_dirs.append(resolved)

    if not clean_dirs:
        raise PatchError("패치할 클라이언트 경로가 설정되어 있지 않습니다.")

    def emit(
        stage: str,
        message: str,
        *,
        idx: int = 0,
        total: int = 0,
        file_name: str = "",
        file_pct: float = 0.0,
        overall_pct: float = 0.0,
    ) -> None:
        if on_progress is not None:
            on_progress(
                PatchProgress(
                    stage=stage,
                    current_index=idx,
                    total_count=total,
                    current_file=file_name,
                    file_percent=file_pct,
                    overall_percent=overall_pct,
                    message=message,
                )
            )

    if check_running:
        running = find_running_game_dirs(clean_dirs)
        if running:
            raise PatchError(
                "실행 중인 거상 클라이언트를 먼저 종료해 주세요:\n" + "\n".join(running)
            )

    versions: list[int] = []
    for d in clean_dirs:
        ver = read_client_version(d)
        if ver is None:
            raise PatchError(f"버전 파일(Online\\vsn.dat)을 읽을 수 없습니다: {d}")
        versions.append(ver)

    current_version = min(versions)
    emit("check", f"서버 최신 버전 확인 중... (현재 V{current_version})", overall_pct=2.0)

    if latest_version is None:
        latest_version, _ = fetch_latest_server_version(
            server, cdn_base=cdn_base, timeout=timeout
        )

    if current_version >= latest_version:
        emit(
            "done",
            f"이미 최신 버전입니다 (V{current_version}).",
            overall_pct=100.0,
        )
        return PatchResult(
            server=server,
            previous_version=current_version,
            latest_version=latest_version,
            applied_files=0,
            target_dirs=[str(d) for d in clean_dirs],
            already_up_to_date=True,
        )

    temp_root = clean_dirs[0] / "PatchTemp" / f"{current_version}-{latest_version}"
    temp_root.mkdir(parents=True, exist_ok=True)

    emit(
        "plan",
        f"패치 목록 수집 중... (V{current_version} → V{latest_version})",
        overall_pct=5.0,
    )
    items = build_patch_items(
        server,
        current_version,
        latest_version,
        clean_dirs,
        temp_root,
        cdn_base=cdn_base,
        timeout=timeout,
        cancel_event=cancel_event,
    )

    if not items:
        for d in clean_dirs:
            write_client_version(d, latest_version)
        emit("done", f"패치 완료 (V{latest_version}, 변경 파일 없음)", overall_pct=100.0)
        return PatchResult(
            server=server,
            previous_version=current_version,
            latest_version=latest_version,
            applied_files=0,
            target_dirs=[str(d) for d in clean_dirs],
            already_up_to_date=False,
        )

    total = len(items)
    for idx, item in enumerate(items, start=1):
        if cancel_event is not None and cancel_event.is_set():
            raise PatchCancelledError("패치가 사용자에 의해 중단되었습니다.")

        base_pct = 10.0 + (idx - 1) * (85.0 / total)
        step_span = 85.0 / total

        # Download with retries (skip if valid zip already cached in PatchTemp)
        need_download = True
        if item.download_dest.is_file() and zipfile.is_zipfile(item.download_dest):
            need_download = False

        if need_download:
            last_exc: Exception | None = None
            for attempt in range(1, max_retries + 1):
                if cancel_event is not None and cancel_event.is_set():
                    raise PatchCancelledError("패치가 사용자에 의해 중단되었습니다.")
                try:
                    emit(
                        "download",
                        f"다운로드 중 ({idx}/{total}): {item.file_name}",
                        idx=idx,
                        total=total,
                        file_name=item.file_name,
                        file_pct=0.0,
                        overall_pct=base_pct,
                    )
                    _download_file(
                        item.download_url,
                        item.download_dest,
                        timeout=timeout,
                        cancel_event=cancel_event,
                        on_chunk_progress=lambda pct, b=base_pct, s=step_span, i=idx, fn=item.file_name: emit(
                            "download",
                            f"다운로드 중 ({i}/{total}): {fn} ({pct:.0f}%)",
                            idx=i,
                            total=total,
                            file_name=fn,
                            file_pct=pct,
                            overall_pct=b + s * 0.6 * (pct / 100.0),
                        ),
                    )
                    last_exc = None
                    break
                except PatchCancelledError:
                    raise
                except Exception as exc:
                    last_exc = exc
                    if attempt < max_retries:
                        time.sleep(0.5 * attempt)
            if last_exc is not None:
                raise PatchError(
                    f"파일 다운로드 실패 ({item.file_name}): {last_exc}"
                ) from last_exc

        # Extract to all configured client folders with retries
        last_extract_exc: Exception | None = None
        for attempt in range(1, max_retries + 1):
            if cancel_event is not None and cancel_event.is_set():
                raise PatchCancelledError("패치가 사용자에 의해 중단되었습니다.")
            try:
                emit(
                    "extract",
                    f"적용 중 ({idx}/{total}): {item.file_name}",
                    idx=idx,
                    total=total,
                    file_name=item.file_name,
                    file_pct=100.0,
                    overall_pct=base_pct + step_span * 0.75,
                )
                safe_extract_zip(item.download_dest, item.extract_dirs)
                last_extract_exc = None
                break
            except PatchCancelledError:
                raise
            except Exception as exc:
                last_extract_exc = exc
                if attempt < max_retries:
                    time.sleep(0.4 * attempt)
        if last_extract_exc is not None:
            raise PatchError(
                f"압축 해제 실패 ({item.file_name}): {last_extract_exc}"
            ) from last_extract_exc

    if delete_temp:
        emit("cleanup", "임시 패치 파일 정리 중...", idx=total, total=total, overall_pct=97.0)
        shutil.rmtree(temp_root, ignore_errors=True)
        patch_temp_parent = clean_dirs[0] / "PatchTemp"
        try:
            if patch_temp_parent.is_dir() and not any(patch_temp_parent.iterdir()):
                patch_temp_parent.rmdir()
        except OSError:
            pass

    emit(
        "done",
        f"패치 완료! V{current_version} → V{latest_version} ({total}개 파일 적용)",
        idx=total,
        total=total,
        overall_pct=100.0,
    )
    return PatchResult(
        server=server,
        previous_version=current_version,
        latest_version=latest_version,
        applied_files=total,
        target_dirs=[str(d) for d in clean_dirs],
        already_up_to_date=False,
    )
