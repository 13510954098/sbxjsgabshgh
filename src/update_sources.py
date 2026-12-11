#!/usr/bin/env python3

from __future__ import annotations

import atexit
import base64
import copy
import gzip
import hashlib
import ipaddress
import io
import importlib.util
import json
import math
import os
import queue
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit, urlunsplit, urljoin, quote, unquote


def _load_url_policy():
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "animeko_url_policy.py")
    spec = importlib.util.spec_from_file_location("animeko_updater_url_policy", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("无法加载animeko URL policy")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


canonicalize_url = _load_url_policy().canonicalize_url


_DNS_RESOLVER_WORKER_ARG = "--dns-resolver-worker"
DNS_MAX_QUERY_LINE = 4096


def _dns_resolver_worker_main():
    while True:
        line = sys.stdin.buffer.readline(DNS_MAX_QUERY_LINE + 1)
        if not line:
            return
        if len(line) > DNS_MAX_QUERY_LINE:
            print(json.dumps({"error": "RequestTooLong"}, separators=(",", ":")), flush=True)
            return
        try:
            host = json.loads(line.decode("utf-8"))
            if (not isinstance(host, str) or not host or len(host) > 253
                    or any(ord(ch) < 32 or ord(ch) == 127 for ch in host)):
                raise ValueError("invalid-host")
            addresses = []
            for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                address = info[4][0]
                if address not in addresses:
                    addresses.append(address)
            print(json.dumps({"addresses": addresses}, separators=(",", ":")), flush=True)
        except Exception as exc:
            print(json.dumps({"error": type(exc).__name__}, separators=(",", ":")), flush=True)


if __name__ == "__main__" and sys.argv[1:] == [_DNS_RESOLVER_WORKER_ARG]:
    _dns_resolver_worker_main()
    raise SystemExit(0)


try:
    import requests
    from requests.adapters import HTTPAdapter
    import urllib3
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.poolmanager import PoolManager
except ImportError:
    sys.exit("缺少依赖 requests：请先 `pip install requests==2.34.2 urllib3==2.7.0`")


def _dependency_version(value):
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)", value)
    return tuple(int(match.group(i)) for i in range(1, 4)) if match else None


_requests_version = _dependency_version(requests.__version__)
_urllib3_version = _dependency_version(urllib3.__version__)
if (_requests_version is None or _requests_version[0] != 2 or _requests_version < (2, 34, 2)
        or _urllib3_version is None or _urllib3_version[0] != 2 or _urllib3_version < (2, 7, 0)):
    sys.exit(f"依赖版本不兼容：requests={requests.__version__}, urllib3={urllib3.__version__}；"
             "需要 requests>=2.34.2,<3 和 urllib3>=2.7.0,<3")

UA_DEFAULT = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
              "(KHTML, like Gecko) Version/17.0 Safari/605.1.15")
UA_FALLBACK = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
TIMEOUT = (5, 20)
DNS_TIMEOUT = 5
DNS_MAX_OUTSTANDING = 4
MAX_WORKERS = 12
MAX_RESP_SIZE = 2 * 1024 * 1024
MAX_TOTAL_INPUT_SIZE = 64 * 1024 * 1024
MAX_ITEMS_PER_SOURCE = 2000
MIN_SOURCE_ITEM_VALID_RATIO = 0.90
MAX_TOTAL_CANDIDATES = 50000
MAX_OUTPUT_FILE_SIZE = 25 * 1024 * 1024
MAX_TOTAL_OUTPUT_SIZE = 64 * 1024 * 1024
MAX_SOURCE_LINKS = 5000
MAX_UNIQUE_SOURCES = 180
MAX_LINK_FILE_SIZE = 1024 * 1024
GITHUB_API_WORKERS = 8
GITHUB_REF_WORKERS = 8
GITHUB_REF_TIMEOUT = 20
MAX_GITHUB_API_RESPONSE = 1024 * 1024
MAX_SNAPSHOT_RESOLUTION_WINDOW = 60
HISTORICAL_SNAPSHOT_MAX_AGE_DAYS = 7
MAX_REDIRECTS = 5
MAX_RETRY_AFTER_DIGITS = 10
MAX_HOST_CONSECUTIVE_FAIL = 3
HOST_MAX_CONCURRENT = 3
CACHE_DIR = "cache"
REPORT_DIR = "reports"
STALE_MAX_AGE_DAYS = 7
MIN_VALID_RATIO = 0.70
MIN_OUTPUT_COUNT = 100
OUTPUT_KEEP_RATIO = 0.85
MAX_DELETE_RATIO = 0.10
MAX_GROWTH_RATIO = 1.00
MAX_CUMULATIVE_DELETE_RATIO = 0.10
# 累计内容基线是"永久"的：只增不减地记录历史发布过的条目指纹，任何一次动作替换掉
# 其中超过 10% 就拒绝覆盖。代价是这个闸门没有出口——基线从 2026-08 建立后，正常
# 上游更替会缓慢侵蚀它（到 12 月已积累 24/208），一旦越线就永久卡死，除非人工重置。
# 因此保留"人工授权一次性重置"这条路径：由 workflow_dispatch 输入
# rebaseline_max_replaced 显式传入本轮允许替换的条目数上限，跑完即把基线推进到本轮
# 产物，授权只对这一次生效（后续运行不再带该输入）。默认空=不授权。
REBASELINE_ENV = "ANIMEKO_REBASELINE_MAX_REPLACED"
NEW_ITEM_CONCENTRATION_MIN = 20
MAX_NEW_ITEM_SOURCE_SHARE = 0.60
MAX_STALE_RATIO = 0.50
# 发布容差：抓取侧出现极少量非 fresh 上游时仍允许本轮出货，避免单个长期不可达的
# 三方源把整条发布链路永久焊死（strict 要求 77/77 全 fresh，实践中必然长期卡死）。
# 两类非 fresh 的危害不同，分别限额：
#   - 硬失败（无缓存兜底）会真的从产物里丢条目 → 卡死在个位数且占比极低；
#   - stale 兜底仍然供货（数据最多 STALE_MAX_AGE_DAYS 天旧）→ 只限占比。
# 核心官方源 fresh 与 snapshot 完整性仍是硬门槛；条目删除另有 10% 熔断兜底。
PUBLISH_TOLERANCE_MAX_FAILED = 4
PUBLISH_TOLERANCE_MAX_FAILED_RATIO = 0.05
PUBLISH_TOLERANCE_MAX_STALE_RATIO = 0.25
PUBLISHABLE_INTEGRITY_LEVELS = frozenset({"strict", "tolerated"})
GROUP_DEADLINE = 90
SNAPSHOT_METHOD_TRUST = {
    "resolved-api": "strict",
    "resolved-ref-service": "strict",
    "already-sha": "strict",
    "resolved-history": "degraded",
}
STRICT_SNAPSHOT_METHODS = frozenset(
    method for method, trust in SNAPSHOT_METHOD_TRUST.items() if trust == "strict")
IMMUTABLE_SNAPSHOT_METHODS = frozenset(SNAPSHOT_METHOD_TRUST)

ACCEL_HOSTS = ("gh-proxy.com", "v6.gh-proxy.org", "cdn.gh-proxy.org", "ghfast.top",
               "ghproxy.net", "gh.ddlc.top", "ghproxy.cc")

PRIO_NAMES = {0: "MajoSissi 官方 dist", 1: "MajoSissi 官方 source", 2: "w658/creamycake 官方聚合",
              3: "知名三方聚合", 4: "三方独立源", 5: "dist 镜像 fork"}


OUTPUT_FILES = ("all.json", "online.json", "bt.json", "all-name.json", "online-name.json", "bt-name.json")

KNOWN_REGEX_FIELDS = ("matchChannelName", "matchEpisodeSortFromName", "matchNestedUrl", "matchVideoUrl")
SELECTOR_FIELDS = ("selectLists", "selectNames", "selectLinks", "selectEpisodes", "selectEpisodeLinks",
                   "selectChannelNames", "selectEpisodeLists", "selectEpisodesFromList",
                   "selectEpisodeLinksFromList", "selectCovers")
KNOWN_BOOL_FIELDS = ("searchUseOnlyFirstWord", "searchRemoveSpecial", "filterByEpisodeSort",
                     "filterBySubjectName", "preferShorterName", "preferShortest",
                     "distinguishSubjectName", "distinguishChannelName", "enableNestedUrl",
                     "scanDomMediaUrls", "scanInlineScriptUrls", "enabled")
KNOWN_INT_FIELDS = ("searchUseSubjectNamesCount", "requestInterval", "searchCacheTtl")
KNOWN_STRING_LIST_FIELDS = ("onlySupportsPlayers",)
KNOWN_OBJECT_FIELDS = ("selectorSubjectFormatA", "selectorSubjectFormatIndexed",
                       "selectorSubjectFormatJsonPathIndexed", "selectorChannelFormatFlattened",
                       "selectorChannelFormatNoChannel", "selectMedia", "matchVideo",
                       "addHeadersToVideo", "autoMatch")
KNOWN_PLAIN_STRING_FIELDS = ("rawBaseUrl", "subjectFormatId", "channelFormatId",
                             "defaultResolution", "defaultSubtitleLanguage", "cookies",
                             "referer", "userAgent", "linkTemplate")
ALLOWED_ITEM_FIELDS = frozenset(("id", "clientVersions", "factoryId", "version", "arguments",
                                 "tags"))
ALLOWED_ARGUMENT_FIELDS = frozenset(("name", "description", "iconUrl", "searchConfig", "tier",
                                     "channelTiers", "rssUrl", "searchUrl"))
ALLOWED_SEARCH_CONFIG_FIELDS = frozenset(
    ("searchUrl", "rssUrl") + KNOWN_REGEX_FIELDS + SELECTOR_FIELDS + KNOWN_BOOL_FIELDS
    + KNOWN_INT_FIELDS + KNOWN_STRING_LIST_FIELDS + KNOWN_OBJECT_FIELDS
    + KNOWN_PLAIN_STRING_FIELDS
)

MAX_LEN_NAME = 200
MAX_LEN_CLIENT_VERSIONS = 100
MAX_LEN_TAG = 40
MAX_TAGS = 16
MAX_LEN_DESC = 1000
MAX_LEN_SELECTOR = 500
MAX_LEN_REGEX = 500
MAX_UNIQUE_REGEXES = 5000
MAX_TOTAL_REGEX_CHARS = 1024 * 1024
MAX_LEN_URL = 8192
PRIVATE_HOST_SUFFIXES = ("localhost", "local", "internal", "lan", "home", "localdomain")


_run_lock_handle = None


def acquire_run_lock(path: str = ".update_sources.lock"):
    global _run_lock_handle
    if _run_lock_handle is not None:
        return
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, 0o600)
        handle = os.fdopen(fd, "r+", encoding="utf-8")
    except OSError as exc:
        raise RuntimeError("运行锁文件无法安全打开") from exc
    try:
        try:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except ImportError:
            import msvcrt
            handle.seek(0)
            if handle.read(1) == "":
                handle.write("0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    except (BlockingIOError, OSError):
        handle.close()
        raise RuntimeError("已有另一个更新进程正在运行")
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    _run_lock_handle = handle


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_json(obj) -> str:
    return hashlib.sha256(json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False).encode("utf-8")).hexdigest()


UINT_MAX = 2**32 - 1
_IPISH_CHARS = "0123456789.abcdefx:"


def safe_tier(t):
    if isinstance(t, bool):
        return None
    if isinstance(t, int):
        return t if 0 <= t <= UINT_MAX else None
    if isinstance(t, float):
        if t.is_integer() and 0 <= t <= UINT_MAX:
            return int(t)
        return None
    if isinstance(t, str) and t.strip().isdigit():
        try:
            v = int(t)
        except (ValueError, OverflowError):
            return None
        return v if 0 <= v <= UINT_MAX else None
    return None


def tier_rank_of(t):
    return tier_sort_value(t)


TIER_SORT_MAP = {0: 0, 1: 1, 2: 3, 3: 4, 4: 5, 5: 6, 6: 7}


def tier_sort_value(t):
    t = safe_tier(t)
    if t is None:
        return 2
    return TIER_SORT_MAP.get(t, t + 1)


def safe_channel_tier(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v if 0 <= v <= UINT_MAX else None
    if isinstance(v, float):
        if v.is_integer() and 0 <= v <= UINT_MAX:
            return int(v)
        return None
    if isinstance(v, str) and v.strip().isdigit():
        try:
            vv = int(v)
        except (ValueError, OverflowError):
            return None
        return vv if 0 <= vv <= UINT_MAX else None
    return None


def is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (not ip.is_global or ip.is_loopback or ip.is_link_local or ip.is_private
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified
            or (ip.version == 6 and ip.is_site_local))


def is_literal_private_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return True
    if h == "localhost":
        return True
    looks_hex = (
        h.startswith("0x")
        and len(h) > 2
        and all(ch in "0123456789abcdef" for ch in h[2:])
    )
    looks_numeric = (
        (any(ch.isdigit() for ch in h) and all(ch in _IPISH_CHARS for ch in h))
        or looks_hex
        or ":" in h
    )
    try:
        ipaddress.ip_address(h)
    except ValueError:
        return looks_numeric
    return is_private_ip(h)


def is_private_hostname(host: str) -> bool:
    value = host.lower().rstrip(".")
    return any(value == suffix or value.endswith("." + suffix)
               for suffix in PRIVATE_HOST_SUFFIXES)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _has_control_chars_except_newline(value: str) -> bool:
    """Same as _has_control_chars but tolerates \\n, never \\r.

    json-api carries a few genuinely newline-separated strings (request headers,
    episode type mappings). Allowing \\n there while still rejecting \\r keeps CRLF
    request splitting off the table.
    """
    return any((ord(ch) < 32 and ch != "\n") or ord(ch) == 127 for ch in value)


# Characters that can legitimately appear in a version-range expression:
# digits, prerelease identifiers (6.4.0-beta01), comparators, wildcards and
# the separators used to combine clauses (">=6.3.0 <7.0.0", ">=6.3.0 || <6.0.0").
_CLIENT_VERSIONS_SAFE_RE = re.compile(r"^[0-9A-Za-z.\-+_<>=~^*|, ]+$")


def _client_versions_problem(value) -> str | None:
    """Check the upstream ``clientVersions`` range expression by shape, not grammar.

    The comparator syntax belongs to upstream Animeko and is still moving: 6.3.0
    introduced ``clientVersions`` with values like ``>=6.3.0`` and 6.4.0 is already
    in beta, so tomorrow's subscriptions may legitimately carry ``>=6.4.0``,
    ``>=6.3.0 <7.0.0`` or an ``||`` union. Pinning an allowlist of literal values
    here would repeat the 2026-10 outage, where a perfectly valid upstream schema
    bump was rejected field-by-field until the whole source fell below
    MIN_SOURCE_ITEM_VALID_RATIO.

    We never act on this field — it is carried through as metadata — so the only
    things worth rejecting are values that are unusable or unsafe to propagate.
    Anything well-formed but unrecognized is allowed through on purpose.
    """
    if not isinstance(value, str):
        return "clientVersions 非字符串"
    if not value.strip():
        return "clientVersions 为空"
    if len(value) > MAX_LEN_CLIENT_VERSIONS:
        return "clientVersions 超长"
    if _has_control_chars(value):
        return "clientVersions 含控制字符"
    if not _CLIENT_VERSIONS_SAFE_RE.match(value.strip()):
        return "clientVersions 含非法字符"
    return None


# `"tags": ["hls-ads"]` — a first-class field of Animeko's subscription item
# (`ExportedMediaSourceData.tags`), maintained by whoever writes the
# subscription. The client acts on known tags and ignores unknown ones, so the
# vocabulary is not ours to pin: no charset allowlist, only the bounds below.
def _tags_problem(value) -> str | None:
    """Check the upstream ``tags`` list by shape, never by vocabulary.

    css1.json gained item-level ``tags`` on 2026-12. The item allowlist did not
    know the field, six entries went invalid, the tier-0 default subscription
    dropped below MIN_SOURCE_ITEM_VALID_RATIO, and losing its entries tripped
    the 10% content-replacement fuse — a full publish stall caused entirely by
    a field we only forward.

    Upstream's own rule is "已知的标签见 MediaSourceTags, 不认识的忽略", and the
    values are third-party-maintained and can never be renamed. So rejecting a
    tag for spelling would be this same outage waiting to happen again: a tag
    like `无弹幕` or `ads:hls` must not cost us the entry. Only unusable or
    unsafe values are refused — a non-list, too many tags, non-strings, empty
    strings, over-long tokens, and control characters.
    """
    if not isinstance(value, list):
        return "tags 非列表"
    if len(value) > MAX_TAGS:
        return f"tags 条目过多: {len(value)}"
    for index, tag in enumerate(value):
        if not isinstance(tag, str) or not tag.strip():
            return f"tags[{index}] 非字符串或为空"
        if len(tag) > MAX_LEN_TAG:
            return f"tags[{index}] 超长"
        if _has_control_chars(tag):
            return f"tags[{index}] 含控制字符"
    return None


_dns_rotation = {}
_dns_rotation_lock = threading.Lock()


def _resolver_command() -> list[str]:
    script = os.path.realpath(os.path.abspath(__file__))
    return [sys.executable, "-I", "-u", script, _DNS_RESOLVER_WORKER_ARG]


def _resolver_environment() -> dict[str, str]:
    resolver_env = {"PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    for key in ("SYSTEMROOT", "WINDIR"):
        if key in os.environ:
            resolver_env[key] = os.environ[key]
    return resolver_env


class _DNSResolverWorker:
    def __init__(self):
        self.proc = None
        self.responses = None
        self.reader = None
        self.start()

    @staticmethod
    def _read_responses(proc, responses):
        try:
            for line in proc.stdout:
                responses.put(line)
        except Exception:
            pass
        finally:
            responses.put(None)

    def start(self):
        self.close()
        resolver_env = _resolver_environment()
        # 命令固定为当前解释器、当前脚本和内部入口参数，不接收外部argv，也不经过shell。
        proc = subprocess.Popen(  # nosec B603
            _resolver_command(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, bufsize=1, env=resolver_env,
        )
        responses = queue.Queue()
        reader = threading.Thread(target=self._read_responses, args=(proc, responses), daemon=True)
        self.proc = proc
        self.responses = responses
        self.reader = reader
        reader.start()

    def close(self):
        proc = self.proc
        reader = self.reader
        self.proc = None
        self.reader = None
        if proc is None:
            if reader and reader is not threading.current_thread():
                reader.join(timeout=1.0)
                if reader.is_alive():
                    raise RuntimeError("resolver-reader-did-not-exit")
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=0.1)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=0.1)
                except Exception:
                    pass
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass
        if reader and reader is not threading.current_thread():
            reader.join(timeout=1.0)
            if reader.is_alive():
                raise RuntimeError("resolver-reader-did-not-exit")

    def query(self, host: str, timeout: float):
        if self.proc is None or self.proc.poll() is not None:
            self.start()
        try:
            self.proc.stdin.write(json.dumps(host) + "\n")
            self.proc.stdin.flush()
        except Exception as exc:
            raise RuntimeError("resolver-write-failed") from exc
        try:
            line = self.responses.get(timeout=timeout)
        except queue.Empty as exc:
            raise TimeoutError("resolver-timeout") from exc
        if line is None:
            raise RuntimeError("resolver-exited")
        payload = json.loads(line)
        if not isinstance(payload, dict):
            raise RuntimeError("resolver-invalid-response")
        if payload.get("error"):
            return None, "dns-fail"
        return payload.get("addresses"), None


_dns_pool = None
_dns_pool_lock = threading.Lock()


def _get_dns_pool():
    global _dns_pool
    with _dns_pool_lock:
        if _dns_pool is None:
            workers = []
            try:
                for _ in range(DNS_MAX_OUTSTANDING):
                    workers.append(_DNSResolverWorker())
            except Exception:
                for worker in workers:
                    worker.close()
                raise
            pool = queue.LifoQueue(maxsize=DNS_MAX_OUTSTANDING)
            for worker in workers:
                pool.put(worker)
            _dns_pool = pool
        return _dns_pool


def _close_dns_pool():
    global _dns_pool
    with _dns_pool_lock:
        pool = _dns_pool
        _dns_pool = None
    if pool is None:
        return
    while True:
        try:
            worker = pool.get_nowait()
        except queue.Empty:
            break
        try:
            worker.close()
        except Exception:
            pass


atexit.register(_close_dns_pool)


def _bounded_getaddrinfo(host: str, deadline: float | None = None):
    wait = DNS_TIMEOUT
    if deadline is not None:
        wait = min(wait, max(0.0, deadline - time.monotonic()))
    if wait <= 0:
        return None, "dns-timeout"
    try:
        pool = _get_dns_pool()
    except Exception:
        return None, "dns-fail"
    started = time.monotonic()
    try:
        worker = pool.get(timeout=wait)
    except queue.Empty:
        return None, "dns-timeout"
    wait -= time.monotonic() - started
    if wait <= 0:
        pool.put(worker)
        return None, "dns-timeout"
    restart = False
    try:
        addresses, error = worker.query(host, wait)
        if error:
            return None, error
        if not isinstance(addresses, list) or not addresses or len(addresses) > 64:
            restart = True
            return None, "dns-fail"
        infos = []
        for address in addresses:
            if not isinstance(address, str):
                restart = True
                return None, "dns-fail"
            try:
                ipaddress.ip_address(address)
            except ValueError:
                restart = True
                return None, "dns-fail"
            infos.append((None, None, None, None, (address, 0)))
        return infos, None
    except TimeoutError:
        restart = True
        return None, "dns-timeout"
    except Exception:
        restart = True
        return None, "dns-fail"
    finally:
        if restart:
            try:
                worker.start()
            except Exception:
                try:
                    worker.close()
                except Exception:
                    pass
        pool.put(worker)


def _choose_public_ip(host: str, infos):
    public_ipv4 = []
    public_ipv6 = []
    for info in infos:
        ip = info[4][0]
        if is_private_ip(ip):
            continue
        target = public_ipv4 if ipaddress.ip_address(ip).version == 4 else public_ipv6
        if ip not in target:
            target.append(ip)
    public_ips = public_ipv4 or public_ipv6
    if not public_ips:
        return None
    signature = tuple(public_ips)
    with _dns_rotation_lock:
        previous = _dns_rotation.get(host)
        index = previous[1] if previous and previous[0] == signature else 0
        _dns_rotation[host] = (signature, index + 1)
    return public_ips[index % len(public_ips)]


def check_url_safety(url: str, deadline: float | None = None) -> tuple[str | None, str | None]:
    if not url:
        return "empty-url", None
    if not isinstance(url, str) or _has_control_chars(url):
        return "control-char", None
    if len(url) > MAX_LEN_URL:
        return "too-long", None
    try:
        u = urlsplit(url)
    except ValueError:
        return "unparseable", None
    if u.scheme not in ("http", "https"):
        return "bad-scheme", None
    if u.username is not None or u.password is not None:
        return "userinfo", None
    try:
        port = u.port
    except ValueError:
        return "bad-port", None
    if port == 0:
        return "bad-port", None
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        return "no-host", None
    if is_private_hostname(host):
        return "private-hostname", None
    if is_literal_private_host(host):
        return "private-host", None
    infos, dns_error = _bounded_getaddrinfo(host, deadline)
    if dns_error:
        return dns_error, None
    ip = _choose_public_ip(host, infos)
    if ip is None:
        return "private-ip", None
    return None, ip


def url_shallow_ok(u) -> tuple[bool, str | None]:
    if not isinstance(u, str):
        return False, "not-string"
    if not u:
        return False, "empty"
    if len(u) > MAX_LEN_URL:
        return False, "too-long"
    if _has_control_chars(u):
        return False, "control-char"
    if u.startswith("["):
        match = re.match(r"^\[[A-Za-z0-9_.-]{1,64}\]/", u)
        if not match:
            return False, "bad-bracket"
        suffix = u[match.end() - 1:]
        if suffix.startswith("//") or "\\" in suffix or any(part == ".." for part in suffix.split("/")):
            return False, "bad-bracket-path"
        return True, None
    try:
        p = urlsplit(u)
    except (ValueError, TypeError, AttributeError):
        return False, "unparseable"
    if p.scheme not in ("http", "https"):
        return False, "bad-scheme"
    if p.username is not None or p.password is not None:
        return False, "userinfo"
    try:
        port = p.port
    except ValueError:
        return False, "bad-port"
    if port == 0:
        return False, "bad-port"
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        return False, "no-host"
    if is_private_hostname(host):
        return False, "private-hostname"
    if is_literal_private_host(host):
        return False, "private-ip"
    return True, None


_GITHUB_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")


def _decode_github_segment(raw: str) -> str | None:
    value = raw
    for _ in range(5):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    else:
        return None
    if (not value or value in {".", ".."} or "/" in value or "\\" in value
            or _has_control_chars(value)):
        return None
    return value


def _github_path_segments(path: str) -> list[str] | None:
    if not path.startswith("/") or "\\" in path:
        return None
    raw_parts = path[1:].split("/")
    if not raw_parts or any(part == "" for part in raw_parts):
        return None
    parts = [_decode_github_segment(part) for part in raw_parts]
    return None if any(part is None for part in parts) else parts


def _github_ref_safe(ref: str) -> bool:
    if not isinstance(ref, str) or not 1 <= len(ref) <= 255:
        return False
    if ref.startswith(("/", ".")) or ref.endswith(("/", ".")):
        return False
    if ".." in ref or "@{" in ref or "//" in ref:
        return False
    return not any(ord(ch) < 32 or ord(ch) == 127 or ch in " ~^:?*[\\" for ch in ref)


def _github_endpoint_ok(parsed, hostname: str) -> bool:
    try:
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme.lower() == "https"
        and (parsed.hostname or "").lower().rstrip(".") == hostname
        and port in (None, 443)
        and parsed.username is None
        and parsed.password is None
        and not parsed.query
        and not parsed.fragment
    )


class GitHubRef:
    __slots__ = ("owner", "repo", "ref", "path")

    def __init__(self, owner, repo, ref, path):
        if not (_GITHUB_NAME_RE.fullmatch(owner or "") and _GITHUB_NAME_RE.fullmatch(repo or "")):
            raise ValueError("GitHub owner/repo 非法")
        if not _github_ref_safe(ref):
            raise ValueError("GitHub ref 非法")
        path_parts = path.split("/") if isinstance(path, str) else []
        if not path_parts or any(_decode_github_segment(part) != part for part in path_parts):
            raise ValueError("GitHub path 非法")
        self.owner, self.repo, self.ref, self.path = owner, repo, ref, path

    def raw_url(self):
        owner = quote(self.owner, safe="")
        repo = quote(self.repo, safe="")
        ref = "/".join(quote(part, safe="") for part in self.ref.split("/"))
        path = "/".join(quote(part, safe="") for part in self.path.split("/"))
        return f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"

    def same_resource(self, other, include_ref: bool = True) -> bool:
        return (
            isinstance(other, GitHubRef)
            and self.owner.casefold() == other.owner.casefold()
            and self.repo.casefold() == other.repo.casefold()
            and self.path == other.path
            and (not include_ref or self.ref.casefold() == other.ref.casefold())
        )


def fold_ref(ref: str) -> str:
    return "main" if ref == "refs/heads/main" else ref


def _build_github_ref(owner: str, repo: str, ref: str, path_parts: list[str]):
    try:
        return GitHubRef(owner, repo, fold_ref(ref), "/".join(path_parts))
    except (TypeError, ValueError):
        return None


def _split_explicit_ref(parts: list[str], index: int):
    if parts[index] == "refs":
        if len(parts) <= index + 3 or parts[index + 1] not in ("heads", "tags"):
            return None
        return "/".join(parts[index:index + 3]), parts[index + 3:]
    if len(parts) <= index + 1:
        return None
    return parts[index], parts[index + 1:]


def parse_github_raw(url: str):
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError):
        return None
    if not _github_endpoint_ok(parsed, "raw.githubusercontent.com"):
        return None
    parts = _github_path_segments(parsed.path)
    if parts is None or len(parts) < 4:
        return None
    split = _split_explicit_ref(parts, 2)
    return _build_github_ref(parts[0], parts[1], *split) if split else None


def parse_github_com(url: str):
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError):
        return None
    if not _github_endpoint_ok(parsed, "github.com"):
        return None
    parts = _github_path_segments(parsed.path)
    if parts is None or len(parts) < 5 or parts[2] not in ("raw", "blob"):
        return None
    split = _split_explicit_ref(parts, 3)
    return _build_github_ref(parts[0], parts[1], *split) if split else None


def parse_jsdelivr(url: str):
    try:
        parsed = urlsplit(url)
    except (TypeError, ValueError):
        return None
    if not _github_endpoint_ok(parsed, "cdn.jsdelivr.net"):
        return None
    parts = _github_path_segments(parsed.path)
    if parts is None or len(parts) < 4 or parts[0] != "gh" or "@" not in parts[2]:
        return None
    repo, first_ref = parts[2].split("@", 1)
    if not repo or not first_ref:
        return None
    ref_parts = [first_ref, *parts[3:]]
    split = _split_explicit_ref(ref_parts, 0)
    return _build_github_ref(parts[1], repo, *split) if split else None


MAX_PROXY_NESTING = 2


def normalize(url: str) -> str:
    if not isinstance(url, str):
        raise ValueError("链接必须是字符串")
    if has_unsupported_scheme(url):
        raise ValueError(f"非法协议: {url[:60]}")
    if urlsplit(url).scheme.lower() != "https":
        raise ValueError(f"上游配置链接必须使用 HTTPS: {url[:60]}")
    u = canonicalize_url(url)
    if len(u) > MAX_LEN_URL:
        raise ValueError(f"链接过长: {len(u)}")
    if _has_control_chars(u):
        raise ValueError(f"链接包含控制字符: {repr(u[:60])}")
    if has_unsupported_scheme(u):
        raise ValueError(f"非法协议: {u}")
    parsed = urlsplit(u)
    if parsed.scheme != "https":
        raise ValueError(f"上游配置链接必须使用 HTTPS: {u[:60]}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"链接不得包含用户信息: {u[:60]}")
    try:
        initial_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"链接端口非法: {u[:60]}") from exc
    if initial_port == 0:
        raise ValueError(f"链接端口非法: {u[:60]}")
    peeled = 0
    while True:
        for p in (parse_jsdelivr, parse_github_com, parse_github_raw):
            gr = p(u)
            if gr:
                return gr.raw_url()
        up = urlsplit(u)
        host = (up.hostname or "").lower().rstrip(".")
        if host in ACCEL_HOSTS:
            if up.port not in (None, 443):
                raise ValueError(f"代理链接端口非法: {u[:60]}")
            raw_rest = None
            raw_matched = False
            for prefix in ("/raw.githubusercontent.com/", "/https://raw.githubusercontent.com/"):
                if up.path.startswith(prefix):
                    raw_matched = True
                    raw_rest = up.path[len(prefix):]
                    break
            if raw_matched:
                if not raw_rest:
                    raise ValueError(f"代理链接缺少文件 path: {url[:60]}")
                peeled += 1
                if peeled > MAX_PROXY_NESTING:
                    raise ValueError(f"代理嵌套过深（> {MAX_PROXY_NESTING} 层）: {url[:60]}")
                u = f"https://raw.githubusercontent.com/{raw_rest}"
                continue
            if up.path.startswith("/https://github.com/"):
                peeled += 1
                if peeled > MAX_PROXY_NESTING:
                    raise ValueError(f"代理嵌套过深（> {MAX_PROXY_NESTING} 层）: {url[:60]}")
                u = "https://github.com/" + up.path[len("/https://github.com/"):]
                continue
        break
    if host in ACCEL_HOSTS:
        raise ValueError(f"代理链接结构非法: {u[:60]}")
    if host in ("cdn.jsdelivr.net", "raw.githubusercontent.com", "github.com"):
        raise ValueError(f"{host} 链接结构非法（缺文件 path 段？）: {u[:60]}")
    if up.scheme not in ("http", "https") or not up.hostname:
        raise ValueError(f"非 http(s) 链接: {u[:60]}")
    if is_private_hostname(up.hostname):
        raise ValueError(f"上游配置链接不得使用内网主机名: {u[:60]}")
    if is_literal_private_host(up.hostname):
        raise ValueError(f"上游配置链接不得使用非公网地址: {u[:60]}")
    try:
        port = up.port
    except ValueError as exc:
        raise ValueError(f"链接端口非法: {u[:60]}") from exc
    clean_host = up.hostname.lower().rstrip(".")
    netloc = f"[{clean_host}]" if ":" in clean_host else clean_host
    if port is not None and not (up.scheme == "https" and port == 443):
        netloc += f":{port}"
    return urlunsplit((up.scheme, netloc, up.path, up.query, ""))


def has_unsupported_scheme(url: str) -> bool:
    return urlsplit(url).scheme.lower() not in ("http", "https", "")


def host_rank(url: str) -> int:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if host == "raw.githubusercontent.com":
        return 0
    if host == "cdn.jsdelivr.net":
        return 1
    if host == "github.com":
        return 2
    if host in ACCEL_HOSTS:
        return 3
    return 4


def classify_priority(canon: str) -> int:
    gr = parse_github_raw(canon)
    if gr:
        key = f"{gr.owner}/{gr.repo}".lower()
        if key == "majosissi/animeko-source":
            if gr.path.startswith("dist/"):
                return 0
            if gr.path.startswith("source/"):
                return 1
        if key in ("crazybunqnq/animeko-sources", "zen-guo/animeko-sources",
                   "luckyrabbitfeet/animeko-source", "saber-yz/animeko-source",
                   "761218728/animeko-source"):
            return 3
        if key in ("llimeslice/animeko-source", "lklbjn/animeko-source",
                   "heibu01/animeko-source", "lingjueding0726/animeko-source",
                   "mophy-chun/animeko-source", "2016yyy/animeko-source",
                   "becausemadoka/animeko-source"):
            return 5
        return 4
    up = urlsplit(canon)
    host = (up.hostname or "").lower().rstrip(".")
    if host == "gitee.com" and up.path.startswith("/w658/"):
        return 2
    if host == "sub.creamycake.org":
        return 2
    return 4


def is_core_official(canon: str) -> bool:
    gr = parse_github_raw(canon)
    return bool(gr and gr.owner.lower() == "majosissi" and gr.repo.lower() == "animeko-source"
                and gr.path in ("dist/all.json", "dist/online.json", "dist/bt.json"))


FILE_ORDER = {"dist/all.json": 0, "dist/online.json": 1, "dist/bt.json": 2}


def file_order_key(canon: str) -> int:
    gr = parse_github_raw(canon)
    if gr and gr.path.startswith("dist/"):
        return FILE_ORDER.get(gr.path, 3)
    return 3


def extract(obj):
    if isinstance(obj, dict):
        # A schemaVersion>=2 document carries the authoritative, complete list at
        # the top level. `exportedMediaSourceDataList` is the trimmed mirror
        # upstream keeps for pre-6.3.0 clients, and it deliberately omits sources
        # that need newer client features — reading it first silently dropped
        # creamycake's `2k-dongman` and the whole json-api source.
        schema_version = obj.get("schemaVersion")
        if (isinstance(schema_version, int) and not isinstance(schema_version, bool)
                and schema_version >= 2 and isinstance(obj.get("mediaSources"), list)):
            return obj["mediaSources"]
        if "exportedMediaSourceDataList" in obj:
            edsl = obj["exportedMediaSourceDataList"]
            return edsl.get("mediaSources") if isinstance(edsl, dict) and isinstance(edsl.get("mediaSources"), list) else None
        if "mediaSources" in obj:
            return obj["mediaSources"] if isinstance(obj["mediaSources"], list) else None
    if isinstance(obj, list):
        return obj
    return None


def url_of(m):
    a = m.get("arguments")
    if not isinstance(a, dict):
        return ""
    sc = a.get("searchConfig")
    if not isinstance(sc, dict):
        return ""
    value = sc.get("searchUrl")
    if isinstance(value, str) and value:
        return value
    if m.get("factoryId") == "json-api":
        # json-api has no searchUrl; baseUrl is its stable identity for dedupe,
        # ranking and the http-source audit.
        base = sc.get("baseUrl")
        if isinstance(base, str) and base:
            return base
    return ""


def _reject_json_constant(value):
    raise ValueError(f"非法 JSON 常量: {value}")


def _strict_json_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"非有限 JSON 数字: {value}")
    return number


def _strict_json_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"JSON 对象键重复: {key}")
        obj[key] = value
    return obj


def load_json_file(path: str):
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f, parse_constant=_reject_json_constant, parse_float=_strict_json_float,
                         object_pairs_hook=_strict_json_object)


def load_strict_json_bytes(data: bytes):
    return json.loads(data.decode("utf-8-sig"), parse_constant=_reject_json_constant,
                      parse_float=_strict_json_float, object_pairs_hook=_strict_json_object)


def _write_bytes_atomic(path: str, data: bytes):
    parent = os.path.dirname(path) or "."
    if os.path.lexists(parent) and os.path.islink(parent):
        raise RuntimeError(f"原子写入目录不得是符号链接: {parent}")
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.tmp-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            if os.path.lexists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def _write_json_atomic(path: str, obj):
    data = json.dumps(
        obj, ensure_ascii=False, indent=1, allow_nan=False).encode("utf-8")
    _write_bytes_atomic(path, data)


def _write_report_or_stderr(path: str, report: dict) -> bool:
    try:
        _write_json_atomic(path, report)
        return True
    except Exception as exc:
        fallback = {"report_write_error": f"{type(exc).__name__}: {exc}", "report": report}
        try:
            print(json.dumps(fallback, ensure_ascii=False, allow_nan=False), file=sys.stderr)
        except Exception:
            print("report_write_error", file=sys.stderr)
        return False


def load_json_bytes(data: bytes):
    try:
        text = data.decode("utf-8-sig")
        encoding = "UTF-8"
    except UnicodeDecodeError:
        try:
            text = data.decode("gbk")
            encoding = "GBK"
        except UnicodeDecodeError as exc:
            raise ValueError("JSON 既不是有效 UTF-8，也不是有效 GBK") from exc
    try:
        obj = json.loads(text, parse_constant=_reject_json_constant,
                         parse_float=_strict_json_float,
                         object_pairs_hook=_strict_json_object)
    except ValueError as exc:
        raise ValueError(f"{encoding} JSON 语法、数字或对象键非法: {exc}") from exc
    if not isinstance(extract(obj), list):
        raise ValueError(f"{encoding} JSON 结构无效：缺少 mediaSources 列表")
    return obj


def migrate_top_level_tier(item):
    it = copy.deepcopy(item)
    raw_args = it.get("arguments")
    if not isinstance(raw_args, dict):
        return it
    args = dict(raw_args)
    marker = object()
    top_tier = it.pop("tier", marker)
    if "tier" not in args and top_tier is not marker:
        args["tier"] = top_tier
    t = safe_tier(args.get("tier"))
    if t is None:
        args.pop("tier", None)
    else:
        args["tier"] = t
    it["arguments"] = args
    return it


def normalize_regex_named_groups(s: str) -> str:
    if "?P<" not in s:
        return s
    out = []
    i = 0
    in_class = False
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append(s[i:i + 2])
            i += 2
            continue
        if s[i] == "[":
            in_class = True
        elif s[i] == "]" and in_class:
            in_class = False
        if not in_class and s.startswith("(?P<", i):
            match = re.match(r"\(\?P<([A-Za-z_][A-Za-z0-9_]*)>", s[i:])
            if match:
                out.append(f"(?<{match.group(1)}>")
                i += match.end()
                continue
        if not in_class and s.startswith("(?P=", i):
            match = re.match(r"\(\?P=([A-Za-z_][A-Za-z0-9_]*)\)", s[i:])
            if match:
                out.append(f"\\k<{match.group(1)}>")
                i += match.end()
                continue
        out.append(s[i])
        i += 1
    return "".join(out)


def normalize_known_regex_fields(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in KNOWN_REGEX_FIELDS and isinstance(v, str):
                out[k] = normalize_regex_named_groups(v)
            else:
                out[k] = normalize_known_regex_fields(v)
        return out
    if isinstance(obj, list):
        return [normalize_known_regex_fields(v) for v in obj]
    return obj


def normalize_item(item):
    m = migrate_top_level_tier(item)
    raw_args = m.get("arguments")
    if not isinstance(raw_args, dict):
        return m
    args = normalize_known_regex_fields(raw_args)
    search_config = args.get("searchConfig")
    can_migrate_url = False
    if isinstance(search_config, dict):
        can_migrate_url = "searchUrl" not in search_config or search_config.get("searchUrl") == ""
    elif search_config is None:
        search_config = {}
        can_migrate_url = True
    if isinstance(search_config, dict):
        if can_migrate_url:
            legacy_candidates = (search_config.get("rssUrl"), args.get("rssUrl"), args.get("searchUrl"))
            for legacy_url in legacy_candidates:
                if isinstance(legacy_url, str) and legacy_url:
                    search_config["searchUrl"] = legacy_url
                    break
        args["searchConfig"] = search_config
    args.setdefault("description", "")
    args.setdefault("iconUrl", "")
    ct = args.get("channelTiers")
    if isinstance(ct, dict):
        normalized = {}
        for channel, value in ct.items():
            tier = safe_channel_tier(value)
            normalized[str(channel)] = value if tier is None else tier
        args["channelTiers"] = normalized
    m["arguments"] = args
    return m


ALLOWED_FACTORY = ("web-selector", "rss", "json-api")
SUPPORTED_VERSIONS = {
    "web-selector": {1, 2},
    "rss": {1},
    "json-api": {1},
}

# json-api arrived upstream in 2026-10 and exactly one source uses it today, so a
# field-by-field allowlist of its nested request/response config would be built
# from a single sample — brittle in precisely the way the web-selector allowlist
# turned out to be. We pin the top-level sections (a new one is a real structural
# change, worth a look) and validate everything below them structurally instead.
ALLOWED_JSON_API_CONFIG_FIELDS = frozenset((
    "baseUrl", "headers", "requestInterval", "searchCacheTtl",
    "defaultResolution", "defaultSubtitleLanguage",
    "autoMatch", "search", "subject", "play",
))
# Fields that are newline-separated by design; \r stays banned everywhere so a
# subscription can never smuggle CRLF into a client's request headers.
JSON_API_MULTILINE_FIELDS = frozenset(("headers", "typeMapping", "body"))
JSON_API_MAX_DEPTH = 8
JSON_API_MAX_NODES = 400
MAX_LEN_JSON_API_STRING = 4096


def validate_json_api_config(sc: dict, name, problems: list) -> None:
    """Safety-check a json-api searchConfig without pretending to own its schema.

    We never execute this config — the Animeko client does — so the useful
    question is not "do we recognize every key" but "can any of it hurt the user
    who installs the subscription". That means: every absolute URL goes through
    the same policy as any other source (no bad scheme, no private host), control
    characters stay out except where the format is newline-separated by design,
    and the structure is bounded so a hostile upstream cannot ship a config bomb.

    Unknown *nested* keys are allowed through deliberately: upstream owns this
    shape and is still moving it. Unknown *top-level* sections are rejected,
    which costs one entry out of ~19 — well inside MIN_SOURCE_ITEM_VALID_RATIO —
    and raises a schema-drift warning so the gap gets noticed early.
    """
    unknown = sorted(set(sc) - ALLOWED_JSON_API_CONFIG_FIELDS)
    if unknown:
        problems.append(f"未知 searchConfig 字段 {name}: {', '.join(unknown)}")

    base_url = sc.get("baseUrl")
    ok_base, err_base = url_shallow_ok(base_url)
    if not ok_base:
        problems.append(f"json-api baseUrl 非法({err_base}) {name}")

    nodes = 0

    def walk(obj, path: str, depth: int, allow_newline: bool):
        nonlocal nodes
        nodes += 1
        if nodes > JSON_API_MAX_NODES:
            return
        if depth > JSON_API_MAX_DEPTH:
            problems.append(f"json-api 配置嵌套过深 {name}: {path}")
            return
        if isinstance(obj, str):
            if len(obj) > MAX_LEN_JSON_API_STRING:
                problems.append(f"json-api 字符串超长 {name}: {path}")
            bad = (_has_control_chars_except_newline(obj) if allow_newline
                   else _has_control_chars(obj))
            if bad:
                problems.append(f"json-api 字符串含控制字符 {name}: {path}")
            # Absolute URLs are the part a hostile subscription could weaponize.
            if obj[:8].lower().startswith(("http://", "https://")):
                ok_url, err_url = url_shallow_ok(obj)
                if not ok_url:
                    problems.append(f"json-api URL 非法({err_url}) {name}: {path}")
        elif isinstance(obj, dict):
            for key, value in obj.items():
                if not isinstance(key, str) or len(key) > MAX_LEN_NAME or _has_control_chars(key):
                    problems.append(f"json-api 字段名非法 {name}: {path}")
                    continue
                if key == "method" and isinstance(value, str) and not re.fullmatch(r"[A-Z]{3,7}", value):
                    problems.append(f"json-api method 非法 {name}: {path}.{key}")
                walk(value, f"{path}.{key}", depth + 1,
                     allow_newline=key in JSON_API_MULTILINE_FIELDS)
        elif isinstance(obj, list):
            for index, value in enumerate(obj):
                walk(value, f"{path}[{index}]", depth + 1, allow_newline)
        elif obj is not None and not isinstance(obj, (bool, int, float)):
            problems.append(f"json-api 值类型非法 {name}: {path}")

    walk(sc, "searchConfig", 0, False)
    if nodes > JSON_API_MAX_NODES:
        problems.append(f"json-api 配置节点过多 {name}: >{JSON_API_MAX_NODES}")


def validate_item(m) -> tuple[bool, list[str]]:
    problems = []
    if not isinstance(m, dict):
        return False, ["条目非 dict"]
    unknown_item_fields = sorted(set(m) - ALLOWED_ITEM_FIELDS)
    if unknown_item_fields:
        problems.append(f"未知条目字段: {unknown_item_fields}")
    source_id = m.get("id")
    if "id" in m and (not isinstance(source_id, str) or not source_id.strip()
                       or len(source_id) > MAX_LEN_NAME or _has_control_chars(source_id)):
        problems.append("id 非字符串/为空/超长/含控制字符")
    if "clientVersions" in m:
        client_versions_problem = _client_versions_problem(m.get("clientVersions"))
        if client_versions_problem:
            problems.append(client_versions_problem)
    if "tags" in m:
        tags_problem = _tags_problem(m.get("tags"))
        if tags_problem:
            problems.append(tags_problem)
    factory_id = m.get("factoryId")
    version = m.get("version")
    if factory_id not in ALLOWED_FACTORY:
        problems.append(f"factoryId={factory_id!r} 不受支持")
    if isinstance(version, bool) or not isinstance(version, int):
        problems.append("version 非整数")
    elif factory_id in SUPPORTED_VERSIONS and version not in SUPPORTED_VERSIONS[factory_id]:
        problems.append(f"{factory_id} 不支持 version={version!r}")
    a = m.get("arguments")
    if not isinstance(a, dict):
        problems.append("arguments 非 dict")
        return False, problems
    is_json_api = factory_id == "json-api"

    def reject_control_chars(obj, path, allow_newline=False):
        if isinstance(obj, str):
            bad = (_has_control_chars_except_newline(obj) if allow_newline
                   else _has_control_chars(obj))
            if bad:
                problems.append(f"字符串含控制字符: {path}")
        elif isinstance(obj, dict):
            for key, value in obj.items():
                if isinstance(key, str) and _has_control_chars(key):
                    problems.append(f"字段名含控制字符: {path}")
                reject_control_chars(value, f"{path}.{key}",
                                     allow_newline=is_json_api and key in JSON_API_MULTILINE_FIELDS)
        elif isinstance(obj, list):
            for index, value in enumerate(obj):
                reject_control_chars(value, f"{path}[{index}]", allow_newline)

    reject_control_chars(a, "arguments")
    unknown_argument_fields = sorted(set(a) - ALLOWED_ARGUMENT_FIELDS)
    if unknown_argument_fields:
        problems.append(f"未知 arguments 字段: {unknown_argument_fields}")
    name = a.get("name")
    if not isinstance(name, str) or not name.strip():
        problems.append("name 缺失/为空")
    elif len(name) > MAX_LEN_NAME:
        problems.append(f"name 超长: {len(name)}")
    desc = a.get("description")
    if not isinstance(desc, str):
        problems.append("description 缺失或非字符串")
    elif len(desc) > MAX_LEN_DESC:
        problems.append("description 超长")
    icon = a.get("iconUrl")
    if not isinstance(icon, str):
        problems.append("iconUrl 缺失或非字符串")
    elif icon:
        ok_icon, err_icon = url_shallow_ok(icon)
        if not ok_icon:
            problems.append(f"iconUrl 非法({err_icon}): {icon[:60]}")
    sc = a.get("searchConfig")
    if not isinstance(sc, dict):
        problems.append("searchConfig 非 dict")
    if is_json_api:
        validate_json_api_config(sc if isinstance(sc, dict) else {}, name, problems)
    else:
        u = url_of(m)
        ok_u, err_u = url_shallow_ok(u)
        if not ok_u:
            problems.append(f"searchUrl/rssUrl 非法({err_u}): {u[:80]}")
    def check_lengths(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                # `null` 表示"未设置"：客户端这些字段大多可空 (如
                # selectorSubjectFormatA.linkTemplate: String?)，把它当类型错误会让
                # 整条失效。空值不携带任何配置，跳过即可。
                if v is None:
                    continue
                if k not in ALLOWED_SEARCH_CONFIG_FIELDS:
                    problems.append(f"未知 searchConfig 字段 {name}: {k}")
                    check_lengths(v)
                elif k in KNOWN_REGEX_FIELDS:
                    if not isinstance(v, str):
                        problems.append(f"正则字段非字符串 {name}: {k}")
                    elif len(v) > MAX_LEN_REGEX:
                        problems.append(f"正则超长 {name}: {k} {len(v)}")
                elif k in SELECTOR_FIELDS:
                    if not isinstance(v, str):
                        problems.append(f"选择器字段非字符串 {name}: {k}")
                    elif len(v) > MAX_LEN_SELECTOR:
                        problems.append(f"选择器超长 {name}: {k} {len(v)}")
                elif k in KNOWN_BOOL_FIELDS:
                    if not isinstance(v, bool):
                        problems.append(f"布尔字段类型非法 {name}: {k}")
                elif k in KNOWN_INT_FIELDS:
                    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                        problems.append(f"整数字段类型或范围非法 {name}: {k}")
                    elif k == "searchUseSubjectNamesCount" and v < 1:
                        problems.append(f"searchUseSubjectNamesCount 小于 1: {name}")
                elif k in KNOWN_STRING_LIST_FIELDS:
                    if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
                        problems.append(f"字符串列表字段类型非法 {name}: {k}")
                elif k in KNOWN_OBJECT_FIELDS:
                    if not isinstance(v, dict):
                        problems.append(f"对象字段类型非法 {name}: {k}")
                    else:
                        check_lengths(v)
                elif k in KNOWN_PLAIN_STRING_FIELDS:
                    if not isinstance(v, str):
                        problems.append(f"字符串字段类型非法 {name}: {k}")
                    elif len(v) > MAX_LEN_URL:
                        problems.append(f"字符串字段超长 {name}: {k}")
                else:
                    check_lengths(v)
        elif isinstance(obj, list):
            for v in obj:
                check_lengths(v)
    if not is_json_api:
        # check_lengths encodes the web-selector field model; json-api was already
        # validated above against its own rules.
        check_lengths(sc)
    t = a.get("tier")
    if t is not None and safe_tier(t) is None:
        problems.append(f"tier 非法: {t!r}")
    ct = a.get("channelTiers")
    if ct is not None and not isinstance(ct, dict):
        problems.append("channelTiers 非 dict")
    elif isinstance(ct, dict):
        for ch, v in ct.items():
            if safe_channel_tier(v) is None:
                problems.append(f"channelTier {ch}={v!r} 非法")
    return len(problems) == 0, problems


def cache_path(canon: str) -> str:
    if os.path.lexists(CACHE_DIR):
        if os.path.islink(CACHE_DIR) or not os.path.isdir(CACHE_DIR):
            raise RuntimeError("cache 目录必须是真实目录且不得是符号链接")
    else:
        os.makedirs(CACHE_DIR, mode=0o700)
    return os.path.join(CACHE_DIR, hashlib.sha256(canon.encode()).hexdigest() + ".json")


def load_cache(canon: str, accepted_output_hash: str | None = None,
               expected_snapshot_sha: str | None = None):
    try:
        p = cache_path(canon)
        if not os.path.exists(p) or os.path.islink(p):
            return None
        if os.path.getsize(p) > MAX_RESP_SIZE * 3:
            return None
        c = load_json_file(p)
        if not isinstance(c, dict) or c.get("canon") != canon:
            return None
        bound_output = c.get("accepted_output_sha256")
        if bound_output is not None and (not isinstance(bound_output, str)
                                         or not re.fullmatch(r"[0-9a-f]{64}", bound_output)):
            return None
        if accepted_output_hash is not None and bound_output != accepted_output_hash:
            return None
        snapshot_sha = c.get("snapshot_sha")
        if snapshot_sha is not None and (not isinstance(snapshot_sha, str)
                                         or not re.fullmatch(r"[0-9a-f]{40}", snapshot_sha)):
            return None
        if expected_snapshot_sha is not None and snapshot_sha != expected_snapshot_sha:
            return None
        ts = c.get("ts")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
            return None
        age = time.time() - ts
        if age < -300 or age > STALE_MAX_AGE_DAYS * 86400:
            return None
        for field in ("etag", "last_modified"):
            value = c.get(field)
            if value is not None and (not isinstance(value, str) or len(value) > MAX_LEN_URL
                                      or _has_control_chars(value)):
                return None
        validator_url = c.get("validator_url")
        if validator_url is not None and (not isinstance(validator_url, str)
                                          or len(validator_url) > MAX_LEN_URL
                                          or _has_control_chars(validator_url)):
            return None
        encoded = c.get("data_gz_b64")
        if not isinstance(encoded, str) or not encoded:
            return None
        compressed = base64.b64decode(encoded, validate=True)
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
            data = gz.read(MAX_RESP_SIZE + 1)
        if not data or len(data) > MAX_RESP_SIZE or sha256_bytes(data) != c.get("sha256"):
            return None
        c["data"] = data
        return c
    except Exception:
        return None


def save_cache(canon: str, data: bytes, meta: dict, url: str,
               accepted_output_hash: str | None = None,
               snapshot_sha: str | None = None):
    payload = {
        "canon": canon,
        "ts": time.time(),
        "sha256": sha256_bytes(data),
        "etag": meta.get("etag"),
        "last_modified": meta.get("last_modified"),
        "validator_url": url,
        "data_gz_b64": base64.b64encode(gzip.compress(data)).decode("ascii"),
    }
    if accepted_output_hash is not None:
        payload["accepted_output_sha256"] = accepted_output_hash
    if snapshot_sha is not None:
        payload["snapshot_sha"] = snapshot_sha
    try:
        p = cache_path(canon)
        if os.path.islink(p):
            return False
        _write_json_atomic(p, payload)
        return True
    except Exception:
        return False


def _rewrite_cache_metadata(canon: str, accepted_output_hash: str | None, refresh_ts: bool,
                            snapshot_sha: str | None = None):
    try:
        p = cache_path(canon)
        if os.path.islink(p):
            return False
        c = load_cache(canon)
        if c is None:
            return False
        c.pop("data", None)
        if refresh_ts:
            c["ts"] = time.time()
        if accepted_output_hash is not None:
            c["accepted_output_sha256"] = accepted_output_hash
        if snapshot_sha is not None:
            c["snapshot_sha"] = snapshot_sha
        _write_json_atomic(p, c)
        return True
    except Exception:
        return False


def touch_cache(canon: str, accepted_output_hash: str | None = None,
                snapshot_sha: str | None = None):
    return _rewrite_cache_metadata(canon, accepted_output_hash, True, snapshot_sha)


def bind_cache(canon: str, accepted_output_hash: str, snapshot_sha: str | None = None):
    return _rewrite_cache_metadata(canon, accepted_output_hash, False, snapshot_sha)


def _snapshot_cache_state(canons) -> dict[str, bytes | None]:
    state = {}
    for canon in dict.fromkeys(canons):
        path = cache_path(canon)
        if os.path.islink(path):
            raise RuntimeError(f"cache 路径不得是符号链接: {path}")
        if not os.path.exists(path):
            state[path] = None
            continue
        if not os.path.isfile(path) or os.path.getsize(path) > MAX_RESP_SIZE * 3:
            raise RuntimeError(f"cache 文件无法安全备份: {path}")
        with open(path, "rb") as handle:
            state[path] = handle.read()
    return state


def _restore_cache_state(state: dict[str, bytes | None]) -> bool:
    restored = True
    for path, data in state.items():
        try:
            if data is None:
                if os.path.lexists(path):
                    _remove_path(path)
            else:
                _write_bytes_atomic(path, data)
        except Exception:
            restored = False
    return restored


class _PinnedHTTPSConnection(HTTPSConnection):

    def __init__(self, *args, pinned_ip=None, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        if self._pinned_ip:
            try:
                sock = urllib3.util.connection.create_connection(
                    (self._pinned_ip, self.port),
                    self.timeout,
                    source_address=self.source_address,
                    socket_options=self.socket_options,
                )
            except socket.gaierror as e:
                raise urllib3.exceptions.NameResolutionError(self.host, self, e) from e
            except TimeoutError as e:
                raise urllib3.exceptions.ConnectTimeoutError(self, f"pinned {self._pinned_ip}:{self.port} timeout") from e
            except OSError as e:
                raise urllib3.exceptions.NewConnectionError(self, f"pinned {self._pinned_ip}:{self.port} failed") from e
            sys.audit("http.client.connect", self, self.host, self.port)
            return sock
        return super()._new_conn()


class _PinnedHTTPConnection(HTTPConnection):

    def __init__(self, *args, pinned_ip=None, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        if self._pinned_ip:
            try:
                sock = urllib3.util.connection.create_connection(
                    (self._pinned_ip, self.port),
                    self.timeout,
                    source_address=self.source_address,
                    socket_options=self.socket_options,
                )
            except socket.gaierror as e:
                raise urllib3.exceptions.NameResolutionError(self.host, self, e) from e
            except TimeoutError as e:
                raise urllib3.exceptions.ConnectTimeoutError(self, f"pinned {self._pinned_ip}:{self.port} timeout") from e
            except OSError as e:
                raise urllib3.exceptions.NewConnectionError(self, f"pinned {self._pinned_ip}:{self.port} failed") from e
            return sock
        return super()._new_conn()


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection

    def __init__(self, host, port=None, pinned_ip=None, **kwargs):
        kwargs["pinned_ip"] = pinned_ip
        super().__init__(host, port=port, **kwargs)


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection

    def __init__(self, host, port=None, pinned_ip=None, **kwargs):
        kwargs["pinned_ip"] = pinned_ip
        super().__init__(host, port=port, **kwargs)


class _PinnedPoolManager(PoolManager):
    def __init__(self, pinned_ip=None, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(**kwargs)
        self.pool_classes_by_scheme = self.pool_classes_by_scheme.copy()
        self.pool_classes_by_scheme["https"] = _PinnedHTTPSConnectionPool
        self.pool_classes_by_scheme["http"] = _PinnedHTTPConnectionPool

    def _new_pool(self, scheme, host, port, request_context=None):
        context = (request_context.copy() if request_context is not None
                   else self.connection_pool_kw.copy())
        context["pinned_ip"] = self._pinned_ip
        return super()._new_pool(scheme, host, port, context)


class PinnedIPAdapter(HTTPAdapter):

    def __init__(self, pinned_ip, *args, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        self.poolmanager = _PinnedPoolManager(
            pinned_ip=self._pinned_ip,
            num_pools=connections, maxsize=maxsize, block=block, **pool_kwargs)


_pinned_tls = threading.local()


def get_pinned_session(host: str, ip: str) -> requests.Session:
    cache = getattr(_pinned_tls, "sessions", None)
    if cache is None:
        cache = _pinned_tls.sessions = {}
    key = f"{host}:{ip}"
    s = cache.get(key)
    if s is None:
        s = requests.Session()
        s.trust_env = False
        s.mount("https://", PinnedIPAdapter(ip, pool_connections=2, pool_maxsize=2, max_retries=0))
        s.mount("http://", PinnedIPAdapter(ip, pool_connections=2, pool_maxsize=2, max_retries=0))
        cache[key] = s
    return s


_host_fail = {}
_host_lock = threading.Lock()
_host_sems: dict[str, threading.Semaphore] = {}


def host_semaphore(host: str) -> threading.Semaphore:
    with _host_lock:
        s = _host_sems.get(host)
        if s is None:
            s = threading.Semaphore(HOST_MAX_CONCURRENT)
            _host_sems[host] = s
        return s


def host_circuit_broken(host: str) -> bool:
    with _host_lock:
        return _host_fail.get(host, 0) >= MAX_HOST_CONSECUTIVE_FAIL


def host_success(host: str):
    with _host_lock:
        _host_fail[host] = 0


def host_fail(host: str):
    with _host_lock:
        _host_fail[host] = _host_fail.get(host, 0) + 1


def looks_like_html(head: bytes) -> bool:
    low = head[:256].lower().lstrip()
    if not low.startswith(b"<"):
        return False
    return (low.startswith(b"<!doctype") or low.startswith(b"<html")
            or low.startswith(b"<head") or low.startswith(b"<body"))


class _InputBudgetExceeded(Exception):
    pass


class _InputBudget:
    def __init__(self, limit: int):
        self.limit = limit
        self.cache_bytes = 0
        self.network_bytes = 0
        self._lock = threading.Lock()

    def reserve_cache(self, size: int) -> bool:
        if size < 0:
            return False
        with self._lock:
            if self.cache_bytes + self.network_bytes + size > self.limit:
                return False
            self.cache_bytes += size
            return True

    def claim_network(self, maximum: int) -> int:
        with self._lock:
            remaining = self.limit - self.cache_bytes - self.network_bytes
            claimed = min(maximum, max(0, remaining))
            self.network_bytes += claimed
            return claimed

    def release_network(self, size: int):
        if size <= 0:
            return
        with self._lock:
            self.network_bytes = max(0, self.network_bytes - size)

    def totals(self) -> tuple[int, int]:
        with self._lock:
            return self.cache_bytes, self.network_bytes


def _iter_response_chunks(response, deadline: float, input_budget: _InputBudget | None):
    if input_budget is None:
        for chunk in response.iter_content(64 * 1024):
            if time.monotonic() > deadline:
                raise TimeoutError("deadline-during-body")
            if chunk:
                yield chunk
        return
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("deadline-during-body")
        allowance = input_budget.claim_network(64 * 1024)
        if allowance <= 0:
            raise _InputBudgetExceeded("total-input-too-large")
        try:
            chunk = response.raw.read(allowance, decode_content=True)
        except Exception:
            input_budget.release_network(allowance)
            raise
        if not chunk:
            input_budget.release_network(allowance)
            return
        if len(chunk) > allowance:
            raise _InputBudgetExceeded("decoder-exceeded-reserved-input")
        input_budget.release_network(allowance - len(chunk))
        yield chunk


def fetch_url(url: str, cache_meta: dict | None, deadline: float,
              expected_snapshot: GitHubRef | None = None,
              input_budget: _InputBudget | None = None):
    meta = {"url": url, "status": None, "error": None, "redirects": [], "latency": None}
    current = url
    redirect_count = 0
    t0 = time.monotonic()
    try:
        while redirect_count <= MAX_REDIRECTS:
            if time.monotonic() > deadline:
                meta["error"] = "deadline"
                return None, meta
            parsed = urlsplit(current)
            hop_host = (parsed.hostname or "").lower().rstrip(".")
            if expected_snapshot is not None and not _url_matches_snapshot(current, expected_snapshot):
                meta["error"] = "snapshot-url-mismatch"
                meta["redirects"].append(current)
                return None, meta
            if host_circuit_broken(hop_host):
                meta["error"] = "circuit-open"
                meta["redirects"].append(current)
                return None, meta
            if parsed.scheme not in ("http", "https") or not hop_host:
                meta["error"] = "bad-scheme-or-host"
                meta["redirects"].append(current)
                return None, meta
            if is_literal_private_host(hop_host):
                meta["error"] = "private-host"
                meta["redirects"].append(current)
                return None, meta
            data, hop_meta, location = single_hop(
                current, cache_meta, deadline, input_budget=input_budget)
            if hop_meta.get("status") is not None:
                meta["status"] = hop_meta["status"]
            meta["latency"] = round(time.monotonic() - t0, 3)
            if hop_meta.get("final_url"):
                meta["final_url"] = hop_meta["final_url"]
            if hop_meta.get("size"):
                meta["size"] = hop_meta["size"]
            if hop_meta.get("sha256"):
                meta["sha256"] = hop_meta["sha256"]
            if hop_meta.get("etag") is not None:
                meta["etag"] = hop_meta["etag"]
            if hop_meta.get("last_modified") is not None:
                meta["last_modified"] = hop_meta["last_modified"]
            if hop_meta.get("not_modified"):
                meta["not_modified"] = True
            if data is not None:
                meta["redirects"].append(current)
                return data, meta
            if location is not None:
                redirect_count += 1
                meta["redirects"].append(current)
                next_url = urljoin(current, location)
                if urlsplit(current).scheme == "https" and urlsplit(next_url).scheme != "https":
                    meta["error"] = "redirect-downgrade"
                    meta["redirects"].append(next_url)
                    return None, meta
                if expected_snapshot is not None and not _url_matches_snapshot(next_url, expected_snapshot):
                    meta["error"] = "snapshot-redirect-mismatch"
                    meta["redirects"].append(next_url)
                    return None, meta
                current = next_url
                continue
            meta["error"] = hop_meta.get("error") or "unknown"
            meta["redirects"].append(current)
            return None, meta
        meta["error"] = "too-many-redirects"
        return None, meta
    except Exception as e:
        meta["error"] = f"unexpected:{e!r}"
        return None, meta


def single_hop(current: str, cache_meta, deadline: float,
               input_budget: _InputBudget | None = None):
    host = (urlsplit(current).hostname or "").lower().rstrip(".")
    meta = {"status": None, "error": None}
    if host_circuit_broken(host):
        meta["error"] = "circuit-open"
        return None, meta, None
    sem = host_semaphore(host)
    slot_wait = min(10.0, max(0.0, deadline - time.monotonic()))
    if slot_wait <= 0 or not sem.acquire(timeout=slot_wait):
        meta["error"] = "host-slot-timeout"
        return None, meta, None
    try:
        ua = UA_DEFAULT
        ua_switched = False
        retry_attempt = 0
        MAX_RETRIES_PER_URL = 3
        while retry_attempt < MAX_RETRIES_PER_URL:
            if time.monotonic() > deadline:
                meta["error"] = "deadline"
                return None, meta, None
            err, pinned_ip = check_url_safety(current, deadline)
            if err:
                if err in ("dns-fail", "dns-timeout"):
                    host_fail(host)
                meta["error"] = err
                return None, meta, None
            sess = get_pinned_session(host, pinned_ip)
            meta["error"] = None
            headers = {"User-Agent": ua}
            if cache_meta and cache_meta.get("validator_url") == current:
                if cache_meta.get("etag"):
                    headers["If-None-Match"] = cache_meta["etag"]
                if cache_meta.get("last_modified"):
                    headers["If-Modified-Since"] = cache_meta["last_modified"]
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    meta["error"] = "deadline"
                    return None, meta, None
                request_timeout = (min(TIMEOUT[0], max(0.001, remaining)),
                                   min(TIMEOUT[1], max(0.001, remaining)))
                with sess.get(current, timeout=request_timeout, headers=headers,
                              allow_redirects=False, stream=True) as r:
                    meta["status"] = r.status_code
                    meta["final_url"] = r.url
                    if r.status_code < 500 and r.status_code != 429:
                        host_success(host)
                    if r.status_code in (301, 302, 303, 307, 308):
                        location = r.headers.get("Location")
                        if not location:
                            meta["error"] = "redirect-without-location"
                            return None, meta, None
                        return None, meta, urljoin(current, location)
                    if r.status_code == 304:
                        sent_validator = "If-None-Match" in headers or "If-Modified-Since" in headers
                        if sent_validator and cache_meta and cache_meta.get("data"):
                            meta["not_modified"] = True
                            return cache_meta["data"], meta, None
                        meta["error"] = ("http-304-no-validator" if not sent_validator
                                         else "http-304-no-cache")
                        return None, meta, None
                    if r.status_code == 403:
                        if not ua_switched:
                            ua_switched = True
                            ua = UA_FALLBACK
                            continue
                        meta["error"] = "http-403"
                        return None, meta, None
                    if r.status_code == 404:
                        meta["error"] = "http-404"
                        return None, meta, None
                    if r.status_code in (400, 401, 402, 405, 406, 408, 409, 410, 411, 412,
                                         413, 415, 416, 417, 418, 421, 422, 423, 424, 425,
                                         426, 428, 431, 451):
                        meta["error"] = f"http-{r.status_code}"
                        return None, meta, None
                    if r.status_code == 429 or r.status_code >= 500:
                        wait = parse_retry_after(r.headers.get("Retry-After"),
                                                 default=min(1.5 * (2 ** retry_attempt), 15))
                        retry_attempt += 1
                        if time.monotonic() + wait > deadline or retry_attempt >= MAX_RETRIES_PER_URL:
                            host_fail(host)
                            meta["error"] = f"http-{r.status_code}"
                            return None, meta, None
                        time.sleep(wait)
                        continue
                    if r.status_code != 200:
                        meta["error"] = f"http-{r.status_code}"
                        return None, meta, None
                    cl = r.headers.get("Content-Length")
                    if cl and cl.isdigit() and int(cl) > MAX_RESP_SIZE:
                        meta["error"] = "too-large-header"
                        return None, meta, None
                    chunks = []
                    size = 0
                    try:
                        for chunk in _iter_response_chunks(r, deadline, input_budget):
                            size += len(chunk)
                            if size > MAX_RESP_SIZE:
                                meta["error"] = "too-large"
                                return None, meta, None
                            chunks.append(chunk)
                    except TimeoutError:
                        meta["error"] = "deadline-during-body"
                        return None, meta, None
                    except _InputBudgetExceeded as exc:
                        meta["error"] = str(exc)
                        return None, meta, None
                    data = b"".join(chunks)
                    if not data:
                        meta["error"] = "empty"
                        return None, meta, None
                    if looks_like_html(data):
                        meta["error"] = "html"
                        return None, meta, None
                    host_success(host)
                    meta["size"] = size
                    meta["sha256"] = sha256_bytes(data)
                    meta["etag"] = r.headers.get("ETag")
                    meta["last_modified"] = r.headers.get("Last-Modified")
                    return data, meta, None
            except requests.exceptions.Timeout as e:
                meta["error"] = f"timeout:{type(e).__name__}"
                retry_attempt += 1
                if time.monotonic() + 1.0 > deadline or retry_attempt >= MAX_RETRIES_PER_URL:
                    host_fail(host)
                    return None, meta, None
                time.sleep(1.0)
                continue
            except requests.exceptions.SSLError:
                meta["error"] = "tls"
                host_fail(host)
                return None, meta, None
            except requests.exceptions.ConnectionError:
                meta["error"] = "dns-or-conn"
                retry_attempt += 1
                if time.monotonic() + 1.0 > deadline or retry_attempt >= MAX_RETRIES_PER_URL:
                    host_fail(host)
                    return None, meta, None
                time.sleep(1.0)
                continue
            except (requests.exceptions.ChunkedEncodingError,
                    requests.exceptions.ContentDecodingError) as e:
                meta["error"] = f"body-transfer:{type(e).__name__}"
                retry_attempt += 1
                if time.monotonic() + 1.0 > deadline or retry_attempt >= MAX_RETRIES_PER_URL:
                    host_fail(host)
                    return None, meta, None
                time.sleep(1.0)
                continue
            except Exception as e:
                detail = str(e).replace("\r", " ").replace("\n", " ")[:200]
                meta["error"] = f"other:{type(e).__name__}:{detail}"
                return None, meta, None
        meta["error"] = meta.get("error") or "exhausted"
        return None, meta, None
    finally:
        sem.release()


def parse_retry_after(value: str | None, default: float) -> float:
    if not value:
        return default
    v = value.strip()
    if v.isdigit():
        if len(v) > MAX_RETRY_AFTER_DIGITS:
            return default
        try:
            return min(int(v), 15)
        except (ValueError, OverflowError):
            return default
    try:
        from email.utils import parsedate_to_datetime
        dt = parsedate_to_datetime(v)
        if dt:
            wait = (dt - datetime_now()).total_seconds()
            return min(max(wait, 0), 15)
    except Exception:
        pass
    return default


def datetime_now():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc)


def fetch_group_worker(canon: str, urls: list[str], cache_meta,
                       expected_snapshot: GitHubRef | None = None,
                       input_budget: _InputBudget | None = None):
    deadline = time.monotonic() + GROUP_DEADLINE
    last_meta = None
    attempts = []
    for url in urls:
        data, meta = fetch_url(
            url, cache_meta, deadline, expected_snapshot, input_budget=input_budget)
        if data is not None:
            parse_diagnostics = []
            _, valid = try_parse(data, canon, parse_diagnostics)
            if valid:
                if attempts:
                    meta["previous_attempts"] = attempts
                return data, meta
            meta["error"] = "fresh-content-invalid"
            if parse_diagnostics:
                meta["parse_diagnostics"] = [detail for _, detail in parse_diagnostics]
        attempts.append({"url": url, "status": meta.get("status"), "error": meta.get("error")})
        last_meta = meta
        error = meta.get("error") or ""
        if "deadline" in error or error in {"total-input-too-large", "decoder-exceeded-reserved-input"}:
            break
    if last_meta is None:
        last_meta = {"error": "no-url-attempted"}
    last_meta["attempts"] = attempts
    return None, last_meta


def clean_links(data) -> list[str]:
    result = []
    seen = set()
    for value in data:
        if not isinstance(value, str):
            continue
        value = value.strip()
        if not value or value.startswith("#"):
            continue
        canonical = canonicalize_url(value)
        if canonical in seen:
            continue
        seen.add(canonical)
        result.append(canonical)
        if len(result) > MAX_SOURCE_LINKS:
            raise ValueError(f"上游链接过多：超过 {MAX_SOURCE_LINKS}")
    return result


def read_links():
    for name in ("all_animeko_links.txt", "canonical_links.json"):
        if os.path.exists(name):
            if os.path.getsize(name) > MAX_LINK_FILE_SIZE:
                raise ValueError(f"上游链接文件过大：{name}")
            if name.endswith(".json"):
                data = load_json_file(name)
            else:
                with open(name, encoding="utf-8-sig") as f:
                    data = [ln.strip() for ln in f]
            if not isinstance(data, list):
                raise ValueError(f"上游链接文件必须是列表：{name}")
            if data:
                try:
                    links = clean_links(data)
                except ValueError:
                    continue
                for link in links:
                    try:
                        normalize(link)
                    except ValueError:
                        continue
                    return links
    raise FileNotFoundError(
        "缺少包含有效 HTTPS 链接的 all_animeko_links.txt / canonical_links.json"
    )


def _git_ref_safe(ref: str) -> bool:
    return _github_ref_safe(ref)


def _parse_git_info_refs(data: bytes) -> dict[str, str]:
    refs = {}
    offset = 0
    while offset < len(data):
        if offset + 4 > len(data):
            raise ValueError("git pkt-line header truncated")
        header = data[offset:offset + 4]
        offset += 4
        try:
            length = int(header, 16)
        except ValueError as exc:
            raise ValueError("git pkt-line length invalid") from exc
        if length in (0, 1, 2):
            continue
        if length < 4 or offset + length - 4 > len(data):
            raise ValueError("git pkt-line body truncated")
        payload = data[offset:offset + length - 4]
        offset += length - 4
        payload = payload.rstrip(b"\n")
        if payload.startswith(b"# service="):
            continue
        payload = payload.split(b"\x00", 1)[0]
        fields = payload.split(b" ", 1)
        if len(fields) != 2:
            continue
        sha = fields[0].decode("ascii", "strict").lower()
        ref_name = fields[1].decode("utf-8", "strict")
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            refs[ref_name] = sha
    return refs


def _resolve_ref_via_http(owner: str, repo: str, ref: str) -> tuple[str | None, str]:
    decoded_ref = unquote(ref)
    if not _git_ref_safe(decoded_ref):
        return None, "ref-service-invalid-ref"
    owner_q = quote(unquote(owner), safe="")
    repo_q = quote(unquote(repo), safe="")
    url = f"https://github.com/{owner_q}/{repo_q}.git/info/refs?service=git-upload-pack"
    data, meta = fetch_url(url, None, time.monotonic() + GITHUB_REF_TIMEOUT)
    if data is None:
        return None, f"ref-service-{meta.get('error') or 'failed'}"
    expected_path = f"/{unquote(owner)}/{unquote(repo)}.git/info/refs".lower()
    visited_urls = meta.get("redirects") or []
    if not visited_urls:
        return None, "ref-service-trust-boundary"
    for visited in visited_urls:
        parsed_url = urlsplit(visited)
        if ((parsed_url.hostname or "").lower().rstrip(".") != "github.com"
                or unquote(parsed_url.path).lower() != expected_path
                or parsed_url.query != "service=git-upload-pack"):
            return None, "ref-service-trust-boundary"
    try:
        found = _parse_git_info_refs(data)
    except Exception:
        return None, "ref-service-invalid-response"
    if decoded_ref.startswith("refs/heads/"):
        branch_ref = decoded_ref
        tag_ref = None
    elif decoded_ref.startswith("refs/tags/"):
        branch_ref = None
        tag_ref = decoded_ref
    else:
        branch_ref = f"refs/heads/{decoded_ref}"
        tag_ref = f"refs/tags/{decoded_ref}"
    if branch_ref and branch_ref in found:
        return found[branch_ref], "resolved-ref-service"
    if tag_ref and tag_ref + "^{}" in found:
        return found[tag_ref + "^{}"], "resolved-ref-service"
    if tag_ref and tag_ref in found:
        return found[tag_ref], "resolved-ref-service"
    return None, "ref-service-ref-not-found"


def resolve_commit_shas(canons: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    out: dict[str, str] = {}
    status: dict[str, str] = {}
    parsed = {}
    ref_info = {}
    repo_refs: dict[tuple, tuple] = {}
    token = os.environ.get("GITHUB_TOKEN")
    for canon in canons:
        gr = parse_github_raw(canon)
        parsed[canon] = gr
        if not gr:
            out[canon] = canon
            status[canon] = "not-github"
            continue
        key = (gr.owner.lower(), gr.repo.lower(), gr.ref)
        ref_info.setdefault(key, (gr.owner, gr.repo, gr.ref))
        if re.fullmatch(r"[0-9a-fA-F]{40}", gr.ref):
            repo_refs[key] = (gr.ref.lower(), "already-sha")

    def resolve_one(info):
        owner, repo, ref = info
        hdrs = {"User-Agent": UA_DEFAULT, "Accept": "application/vnd.github+json"}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        try:
            with requests.Session() as api_session:
                api_session.trust_env = False
                owner_q = quote(unquote(owner), safe="")
                repo_q = quote(unquote(repo), safe="")
                ref_q = quote(unquote(ref), safe="")
                r = api_session.get(
                    f"https://api.github.com/repos/{owner_q}/{repo_q}/commits/{ref_q}",
                    timeout=(5, 10), headers=hdrs, allow_redirects=False)
            if r.status_code == 200:
                body = r.content
                if not isinstance(body, bytes) or len(body) > MAX_GITHUB_API_RESPONSE:
                    return ref, "api-invalid-response"
                try:
                    payload = load_strict_json_bytes(body)
                except Exception:
                    return ref, "api-invalid-json"
                if not isinstance(payload, dict):
                    return ref, "api-invalid-response"
                candidate_sha = payload.get("sha")
                if isinstance(candidate_sha, str) and re.fullmatch(r"[0-9a-fA-F]{40}", candidate_sha):
                    return candidate_sha.lower(), "resolved-api"
                return ref, "api-invalid-response"
            if r.status_code in (403, 429):
                return ref, "api-rate-limited"
            if r.status_code == 404:
                return ref, "ref-not-found"
            return ref, f"api-http-{r.status_code}"
        except Exception:
            return ref, "api-error"

    allowed = sorted((key, info) for key, info in ref_info.items() if key not in repo_refs)
    if allowed:
        with ThreadPoolExecutor(max_workers=min(GITHUB_API_WORKERS, len(allowed))) as ex:
            futures = {ex.submit(resolve_one, info): key for key, info in allowed}
            for future in as_completed(futures):
                key = futures[future]
                try:
                    repo_refs[key] = future.result()
                except Exception:
                    repo_refs[key] = (ref_info[key][2], "api-error")

    needs_ref_service = [(key, ref_info[key]) for key, (_, st) in repo_refs.items()
                         if st not in ("resolved-api", "already-sha")]
    if needs_ref_service:
        with ThreadPoolExecutor(max_workers=min(GITHUB_REF_WORKERS, len(needs_ref_service))) as ex:
            futures = {ex.submit(_resolve_ref_via_http, *info): key
                       for key, info in needs_ref_service}
            for future in as_completed(futures):
                key = futures[future]
                previous_ref, previous_status = repo_refs[key]
                try:
                    resolved_sha, resolved_status = future.result()
                except Exception:
                    resolved_sha, resolved_status = None, "ref-service-error"
                if resolved_sha is not None:
                    repo_refs[key] = (resolved_sha, resolved_status)
                else:
                    repo_refs[key] = (previous_ref,
                                      f"snapshot-unresolved:{previous_status}:{resolved_status}")

    for canon in canons:
        gr = parsed[canon]
        if not gr:
            continue
        key = (gr.owner.lower(), gr.repo.lower(), gr.ref)
        ref, st = repo_refs[key]
        status[canon] = st
        out[canon] = (f"https://raw.githubusercontent.com/{gr.owner}/{gr.repo}/"
                      f"{quote(unquote(ref), safe='/')}/{quote(unquote(gr.path), safe='/')}")
    return out, status


def _url_matches_snapshot(url: str, expected: GitHubRef) -> bool:
    if not isinstance(expected, GitHubRef) or not re.fullmatch(r"[0-9a-f]{40}", expected.ref):
        return False
    try:
        parsed = parse_github_raw(url) or parse_jsdelivr(url)
        return bool(parsed and expected.same_resource(parsed, include_ref=True))
    except Exception:
        return False


def _github_snapshot_urls(canon: str, pinned_url: str) -> list[str]:
    original = parse_github_raw(canon)
    pinned = parse_github_raw(pinned_url)
    if (not original or not pinned or not re.fullmatch(r"[0-9a-f]{40}", pinned.ref)
            or not original.same_resource(pinned, include_ref=False)):
        raise ValueError(f"GitHub snapshot 无效或资源身份不匹配: {canon}")
    owner_q = quote(pinned.owner, safe="")
    repo_q = quote(pinned.repo, safe="")
    path_q = "/".join(quote(part, safe="") for part in pinned.path.split("/"))
    jsdelivr = f"https://cdn.jsdelivr.net/gh/{owner_q}/{repo_q}@{pinned.ref}/{path_q}"
    return [pinned.raw_url(), jsdelivr]


def _dir_hash(d: str) -> str:
    h = hashlib.sha256()
    for fn in OUTPUT_FILES:
        p = os.path.join(d, fn)
        name = fn.encode("utf-8")
        h.update(len(name).to_bytes(4, "big"))
        h.update(name)
        if os.path.isfile(p):
            size = os.path.getsize(p)
            h.update(b"\x01")
            h.update(size.to_bytes(8, "big"))
            read_size = 0
            with open(p, "rb") as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    read_size += len(chunk)
                    h.update(chunk)
            if read_size != size:
                raise RuntimeError(f"哈希期间文件大小变化: {p}")
        else:
            h.update(b"\x00")
    return h.hexdigest()


def _safe_dist_hash() -> str | None:
    try:
        return _dir_hash("dist") if _output_dir_structurally_valid("dist") else None
    except Exception:
        return None


def _write_json_limited(path: str, obj, limit: int):
    encoder = json.JSONEncoder(ensure_ascii=False, indent=2, allow_nan=False)
    total = 0
    with open(path, "wb") as f:
        for chunk in encoder.iterencode(obj):
            data = chunk.encode("utf-8")
            total += len(data)
            if total > limit:
                raise ValueError(f"JSON 输出超过 {limit} 字节")
            f.write(data)


def _output_size_problems(d: str) -> list[str]:
    problems = []
    total = 0
    for fn in OUTPUT_FILES:
        path = os.path.join(d, fn)
        if os.path.exists(path):
            size = os.path.getsize(path)
            total += size
            if size > MAX_OUTPUT_FILE_SIZE:
                problems.append(f"{fn} 过大：{size} > {MAX_OUTPUT_FILE_SIZE}")
    if total > MAX_TOTAL_OUTPUT_SIZE:
        problems.append(f"产物总大小过大：{total} > {MAX_TOTAL_OUTPUT_SIZE}")
    return problems


def _output_dir_structurally_valid(d: str) -> bool:
    if not os.path.isdir(d):
        return False
    try:
        for fn in OUTPUT_FILES:
            p = os.path.join(d, fn)
            if not os.path.isfile(p) or os.path.getsize(p) > MAX_OUTPUT_FILE_SIZE:
                return False
            obj = load_json_file(p)
            if not isinstance(obj, dict):
                return False
            exported = obj.get("exportedMediaSourceDataList")
            ms = exported.get("mediaSources") if isinstance(exported, dict) else None
            if not isinstance(ms, list) or not ms:
                return False
        return True
    except Exception:
        return False


def _output_dir_valid(d: str) -> bool:
    if not _output_dir_structurally_valid(d):
        return False
    try:
        outputs = {}
        for fn in OUTPUT_FILES:
            obj = load_json_file(os.path.join(d, fn))
            outputs[fn] = obj["exportedMediaSourceDataList"]["mediaSources"]
        problems, _ = validate_outputs(outputs)
        return not problems
    except Exception:
        return False


def _snapshot_integrity_from_methods(snapshots, methods) -> str:
    if not isinstance(snapshots, dict) or not isinstance(methods, dict):
        return "invalid"
    trust_values = []
    for canon in snapshots:
        trust = SNAPSHOT_METHOD_TRUST.get(methods.get(canon))
        if trust is None:
            return "invalid"
        trust_values.append(trust)
    return "degraded" if "degraded" in trust_values else "strict"


def _snapshot_methods_valid(snapshots, methods, integrity_level: str) -> bool:
    if _snapshot_integrity_from_methods(snapshots, methods) != integrity_level:
        return False
    return all(isinstance(canon, str) and isinstance(sha, str)
               and re.fullmatch(r"[0-9a-f]{40}", sha)
               and methods.get(canon) in IMMUTABLE_SNAPSHOT_METHODS
               for canon, sha in snapshots.items())


def _metadata_ok(d: str, output_hash: str | None, counts: dict,
                 expected_snapshots: dict[str, str] | None = None) -> bool:
    try:
        latest = load_json_file(os.path.join(d, "latest.json"))
        source_base = latest.get("source_base_commit", "")
        guard_anchor = latest.get("guard_anchor")
        source_snapshots = latest.get("source_snapshots")
        snapshot_methods = latest.get("source_snapshot_methods")
        snapshots_created = latest.get("source_snapshots_created")
        snapshot_age = (time.time() - snapshots_created
                        if isinstance(snapshots_created, int) and not isinstance(snapshots_created, bool)
                        else float("inf"))
        snapshots_valid = (
            -300 <= snapshot_age <= HISTORICAL_SNAPSHOT_MAX_AGE_DAYS * 86400
            and _snapshot_methods_valid(source_snapshots, snapshot_methods, "strict")
        )
        return (
            os.path.isfile(os.path.join(d, "log"))
            and latest.get("output_sha256") == output_hash
            and latest.get("counts") == counts
            and (source_base == "" or bool(re.fullmatch(r"[0-9a-fA-F]{40}", source_base)))
            and _guard_anchor_valid(guard_anchor)
            and snapshots_valid
            and (expected_snapshots is None or source_snapshots == expected_snapshots)
            and latest.get("integrity_level") in PUBLISHABLE_INTEGRITY_LEVELS
        )
    except Exception:
        return False


def _count_guard_problems(old_counts: dict, new_counts: dict) -> list[str]:
    problems = []
    for fn in OUTPUT_FILES:
        old_n = old_counts.get(fn, new_counts.get(fn, 0))
        new_n = new_counts.get(fn, 0)
        if not old_n:
            continue
        floor = (max(MIN_OUTPUT_COUNT, int(old_n * OUTPUT_KEEP_RATIO)) if fn == "all.json"
                 else int(old_n * OUTPUT_KEEP_RATIO))
        if new_n < floor:
            problems.append(f"[P0-2] {fn} 条目异常减少 {old_n} -> {new_n}（下限 {floor}），拒绝覆盖")
        if (old_n - new_n) / old_n > MAX_DELETE_RATIO:
            problems.append(f"[P0-2] {fn} 删除比例 {old_n} -> {new_n} 超 {MAX_DELETE_RATIO:.0%}，拒绝覆盖")
        if (new_n - old_n) / old_n > MAX_GROWTH_RATIO:
            problems.append(f"[P0-2] {fn} 增长比例 {old_n} -> {new_n} 超 {MAX_GROWTH_RATIO:.0%}，拒绝覆盖")
    return problems


def _remove_path(path: str):
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
    except FileNotFoundError:
        pass


def _rollback_dist_swap(backup: str | None, old_existed: bool):
    try:
        if os.path.lexists("dist"):
            _remove_path("dist")
        if old_existed and backup and os.path.lexists(backup):
            os.rename(backup, "dist")
        return True
    except Exception:
        return False


def _output_identities(fn: str, items: list) -> set:
    name_mode = fn.endswith("-name.json")
    out = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        args = item.get("arguments")
        if not isinstance(args, dict):
            continue
        fid = item.get("factoryId")
        name = args.get("name")
        if not isinstance(fid, str) or not isinstance(name, str):
            continue
        out.add((fid, name) if name_mode else (fid, name, url_of(item)))
    return out


def _policy_adjusted_fingerprints(items: list, tier_policies: dict) -> set[str]:
    return {
        sha256_json(apply_creamycake_tier_policy_to_item(item, tier_policies))
        for item in items
    }


def _content_guard_problems(old_outputs: dict, new_outputs: dict,
                            tier_policies: dict | None = None) -> list[str]:
    problems = []
    tier_policies = tier_policies or {}
    for fn in OUTPUT_FILES:
        old_ms = old_outputs.get(fn)
        new_ms = new_outputs.get(fn)
        if not isinstance(old_ms, list) or not isinstance(new_ms, list):
            continue
        old_keys = _output_identities(fn, old_ms)
        new_keys = _output_identities(fn, new_ms)
        if not old_keys:
            continue
        removed = len(old_keys - new_keys)
        if removed / len(old_keys) > MAX_DELETE_RATIO:
            problems.append(f"[P0-2] {fn} 旧键删除 {removed}/{len(old_keys)} 超 {MAX_DELETE_RATIO:.0%}，拒绝覆盖")
    old_all = old_outputs.get("all.json")
    new_all = new_outputs.get("all.json")
    if isinstance(old_all, list) and isinstance(new_all, list) and old_all:
        old_fingerprints = _policy_adjusted_fingerprints(old_all, tier_policies)
        new_fingerprints = _policy_adjusted_fingerprints(new_all, tier_policies)
        replaced = len(old_fingerprints - new_fingerprints)
        if replaced / len(old_fingerprints) > MAX_DELETE_RATIO:
            problems.append(f"[P0-2] all.json 内容替换 {replaced}/{len(old_fingerprints)} 超 "
                            f"{MAX_DELETE_RATIO:.0%}，拒绝覆盖")
    return problems


def _concentration_guard_problems(old_outputs: dict, new_outputs: dict,
                                  origin_by_key: dict) -> list[str]:
    old_all = old_outputs.get("all.json")
    new_all = new_outputs.get("all.json")
    if not isinstance(old_all, list) or not isinstance(new_all, list):
        return []
    old_keys = _output_identities("all.json", old_all)
    new_keys = _output_identities("all.json", new_all)
    added = new_keys - old_keys
    if len(added) < NEW_ITEM_CONCENTRATION_MIN:
        return []
    counts = {}
    for key in added:
        origin = origin_by_key.get(key, "unknown")
        counts[origin] = counts.get(origin, 0) + 1
    origin, count = max(counts.items(), key=lambda item: item[1])
    if count / len(added) > MAX_NEW_ITEM_SOURCE_SHARE:
        return [f"[P0-2] 新增条目过度集中：{origin} 贡献 {count}/{len(added)} "
                f"超 {MAX_NEW_ITEM_SOURCE_SHARE:.0%}，拒绝覆盖"]
    return []


def _make_guard_anchor(outputs: dict, created: int | None = None) -> dict:
    all_items = outputs.get("all.json") if isinstance(outputs, dict) else None
    fingerprints = sorted(sha256_json(item) for item in all_items) if isinstance(all_items, list) else []
    return {"created": int(time.time()) if created is None else int(created),
            "fingerprints": fingerprints}


def _guard_anchor_valid(anchor) -> bool:
    if not isinstance(anchor, dict):
        return False
    created = anchor.get("created")
    fingerprints = anchor.get("fingerprints")
    if isinstance(created, bool) or not isinstance(created, int):
        return False
    if created > time.time() + 300:
        return False
    if not isinstance(fingerprints, list) or not fingerprints or len(fingerprints) > MAX_TOTAL_CANDIDATES:
        return False
    if len(set(fingerprints)) != len(fingerprints):
        return False
    return all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
               for value in fingerprints)


def _migrate_guard_anchor_tier_policies(anchor: dict, old_outputs: dict,
                                        tier_policies: dict) -> dict:
    if not tier_policies or not _guard_anchor_valid(anchor):
        return anchor
    old_all = old_outputs.get("all.json")
    if not isinstance(old_all, list):
        return anchor
    fingerprints = set(anchor["fingerprints"])
    for item in old_all:
        old_fingerprint = sha256_json(item)
        updated_fingerprint = sha256_json(
            apply_creamycake_tier_policy_to_item(item, tier_policies))
        if old_fingerprint != updated_fingerprint and old_fingerprint in fingerprints:
            fingerprints.remove(old_fingerprint)
            fingerprints.add(updated_fingerprint)
    migrated = {"created": anchor["created"], "fingerprints": sorted(fingerprints)}
    return migrated if _guard_anchor_valid(migrated) else anchor


def _load_guard_anchor(d: str):
    try:
        latest = load_json_file(os.path.join(d, "latest.json"))
        anchor = latest.get("guard_anchor")
        return anchor if _guard_anchor_valid(anchor) else None
    except Exception:
        return None


def _load_source_snapshots(d: str, output_hash: str | None) -> dict[str, str]:
    if output_hash is None:
        return {}
    try:
        latest = load_json_file(os.path.join(d, "latest.json"))
        snapshots = latest.get("source_snapshots")
        methods = latest.get("source_snapshot_methods")
        created = latest.get("source_snapshots_created")
        if (latest.get("output_sha256") != output_hash or not isinstance(snapshots, dict)
                or not isinstance(methods, dict)
                or latest.get("integrity_level") not in PUBLISHABLE_INTEGRITY_LEVELS):
            return {}
        if isinstance(created, bool) or not isinstance(created, int):
            return {}
        age = time.time() - created
        if age < -300 or age > HISTORICAL_SNAPSHOT_MAX_AGE_DAYS * 86400:
            return {}
        if not _snapshot_methods_valid(snapshots, methods, "strict"):
            return {}
        return snapshots
    except Exception:
        return {}


def _anchor_guard_problems(anchor: dict, new_outputs: dict) -> list[str]:
    if not _guard_anchor_valid(anchor):
        return ["[P0-2] 累计删除基线无效"]
    new_anchor = _make_guard_anchor(new_outputs, anchor["created"])
    old_fingerprints = set(anchor["fingerprints"])
    new_fingerprints = set(new_anchor["fingerprints"])
    removed = len(old_fingerprints - new_fingerprints)
    if removed / len(old_fingerprints) > MAX_CUMULATIVE_DELETE_RATIO:
        return [f"[P0-2] 永久基线累计内容替换 {removed}/{len(old_fingerprints)} 超 "
                f"{MAX_CUMULATIVE_DELETE_RATIO:.0%}，拒绝覆盖"]
    return []


def _rebaseline_budget() -> int:
    raw = os.environ.get(REBASELINE_ENV, "").strip()
    if not raw:
        return 0
    try:
        budget = int(raw)
    except ValueError:
        return 0
    return budget if 1 <= budget <= MAX_TOTAL_CANDIDATES else 0


def _anchor_removed_count(anchor, new_outputs) -> int | None:
    if not _guard_anchor_valid(anchor):
        return None
    old_fingerprints = set(anchor["fingerprints"])
    new_fingerprints = set(_make_guard_anchor(new_outputs)["fingerprints"])
    return len(old_fingerprints - new_fingerprints)


def _anchor_guard_with_rebaseline(anchor: dict, outputs: dict):
    """跑累计基线闸门；若本次带人工授权且替换量在授权额度内，接受并把基线推进。

    推进之后基线就是本轮产物，因此同一批替换不会被反复要求授权；下一次要再动
    基线，还得重新显式传输入。
    """
    problems = _anchor_guard_problems(anchor, outputs)
    if not problems:
        return anchor, []
    budget = _rebaseline_budget()
    removed = _anchor_removed_count(anchor, outputs)
    if budget and removed is not None and 0 < removed <= budget:
        print(f"⚠️ 累计内容基线按人工授权一次性重置：替换 {removed} 项 / 额度 {budget} 项")
        return _make_guard_anchor(outputs, anchor["created"]), []
    if budget and removed is not None and removed > budget:
        problems.append(f"[P0-2] 一次性重置额度不足：需替换 {removed} 项 > 授权 {budget} 项")
    return anchor, problems


def _integrity_state(total_sources: int, fresh_sources: int, stale_sources: int,
                     failed_sources: int) -> tuple[str, list[str]]:
    reasons = []
    if fresh_sources != total_sources:
        reasons.append(f"fresh {fresh_sources}/{total_sources}")
    if stale_sources:
        reasons.append(f"stale {stale_sources}")
    if failed_sources:
        reasons.append(f"failed {failed_sources}")
    return ("strict", []) if not reasons else ("degraded", reasons)


def _publish_tolerance_problems(total_sources: int, stale_sources: int, failed_sources: int,
                                core_fresh: bool, snapshot_integrity_level: str) -> list[str]:
    """degraded 是否仍在发布容差内（可升级为 tolerated）。

    返回空列表表示本轮虽未达 strict，但缺席的上游少到可以安全出货；
    非空列表给出超出容差的原因，调用方必须继续按 degraded 只读处理。
    """
    problems = []
    if snapshot_integrity_level != "strict":
        problems.append(f"snapshot 完整性为 {snapshot_integrity_level}")
    if not core_fresh:
        problems.append("核心官方源非 fresh")
    counts = (total_sources, stale_sources, failed_sources)
    if (any(isinstance(value, bool) or not isinstance(value, int) for value in counts)
            or total_sources <= 0 or stale_sources < 0 or failed_sources < 0
            or stale_sources + failed_sources > total_sources):
        problems.append(f"上游计数非法: total {total_sources} / stale {stale_sources} / "
                        f"failed {failed_sources}")
        return problems
    if failed_sources > PUBLISH_TOLERANCE_MAX_FAILED:
        problems.append(f"硬失败上游 {failed_sources} 个 > 容差 {PUBLISH_TOLERANCE_MAX_FAILED} 个")
    if failed_sources > total_sources * PUBLISH_TOLERANCE_MAX_FAILED_RATIO:
        problems.append(f"硬失败占比 {failed_sources / total_sources:.1%} > 容差 "
                        f"{PUBLISH_TOLERANCE_MAX_FAILED_RATIO:.0%}")
    if stale_sources > total_sources * PUBLISH_TOLERANCE_MAX_STALE_RATIO:
        problems.append(f"stale 兜底占比 {stale_sources / total_sources:.1%} > 容差 "
                        f"{PUBLISH_TOLERANCE_MAX_STALE_RATIO:.0%}")
    return problems


def _recover_stale_backup():
    import glob
    for newdir in sorted(glob.glob("dist.new-*")):
        _remove_path(newdir)
    backups = glob.glob("dist.bak-*")
    pending_path = os.path.join("dist", ".txn-pending")
    pending_swap = os.path.isfile(pending_path)
    output_valid = _output_dir_valid("dist")
    if pending_swap and output_valid:
        try:
            with open(pending_path, encoding="utf-8") as f:
                transaction_id = f.read().strip()
            report = load_json_file(os.path.join(REPORT_DIR, "latest.json"))
            committed = (
                re.fullmatch(r"[0-9a-f]{32}", transaction_id)
                and report.get("transaction_id") == transaction_id
                and report.get("aborted_reason") is None
                and report.get("output_sha256") == _dir_hash("dist")
            )
            if committed:
                os.remove(pending_path)
                pending_swap = False
        except Exception:
            pass
    dist_valid = output_valid and not pending_swap
    valid_backups = [bak for bak in backups if _output_dir_valid(bak)]
    if valid_backups and not dist_valid:
        chosen = max(valid_backups, key=os.path.getmtime)
        print(f"  ⚠️ 检测到上次原子 swap 未完成，从备份恢复: {chosen}")
        if os.path.lexists("dist"):
            _remove_path("dist")
        os.rename(chosen, "dist")
        dist_valid = True
    elif pending_swap:
        state = "产物本身有效" if output_valid else "产物也未通过校验"
        raise RuntimeError(
            f"检测到未完成事务且没有有效备份（{state}）；已保留 dist 供人工恢复")
    if dist_valid:
        for bak in backups:
            if os.path.lexists(bak):
                _remove_path(bak)
    return dist_valid


def main():
    try:
        acquire_run_lock()
    except RuntimeError as e:
        sys.exit(str(e))
    start = time.time()

    def _early_abort(reason):
        os.makedirs(REPORT_DIR, exist_ok=True)
        report = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "duration_s": round(time.time() - start, 1),
            "aborted_reason": reason,
            "phase": "startup",
        }
        persisted = _write_report_or_stderr(os.path.join(REPORT_DIR, "latest.json"), report)
        target = f"{REPORT_DIR}/latest.json" if persisted else "stderr"
        print(f"⛔ 已中止并输出报告（{target}）：{reason}")
        raise SystemExit(reason)

    try:
        old_dist_valid = _recover_stale_backup()
        old_dist_hash = _dir_hash("dist") if old_dist_valid else None
    except Exception as exc:
        _early_abort(f"启动恢复失败: {type(exc).__name__}: {exc}")

    def _save_abort_report(reason):
        os.makedirs(REPORT_DIR, exist_ok=True)
        report = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "duration_s": round(time.time() - start, 1),
            "aborted_reason": reason,
            "transaction_status": "aborted",
            "transaction_id": transaction_id,
            "actual_dist_sha256": _safe_dist_hash(),
            "links_total": len(links),
            "groups": len(groups),
            "valid_sources_fresh": len(fresh_valid_canons),
            "valid_sources_stale": len(stale_valid_canons),
            "valid_ratio": round(ratio, 3),
            "stale_ratio": round(stale_ratio, 3),
            "core_official_fresh": core_fresh,
            "integrity_level": integrity_level,
            "integrity_reasons": integrity_reasons,
            "snapshot_status": sha_status,
            "snapshot_shas": snapshot_shas,
            "snapshot_trust_summary": snapshot_trust_summary,
            "snapshot_resolution_window_s": round(snapshot_resolution_window, 3),
            "stale_reasons": stale_reasons,
            "stale_failures": stale_failures,
            "failed": failed,
            "parsed_fail": parsed_fail,
            "fetched_summary": {"ok": len(ok), "failed": len(failed),
                                "stale_fallback": len(stale_reasons),
                                "fresh_bytes": fresh_bytes, "cache_bytes": cache_bytes},
        }
        persisted = _write_report_or_stderr(os.path.join(REPORT_DIR, "latest.json"), report)
        target = f"{REPORT_DIR}/latest.json" if persisted else "stderr"
        print(f"⛔ 已中止并输出报告（{target}）：{reason}")

    def _abort(reason):
        _save_abort_report(reason)
        sys.exit(reason)

    try:
        links = read_links()
    except Exception as exc:
        _early_abort(f"上游链接读取失败: {type(exc).__name__}: {exc}")
    groups: dict[str, list[str]] = {}
    for ln in links:
        try:
            canon = normalize(ln)
        except ValueError:
            print(f"跳过非法链接: {ln}")
            continue
        groups.setdefault(canon, [])
        if ln not in groups[canon]:
            groups[canon].append(ln)
    for k in groups:
        groups[k].sort(key=host_rank)
    if len(groups) > MAX_UNIQUE_SOURCES:
        _early_abort(f"唯一上游过多：{len(groups)} > {MAX_UNIQUE_SOURCES}")

    try:
        editorial_policies = load_editorial_tier_policies()
    except Exception as exc:
        _early_abort(f"editorial tiers 读取失败: {type(exc).__name__}: {exc}")
    if editorial_policies:
        print(f"editorial tier 政策 {len(editorial_policies)} 条（同名键覆盖 creamycake/上游自报）")
    quality_overrides = load_quality_tier_overrides()
    if quality_overrides:
        print(f"quality tier 覆盖 {len(quality_overrides)} 条"
              f"（方向门: {'/'.join(sorted(QUALITY_OVERRIDE_DIRECTIONS))}，政策键豁免）")

    print(f"抓取 {len(groups)} 个唯一聚合源（共 {sum(len(v) for v in groups.values())} 条链接）...")

    snapshot_resolution_started = time.time()
    sha_map, sha_status = resolve_commit_shas(list(groups.keys()))
    snapshot_resolution_finished = time.time()
    snapshot_resolution_window = snapshot_resolution_finished - snapshot_resolution_started
    if snapshot_resolution_window > MAX_SNAPSHOT_RESOLUTION_WINDOW:
        _early_abort(f"GitHub snapshot 解析窗口过长: {snapshot_resolution_window:.1f}s")
    unresolved_snapshots = [c for c, st in sha_status.items() if st.startswith("snapshot-unresolved:")]
    history_fallbacks = []
    if unresolved_snapshots:
        previous_snapshots = _load_source_snapshots("dist", old_dist_hash)
        for canon in list(unresolved_snapshots):
            previous_sha = previous_snapshots.get(canon)
            gr = parse_github_raw(canon)
            if gr and isinstance(previous_sha, str) and re.fullmatch(r"[0-9a-f]{40}", previous_sha):
                sha_map[canon] = GitHubRef(gr.owner, gr.repo, previous_sha, gr.path).raw_url()
                sha_status[canon] = "resolved-history"
                history_fallbacks.append(canon)
        unresolved_snapshots = [c for c in unresolved_snapshots
                                if sha_status[c].startswith("snapshot-unresolved:")]
    if unresolved_snapshots:
        details = [(c, sha_status[c]) for c in unresolved_snapshots[:3]]
        _early_abort(f"GitHub snapshot 解析失败（{len(unresolved_snapshots)}）：{details}")
    ref_service_fallbacks = [c for c, st in sha_status.items() if st == "resolved-ref-service"]
    if ref_service_fallbacks:
        print(f"⚠️ GitHub API 不可用，已由固定 IP ref service 解析 SHA（{len(ref_service_fallbacks)} 个源）")
    if history_fallbacks:
        print(f"⚠️ GitHub ref 无法解析，使用已验证历史 SHA（{len(history_fallbacks)} 个源）")
    snapshot_shas = {}
    snapshot_refs = {}
    for canon, pinned_url in sha_map.items():
        original_ref = parse_github_raw(canon)
        if original_ref:
            pinned_ref = parse_github_raw(pinned_url)
            if (not pinned_ref or not re.fullmatch(r"[0-9a-f]{40}", pinned_ref.ref)
                    or not original_ref.same_resource(pinned_ref, include_ref=False)):
                _early_abort(f"GitHub snapshot URL 非不可变 commit 或资源身份不匹配: {canon}")
            snapshot_shas[canon] = pinned_ref.ref
            snapshot_refs[canon] = pinned_ref
    snapshot_trust_summary = {}
    for method in sha_status.values():
        snapshot_trust_summary[method] = snapshot_trust_summary.get(method, 0) + 1
    snapshot_integrity_level = _snapshot_integrity_from_methods(snapshot_shas, sha_status)
    if snapshot_integrity_level == "invalid":
        _early_abort("GitHub snapshot method 状态无效")
    if snapshot_integrity_level == "degraded":
        os.makedirs(REPORT_DIR, exist_ok=True)
        report = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "duration_s": round(time.time() - start, 1),
            "aborted_reason": None,
            "skipped_reason": "historical snapshot 仅允许复用旧 dist，不执行抓取或构建",
            "integrity_level": "degraded",
            "integrity_reasons": [f"historical-snapshot {len(history_fallbacks)}"],
            "snapshot_status": sha_status,
            "snapshot_shas": snapshot_shas,
            "snapshot_trust_summary": snapshot_trust_summary,
            "snapshot_resolution_window_s": round(snapshot_resolution_window, 3),
            "changed": False,
            "actual_dist_sha256": old_dist_hash,
        }
        _write_report_or_stderr(os.path.join(REPORT_DIR, "latest.json"), report)
        print("历史 SHA fallback：跳过抓取、构建和提交，保留旧 dist")
        return

    ok: dict[str, tuple[bytes, dict]] = {}
    failed: dict[str, dict] = {}
    cache_metas: dict[str, dict] = {}
    canons_sorted = sorted(groups.keys())
    candidates = []
    fresh_valid_canons = set()
    stale_valid_canons = set()
    stale_reasons: dict[str, str] = {}
    stale_failures: dict[str, dict] = {}
    parsed_fail = []
    pending_cache_updates = []
    ratio = 0.0
    stale_ratio = 0.0
    core_fresh = False
    integrity_level = "unknown"
    integrity_reasons = []
    transaction_id = None
    cache_bytes = 0
    fresh_bytes = 0
    cache_budget_exceeded = False
    fetch_budget_exceeded = False
    input_budget = _InputBudget(MAX_TOTAL_INPUT_SIZE)

    def fetch_batch(batch: list[str]):
        nonlocal cache_budget_exceeded, fetch_budget_exceeded
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {}
            for canon in batch:
                expected_ref = snapshot_refs.get(canon)
                expected_sha = expected_ref.ref if expected_ref is not None else None
                cache_meta = (load_cache(canon, old_dist_hash, expected_sha)
                              if old_dist_hash is not None else None)
                if cache_meta and cache_meta.get("data"):
                    if not input_budget.reserve_cache(len(cache_meta["data"])):
                        cache_meta = None
                        cache_budget_exceeded = True
                cache_metas[canon] = cache_meta
                pinned = sha_map.get(canon)
                if expected_ref is not None:
                    urls = _github_snapshot_urls(canon, pinned)
                else:
                    urls = [canon]
                    for url in groups[canon]:
                        if url not in urls:
                            urls.append(url)
                future = executor.submit(
                    fetch_group_worker, canon, urls, cache_meta, expected_ref, input_budget)
                futures[future] = canon
            for future in as_completed(futures):
                canon = futures[future]
                try:
                    data, meta = future.result()
                except Exception as exc:
                    failed[canon] = {"error": f"worker-exception:{exc!r}"}
                    continue
                if data is not None:
                    ok[canon] = (data, meta)
                else:
                    failed[canon] = meta
                    if (meta or {}).get("error") in {
                            "total-input-too-large", "decoder-exceeded-reserved-input"}:
                        fetch_budget_exceeded = True

    fetch_batch(canons_sorted)
    cache_bytes, fresh_bytes = input_budget.totals()
    if cache_budget_exceeded:
        print(f"⚠️ 缓存与网络输入累计接近 {MAX_TOTAL_INPUT_SIZE} 字节，超出缓存已忽略")
    if fetch_budget_exceeded:
        _abort(f"缓存与网络输入累计超过 {MAX_TOTAL_INPUT_SIZE} 字节，拒绝继续解析")

    for canon in canons_sorted:
        if canon in ok:
            data, meta = ok[canon]
            seg, chosen = choose_fresh_or_stale(
                fresh_data=data,
                stale_data=(cache_metas.get(canon) or {}).get("data"),
                canon=canon, parsed_fail=parsed_fail)
            if chosen == "fresh":
                candidates.extend(seg)
                fresh_valid_canons.add(canon)
                if not meta.get("not_modified"):
                    pending_cache_updates.append(("save", canon, data, meta,
                                                  meta.get("final_url") or meta.get("url")))
                else:
                    pending_cache_updates.append(("touch", canon, None, None, None))
            elif chosen == "stale":
                candidates.extend(seg)
                stale_valid_canons.add(canon)
                stale_reasons[canon] = "fresh-invalid-using-stale-cache"
                stale_failures[canon] = {"error": "fresh-invalid", "fetch": meta}
                pending_cache_updates.append(("bind", canon, None, None, None))
                print(f"  fresh 无效→缓存兜底: {canon}")
            else:
                failed[canon] = {"error": "fresh-invalid-no-valid"}
        else:
            cache = cache_metas.get(canon)
            if cache and cache.get("data"):
                seg, chosen = choose_fresh_or_stale(
                    fresh_data=None,
                    stale_data=cache["data"],
                    canon=canon, parsed_fail=parsed_fail)
                if chosen == "stale":
                    candidates.extend(seg)
                    stale_valid_canons.add(canon)
                    stale_reasons[canon] = "network-fail-using-stale-cache"
                    stale_failures[canon] = failed.get(canon) or {"error": "unknown"}
                    pending_cache_updates.append(("bind", canon, None, None, None))
                    failed.pop(canon, None)
                    print(f"  缓存兜底: {canon}")
                else:
                    failed[canon] = {"error": "stale-cache-invalid"}
            else:
                failed[canon] = failed.get(canon, {"error": "no-data-no-cache"})

    valid_total = len(fresh_valid_canons) + len(stale_valid_canons)
    ratio = valid_total / max(len(groups), 1)
    stale_ratio = (len(stale_valid_canons) / valid_total) if valid_total else 0.0
    print(f"有效上游 {valid_total}/{len(groups)}（{ratio:.0%}；fresh {len(fresh_valid_canons)} / stale {len(stale_valid_canons)}）")
    integrity_level, integrity_reasons = _integrity_state(
        len(groups), len(fresh_valid_canons), len(stale_valid_canons), len(failed))
    if snapshot_integrity_level == "degraded":
        integrity_level = "degraded"
        integrity_reasons.append(f"historical-snapshot {len(history_fallbacks)}")
    print(f"完整性等级: {integrity_level}" + (f"（{', '.join(integrity_reasons)}）"
                                            if integrity_reasons else ""))

    core_fresh = any(is_core_official(c) for c in fresh_valid_canons)
    if len(candidates) > MAX_TOTAL_CANDIDATES:
        _abort(f"候选条目过多：{len(candidates)} > {MAX_TOTAL_CANDIDATES}")
    if not core_fresh:
        _abort("[3] 核心官方源（MajoSissi dist）无 fresh 有效数据，拒绝覆盖产物")
    if stale_ratio > MAX_STALE_RATIO:
        _abort(f"[21] stale 占比 {stale_ratio:.0%} 超上限 {MAX_STALE_RATIO:.0%}，拒绝覆盖产物")
    if ratio < MIN_VALID_RATIO:
        _abort(f"[P0-2] 有效上游率 {ratio:.0%} < {MIN_VALID_RATIO:.0%}，拒绝覆盖现有产物")
    if integrity_level == "degraded":
        tolerance_problems = _publish_tolerance_problems(
            len(groups), len(stale_valid_canons), len(failed), core_fresh,
            snapshot_integrity_level)
        if tolerance_problems:
            print("完整性降级且超出发布容差，本轮只读：" + "；".join(tolerance_problems))
        else:
            integrity_level = "tolerated"
            integrity_reasons = integrity_reasons + [
                f"publish-tolerance stale {len(stale_valid_canons)} / "
                f"failed {len(failed)} / total {len(groups)}"]
            print(f"完整性降级但在发布容差内，按 tolerated 放行（{', '.join(integrity_reasons)}）")

    sel_full = build_merged(candidates, "full")
    sel_name = build_merged(candidates, "name")
    sel_full = enrich_channel_tiers(sel_full, candidates)
    sel_name = enrich_channel_tiers(sel_name, candidates, "name")
    creamycake_policies = creamycake_tier_policies(candidates)
    # editorial 策展层终审：同名 (factoryId, name) 键上覆盖 creamycake
    tier_policies = {**creamycake_policies, **editorial_policies}
    sel_full = apply_creamycake_tier_policies(sel_full, tier_policies)
    sel_name = apply_creamycake_tier_policies(sel_name, tier_policies)

    def split(ordered):
        items = [rec["item"] for _, rec in ordered]
        online = [m for m in items if m.get("factoryId") != "rss"]
        bt = [m for m in items if m.get("factoryId") == "rss"]
        return items, online, bt

    ordered_full = sort_merged(sel_full, "full", tier_policies, quality_overrides)
    ordered_name = sort_merged(sel_name, "name", tier_policies, quality_overrides)
    origin_by_key = {key: rec["origin"] for key, rec in ordered_full}
    of_full = split(ordered_full)
    of_name = split(ordered_name)

    outputs = {
        "all.json": of_full[0],
        "online.json": of_full[1],
        "bt.json": of_full[2],
        "all-name.json": of_name[0],
        "online-name.json": of_name[1],
        "bt-name.json": of_name[2],
    }

    problems_out, _regex_mode = validate_outputs(outputs)
    if problems_out:
        _abort("产物校验失败:\n  " + "\n  ".join(problems_out))

    old_counts = {}
    old_outputs = {}
    for fn in OUTPUT_FILES:
        oldp = os.path.join("dist", fn)
        if old_dist_valid and os.path.exists(oldp):
            try:
                if os.path.getsize(oldp) > MAX_OUTPUT_FILE_SIZE:
                    raise ValueError("旧产物过大")
                old_ms = load_json_file(oldp)["exportedMediaSourceDataList"]["mediaSources"]
                old_counts[fn] = len(old_ms)
                old_outputs[fn] = old_ms
            except Exception:
                old_counts[fn] = 0
    new_counts = {fn: len(v) for fn, v in outputs.items()}
    if old_outputs.get("all.json"):
        guard_anchor = _load_guard_anchor("dist")
        if guard_anchor is None:
            guard_anchor = _make_guard_anchor(old_outputs)
            guard_anchor = _migrate_guard_anchor_tier_policies(
                guard_anchor, old_outputs, tier_policies)
            current_fingerprints = set(_make_guard_anchor(outputs)["fingerprints"])
            missing_from_current = set(guard_anchor["fingerprints"]) - current_fingerprints
            anchor_problems = ([f"[P0-2] 累计内容基线缺失且旧内容变化 {len(missing_from_current)} 项，拒绝覆盖"]
                               if missing_from_current else [])
        else:
            guard_anchor = _migrate_guard_anchor_tier_policies(
                guard_anchor, old_outputs, tier_policies)
            guard_anchor, anchor_problems = _anchor_guard_with_rebaseline(
                guard_anchor, outputs)
    else:
        guard_anchor = _make_guard_anchor(outputs)
        anchor_problems = []
    guard_problems = (_count_guard_problems(old_counts, new_counts)
                      + _content_guard_problems(old_outputs, outputs, tier_policies)
                      + _concentration_guard_problems(old_outputs, outputs, origin_by_key)
                      + anchor_problems)
    if guard_problems:
        _abort("\n".join(guard_problems))


    newdir = os.path.basename(tempfile.mkdtemp(prefix="dist.new-", dir="."))
    try:
        for fn, ms_list in outputs.items():
            _write_json_limited(
                os.path.join(newdir, fn),
                {"exportedMediaSourceDataList": {"mediaSources": ms_list}},
                MAX_OUTPUT_FILE_SIZE,
            )
    except Exception as exc:
        shutil.rmtree(newdir, ignore_errors=True)
        _abort(f"产物序列化失败或过大: {type(exc).__name__}: {exc}")
    size_problems = _output_size_problems(newdir)
    if size_problems:
        shutil.rmtree(newdir, ignore_errors=True)
        _abort("产物文件过大:\n  " + "\n  ".join(size_problems))
    try:
        for fn in OUTPUT_FILES:
            load_json_file(os.path.join(newdir, fn))
        old_hash = old_dist_hash
        new_hash = _dir_hash(newdir)
    except Exception as exc:
        _remove_path(newdir)
        _abort(f"产物写后校验失败: {type(exc).__name__}: {exc}")
    swap_backup = None
    swap_old_existed = False
    swap_completed = False
    content_changed = old_hash is None or old_hash != new_hash
    if integrity_level not in PUBLISHABLE_INTEGRITY_LEVELS and content_changed:
        _remove_path(newdir)
        _abort(f"完整性等级 {integrity_level} 不允许修改产物: {integrity_reasons}")
    if integrity_level not in PUBLISHABLE_INTEGRITY_LEVELS:
        changed_any = False
        _remove_path(newdir)
        print("完整性降级但产物内容不变，禁止提交并保留旧元数据")
    else:
        changed_any = not (
            old_hash and old_hash == new_hash
            and _metadata_ok("dist", old_hash, new_counts, snapshot_shas))
    if integrity_level in PUBLISHABLE_INTEGRITY_LEVELS and not changed_any:
        shutil.rmtree(newdir, ignore_errors=True)
        print("产物无变化，跳过提交")
    elif integrity_level in PUBLISHABLE_INTEGRITY_LEVELS:
        updated = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        transaction_id = os.urandom(16).hex()
        source_base_commit = os.environ.get("GITHUB_SHA", "")
        if not re.fullmatch(r"[0-9a-fA-F]{40}", source_base_commit):
            source_base_commit = ""
        try:
            with open(os.path.join(newdir, "log"), "w", encoding="utf-8") as f:
                f.write(updated + chr(10))
            with open(os.path.join(newdir, "latest.json"), "w", encoding="utf-8") as f:
                json.dump({
                    "updated": updated,
                    "source_base_commit": source_base_commit.lower(),
                    "output_sha256": new_hash,
                    "counts": new_counts,
                    "guard_anchor": guard_anchor,
                    "source_snapshots": snapshot_shas,
                    "source_snapshots_created": int(time.time()),
                    "source_snapshot_methods": sha_status,
                    "integrity_level": integrity_level,
                }, f, ensure_ascii=False, indent=1, allow_nan=False)
            with open(os.path.join(newdir, ".txn-pending"), "w", encoding="utf-8") as f:
                f.write(transaction_id + "\n")
                f.flush()
                os.fsync(f.fileno())
        except Exception as exc:
            _remove_path(newdir)
            _abort(f"产物元数据写入失败: {type(exc).__name__}: {exc}")
        old_existed = os.path.lexists("dist")
        bak = f"dist.bak-{transaction_id}"
        try:
            if os.path.lexists(bak):
                raise FileExistsError(f"备份路径已存在: {bak}")
            if old_existed:
                os.rename("dist", bak)
            os.rename(newdir, "dist")
        except Exception as exc:
            recovery_errors = []
            if old_existed and os.path.lexists(bak) and not os.path.lexists("dist"):
                try:
                    os.rename(bak, "dist")
                except Exception as recovery_exc:
                    recovery_errors.append(
                        f"旧产物回滚失败: {type(recovery_exc).__name__}: {recovery_exc}")
            if os.path.lexists(newdir):
                try:
                    _remove_path(newdir)
                except Exception as cleanup_exc:
                    recovery_errors.append(
                        f"新产物清理失败: {type(cleanup_exc).__name__}: {cleanup_exc}")
            detail = f"产物原子 swap 失败: {type(exc).__name__}: {exc}"
            if recovery_errors:
                detail += "；" + "；".join(recovery_errors)
            _abort(detail)
        swap_backup = bak if old_existed else None
        swap_old_existed = old_existed
        swap_completed = True
        print("产物目录已交换，等待 cache 与 report 提交")
    if os.path.lexists(newdir):
        _remove_path(newdir)
    try:
        cache_rollback_state = _snapshot_cache_state(
            canon for _, canon, _, _, _ in pending_cache_updates)
    except Exception as exc:
        dist_rollback_ok = True
        if swap_completed:
            dist_rollback_ok = _rollback_dist_swap(swap_backup, swap_old_existed)
            swap_completed = False
        reason = f"cache 事务备份失败：{type(exc).__name__}: {exc}"
        if not dist_rollback_ok:
            reason += "；dist 回滚未完成，备份保留供下次启动恢复"
        _abort(reason)
    cache_update_failures = []
    cache_mutated = False
    for action, canon, data, meta, validator_url in pending_cache_updates:
        snapshot_sha = snapshot_shas.get(canon)
        if action == "save":
            cache_ok = save_cache(canon, data, meta, validator_url, new_hash, snapshot_sha)
        elif action == "touch":
            cache_ok = touch_cache(canon, new_hash, snapshot_sha)
        else:
            cache_ok = bind_cache(canon, new_hash, snapshot_sha)
        cache_mutated = True
        if not cache_ok:
            cache_update_failures.append({"canon": canon, "action": action})
    if cache_update_failures:
        cache_rollback_ok = _restore_cache_state(cache_rollback_state)
        dist_rollback_ok = True
        if swap_completed:
            dist_rollback_ok = _rollback_dist_swap(swap_backup, swap_old_existed)
            swap_completed = False
        reason = f"cache 事务失败：{cache_update_failures[:5]}"
        if not cache_rollback_ok:
            reason += "；cache 回滚未完成"
        if not dist_rollback_ok:
            reason += "；dist 回滚未完成，备份保留供下次启动恢复"
        _abort(reason)
    os.makedirs(REPORT_DIR, exist_ok=True)
    err_cats = {}
    for c, m in ok.items():
        if c in stale_reasons or c in failed:
            continue
        e = m[1].get("error") or "ok"
        err_cats[e] = err_cats.get(e, 0) + 1
    for c, m in failed.items():
        e = m.get("error") or "unknown"
        err_cats[e.split("(")[0].strip()] = err_cats.get(e.split("(")[0].strip(), 0) + 1
    for reason in set(stale_reasons.values()):
        n = sum(1 for v in stale_reasons.values() if v == reason)
        err_cats[reason] = err_cats.get(reason, 0) + n
    all_valid_canons = fresh_valid_canons | stale_valid_canons
    prio_dist = {PRIO_NAMES[p]: 0 for p in PRIO_NAMES}
    for c in all_valid_canons:
        p = classify_priority(c)
        if p in PRIO_NAMES:
            prio_dist[PRIO_NAMES[p]] += 1
    legacy_v1, http_sources = [], []
    for m in outputs["all.json"]:
        a = m.get("arguments") or {}
        sc = a.get("searchConfig") or {}
        if m.get("factoryId") == "web-selector" and m.get("version") == 1:
            legacy_v1.append(a.get("name"))
        def _is_http(v):
            return isinstance(v, str) and v.startswith("http://")
        if _is_http(sc.get("searchUrl")) or _is_http(sc.get("rssUrl")) or _is_http(a.get("rssUrl")):
            http_sources.append(a.get("name"))
    report = {
        "ts": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "duration_s": round(time.time() - start, 1),
        "aborted_reason": None,
        "links_total": len(links),
        "groups": len(groups),
        "valid_sources_fresh": len(fresh_valid_canons),
        "valid_sources_stale": len(stale_valid_canons),
        "stale_reasons": stale_reasons,
        "stale_failures": stale_failures,
        "valid_ratio": round(ratio, 3),
        "stale_ratio": round(stale_ratio, 3),
        "core_official_fresh": core_fresh,
        "integrity_level": integrity_level,
        "integrity_reasons": integrity_reasons,
        "snapshot_status": sha_status,
        "snapshot_shas": snapshot_shas,
        "snapshot_trust_summary": snapshot_trust_summary,
        "snapshot_resolution_window_s": round(snapshot_resolution_window, 3),
        "outputs": new_counts,
        "output_sha256": new_hash,
        "transaction_id": transaction_id,
        "input_bytes": {"fresh": fresh_bytes, "cache": cache_bytes},
        "changed": changed_any,
        "priority_dist": prio_dist,
        "error_categories": err_cats,
        "legacy_version1_sources": legacy_v1,
        "http_sources": http_sources,
        "client_url_network_policy": {
            "dns_enforcement": "client-required",
            "literal_private_rejected": True,
            "reserved_internal_suffix_rejected": True,
        },
        "fetched": {
            **{c: {"size": m[1].get("size"), "sha256": m[1].get("sha256"),
                   "etag": m[1].get("etag"), "status": m[1].get("status"),
                   "error": m[1].get("error"), "cached": c in stale_reasons,
                   "stale_reason": stale_reasons.get(c),
                   "upstream_failure": stale_failures.get(c),
                   "not_modified": m[1].get("not_modified"),
                   "latency": m[1].get("latency"),
                   "redirects": m[1].get("redirects")}
               for c, m in ok.items()},
            **{c: {"cached": True, "stale_reason": r, "error": "stale-cache",
                   "upstream_failure": stale_failures.get(c)}
               for c, r in stale_reasons.items() if c not in ok}},

        "failed": failed,
        "parsed_fail": parsed_fail,
        "schema_drift": collect_schema_drift(parsed_fail, failed),
    }
    try:
        _write_json_atomic(os.path.join(REPORT_DIR, "latest.json"), report)
    except Exception as exc:
        cache_rollback_status = "not-required"
        if cache_mutated:
            cache_rollback_status = (
                "complete" if _restore_cache_state(cache_rollback_state) else "incomplete")
        dist_rollback_status = "not-required"
        if swap_completed:
            dist_rollback_status = ("complete" if _rollback_dist_swap(
                swap_backup, swap_old_existed) else "incomplete")
            swap_completed = False
        failure = {
            "transaction_status": "aborted",
            "phase": "report-write",
            "report_write_error": f"{type(exc).__name__}: {exc}",
            "cache_rollback_status": cache_rollback_status,
            "dist_rollback_status": dist_rollback_status,
            "transaction_id": transaction_id,
            "actual_dist_sha256": _safe_dist_hash(),
        }
        print(json.dumps(failure, ensure_ascii=False, allow_nan=False), file=sys.stderr)
        raise SystemExit(1)
    if swap_completed:
        try:
            os.remove(os.path.join("dist", ".txn-pending"))
        except Exception as exc:
            cache_rollback_ok = (
                _restore_cache_state(cache_rollback_state) if cache_mutated else True)
            dist_rollback_ok = _rollback_dist_swap(swap_backup, swap_old_existed)
            swap_completed = False
            reason = f"事务提交标记清理失败: {type(exc).__name__}: {exc}"
            if not cache_rollback_ok:
                reason += "；cache 回滚未完成"
            if not dist_rollback_ok:
                reason += "；dist 回滚未完成，备份保留供下次启动恢复"
            _abort(reason)
        if swap_backup and os.path.lexists(swap_backup):
            try:
                _remove_path(swap_backup)
            except Exception as exc:
                print(f"⚠️ 旧备份清理失败，将由下次运行恢复: {exc}")
        print("产物、cache 与 report 事务提交完成")
    print(f"报告: {REPORT_DIR}/latest.json")
    print(f"优先级分布: {prio_dist}")
    print(f"错误分类: {err_cats}")
    if legacy_v1:
        print(f"⚠️ 旧版 version=1 在线源: {legacy_v1}")
    if http_sources:
        print(f"⚠️ HTTP 搜索源（仅标记，不改配置）: {http_sources}")
    if failed:
        print(f"失败 {len(failed)} 个上游: {list(failed)[:8]}...")


_SCHEMA_DRIFT_PREFIXES = ("未知条目字段", "未知 arguments 字段", "factoryId=")


def _schema_drift_signal(problem: str) -> str | None:
    """Pick out the problems that mean "upstream shipped something we don't know".

    These differ in kind from a malformed value. A bad regex is one broken entry;
    an unknown field is the first tremor of a schema bump, and it spreads. In
    2026-10 upstream added a top-level ``id`` plus ``linkTemplate``: every entry
    became invalid at once, the source fell below MIN_SOURCE_ITEM_VALID_RATIO and
    the whole pipeline stopped for four days with nothing but a bare
    ``fresh-content-invalid`` to go on.

    Reported while the source still passes, the same signal is an early warning
    instead of a cliff, so callers can widen the allowlist before the new field
    reaches enough entries to fail the ratio.
    """
    if not isinstance(problem, str):
        return None
    # "未知 searchConfig 字段 {name}: {field}" carries the source name; drop it so the
    # same new field aggregates into one signal instead of one per source.
    if problem.startswith("未知 searchConfig 字段 "):
        return f"未知 searchConfig 字段: {problem.rsplit(': ', 1)[-1]}"
    for prefix in _SCHEMA_DRIFT_PREFIXES:
        if problem.startswith(prefix):
            return problem
    return None


def collect_schema_drift(parsed_fail, failed) -> dict:
    """Aggregate drift signals from both parse paths into {canon: [signal, ...]}.

    Sources that still publish record their signals in ``parsed_fail``; sources
    that hard-failed carry theirs in ``failed[canon]["parse_diagnostics"]``.
    """
    drift: dict = {}

    def add(canon, detail):
        if not isinstance(detail, str) or not detail.startswith("schema-drift:"):
            return
        entries = drift.setdefault(canon, [])
        signal = detail.split(":", 1)[1]
        if signal not in entries:
            entries.append(signal)

    for row in parsed_fail or []:
        if isinstance(row, (list, tuple)) and len(row) == 2:
            add(row[0], row[1])
    for canon, meta in (failed or {}).items():
        for detail in (meta or {}).get("parse_diagnostics") or []:
            add(canon, detail)
    return drift


def try_parse(data: bytes, canon: str, parsed_fail: list | None = None) -> tuple[list, bool]:
    try:
        obj = load_json_bytes(data)
    except Exception as e:
        if parsed_fail is not None:
            parsed_fail.append((canon, f"json:{e}"))
        return [], False
    ms = extract(obj)
    if not isinstance(ms, list):
        if parsed_fail is not None:
            parsed_fail.append((canon, "no-mediaSources"))
        return [], False
    if len(ms) > MAX_ITEMS_PER_SOURCE:
        if parsed_fail is not None:
            parsed_fail.append((canon, f"too-many-items:{len(ms)}"))
        return [], False
    out = []
    valid = 0
    eligible_count = 0
    drift_signals: dict = {}
    for index, m in enumerate(ms):
        if not isinstance(m, dict):
            eligible_count += 1
            continue
        eligible_count += 1
        try:
            m2 = normalize_item(m)
            ok_flag, problems = validate_item(m2)
        except Exception as exc:
            if parsed_fail is not None:
                parsed_fail.append((canon, f"item-{index}-exception:{type(exc).__name__}"))
            continue
        if not ok_flag:
            if parsed_fail is not None:
                parsed_fail.append((canon, f"item-{index}-invalid:{'; '.join(problems[:8])}"))
            for problem in problems:
                signal = _schema_drift_signal(problem)
                if signal:
                    drift_signals[signal] = drift_signals.get(signal, 0) + 1
            continue
        args = m2.get("arguments") or {}
        name = args.get("name")
        if not name:
            continue
        u = url_of(m2)
        key = (m2.get("factoryId", "?"), name, u)
        quality = (classify_priority(canon), tier_rank_of(args.get("tier")), file_order_key(canon))
        rank = (quality, canon, u, sha256_json(m2))
        out.append((rank, key, m2, canon))
        valid += 1
    # Emitted before the ratio verdict on purpose: drift has to be visible while
    # the source is still publishing, which is the whole point of the warning.
    if drift_signals and parsed_fail is not None:
        for signal, count in sorted(drift_signals.items()):
            parsed_fail.append((canon, f"schema-drift:{signal} ×{count}"))
    if valid == 0:
        if parsed_fail is not None:
            parsed_fail.append((canon, "no-valid-items"))
        return [], False
    valid_ratio = valid / eligible_count if eligible_count else 0
    if valid_ratio < MIN_SOURCE_ITEM_VALID_RATIO:
        if parsed_fail is not None:
            parsed_fail.append((canon, f"valid-items-ratio-too-low:{valid}/{eligible_count}"))
        return [], False
    if valid < eligible_count and parsed_fail is not None:
        parsed_fail.append((canon, f"partial-invalid-items:{eligible_count - valid}/{eligible_count}"))
    return out, True


def choose_fresh_or_stale(fresh_data, stale_data, canon, parsed_fail=None):
    if fresh_data is not None:
        seg, valid = try_parse(fresh_data, canon, parsed_fail)
        if valid:
            return seg, "fresh"
    if stale_data is not None:
        seg, valid = try_parse(stale_data, canon, parsed_fail)
        if valid:
            return seg, "stale"
    return [], "invalid"


def build_merged(candidates: list, mode: str) -> dict:
    selected = {}
    for rank, key, m, canon in candidates:
        k = key if mode == "full" else (key[0], key[1])
        if k not in selected or rank < selected[k]["rank"]:
            selected[k] = {"item": m, "origin": canon, "rank": rank}
    return selected


def enrich_channel_tiers(merged: dict, candidates: list, mode: str = "full") -> dict:
    by_key = {}
    for rank, key, m, canon in candidates:
        k = key if mode == "full" else (key[0], key[1])
        by_key.setdefault(k, []).append((rank, m))
    out = {}
    for key, rec in merged.items():
        m2 = copy.deepcopy(rec["item"])
        args = m2.get("arguments") or {}
        if not args.get("channelTiers"):
            sc = args.get("searchConfig") or {}
            core = {kk: v for kk, v in sc.items()}
            for _, cand in sorted(by_key.get(key, []), key=lambda pair: pair[0]):
                ca = cand.get("arguments") or {}
                ct = ca.get("channelTiers")
                if not isinstance(ct, dict) or not ct:
                    continue
                if all(safe_channel_tier(v) is not None for v in ct.values()):
                    csc = ca.get("searchConfig") or {}
                    if core == {kk: v for kk, v in csc.items()}:
                        args["channelTiers"] = ct
                        break
        out[key] = {"item": m2, "origin": rec["origin"], "rank": rec["rank"]}
    return out


def is_creamycake_tier_source(canon: str) -> bool:
    parsed = urlsplit(canon)
    return (
        parsed.scheme.lower() == "https"
        and parsed.netloc.lower() == "sub.creamycake.org"
        and parsed.path == "/v1/css1.json"
        and not parsed.query
        and not parsed.fragment
    )


def creamycake_tier_policies(candidates: list) -> dict:
    policies = {}
    ambiguous = set()
    for _rank, _key, item, canon in sorted(candidates, key=lambda row: row[0]):
        if not is_creamycake_tier_source(canon):
            continue
        args = item.get("arguments") or {}
        factory_id = item.get("factoryId")
        name = args.get("name")
        tier = safe_tier(args.get("tier"))
        channel_tiers = args.get("channelTiers")
        if (not isinstance(factory_id, str) or not isinstance(name, str)
                or tier is None or not isinstance(channel_tiers, dict)
                or any(not isinstance(channel, str) or safe_channel_tier(value) is None
                       for channel, value in channel_tiers.items())):
            continue
        key = (factory_id, name)
        policy = {
            "tier": tier,
            "channelTiers": {
                str(channel): safe_channel_tier(value)
                for channel, value in channel_tiers.items()
            },
        }
        previous = policies.get(key)
        if previous is not None and previous != policy:
            ambiguous.add(key)
        else:
            policies[key] = policy
    for key in ambiguous:
        policies.pop(key, None)
    return policies


def apply_creamycake_tier_policy_to_item(item: dict, policies: dict) -> dict:
    updated = copy.deepcopy(item)
    args = dict(updated.get("arguments") or {})
    policy = policies.get((updated.get("factoryId"), args.get("name")))
    if policy is not None:
        args["tier"] = policy["tier"]
        if policy.get("channelTiers") is not None:
            args["channelTiers"] = copy.deepcopy(policy["channelTiers"])
        updated["arguments"] = args
    return updated


def apply_creamycake_tier_policies(merged: dict, policies: dict) -> dict:
    if not policies:
        return merged
    out = {}
    for key, rec in merged.items():
        item = apply_creamycake_tier_policy_to_item(rec["item"], policies)
        out[key] = {"item": item, "origin": rec["origin"], "rank": rec["rank"]}
    return out


EDITORIAL_TIERS_PATH = os.path.join("editorial", "tiers.json")
MAX_EDITORIAL_TIERS_SIZE = 256 * 1024
MAX_EDITORIAL_TIER_ENTRIES = 200
EDITORIAL_FACTORY_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


def load_editorial_tier_policies(path: str = EDITORIAL_TIERS_PATH) -> dict:
    """加载车库主人的策展 tier 政策（editorial/tiers.json，可选输入）。

    文件缺失 ≡ 功能关闭（返回空政策）；文件存在但非法 → ValueError，
    由调用方 fail-closed 中止本轮（trusted owner input 必须严格正确）。
    政策键与 creamycake 一致：(factoryId, name)；channelTiers 可省略，
    省略 ≡ 只覆盖源级 tier，不动线路表。
    """
    if not os.path.exists(path):
        return {}
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError("editorial tiers 路径不是常规文件")
    size = os.path.getsize(path)
    if size == 0 or size > MAX_EDITORIAL_TIERS_SIZE:
        raise ValueError("editorial tiers 文件为空或过大")
    data = load_json_file(path)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise ValueError("editorial tiers schemaVersion 非法")
    entries = data.get("policies")
    if not isinstance(entries, list) or len(entries) > MAX_EDITORIAL_TIER_ENTRIES:
        raise ValueError("editorial tiers policies 非法或超上限")
    policies = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("editorial tier 条目必须是对象")
        if set(entry) - {"factoryId", "name", "tier", "channelTiers", "note"}:
            raise ValueError("editorial tier 条目含未知字段")
        factory_id = entry.get("factoryId")
        name = entry.get("name")
        tier = safe_tier(entry.get("tier"))
        if (not isinstance(factory_id, str) or not EDITORIAL_FACTORY_ID_RE.fullmatch(factory_id)
                or not isinstance(name, str) or not name or len(name) > MAX_LEN_NAME):
            raise ValueError(f"editorial tier 条目字段非法: {name!r}")
        if tier is None or tier > 6:
            raise ValueError(f"editorial tier 越界(须0-6): {name!r}")
        channel_tiers = entry.get("channelTiers")
        if channel_tiers is not None:
            if (not isinstance(channel_tiers, dict) or not channel_tiers
                    or len(channel_tiers) > 20
                    or any(not isinstance(channel, str) or not channel
                           or len(channel) > MAX_LEN_NAME
                           or safe_channel_tier(value) is None
                           or safe_channel_tier(value) > 6
                           for channel, value in channel_tiers.items())):
                raise ValueError(f"editorial channelTiers 非法: {name!r}")
            channel_tiers = {str(channel): safe_channel_tier(value)
                             for channel, value in channel_tiers.items()}
        key = (factory_id, name)
        if key in policies:
            raise ValueError(f"editorial tier 条目重复: {name!r}")
        policies[key] = {"tier": tier, "channelTiers": channel_tiers}
    return policies


QUALITY_OVERRIDES_PATH = os.path.join("quality", "tier-overrides.json")
MAX_QUALITY_OVERRIDES_SIZE = 256 * 1024
MAX_QUALITY_OVERRIDES_ENTRIES = 64
# 阶段2：实测只负责"降级快刀"；阶段3把 "promote" 加入本集合即可放开升档
QUALITY_OVERRIDE_DIRECTIONS = frozenset({"demote"})
_QUALITY_SOURCE_ID_RE = re.compile(r"[0-9a-f]{24}\Z")
_QUALITY_FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}\Z")


def _quality_sha256_json(value) -> str:
    # 与 evaluate_quality.py 的 sha256_json 逐字节对齐（紧凑分隔符），
    # 与本文件的 sha256_json（默认分隔符）不同，切勿合并使用。
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def quality_source_identity(item: dict) -> str:
    args = item.get("arguments") or {}
    search = args.get("searchConfig") or {}
    return _quality_sha256_json([item.get("factoryId"), args.get("name"),
                                 search.get("searchUrl")])[:24]


def quality_config_fingerprint(item: dict) -> str:
    return _quality_sha256_json(item)


def load_quality_tier_overrides(path: str = QUALITY_OVERRIDES_PATH) -> dict:
    """读取实测质量 tier 覆盖（fail-open：缺失/损坏/过期/非法 ≡ 空覆盖，绝不阻断聚合）。

    产出方为 promote_quality.py（对 reports/quality.json 离线消毒），
    本端做消费侧二次校验；文件级 validUntil 过期后整体失效。
    """
    try:
        if not os.path.exists(path):
            return {}
        if os.path.islink(path) or not os.path.isfile(path):
            raise ValueError("quality overrides 路径不是常规文件")
        if os.path.getsize(path) == 0 or os.path.getsize(path) > MAX_QUALITY_OVERRIDES_SIZE:
            raise ValueError("quality overrides 文件为空或过大")
        with open(path, "rb") as handle:
            document = load_strict_json_bytes(handle.read())
        if not isinstance(document, dict) or document.get("schemaVersion") != 1:
            raise ValueError("quality overrides schemaVersion 非法")
        valid_until = document.get("validUntil")
        if (not isinstance(valid_until, str)
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", valid_until)):
            raise ValueError("quality overrides validUntil 非法")
        today = time.strftime("%Y-%m-%d", time.gmtime())
        if today > valid_until:
            print(f"⚠️ quality tier 覆盖已于 {valid_until} 过期，本轮忽略")
            return {}
        overrides = document.get("overrides")
        if not isinstance(overrides, list) or len(overrides) > MAX_QUALITY_OVERRIDES_ENTRIES:
            raise ValueError("quality overrides 列表非法或超限")
        out = {}
        for entry in overrides:
            if not isinstance(entry, dict):
                raise ValueError("quality override 条目必须是对象")
            source_id = entry.get("sourceId")
            fingerprint = entry.get("configFingerprint")
            tier = safe_tier(entry.get("tier"))
            official = entry.get("officialTier")
            direction = entry.get("direction")
            if (not isinstance(source_id, str) or not _QUALITY_SOURCE_ID_RE.fullmatch(source_id)
                    or not isinstance(fingerprint, str)
                    or not _QUALITY_FINGERPRINT_RE.fullmatch(fingerprint)
                    or tier is None or tier > 6
                    or (official is not None and (safe_tier(official) is None
                                                  or safe_tier(official) > 6))
                    or direction not in ("promote", "demote")):
                raise ValueError(f"quality override 条目非法: {source_id!r}")
            if source_id in out:
                raise ValueError(f"quality override sourceId 重复: {source_id}")
            out[source_id] = {"tier": tier, "configFingerprint": fingerprint,
                              "direction": direction}
        return out
    except Exception as exc:
        print(f"⚠️ quality tier 覆盖不可用（本轮忽略）: {type(exc).__name__}: {exc}")
        return {}


def quality_effective_tier(item: dict, tier_policies: dict, overrides: dict):
    """排序键用的 tier：creamycake/editorial 已终审的键实测不插嘴；
    其余源若命中 override 且配置指纹一致（上游未改配置），按方向门应用实测 tier。"""
    args = item.get("arguments") or {}
    if not overrides:
        return args.get("tier")
    key = (item.get("factoryId"), args.get("name"))
    if key in tier_policies:
        return args.get("tier")
    entry = overrides.get(quality_source_identity(item))
    if (entry and entry["direction"] in QUALITY_OVERRIDE_DIRECTIONS
            and entry["configFingerprint"] == quality_config_fingerprint(item)):
        return entry["tier"]
    return args.get("tier")


def sort_merged(selected: dict, mode: str, tier_policies=None, quality_overrides=None):
    policy_keys = tier_policies if tier_policies is not None else {}
    overrides = quality_overrides if quality_overrides is not None else {}
    ordered = sorted(selected.items(), key=lambda it: (
        1 if it[1]["item"].get("factoryId") == "rss" else 0,
        tier_sort_value(quality_effective_tier(it[1]["item"], policy_keys, overrides)),
        classify_priority(it[1]["origin"]),
        it[0][1] if mode == "name" else (it[0][1], it[0][2])))
    return ordered


def collect_known_regex_fields(obj, out: list[str]):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in KNOWN_REGEX_FIELDS and isinstance(v, str):
                out.append(v)
            else:
                collect_known_regex_fields(v, out)
    elif isinstance(obj, list):
        for v in obj:
            collect_known_regex_fields(v, out)


def java_check_regexes(regexes: list[str]) -> tuple[list[str], str]:
    if not regexes:
        return [], "java"
    if len(regexes) > MAX_UNIQUE_REGEXES or sum(len(regex) for regex in regexes) > MAX_TOTAL_REGEX_CHARS:
        return ["正则总量超过资源上限"], "limit"
    try:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            data_p = os.path.join(td, "regexes.txt")
            with open(data_p, "w", encoding="utf-8") as f:
                for rx in regexes:
                    f.write(base64.b64encode(rx.encode("utf-8")).decode() + "\n")
            java_src = os.path.join(td, "RegexCheck.java")
            with open(java_src, "w", encoding="utf-8") as f:
                f.write('''import java.util.*;import java.util.regex.*;import java.nio.file.*;import java.util.Base64;
public class RegexCheck { public static void main(String[] a) throws Exception {
  int fail=0;
  for (String ln : Files.readAllLines(Path.of(a[0]))) {
    String rx = new String(Base64.getDecoder().decode(ln.trim()), java.nio.charset.StandardCharsets.UTF_8);
    try { Pattern.compile(rx); } catch (Exception e) { System.out.println("FAIL: "+rx+" :: "+e.getMessage()); fail++; }
  }
  if (fail>0) { System.out.println(fail+" regex failed"); System.exit(1); }
  System.out.println("OK"); }}''')
            java_exe = shutil.which("java")
            if not java_exe:
                raise FileNotFoundError("java")
            r = subprocess.run([java_exe, java_src, data_p], capture_output=True, text=True, timeout=30, check=False)
            if r.returncode != 0:
                fails = [line for line in r.stdout.splitlines() if line.startswith("FAIL")]
                return ([f[5:] for f in fails] if fails else [r.stdout.strip() or "java-check-failed"]), "java"
            return [], "java"
    except FileNotFoundError:
        return ["Java 运行时不可用"], "unavailable"
    except Exception as exc:
        return [f"Java 校验器执行失败: {type(exc).__name__}"], "unavailable"


def validate_outputs(outputs: dict[str, list]) -> tuple[list[str], str]:
    problems = []
    missing = [fn for fn in OUTPUT_FILES if fn not in outputs]
    if missing:
        problems.append(f"缺少产物: {missing}")
        return problems, "n/a"
    bad_types = False
    for fn in OUTPUT_FILES:
        ms = outputs[fn]
        if not isinstance(ms, list):
            problems.append(f"{fn} mediaSources 非列表")
            bad_types = True
        elif not ms:
            problems.append(f"{fn} 为空")
        else:
            for index, item in enumerate(ms):
                if not isinstance(item, dict):
                    problems.append(f"{fn}[{index}] 非对象")
                    bad_types = True
    if bad_types:
        return problems, "n/a"

    def keyset(ms):
        return {(m.get("factoryId"), (m.get("arguments") or {}).get("name"), url_of(m)) for m in ms}
    def namekeyset(ms):
        return {(m.get("factoryId"), (m.get("arguments") or {}).get("name")) for m in ms}

    allk = keyset(outputs["all.json"])
    onlinek = keyset(outputs["online.json"])
    btk = keyset(outputs["bt.json"])
    if len(allk) != len(outputs["all.json"]):
        problems.append("all.json 存在 (factoryId,name,url) 重复")
    if len(onlinek) != len(outputs["online.json"]):
        problems.append("online.json 存在重复")
    if len(btk) != len(outputs["bt.json"]):
        problems.append("bt.json 存在重复")
    if allk != (onlinek | btk):
        problems.append("all 键集合 != online ∪ bt")
    if onlinek & btk:
        problems.append("online 与 bt 键集合有交集")
    if outputs["all.json"] != outputs["online.json"] + outputs["bt.json"]:
        problems.append("all.json 内容或顺序 != online.json + bt.json")
    if any(m.get("factoryId") == "rss" for m in outputs["online.json"]):
        problems.append("online.json 含 rss 条目")
    if any(m.get("factoryId") != "rss" for m in outputs["bt.json"]):
        problems.append("bt.json 含非 rss 条目")

    an_full = keyset(outputs["all-name.json"])
    on_full = keyset(outputs["online-name.json"])
    bn_full = keyset(outputs["bt-name.json"])
    an = namekeyset(outputs["all-name.json"])
    on = namekeyset(outputs["online-name.json"])
    bn = namekeyset(outputs["bt-name.json"])
    if len(an) != len(outputs["all-name.json"]):
        problems.append("all-name.json 存在 (factoryId,name) 重复")
    if len(on) != len(outputs["online-name.json"]):
        problems.append("online-name.json 存在 (factoryId,name) 重复")
    if len(bn) != len(outputs["bt-name.json"]):
        problems.append("bt-name.json 存在 (factoryId,name) 重复")
    if an != (on | bn):
        problems.append("all-name 键集合 != online-name ∪ bt-name")
    if on & bn:
        problems.append("online-name 与 bt-name 键集合有交集")
    if not an_full <= allk or not on_full <= onlinek or not bn_full <= btk:
        problems.append("name 产物含不在对应完整产物中的键")
    if outputs["all-name.json"] != outputs["online-name.json"] + outputs["bt-name.json"]:
        problems.append("all-name.json 内容或顺序 != online-name.json + bt-name.json")
    if any(m.get("factoryId") == "rss" for m in outputs["online-name.json"]):
        problems.append("online-name.json 含 rss 条目")
    if any(m.get("factoryId") != "rss" for m in outputs["bt-name.json"]):
        problems.append("bt-name.json 含非 rss 条目")

    for fn, ms in outputs.items():
        for m in ms:
            valid, issues = validate_item(m)
            if not valid:
                for iss in issues[:3]:
                    problems.append(f"{fn} 内 {((m.get('arguments') or {}).get('name'))} Schema: {iss}")
                continue
            a = m.get("arguments") or {}
            if a.get("tier") is not None and safe_tier(a.get("tier")) is None:
                problems.append(f"{fn} 内 {a.get('name')} tier 非法")
            if "tier" in m:
                problems.append(f"{fn} 内 {a.get('name')} tier 仍在顶层")
            ct = a.get("channelTiers")
            if isinstance(ct, dict) and any(safe_channel_tier(v) is None for v in ct.values()):
                problems.append(f"{fn} 内 {a.get('name')} channelTiers 值非法")

    regexes = []
    for fn, ms in outputs.items():
        for m in ms:
            collect_known_regex_fields((m.get("arguments") or {}).get("searchConfig") or {}, regexes)
    regexes = list(dict.fromkeys(regexes))
    jfails, jmode = java_check_regexes(regexes)
    regex_problem_prefixes = {
        "java": "Java 正则校验失败",
        "limit": "正则资源限制",
        "unavailable": "Java 正则校验不可用",
    }
    prefix = regex_problem_prefixes.get(jmode)
    if prefix is None:
        problems.append(f"正则校验器返回非法模式: {jmode!r}")
    else:
        for failure in jfails:
            problems.append(f"{prefix}: {failure[:120]}")
    return problems, jmode


def run_selftests():
    import unittest
    from unittest import mock

    def write_valid_output_dir(directory, label):
        web = {"factoryId": "web-selector", "version": 2,
               "arguments": {"name": f"W{label}", "description": "", "iconUrl": "",
                             "searchConfig": {"searchUrl": f"https://w{label}.com"}}}
        rss = {"factoryId": "rss", "version": 1,
               "arguments": {"name": f"R{label}", "description": "", "iconUrl": "",
                             "searchConfig": {"searchUrl": f"https://r{label}.com/rss"}}}
        values = {
            "all.json": [web, rss], "online.json": [web], "bt.json": [rss],
            "all-name.json": [web, rss], "online-name.json": [web], "bt-name.json": [rss],
        }
        os.makedirs(directory, exist_ok=True)
        for fn, media_sources in values.items():
            _write_json_limited(
                os.path.join(directory, fn),
                {"exportedMediaSourceDataList": {"mediaSources": media_sources}},
                MAX_OUTPUT_FILE_SIZE,
            )

    class T(unittest.TestCase):
        def setUp(self):
            self._safety_patcher = mock.patch(
                __name__ + ".check_url_safety", return_value=(None, "93.184.216.34"))
            self._safety_patcher.start()
            self._fail_snapshot = dict(_host_fail)
            self._sems_snapshot = dict(_host_sems)

        def tearDown(self):
            self._safety_patcher.stop()
            _host_fail.clear()
            _host_fail.update(self._fail_snapshot)
            _host_sems.clear()
            _host_sems.update(self._sems_snapshot)

        def test_dependency_version_parser(self):
            self.assertEqual(_dependency_version("2.34.2"), (2, 34, 2))
            self.assertEqual(_dependency_version("2.7.0.dev1"), (2, 7, 0))
            self.assertIsNone(_dependency_version("2.34"))
            self.assertIsNone(_dependency_version("unknown"))

        def test_tier0_not_99(self):
            self.assertEqual(tier_rank_of(0), 0)
            self.assertEqual(tier_rank_of(None), 2)

        def test_jsdelivr_to_raw(self):
            self.assertEqual(
                normalize("https://cdn.jsdelivr.net/gh/MajoSissi/animeko-source@main/dist/all.json"),
                "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json")

        def test_refs_heads_main_folded(self):
            a = normalize("https://raw.githubusercontent.com/SZMY-haruhi/haruhi/refs/heads/main/haruhiAni.json")
            b = normalize("https://cdn.jsdelivr.net/gh/SZMY-haruhi/haruhi@main/haruhiAni.json")
            c = normalize("https://cdn.jsdelivr.net/gh/SZMY-haruhi/haruhi@refs/heads/main/haruhiAni.json")
            self.assertEqual(a, b)
            self.assertEqual(a, c)

        def test_github_com_raw_refs_heads(self):
            a = normalize("https://github.com/o/r/raw/refs/heads/main/dist/all.json")
            b = normalize("https://raw.githubusercontent.com/o/r/main/dist/all.json")
            self.assertEqual(a, b)

        def test_github_com_blob_refs_heads(self):
            a = normalize("https://github.com/o/r/blob/refs/heads/main/dist/all.json")
            b = normalize("https://raw.githubusercontent.com/o/r/main/dist/all.json")
            self.assertEqual(a, b)
            c = normalize("https://github.com/o/r/blob/main/dist/all.json")
            self.assertEqual(c, b)

        def test_proxy_prefix(self):
            self.assertEqual(
                normalize("https://gh-proxy.com/raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"),
                "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json")

        def test_unsupported_scheme_and_https_policy_are_distinct(self):
            self.assertTrue(has_unsupported_scheme("file:///etc/passwd"))
            self.assertFalse(has_unsupported_scheme("http://example.com/source.json"))
            with self.assertRaisesRegex(ValueError, "非法协议"):
                normalize("file:///etc/passwd")
            with self.assertRaisesRegex(ValueError, "必须使用 HTTPS"):
                normalize("http://example.com/source.json")

        def test_generic_url_canonicalization(self):
            with self.assertRaisesRegex(ValueError, "fragment"):
                normalize("HTTPS://EXAMPLE.com.:443/x.json?a=1#fragment")
            self.assertEqual(normalize("HTTPS://EXAMPLE.com.:443/x.json?a=1"),
                             "https://example.com/x.json?a=1")
            self.assertEqual(
                normalize("https://raw.githubusercontent.com./o/r/main/x.json"),
                "https://raw.githubusercontent.com/o/r/main/x.json",
            )
            self.assertEqual(
                normalize("https://gh-proxy.com./https://raw.githubusercontent.com/o/r/main/x.json"),
                "https://raw.githubusercontent.com/o/r/main/x.json",
            )
            for value in ("https://example.com:99999/x.json", "https://example.com:0/x.json",
                          "https://raw.githubusercontent.com:444/o/r/main/x.json"):
                with self.assertRaises(ValueError, msg=value):
                    normalize(value)
            self.assertEqual(url_shallow_ok("https://example.com:99999/x")[1], "bad-port")
            self.assertEqual(url_shallow_ok("https://example.com:0/x")[1], "bad-port")

        def test_host_rank_raw_first(self):
            self.assertLess(host_rank("https://raw.githubusercontent.com/a/b/main/x.json"),
                            host_rank("https://cdn.jsdelivr.net/gh/a/b@main/x.json"))

        def test_literal_private_ip_rejected(self):
            for u in ("http://10.0.0.1/x", "http://192.168.1.1/x", "http://169.254.169.254/x",
                      "http://[fd00::1]/x", "http://127.0.0.1/x"):
                ok_f, err = url_shallow_ok(u)
                self.assertFalse(ok_f, u)
                self.assertEqual(err, "private-ip")

        def test_public_ip_allowed(self):
            ok_f, _ = url_shallow_ok("https://8.8.8.8/x")
            self.assertTrue(ok_f)

        def test_private_ip_detected(self):
            self.assertTrue(is_private_ip("127.0.0.1"))
            self.assertTrue(is_private_ip("fd00::1"))
            self.assertFalse(is_private_ip("8.8.8.8"))

        def _resp(self, status=200, body=b"{}", headers=None):
            r = mock.MagicMock()
            r.status_code = status
            r.url = "https://raw.githubusercontent.com/a/b/main/x.json"
            r.history = []
            r.headers = headers or {}
            r.iter_content.return_value = [body] if body else []
            ctx = mock.MagicMock()
            ctx.__enter__.return_value = r
            ctx.__exit__.return_value = False
            return ctx

        @mock.patch.object(requests.Session, "get")
        def test_redirect_to_private_blocked_before_request(self, mget):
            r302 = self._resp(302, b"", headers={"Location": "http://127.0.0.1/evil"})
            mget.return_value = r302
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None,
                                   time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertIn(meta.get("error"), ("private-host", "redirect-private-host", "redirect-downgrade"))
            self.assertEqual(mget.call_count, 1)

        def test_github_path_traversal_rejected_at_all_entrypoints(self):
            sha = "a" * 40
            malicious = (
                f"https://raw.githubusercontent.com/o/r/{sha}/../attacker/x.json",
                f"https://raw.githubusercontent.com/o/r/{sha}/%2e%2e/attacker/x.json",
                f"https://github.com/o/r/raw/{sha}/.%2e/attacker/x.json",
                f"https://cdn.jsdelivr.net/gh/o/r@{sha}/%252e%252e/attacker/x.json",
                f"https://gh-proxy.com/raw.githubusercontent.com/o/r/{sha}/../attacker/x.json",
            )
            for url in malicious:
                with self.subTest(url=url), self.assertRaises(ValueError):
                    normalize(url)

        def test_snapshot_identity_binds_owner_repo_ref_and_path(self):
            sha = "b" * 40
            expected = GitHubRef("owner", "repo", sha, "dir/x.json")
            allowed = (
                f"https://raw.githubusercontent.com/OWNER/REPO/{sha}/dir/x.json",
                f"https://cdn.jsdelivr.net/gh/owner/repo@{sha}/dir/x.json",
            )
            rejected = (
                f"https://raw.githubusercontent.com/other/repo/{sha}/dir/x.json",
                f"https://raw.githubusercontent.com/owner/other/{sha}/dir/x.json",
                f"https://raw.githubusercontent.com/owner/repo/{sha}/dir/y.json",
                f"https://raw.githubusercontent.com/owner/repo/{'c' * 40}/dir/x.json",
                f"https://gh-proxy.com/raw.githubusercontent.com/owner/repo/{sha}/dir/x.json",
            )
            self.assertTrue(all(_url_matches_snapshot(url, expected) for url in allowed))
            self.assertFalse(any(_url_matches_snapshot(url, expected) for url in rejected))
            with self.assertRaises(ValueError):
                _github_snapshot_urls(
                    "https://raw.githubusercontent.com/owner/repo/main/dir/x.json",
                    f"https://raw.githubusercontent.com/other/repo/{sha}/dir/x.json")

        @mock.patch.object(requests.Session, "get")
        def test_snapshot_redirect_must_preserve_commit(self, mget):
            sha = "a" * 40
            start = f"https://raw.githubusercontent.com/o/r/{sha}/x.json"
            mutable = "https://raw.githubusercontent.com/o/r/main/x.json"
            expected = GitHubRef("o", "r", sha, "x.json")
            mget.return_value = self._resp(302, b"", headers={"Location": mutable})
            data, meta = fetch_url(start, None, time.monotonic() + 30, expected)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "snapshot-redirect-mismatch")
            self.assertEqual(mget.call_count, 1)

        @mock.patch.object(requests.Session, "get")
        def test_snapshot_redirect_same_commit_allowed(self, mget):
            sha = "b" * 40
            start = f"https://raw.githubusercontent.com/o/r/{sha}/x.json"
            mirror = f"https://cdn.jsdelivr.net/gh/o/r@{sha}/x.json"
            expected = GitHubRef("o", "r", sha, "x.json")
            mget.side_effect = [self._resp(302, b"", headers={"Location": mirror}),
                                self._resp(200, b'{}')]
            data, meta = fetch_url(start, None, time.monotonic() + 30, expected)
            self.assertEqual(data, b'{}')
            self.assertIsNone(meta["error"])
            self.assertEqual(mget.call_count, 2)

        @mock.patch.object(requests.Session, "get")
        def test_https_redirect_downgrade_rejected(self, mget):
            mget.return_value = self._resp(302, b"", headers={"Location": "http://example.com/source.json"})
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None,
                                   time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "redirect-downgrade")
            self.assertEqual(mget.call_count, 1)

        @mock.patch.object(requests.Session, "get")
        def test_html_200_rejected(self, mget):
            mget.return_value = self._resp(200, b"<html><head><title>captcha</title></head></html>")
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None,
                                   time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "html")

        @mock.patch.object(requests.Session, "get")
        def test_response_size_header_rejected(self, mget):
            mget.return_value = self._resp(200, b"{}", headers={"Content-Length": str(MAX_RESP_SIZE + 1)})
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None,
                                   time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "too-large-header")

        @mock.patch.object(requests.Session, "get")
        def test_response_stream_size_rejected(self, mget):
            mget.return_value = self._resp(200, b"x" * (MAX_RESP_SIZE + 1))
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None,
                                   time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "too-large")

        @mock.patch.object(requests.Session, "get")
        def test_etag_304_returns_cache(self, mget):
            r = self._resp(304, b"")
            mget.return_value = r
            cache_meta = {"etag": '"abc"', "validator_url": "https://raw.githubusercontent.com/a/b/main/x.json",
                          "data": b'{"x":1}'}
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", cache_meta,
                                   time.monotonic() + 30)
            self.assertEqual(data, b'{"x":1}')
            self.assertTrue(meta.get("not_modified"))

        @mock.patch.object(requests.Session, "get")
        def test_unsolicited_304_without_validator_rejected(self, mget):
            mget.return_value = self._resp(304, b"")
            cache_meta = {"validator_url": "https://raw.githubusercontent.com/a/b/main/x.json",
                          "data": b'{"x":1}'}
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", cache_meta,
                                   time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "http-304-no-validator")

        @mock.patch.object(requests.Session, "get")
        def test_etag_not_sent_across_mirror(self, mget):
            r = self._resp(200, b'{"exportedMediaSourceDataList":{"mediaSources":[]}}')
            mget.return_value = r
            cache_meta = {"etag": '"abc"', "validator_url": "https://other.example/x",
                          "data": b'{"x":1}'}
            fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", cache_meta,
                      time.monotonic() + 30)
            sent_headers = mget.call_args.kwargs.get("headers") or mget.call_args[1].get("headers") or {}
            self.assertNotIn("If-None-Match", sent_headers)

        @mock.patch.object(requests.Session, "get")
        def test_404_not_circuit_break(self, mget):
            host = "raw.githubusercontent.com"
            _host_fail[host] = 0
            mget.return_value = self._resp(404, b"nope")
            data, meta = fetch_url(f"https://{host}/a/b/main/x.json", None, time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertEqual(_host_fail[host], 0)

        @mock.patch.object(requests.Session, "get")
        def test_400_401_451_not_circuit_break(self, mget):
            host = "raw.githubusercontent.com"
            for code in (400, 401, 451):
                _host_fail[host] = 0
                mget.return_value = self._resp(code, b"")
                data, meta = fetch_url(f"https://{host}/a/b/main/x.json", None, time.monotonic() + 30)
                self.assertIsNone(data)
                self.assertEqual(_host_fail[host], 0, f"code {code} 不应熔断")

        @mock.patch.object(requests.Session, "get")
        def test_429_backoff_retry(self, mget):
            r429 = self._resp(429, b"", headers={"Retry-After": "0"})
            r200 = self._resp(200, b'{"exportedMediaSourceDataList":{"mediaSources":[]}}')
            mget.side_effect = [r429, r200]
            with mock.patch.object(time, "sleep"):
                data, _ = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None,
                                    time.monotonic() + 30)
            self.assertIsNotNone(data)

        def test_schema_url_check(self):
            ok_f, probs = validate_item({"factoryId": "web-selector", "version": 2,
                                         "arguments": {"name": "X", "description": "", "iconUrl": "",
                                                       "searchConfig": {"searchUrl": "http://x.com/?wd={keyword}"}}})
            self.assertTrue(ok_f)
            ok_f2, _ = validate_item({"factoryId": "web-selector", "version": 2,
                                      "arguments": {"name": "X", "description": "", "iconUrl": "",
                                                    "searchConfig": {"searchUrl": "ftp://x.com"}}})
            self.assertFalse(ok_f2)

        def test_tier_not_modified_by_protocol(self):
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "H源", "searchConfig": {"searchUrl": "http://x.com/?wd={keyword}"}}}
            m2 = normalize_item(item)
            self.assertNotIn("tier", m2["arguments"])

        def test_validate_missing_files(self):
            probs, _ = validate_outputs({"all.json": []})
            self.assertTrue(any("缺少产物" in p for p in probs))
            probs2, _ = validate_outputs({"all.json": [], "online.json": [], "bt.json": []})
            self.assertTrue(any("缺少产物" in p for p in probs2))
            malformed = {fn: {} for fn in OUTPUT_FILES}
            probs3, mode = validate_outputs(malformed)
            self.assertEqual(mode, "n/a")
            self.assertTrue(any("非列表" in p for p in probs3))

        def test_outputs_set_equality(self):
            def mk(fid, name, url):
                return {"factoryId": fid,
                        "version": 1 if fid == "rss" else 2,
                        "arguments": {"name": name, "description": "", "iconUrl": "",
                                      "searchConfig": {"searchUrl": url}}}
            onl = [mk("web-selector", f"O{i}", f"https://o{i}.com") for i in range(3)]
            bt = [mk("rss", f"B{i}", f"https://r{i}.xml") for i in range(2)]
            allms = onl + bt
            out = {"all.json": allms, "online.json": onl, "bt.json": bt,
                   "all-name.json": allms, "online-name.json": onl, "bt-name.json": bt}
            self.assertEqual(validate_outputs(out)[0], [])
            bad = {"all.json": allms, "online.json": bt + onl[:1], "bt.json": onl[1:],
                   "all-name.json": allms, "online-name.json": bt + onl[:1], "bt-name.json": onl[1:]}
            self.assertTrue(any("rss" in p or "集合" in p or "交集" in p for p in validate_outputs(bad)[0]))
            altered = copy.deepcopy(out)
            altered["online.json"][0] = copy.deepcopy(altered["online.json"][0])
            altered["online.json"][0]["arguments"]["description"] = "changed"
            self.assertTrue(any("内容或顺序" in p for p in validate_outputs(altered)[0]))
            rogue = copy.deepcopy(out)
            rogue_item = copy.deepcopy(rogue["online-name.json"][0])
            rogue_item["arguments"]["searchConfig"]["searchUrl"] = "https://rogue.example"
            rogue["online-name.json"] = list(rogue["online-name.json"])
            rogue["all-name.json"] = list(rogue["all-name.json"])
            rogue["online-name.json"][0] = rogue_item
            rogue["all-name.json"][0] = rogue_item
            self.assertTrue(any("对应完整产物" in p for p in validate_outputs(rogue)[0]))

        def test_duplicate_detected(self):
            ms = [{"factoryId": "web-selector", "version": 2,
                   "arguments": {"name": "X", "searchConfig": {"searchUrl": "https://x.com"}}}]
            out = {"all.json": ms + ms, "online.json": ms + ms, "bt.json": [],
                   "all-name.json": ms + ms, "online-name.json": ms + ms, "bt-name.json": []}
            self.assertTrue(any("重复" in p for p in validate_outputs(out)[0]))

        def test_merge_keeps_origin(self):
            def mk(fid, name, url, tier):
                return {"factoryId": fid, "version": 2,
                        "arguments": {"name": name, "tier": tier, "searchConfig": {"searchUrl": url}}}
            c1 = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            c2 = "https://raw.githubusercontent.com/CrazyBunQnQ/animeko-sources/main/animeko.json"
            cands = [
                ((3, 2, 0), ("web-selector", "X", "https://x.com"), mk("web-selector", "X", "https://x.com", 2), c2),
                ((0, 2, 0), ("web-selector", "X", "https://x.com"), mk("web-selector", "X", "https://x.com", 2), c1),
            ]
            sel = build_merged(cands, "full")
            self.assertEqual(sel[("web-selector", "X", "https://x.com")]["origin"], c1)

        def test_channel_tier_enrichment_deterministic(self):
            key = ("web-selector", "X", "https://x.com")
            base = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "description": "", "iconUrl": "",
                                  "searchConfig": {"searchUrl": "https://x.com"}}}
            a = copy.deepcopy(base)
            b = copy.deepcopy(base)
            a["arguments"]["channelTiers"] = {"A": 1}
            b["arguments"]["channelTiers"] = {"B": 2}
            merged = {key: {"item": base, "origin": "o", "rank": (0,)}}
            first = [((2,), key, b, "b"), ((1,), key, a, "a")]
            second = list(reversed(first))
            out1 = enrich_channel_tiers(merged, first)[key]["item"]["arguments"]["channelTiers"]
            out2 = enrich_channel_tiers(merged, second)[key]["item"]["arguments"]["channelTiers"]
            self.assertEqual(out1, {"A": 1})
            self.assertEqual(out1, out2)
            empty = copy.deepcopy(base)
            empty["arguments"]["channelTiers"] = {}
            merged_empty = {key: {"item": empty, "origin": "o", "rank": (0,)}}
            out3 = enrich_channel_tiers(merged_empty, first)[key]["item"]["arguments"]["channelTiers"]
            self.assertEqual(out3, {"A": 1})

        def test_creamycake_tier_policy_overrides_selected_duplicate(self):
            key = ("web-selector", "X", "https://x.example/search")
            selected = {"factoryId": "web-selector", "version": 2,
                        "arguments": {"name": "X", "tier": 6,
                                      "channelTiers": {"旧线路": 5},
                                      "searchConfig": {"searchUrl": "https://x.example/search"}}}
            official = copy.deepcopy(selected)
            official["arguments"]["tier"] = 1
            official["arguments"]["channelTiers"] = {"主线": 0, "备用": 6}
            merged = {key: {"item": selected, "origin": "other", "rank": (0,)}}
            candidates = [
                ((2,), key, official, "https://sub.creamycake.org/v1/css1.json"),
                ((0,), key, selected, "https://example.org/other.json"),
            ]
            policies = creamycake_tier_policies(candidates)
            out = apply_creamycake_tier_policies(merged, policies)[key]["item"]["arguments"]
            self.assertEqual(out["tier"], 1)
            self.assertEqual(out["channelTiers"], {"主线": 0, "备用": 6})
            self.assertEqual(merged[key]["item"]["arguments"]["tier"], 6)

        def test_creamycake_tier_policy_only_trusts_exact_official_url(self):
            key = ("web-selector", "X", "https://x.example/search")
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "tier": 0, "channelTiers": {},
                                  "searchConfig": {"searchUrl": "https://x.example/search"}}}
            rejected = (
                "http://sub.creamycake.org/v1/css1.json",
                "https://sub.creamycake.org./v1/css1.json",
                "https://sub.creamycake.org:443/v1/css1.json",
                "https://sub.creamycake.org/v1/css1.json?mirror=1",
                "https://evil.example/v1/css1.json",
            )
            candidates = [((i,), key, item, url) for i, url in enumerate(rejected)]
            self.assertEqual(creamycake_tier_policies(candidates), {})
            candidates.append(((9,), key, item,
                               "https://sub.creamycake.org/v1/css1.json"))
            self.assertEqual(creamycake_tier_policies(candidates)[("web-selector", "X")],
                             {"tier": 0, "channelTiers": {}})

        def test_editorial_missing_file_disables_feature(self):
            self.assertEqual(load_editorial_tier_policies("/nonexistent-dir/tiers.json"), {})

        def test_editorial_policy_beats_creamycake_on_same_key(self):
            key = ("web-selector", "X", "https://x.example/search")
            selected = {"factoryId": "web-selector", "version": 2,
                        "arguments": {"name": "X", "tier": 6,
                                      "channelTiers": {"旧线路": 5},
                                      "searchConfig": {"searchUrl": "https://x.example/search"}}}
            official = copy.deepcopy(selected)
            official["arguments"]["tier"] = 1
            official["arguments"]["channelTiers"] = {"主线": 0, "备用": 6}
            candidates = [
                ((2,), key, official, "https://sub.creamycake.org/v1/css1.json"),
            ]
            creamycake = creamycake_tier_policies(candidates)
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "tiers.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"schemaVersion": 1, "policies": [
                        {"factoryId": "web-selector", "name": "X", "tier": 0,
                         "note": "车库主人策展置顶"}]}, fh, ensure_ascii=False)
                editorial = load_editorial_tier_policies(path)
            merged_policies = {**creamycake, **editorial}
            merged = {key: {"item": selected, "origin": "other", "rank": (0,)}}
            out = apply_creamycake_tier_policies(merged, merged_policies)[key]["item"]["arguments"]
            self.assertEqual(out["tier"], 0)
            self.assertEqual(out["channelTiers"], {"旧线路": 5})
            self.assertEqual(merged[key]["item"]["arguments"]["tier"], 6)

        def test_editorial_explicit_channel_tiers_applied(self):
            key = ("web-selector", "Y", "https://y.example/search")
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "Y", "tier": 2,
                                  "channelTiers": {"旧": 5},
                                  "searchConfig": {}}}
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "tiers.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"schemaVersion": 1, "policies": [
                        {"factoryId": "web-selector", "name": "Y", "tier": 3,
                         "channelTiers": {"主线": 0}}]}, fh, ensure_ascii=False)
                policies = load_editorial_tier_policies(path)
            merged = {key: {"item": item, "origin": "o", "rank": (0,)}}
            out = apply_creamycake_tier_policies(merged, policies)[key]["item"]["arguments"]
            self.assertEqual(out["tier"], 3)
            self.assertEqual(out["channelTiers"], {"主线": 0})

        def test_editorial_duplicate_key_rejected(self):
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "tiers.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"schemaVersion": 1, "policies": [
                        {"factoryId": "web-selector", "name": "X", "tier": 0},
                        {"factoryId": "web-selector", "name": "X", "tier": 1}]}, fh)
                with self.assertRaises(ValueError):
                    load_editorial_tier_policies(path)

        def test_editorial_tier_out_of_range_rejected(self):
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "tiers.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"schemaVersion": 1, "policies": [
                        {"factoryId": "web-selector", "name": "X", "tier": 7}]}, fh)
                with self.assertRaises(ValueError):
                    load_editorial_tier_policies(path)

        def test_editorial_unknown_field_rejected(self):
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "tiers.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"schemaVersion": 1, "policies": [
                        {"factoryId": "web-selector", "name": "X", "tier": 0,
                         "priority": 1}]}, fh)
                with self.assertRaises(ValueError):
                    load_editorial_tier_policies(path)

        def test_editorial_bad_channel_tier_rejected(self):
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "tiers.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"schemaVersion": 1, "policies": [
                        {"factoryId": "web-selector", "name": "X", "tier": 0,
                         "channelTiers": {"主线": "best"}}]}, fh)
                with self.assertRaises(ValueError):
                    load_editorial_tier_policies(path)

        def test_editorial_symlink_rejected(self):
            with tempfile.TemporaryDirectory() as td:
                target = os.path.join(td, "real.json")
                with open(target, "w", encoding="utf-8") as fh:
                    json.dump({"schemaVersion": 1, "policies": []}, fh)
                link = os.path.join(td, "tiers.json")
                os.symlink(target, link)
                with self.assertRaises(ValueError):
                    load_editorial_tier_policies(link)

        _QUALITY_FIXTURE_ITEM = {"factoryId": "web-selector", "version": 2,
                                 "arguments": {"name": "Q测源", "description": "", "iconUrl": "",
                                               "searchConfig": {
                                                   "searchUrl": "https://q.example/search?wd={keyword}"}}}
        _QUALITY_FIXTURE_ID = "7e3800f3bfefaff4d5e47ee1"
        _QUALITY_FIXTURE_FP = ("7d80b1af41f4e3c3dfe036bb54a0c432eaf5843c291ba572e0cb80c7a7931940")

        def test_quality_identity_matches_evaluate_serialization(self):
            self.assertEqual(quality_source_identity(self._QUALITY_FIXTURE_ITEM),
                             self._QUALITY_FIXTURE_ID)
            self.assertEqual(quality_config_fingerprint(self._QUALITY_FIXTURE_ITEM),
                             self._QUALITY_FIXTURE_FP)
            self.assertNotEqual(_quality_sha256_json({"a": 1}),
                                sha256_json({"a": 1}))

        def _write_overrides(self, entries, valid_until="2999-01-01"):
            if valid_until is None:
                valid_until = time.strftime("%Y-%m-%d", time.gmtime())
            td = tempfile.mkdtemp()
            path = os.path.join(td, "tier-overrides.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schemaVersion": 1, "generatedAt": "2026-08-26T00:00:00Z",
                           "validUntil": valid_until,
                           "evidence": {"reportSha256": "0" * 64,
                                        "reportGeneratedAt": "2026-08-26T00:00:00Z"},
                           "overrides": entries}, fh, ensure_ascii=False)
            self.addCleanup(shutil.rmtree, td, True)
            return path

        def _override_entry(self, tier=4, direction="demote", fingerprint=None):
            return {"sourceId": self._QUALITY_FIXTURE_ID,
                    "configFingerprint": fingerprint or self._QUALITY_FIXTURE_FP,
                    "officialTier": 1, "tier": tier, "direction": direction,
                    "evidenceCount": 3, "medianScore": 52.0, "transportSuccessRate": 0.7}

        def test_quality_overrides_missing_file_returns_empty(self):
            self.assertEqual(load_quality_tier_overrides("/nonexistent/tier-overrides.json"), {})

        def test_quality_overrides_expired_file_ignored(self):
            path = self._write_overrides([self._override_entry()], valid_until="2020-01-01")
            self.assertEqual(load_quality_tier_overrides(path), {})

        def test_quality_overrides_invalid_tier_drops_all(self):
            entry = self._override_entry()
            entry["tier"] = 9
            path = self._write_overrides([entry])
            self.assertEqual(load_quality_tier_overrides(path), {})

        def test_quality_overrides_duplicate_source_id_drops_all(self):
            path = self._write_overrides([self._override_entry(), self._override_entry(tier=3)])
            self.assertEqual(load_quality_tier_overrides(path), {})

        def test_quality_demote_applies_in_sort(self):
            item = copy.deepcopy(self._QUALITY_FIXTURE_ITEM)
            item["arguments"]["tier"] = 0
            other = {"factoryId": "web-selector", "version": 2,
                     "arguments": {"name": "Z尾源", "searchConfig":
                                   {"searchUrl": "https://z.example/search"}}}
            key_q = ("web-selector", "Q测源", "https://q.example/search?wd={keyword}")
            key_z = ("web-selector", "Z尾源", "https://z.example/search")
            selected = {key_q: {"item": item, "origin": "https://example.org/other.json", "rank": (0,)},
                        key_z: {"item": other, "origin": "https://example.org/other.json", "rank": (1,)}}
            before = [rec["item"]["arguments"]["name"] for _, rec in sort_merged(selected, "full")]
            self.assertEqual(before[0], "Q测源")
            overrides = {self._QUALITY_FIXTURE_ID: {"tier": 4,
                                                    "configFingerprint": quality_config_fingerprint(item),
                                                    "direction": "demote"}}
            after = [rec["item"]["arguments"]["name"]
                     for _, rec in sort_merged(selected, "full", {}, overrides)]
            self.assertEqual(after[0], "Z尾源")
            self.assertEqual(item["arguments"]["tier"], 0)

        def test_quality_override_skipped_when_policy_key_curated(self):
            overrides = {self._QUALITY_FIXTURE_ID: {"tier": 4,
                                                    "configFingerprint": self._QUALITY_FIXTURE_FP,
                                                    "direction": "demote"}}
            tier_policies = {("web-selector", "Q测源"): {"tier": 1, "channelTiers": None}}
            item = copy.deepcopy(self._QUALITY_FIXTURE_ITEM)
            item["arguments"]["tier"] = 1
            self.assertEqual(quality_effective_tier(item, tier_policies, overrides), 1)

        def test_quality_override_skipped_on_config_drift(self):
            overrides = {self._QUALITY_FIXTURE_ID: {"tier": 4,
                                                    "configFingerprint": "0" * 64,
                                                    "direction": "demote"}}
            item = copy.deepcopy(self._QUALITY_FIXTURE_ITEM)
            item["arguments"]["tier"] = 0
            self.assertEqual(quality_effective_tier(item, {}, overrides), 0)

        def test_quality_promote_blocked_by_default_direction_gate(self):
            item = copy.deepcopy(self._QUALITY_FIXTURE_ITEM)
            item["arguments"]["tier"] = 3
            overrides = {self._QUALITY_FIXTURE_ID: {"tier": 0,
                                                    "configFingerprint": quality_config_fingerprint(item),
                                                    "direction": "promote"}}
            self.assertEqual(quality_effective_tier(item, {}, overrides), 3)

        def test_sort_merged_backward_compatible_without_overrides(self):
            key = ("web-selector", "A", "https://a.example/search")
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "A", "searchConfig":
                                  {"searchUrl": "https://a.example/search"}}}
            selected = {key: {"item": item, "origin": "o", "rank": (0,)}}
            plain = [(k, rec) for k, rec in sort_merged(selected, "full")]
            with_defaults = [(k, rec) for k, rec in sort_merged(selected, "full", {}, {})]
            self.assertEqual([k for k, _ in plain], [k for k, _ in with_defaults])

        def test_creamycake_tier_policy_rejects_ambiguous_rules(self):
            key = ("web-selector", "X", "https://x.example/search")
            base = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "tier": 5, "channelTiers": {},
                                  "searchConfig": {"searchUrl": "https://x.example/search"}}}
            first = copy.deepcopy(base)
            second = copy.deepcopy(base)
            first["arguments"]["tier"] = 1
            second["arguments"]["tier"] = 2
            merged = {key: {"item": base, "origin": "other", "rank": (0,)}}
            candidates = [
                ((1,), key, first, "https://sub.creamycake.org/v1/css1.json"),
                ((2,), key, second, "https://sub.creamycake.org/v1/css1.json"),
            ]
            self.assertNotIn(("web-selector", "X"), creamycake_tier_policies(candidates))
            policies = creamycake_tier_policies(candidates)
            out = apply_creamycake_tier_policies(merged, policies)[key]["item"]["arguments"]
            self.assertEqual(out["tier"], 5)

        def test_cache_roundtrip(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            try:
                canon = "https://raw.githubusercontent.com/a/b/main/x.json"
                save_cache(canon, b'{"a":1}', {"etag": "x"}, "https://raw.githubusercontent.com/a/b/main/x.json")
                c = load_cache(canon)
                self.assertEqual(c["data"], b'{"a":1}')
                self.assertEqual(c["validator_url"], "https://raw.githubusercontent.com/a/b/main/x.json")
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_cache_bound_to_accepted_output(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            first_hash = "a" * 64
            second_hash = "b" * 64
            first_snapshot = "c" * 40
            second_snapshot = "d" * 40
            try:
                save_cache(canon, b'{"a":1}', {}, canon, first_hash, first_snapshot)
                self.assertIsNotNone(load_cache(canon, first_hash, first_snapshot))
                self.assertIsNone(load_cache(canon, second_hash, first_snapshot))
                self.assertIsNone(load_cache(canon, first_hash, second_snapshot))
                before_ts = load_cache(canon)["ts"]
                bind_cache(canon, second_hash, second_snapshot)
                rebound = load_cache(canon, second_hash, second_snapshot)
                self.assertIsNotNone(rebound)
                self.assertEqual(rebound["ts"], before_ts)
                self.assertEqual(rebound["accepted_output_sha256"], second_hash)
                self.assertEqual(rebound["snapshot_sha"], second_snapshot)
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_cache_transaction_snapshot_restores_all_files(self):
            td = tempfile.mkdtemp()
            old_dir = CACHE_DIR
            globals()["CACHE_DIR"] = td
            first = "https://example.com/first.json"
            second = "https://example.com/second.json"
            try:
                self.assertTrue(save_cache(first, b"old", {}, first, "a" * 64))
                before = open(cache_path(first), "rb").read()
                state = _snapshot_cache_state([first, second])
                self.assertTrue(save_cache(first, b"new", {}, first, "b" * 64))
                self.assertTrue(save_cache(second, b"created", {}, second, "b" * 64))
                self.assertTrue(_restore_cache_state(state))
                self.assertEqual(open(cache_path(first), "rb").read(), before)
                self.assertFalse(os.path.exists(cache_path(second)))
            finally:
                globals()["CACHE_DIR"] = old_dir
                shutil.rmtree(td, ignore_errors=True)

        @unittest.skipUnless(hasattr(os, "symlink"), "需要 symlink")
        def test_cache_directory_symlink_rejected(self):
            td = tempfile.mkdtemp()
            old_dir = CACHE_DIR
            target = os.path.join(td, "target")
            link = os.path.join(td, "cache-link")
            os.makedirs(target)
            os.symlink(target, link)
            globals()["CACHE_DIR"] = link
            try:
                canon = "https://example.com/x.json"
                self.assertFalse(save_cache(canon, b"data", {}, canon))
                self.assertIsNone(load_cache(canon))
                self.assertEqual(os.listdir(target), [])
            finally:
                globals()["CACHE_DIR"] = old_dir
                shutil.rmtree(td, ignore_errors=True)

        def test_cache_future_timestamp_rejected(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            try:
                canon = "https://raw.githubusercontent.com/a/b/main/x.json"
                save_cache(canon, b'{"a":1}', {}, canon)
                p = cache_path(canon)
                with open(p, encoding="utf-8") as f:
                    c = json.load(f)
                c["ts"] = time.time() + 3600
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(c, f)
                self.assertIsNone(load_cache(canon))
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_cache_decompression_limit(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            try:
                canon = "https://raw.githubusercontent.com/a/b/main/x.json"
                data = b"x" * (MAX_RESP_SIZE + 1)
                payload = {"canon": canon, "ts": time.time(), "sha256": sha256_bytes(data),
                           "data_gz_b64": base64.b64encode(gzip.compress(data)).decode("ascii")}
                with open(cache_path(canon), "w", encoding="utf-8") as f:
                    json.dump(payload, f)
                self.assertIsNone(load_cache(canon))
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_percent_encoded_path_not_double_encoded(self):
            gr = parse_github_raw("https://raw.githubusercontent.com/cxay666/ani-yuan/main/%E6%B5%8B%E8%AF%95.json")
            self.assertIsNotNone(gr)
            out = (f"https://raw.githubusercontent.com/{gr.owner}/{gr.repo}/"
                   f"{quote(unquote(gr.ref), safe='/')}/{quote(unquote(gr.path), safe='/')}")
            self.assertIn("%E6%B5%8B%E8%AF%95.json", out)
            self.assertNotIn("%25E6", out)

        def test_deterministic_hash(self):
            a = {"x": [1, 2], "n": "中文"}
            b = {"n": "中文", "x": [1, 2]}
            self.assertEqual(sha256_json(a), sha256_json(b))

        def test_read_links_from_txt(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write("\n".join(f"https://raw.githubusercontent.com/o{i}/r{i}/main/x.json"
                                      for i in range(120)))
                    f.write("\n# 注释行\n\n")
                links = read_links()
                self.assertEqual(len(links), 120)
                self.assertTrue(all(link.startswith("https://") for link in links))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_invalid_text_falls_back_to_json_links(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write("# only comments\n\nnot-a-url\n")
                expected = "https://raw.githubusercontent.com/o/r/main/x.json"
                with open("canonical_links.json", "w", encoding="utf-8") as f:
                    json.dump([expected], f)
                self.assertEqual(read_links(), [expected])
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_read_links_missing_file_raises(self):
            with mock.patch.object(os.path, "exists", return_value=False):
                with self.assertRaises(FileNotFoundError):
                    read_links()

        def test_safe_tier(self):
            self.assertEqual(safe_tier("2"), 2)
            self.assertEqual(safe_tier(9), 9)
            self.assertIsNone(safe_tier(True))
            self.assertIsNone(safe_tier(-1))
            self.assertIsNone(safe_tier(2**32))

        def test_length_limits_enforced(self):
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X",
                                  "searchConfig": {"matchChannelName": "a" * (MAX_LEN_REGEX + 10)}}}
            ok_f, probs = validate_item(item)
            self.assertFalse(ok_f)
            self.assertTrue(any("超长" in p for p in probs))

        def test_nonstandard_loopback_forms_rejected(self):
            for host in ("2130706433", "0177.0.0.1", "0x7f000001", "127.1"):
                self.assertTrue(is_literal_private_host(host), host)

        def test_url_shallow_ok_non_string(self):
            ok_f, err = url_shallow_ok(["https://example.com"])
            self.assertFalse(ok_f)
            self.assertEqual(err, "not-string")
            ok_f, err = url_shallow_ok(12345)
            self.assertFalse(ok_f)
            self.assertEqual(err, "not-string")

        def test_bracket_template_restricted(self):
            self.assertTrue(url_shallow_ok("[config.api.public_base]/search?q={keyword}")[0])
            for value in ("[x]javascript:alert(1)", "[x]//evil", "[x]/../evil", "[x]/a\\b", "[]/x"):
                self.assertFalse(url_shallow_ok(value)[0], value)

        def test_version_bool_rejected(self):
            item = {"factoryId": "web-selector", "version": True,
                    "arguments": {"name": "X", "searchConfig": {"searchUrl": "https://x.com"}}}
            ok_f, probs = validate_item(item)
            self.assertFalse(ok_f)
            self.assertTrue(any("version" in p for p in probs))
            item2 = {"factoryId": "rss", "version": 2,
                     "arguments": {"name": "X", "searchConfig": {"searchUrl": "https://x.com/rss"}}}
            ok_f2, probs2 = validate_item(item2)
            self.assertFalse(ok_f2)
            self.assertTrue(any("不支持 version" in p for p in probs2))

        def test_clean_links_filters(self):
            out = clean_links(["https://a.com", 123, None, "  ", "# 注释", "https://b.com"])
            self.assertEqual(out, ["https://a.com", "https://b.com"])
            with self.assertRaises(ValueError):
                clean_links([f"https://x{i}.com" for i in range(MAX_SOURCE_LINKS + 1)])

        def test_links_json_must_be_list(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                with open("canonical_links.json", "w", encoding="utf-8") as f:
                    json.dump({"url": "https://example.com"}, f)
                with self.assertRaises(ValueError):
                    read_links()
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_try_parse_bad_item_does_not_crash(self):
            ms = [
                {"factoryId": "web-selector", "version": 2,
                 "arguments": {"name": "好1", "searchConfig": {"searchUrl": "https://good1.com/?wd={keyword}"}}},
                {"factoryId": "web-selector", "version": 2,
                 "arguments": {"name": "坏", "searchConfig": {"searchUrl": ["不是字符串"]}}},
                {"factoryId": "web-selector", "version": 2,
                 "arguments": {"name": "好2", "searchConfig": {"searchUrl": "https://good2.com/?wd={keyword}"}}},
            ]
            ms.extend(copy.deepcopy(ms[2]) for _ in range(7))
            body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": ms}}).encode()
            seg, valid = try_parse(body, "https://raw.githubusercontent.com/a/b/main/x.json", [])
            self.assertTrue(valid)
            names = [s[2]["arguments"]["name"] for s in seg]
            self.assertIn("好1", names)
            self.assertIn("好2", names)
            self.assertNotIn("坏", names)

        def test_group_worker_tries_mirror_after_invalid_200(self):
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            invalid = b'{"not":"a source"}'
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "description": "", "iconUrl": "",
                                  "searchConfig": {"searchUrl": "https://x.com"}}}
            valid = json.dumps({
                "exportedMediaSourceDataList": {"mediaSources": [item]}}).encode()
            with mock.patch(__name__ + ".fetch_url", side_effect=[
                    (invalid, {"status": 200, "error": None}),
                    (valid, {"status": 200, "error": None})]) as fetcher:
                data, meta = fetch_group_worker(
                    canon, ["https://first.example/x", "https://second.example/x"], None)
            self.assertEqual(data, valid)
            self.assertEqual(fetcher.call_count, 2)
            self.assertEqual(meta["previous_attempts"][0]["error"], "fresh-content-invalid")

        def test_choose_fresh_or_stale(self):
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            good = b'{"exportedMediaSourceDataList":{"mediaSources":[' \
                   b'{"factoryId":"web-selector","version":2,' \
                   b'"arguments":{"name":"X","searchConfig":{"searchUrl":"https://x.com/?wd={keyword}"}}}]}}'
            bad = b"<html>not json"
            seg, ch = choose_fresh_or_stale(good, None, canon)
            self.assertEqual(ch, "fresh")
            self.assertTrue(len(seg) >= 1)
            seg, ch = choose_fresh_or_stale(bad, good, canon)
            self.assertEqual(ch, "stale")
            seg, ch = choose_fresh_or_stale(bad, bad, canon)
            self.assertEqual(ch, "invalid")
            self.assertEqual(seg, [])

        def test_source_tier_uint_supported(self):
            self.assertEqual(safe_tier(6), 6)
            self.assertEqual(safe_tier(9), 9)
            self.assertEqual(tier_sort_value(5), 6)
            self.assertEqual(tier_sort_value(6), 7)
            self.assertEqual(tier_sort_value(None), 2)
            self.assertEqual(tier_sort_value(1), 1)

        def test_fresh_invalid_no_valid_items(self):
            seg, valid = try_parse(b"<html>not json", "https://raw.githubusercontent.com/a/b/main/x.json")
            self.assertFalse(valid)
            self.assertEqual(seg, [])
            seg2, valid2 = try_parse(b'{"exportedMediaSourceDataList":{"mediaSources":[]}}',
                                     "https://raw.githubusercontent.com/a/b/main/x.json")
            self.assertFalse(valid2)

        def test_core_fresh_logic(self):
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            self.assertTrue(is_core_official(canon))
            self.assertTrue(is_core_official("https://raw.githubusercontent.com/majosissi/ANIMEKO-SOURCE/main/dist/all.json"))
            self.assertFalse(is_core_official("https://raw.githubusercontent.com/CrazyBunQnQ/animeko-sources/main/animeko.json"))
            self.assertFalse(is_core_official(
                "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/unrelated.json"))
            fresh_valid = set()
            seg, valid = try_parse(b'{"exportedMediaSourceDataList":{"mediaSources":[]}}', canon)
            if valid:
                fresh_valid.add(canon)
            self.assertFalse(any(is_core_official(c) for c in fresh_valid))

        @mock.patch.object(requests.Session, "get")
        def test_body_deadline_during_read(self, mget):
            def slow_iter(*_args):
                yield b"chunk1"
                time.sleep(0.05)
                yield b"chunk2"
            ctx = self._resp(200, b"")
            ctx.__enter__.return_value.iter_content.side_effect = slow_iter
            mget.return_value = ctx
            deadline = time.monotonic() + 0.01
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None, deadline)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "deadline-during-body")

        @mock.patch.object(requests.Session, "get")
        def test_cross_host_hop_respects_circuit(self, mget):
            _host_fail["example.org"] = 100
            ctx = self._resp(302, b"", headers={"Location": "https://example.org/evil"})
            mget.return_value = ctx
            data, meta = fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None,
                                   time.monotonic() + 30)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "circuit-open")
            self.assertEqual(mget.call_count, 1)

        @mock.patch.object(requests.Session, "get")
        def test_response_closed_via_with(self, mget):
            ctx = self._resp(404, b"nope")
            mget.return_value = ctx
            fetch_url("https://raw.githubusercontent.com/a/b/main/x.json", None, time.monotonic() + 30)
            ctx.__exit__.assert_called_once()

        def test_proxy_https_raw_prefix(self):
            self.assertEqual(
                normalize("https://gh-proxy.com/https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"),
                "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json")
            self.assertEqual(
                normalize("https://ghfast.top/https://raw.githubusercontent.com/o/r/main/x.json"),
                "https://raw.githubusercontent.com/o/r/main/x.json")

        def test_garbage_line_rejected(self):
            for bad in ("这不是一个链接", "//example.com/x", "ftp://bad/x", "x.com/noscheme"):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    normalize(bad)

        def test_url_userinfo_rejected(self):
            with self.assertRaises(ValueError):
                normalize("https://user:secret@example.com/x.json")
            self.assertEqual(url_shallow_ok("https://user:secret@example.com/x")[1], "userinfo")

        def test_url_control_chars_rejected(self):
            value = "https://example.com/x\r\nX-Test: injected"
            with self.assertRaises(ValueError):
                normalize(value)
            self.assertEqual(url_shallow_ok(value)[1], "control-char")

        def test_url_length_limited(self):
            value = "https://example.com/" + "a" * MAX_LEN_URL
            with self.assertRaises(ValueError):
                normalize(value)
            self.assertEqual(url_shallow_ok(value)[1], "too-long")

        def test_proxy_nesting_limit_real(self):
            with mock.patch(__name__ + ".MAX_PROXY_NESTING", 0):
                with self.assertRaises(ValueError):
                    normalize("https://gh-proxy.com/https://github.com/o/r/raw/main/dist/all.json")

        @mock.patch.object(requests.Session, "get")
        def test_error_cleared_after_retry_success(self, mget):
            body = b'{"exportedMediaSourceDataList":{"mediaSources":[]}}'
            mget.side_effect = [requests.exceptions.ConnectionError("flap"), self._resp(200, body)]
            with mock.patch.object(time, "sleep"):
                data, meta, _ = single_hop("https://raw.githubusercontent.com/a/b/main/x.json",
                                           None, time.monotonic() + 10)
            self.assertIsNotNone(data)
            self.assertIsNone(meta["error"])
            self.assertEqual(_host_fail.get("raw.githubusercontent.com", 0), 0)

        @mock.patch.object(requests.Session, "get")
        def test_chunked_body_error_retried(self, mget):
            bad = self._resp(200, b"")
            bad.__enter__.return_value.iter_content.side_effect = requests.exceptions.ChunkedEncodingError("cut")
            good = self._resp(200, b'{}')
            mget.side_effect = [bad, good]
            with mock.patch.object(time, "sleep"):
                data, meta, _ = single_hop("https://raw.githubusercontent.com/a/b/main/x.json",
                                           None, time.monotonic() + 10)
            self.assertEqual(data, b'{}')
            self.assertIsNone(meta["error"])
            self.assertEqual(mget.call_count, 2)

        @mock.patch.object(requests.Session, "get")
        def test_connection_retry_rechecks_and_rotates_dns(self, mget):
            body = b'{"exportedMediaSourceDataList":{"mediaSources":[]}}'
            check_url_safety.side_effect = [(None, "93.184.216.34"), (None, "1.1.1.1")]
            mget.side_effect = [requests.exceptions.ConnectionError("first-ip-down"), self._resp(200, body)]
            with mock.patch.object(time, "sleep"):
                data, meta, _ = single_hop("https://raw.githubusercontent.com/a/b/main/x.json",
                                           None, time.monotonic() + 10)
            self.assertEqual(data, body)
            self.assertIsNone(meta["error"])
            self.assertEqual(check_url_safety.call_count, 2)

        @mock.patch.object(requests.Session, "get")
        def test_exhausted_retries_count_one_host_failure(self, mget):
            mget.side_effect = [self._resp(503, b"") for _ in range(3)]
            with mock.patch.object(time, "sleep"):
                data, meta, _ = single_hop("https://raw.githubusercontent.com/a/b/main/x.json",
                                           None, time.monotonic() + 10)
            self.assertIsNone(data)
            self.assertEqual(meta["error"], "http-503")
            self.assertEqual(_host_fail.get("raw.githubusercontent.com", 0), 1)

        def test_save_cache_failure_reported_and_cleans_tmp(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            try:
                p = cache_path(canon)
                with mock.patch.object(os, "replace", side_effect=OSError("injected")):
                    result = save_cache(canon, b'{"a":1}', {}, canon)
                self.assertFalse(result)
                self.assertFalse(os.path.exists(p))
                self.assertFalse(os.path.lexists(p + ".tmp"))
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_touch_cache_replace_failure_cleans_tmp(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            try:
                save_cache(canon, b'{"a":1}', {"etag": "x"}, canon)
                p = cache_path(canon)
                before = load_json_file(p)
                with mock.patch.object(os, "replace", side_effect=OSError("injected")):
                    result = touch_cache(canon)
                self.assertFalse(result)
                self.assertFalse(os.path.lexists(p + ".tmp"))
                after = load_json_file(p)
                self.assertEqual(after, before)
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_touch_cache_refreshes_ts(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            try:
                canon = "https://raw.githubusercontent.com/a/b/main/x.json"
                save_cache(canon, b'{"a":1}', {"etag": "x"}, canon)
                p = cache_path(canon)
                with open(p, encoding="utf-8") as f:
                    c = json.load(f)
                old_ts = time.time() - 86400
                c["ts"] = old_ts
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(c, f)
                self.assertIsNotNone(load_cache(canon))
                touch_cache(canon)
                c2 = load_cache(canon)
                self.assertIsNotNone(c2)
                self.assertGreater(c2["ts"], old_ts)
                self.assertEqual(c2["data"], b'{"a":1}')
                self.assertEqual(c2["etag"], "x")
                c2.pop("data", None)
                c2["ts"] = time.time() - (STALE_MAX_AGE_DAYS + 1) * 86400
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(c2, f)
                touch_cache(canon)
                self.assertIsNone(load_cache(canon))
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_refs_without_path_rejected(self):
            self.assertIsNone(parse_github_raw("https://raw.githubusercontent.com/o/r/refs/heads/main"))
            self.assertIsNone(parse_github_com("https://github.com/o/r/raw/refs/heads/main"))
            self.assertIsNone(parse_github_com("https://github.com/o/r/blob/refs/tags/v1"))

        def test_mixed_hex_octet_loopback_rejected(self):
            for host in ("0x7f.0.0.1", "0x7f.1", "0x7f.0.0.001"):
                self.assertTrue(is_literal_private_host(host), host)
            ok_f, _ = url_shallow_ok("http://0x7f.0.0.1/x")
            self.assertFalse(ok_f)
            self.assertTrue(url_shallow_ok("https://sub1.example.com/x")[0])
            self.assertTrue(url_shallow_ok("https://8.8.8.8/x")[0])

        def test_float_tier_coerced(self):
            self.assertEqual(safe_tier(2.0), 2)
            self.assertEqual(safe_tier(0.0), 0)
            self.assertIsNone(safe_tier(2.5))
            self.assertIsNone(safe_tier(-1.0))
            self.assertEqual(safe_channel_tier(5.0), 5)
            self.assertIsNone(safe_channel_tier(2.5))

        def test_jsdelivr_no_path_rejected(self):
            self.assertIsNone(parse_jsdelivr("https://cdn.jsdelivr.net/gh/o/r@main"))
            gr = parse_jsdelivr("https://cdn.jsdelivr.net/gh/o/r@main/x.json")
            self.assertIsNotNone(gr)
            self.assertEqual(gr.path, "x.json")
            for bad in ("https://cdn.jsdelivr.net/gh/o/r@main",
                        "https://raw.githubusercontent.com/o/r/main"):
                with self.assertRaises(ValueError):
                    normalize(bad)

        def test_channel_tiers_reports_all_invalid(self):
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "searchConfig": {"searchUrl": "https://x.com"},
                                  "channelTiers": {"a": "bad", "b": 99e99, "c": -3}}}
            ok_f, probs = validate_item(item)
            self.assertFalse(ok_f)
            ct_probs = [p for p in probs if "channelTier" in p]
            self.assertEqual(len(ct_probs), 3)

        def test_channel_tiers_normalized_to_int(self):
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "searchConfig": {"searchUrl": "https://x.com"},
                                  "channelTiers": {"a": "5", "b": 6.0, "c": 7}}}
            out = normalize_item(item)
            self.assertEqual(out["arguments"]["channelTiers"], {"a": 5, "b": 6, "c": 7})

        def test_named_group_conversion_ignores_literals(self):
            self.assertEqual(normalize_regex_named_groups(r"(?P<ep>\d+)"), r"(?<ep>\d+)")
            converted = normalize_regex_named_groups(r"(?P<word>a+)-(?P=word)")
            self.assertEqual(converted, r"(?<word>a+)-\k<word>")
            self.assertEqual(java_check_regexes([converted])[0], [])
            self.assertEqual(normalize_regex_named_groups(r"\(?P<literal>"), r"\(?P<literal>")
            self.assertEqual(normalize_regex_named_groups(r"\(?P=literal)"), r"\(?P=literal)")
            self.assertEqual(normalize_regex_named_groups(r"[(?P<literal>(?P=literal)]"),
                             r"[(?P<literal>(?P=literal)]")
            self.assertEqual(normalize_regex_named_groups(r"\\(?P<ep>\d+)"), r"\\(?<ep>\d+)")

        def test_legacy_url_fields_migrated_to_search_url(self):
            legacy = {"factoryId": "rss", "version": 1,
                      "arguments": {"name": "R", "description": "", "iconUrl": "",
                                    "searchConfig": {"rssUrl": "https://x.com/rss"}}}
            self.assertFalse(validate_item(legacy)[0])
            normalized = normalize_item(legacy)
            self.assertEqual(normalized["arguments"]["searchConfig"]["searchUrl"],
                             "https://x.com/rss")
            self.assertTrue(validate_item(normalized)[0])
            malformed = copy.deepcopy(legacy)
            malformed["arguments"]["searchConfig"]["searchUrl"] = []
            self.assertFalse(validate_item(normalize_item(malformed))[0])

        def test_required_text_fields_normalized(self):
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "searchConfig": {"searchUrl": "https://x.com"}}}
            self.assertFalse(validate_item(item)[0])
            out = normalize_item(item)
            self.assertEqual(out["arguments"]["description"], "")
            self.assertEqual(out["arguments"]["iconUrl"], "")
            self.assertTrue(validate_item(out)[0])

        def test_pinned_connection_timeout_mapping(self):
            for cls, port in ((_PinnedHTTPSConnection, 443), (_PinnedHTTPConnection, 80)):
                conn = cls("example.com", port=port, pinned_ip="93.184.216.34", timeout=1)
                with mock.patch.object(urllib3.util.connection, "create_connection",
                                       side_effect=socket.timeout("timed out")):
                    with self.assertRaises(urllib3.exceptions.ConnectTimeoutError):
                        conn._new_conn()

        def test_pinned_pool_preserves_request_tls_context(self):
            import ssl
            context = ssl.create_default_context()
            manager = _PinnedPoolManager(pinned_ip="93.184.216.34", num_pools=1, maxsize=1)
            pool = manager._new_pool(
                "https", "example.com", 443,
                {"scheme": "https", "host": "example.com", "port": 443,
                 "ssl_context": context, "cert_reqs": "CERT_REQUIRED"},
            )
            try:
                self.assertIsInstance(pool, _PinnedHTTPSConnectionPool)
                self.assertIs(pool.conn_kw["ssl_context"], context)
                self.assertEqual(pool.conn_kw["pinned_ip"], "93.184.216.34")
                self.assertEqual(pool.cert_reqs, "CERT_REQUIRED")
            finally:
                manager.clear()

        def test_pinned_session_always_ignores_env_proxy(self):
            old = getattr(_pinned_tls, "sessions", None)
            _pinned_tls.sessions = {}
            try:
                with mock.patch.dict(os.environ, {
                        "ALLOW_ENV_PROXY": "1", "HTTPS_PROXY": "http://proxy.invalid"},
                        clear=True):
                    session = get_pinned_session("example.com", "93.184.216.34")
                    self.assertFalse(session.trust_env)
                    session.close()
            finally:
                if old is None:
                    try:
                        delattr(_pinned_tls, "sessions")
                    except AttributeError:
                        pass
                else:
                    _pinned_tls.sessions = old

        def test_validate_malformed_output_fails_cleanly(self):
            import tempfile
            d = tempfile.mkdtemp()
            try:
                os.makedirs(os.path.join(d, "dist"))
                with open(os.path.join(d, "dist", OUTPUT_FILES[0]), "w", encoding="utf-8") as f:
                    f.write("not-json")
                result = subprocess.run([sys.executable, os.path.abspath(__file__), "--validate"],
                                        cwd=d, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn("产物读取失败", result.stdout)
                self.assertNotIn("Traceback", result.stderr)
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_validate_non_object_items_fails_without_traceback(self):
            d = tempfile.mkdtemp()
            try:
                os.makedirs(os.path.join(d, "dist"))
                for filename in OUTPUT_FILES:
                    with open(os.path.join(d, "dist", filename), "w", encoding="utf-8") as handle:
                        json.dump({"exportedMediaSourceDataList": {"mediaSources": [None]}}, handle)
                result = subprocess.run(
                    [sys.executable, os.path.abspath(__file__), "--validate"], cwd=d,
                    capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn("非对象", result.stdout)
                self.assertNotIn("Traceback", result.stderr)
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_unknown_cli_argument_rejected(self):
            for arguments in (("--unknown",), ("--validate", "extra"), ("--test", "extra")):
                result = subprocess.run(
                    [sys.executable, os.path.abspath(__file__), *arguments],
                    capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertIn("未知参数", result.stderr)

        @unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and hasattr(os, "symlink"), "需要 O_NOFOLLOW")
        def test_process_lock_rejects_symlink(self):
            import tempfile
            global _run_lock_handle
            td = tempfile.mkdtemp()
            target = os.path.join(td, "target")
            link = os.path.join(td, "lock")
            old = _run_lock_handle
            _run_lock_handle = None
            try:
                with open(target, "w", encoding="utf-8") as f:
                    f.write("keep")
                os.symlink(target, link)
                with self.assertRaises(RuntimeError):
                    acquire_run_lock(link)
                with open(target, encoding="utf-8") as f:
                    self.assertEqual(f.read(), "keep")
            finally:
                _run_lock_handle = old
                shutil.rmtree(td, ignore_errors=True)

        def test_process_lock_blocks_second_process(self):
            import tempfile
            global _run_lock_handle
            td = tempfile.mkdtemp()
            path = os.path.join(td, "lock")
            old = _run_lock_handle
            _run_lock_handle = None
            try:
                acquire_run_lock(path)
                root = os.path.dirname(os.path.abspath(__file__))
                code = ("import sys;sys.path.insert(0," + repr(root) + ");import update_sources as u;"
                        "\ntry:u.acquire_run_lock(" + repr(path) + ")"
                        "\nexcept RuntimeError:raise SystemExit(3)"
                        "\nraise SystemExit(0)")
                result = subprocess.run([sys.executable, "-c", code], check=False)
                self.assertEqual(result.returncode, 3)
            finally:
                if _run_lock_handle is not None:
                    _run_lock_handle.close()
                _run_lock_handle = old
                shutil.rmtree(td, ignore_errors=True)

        def test_recover_removes_stale_newdir(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                os.makedirs("dist.new-123")
                _recover_stale_backup()
                self.assertFalse(os.path.exists("dist.new-123"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_snapshot_method_trust_levels(self):
            snapshots = {"canon": "a" * 40}
            history = {"canon": "resolved-history"}
            self.assertTrue(_snapshot_methods_valid(snapshots, history, "degraded"))
            self.assertFalse(_snapshot_methods_valid(snapshots, history, "strict"))
            strict = {"canon": "resolved-ref-service"}
            self.assertTrue(_snapshot_methods_valid(snapshots, strict, "strict"))
            self.assertFalse(_snapshot_methods_valid(snapshots, strict, "degraded"))

        def test_metadata_validation(self):
            import tempfile
            d = tempfile.mkdtemp()
            try:
                counts = {fn: i for i, fn in enumerate(OUTPUT_FILES)}
                anchor = {"created": int(time.time()), "fingerprints": ["a" * 64]}
                with open(os.path.join(d, "log"), "w", encoding="utf-8") as f:
                    f.write("now\n")
                with open(os.path.join(d, "latest.json"), "w", encoding="utf-8") as f:
                    json.dump({"output_sha256": "abc", "counts": counts,
                               "guard_anchor": anchor,
                               "source_snapshots": {"canon": "b" * 40},
                               "source_snapshots_created": int(time.time()),
                               "source_snapshot_methods": {"canon": "resolved-api"},
                               "integrity_level": "strict"}, f)
                self.assertTrue(_metadata_ok(d, "abc", counts))
                self.assertTrue(_metadata_ok(d, "abc", counts, {"canon": "b" * 40}))
                self.assertFalse(_metadata_ok(d, "abc", counts, {"canon": "c" * 40}))
                self.assertFalse(_metadata_ok(d, "wrong", counts))
                with open(os.path.join(d, "latest.json"), "w", encoding="utf-8") as f:
                    json.dump({"output_sha256": "abc", "counts": counts,
                               "source_base_commit": "not-a-sha", "guard_anchor": anchor,
                               "source_snapshots": {"canon": "b" * 40},
                               "source_snapshots_created": int(time.time()),
                               "source_snapshot_methods": {"canon": "resolved-api"},
                               "integrity_level": "strict"}, f)
                self.assertFalse(_metadata_ok(d, "abc", counts))
                os.remove(os.path.join(d, "log"))
                self.assertFalse(_metadata_ok(d, "abc", counts))
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_historical_snapshot_expiry(self):
            import tempfile
            d = tempfile.mkdtemp()
            try:
                _write_json_atomic(os.path.join(d, "latest.json"), {
                    "output_sha256": "a" * 64,
                    "source_snapshots": {"canon": "b" * 40},
                    "source_snapshots_created":
                        int(time.time()) - (HISTORICAL_SNAPSHOT_MAX_AGE_DAYS + 1) * 86400,
                })
                self.assertEqual(_load_source_snapshots(d, "a" * 64), {})
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_count_guard_covers_name_outputs(self):
            old = {fn: 100 for fn in OUTPUT_FILES}
            new = dict(old)
            new["all-name.json"] = 80
            problems = _count_guard_problems(old, new)
            self.assertTrue(any("all-name.json" in p for p in problems))
            new["all-name.json"] = 90
            self.assertFalse(_count_guard_problems(old, new))
            grown = dict(old)
            grown["all.json"] = 200
            self.assertFalse(_count_guard_problems(old, grown))
            grown["all.json"] = 201
            self.assertTrue(any("增长比例" in p for p in _count_guard_problems(old, grown)))

        def test_content_guard_detects_same_count_replacement(self):
            def mk(i):
                return {"factoryId": "web-selector", "version": 2,
                        "arguments": {"name": f"X{i}", "description": "", "iconUrl": "",
                                      "searchConfig": {"searchUrl": f"https://x{i}.com"}}}
            old = [mk(i) for i in range(100)]
            exact = old[10:] + [mk(i) for i in range(100, 110)]
            over = old[11:] + [mk(i) for i in range(100, 111)]
            self.assertFalse(_content_guard_problems({"all.json": old}, {"all.json": exact}))
            problems = _content_guard_problems({"all.json": old}, {"all.json": over})
            self.assertTrue(any("all.json" in p for p in problems))
            replaced = [mk(i) for i in range(100, 200)]
            problems = _content_guard_problems({"all-name.json": old}, {"all-name.json": replaced})
            self.assertTrue(any("all-name.json" in p for p in problems))

        def test_tier_policy_migration_preserves_content_guards(self):
            old = {"factoryId": "web-selector", "version": 2,
                   "arguments": {"name": "X", "tier": 5,
                                 "channelTiers": {"旧线路": 5},
                                 "searchConfig": {"searchUrl": "https://x.example/search"}}}
            policies = {("web-selector", "X"):
                        {"tier": 0, "channelTiers": {"主线": 0}}}
            new = apply_creamycake_tier_policy_to_item(old, policies)
            self.assertFalse(_content_guard_problems(
                {"all.json": [old]}, {"all.json": [new]}, policies))
            anchor = _make_guard_anchor({"all.json": [old]})
            migrated = _migrate_guard_anchor_tier_policies(
                anchor, {"all.json": [old]}, policies)
            self.assertFalse(_anchor_guard_problems(migrated, {"all.json": [new]}))
            self.assertNotEqual(anchor["fingerprints"], migrated["fingerprints"])
            changed = copy.deepcopy(new)
            changed["arguments"]["searchConfig"]["searchUrl"] = "https://evil.example"
            self.assertTrue(_content_guard_problems(
                {"all.json": [old]}, {"all.json": [changed]}, policies))
            self.assertTrue(_anchor_guard_problems(migrated, {"all.json": [changed]}))

        def test_new_item_source_concentration_guard(self):
            def mk(i):
                return {"factoryId": "web-selector", "version": 2,
                        "arguments": {"name": f"C{i}", "description": "", "iconUrl": "",
                                      "searchConfig": {"searchUrl": f"https://c{i}.com"}}}
            old = [mk(i) for i in range(100)]
            new = old + [mk(i) for i in range(100, 120)]
            origins = {}
            for i in range(100, 120):
                key = ("web-selector", f"C{i}", f"https://c{i}.com")
                origins[key] = "source-a" if i < 113 else f"source-{i}"
            problems = _concentration_guard_problems(
                {"all.json": old}, {"all.json": new}, origins)
            self.assertTrue(any("过度集中" in problem for problem in problems))
            for i in range(112, 113):
                key = ("web-selector", f"C{i}", f"https://c{i}.com")
                origins[key] = f"source-{i}"
            self.assertFalse(_concentration_guard_problems(
                {"all.json": old}, {"all.json": new}, origins))

        def test_cumulative_content_replacement_guard(self):
            def mk(i):
                return {"factoryId": "web-selector", "version": 2,
                        "arguments": {"name": f"A{i}", "description": "", "iconUrl": "",
                                      "searchConfig": {"searchUrl": f"https://a{i}.com"}}}
            original = [mk(i) for i in range(100)]
            anchor = _make_guard_anchor({"all.json": original})
            ten = copy.deepcopy(original)
            for item in ten[:10]:
                item["arguments"]["description"] = "changed"
            self.assertFalse(_anchor_guard_problems(anchor, {"all.json": ten}))
            eleven = copy.deepcopy(original)
            for item in eleven[:11]:
                item["arguments"]["description"] = "changed"
            self.assertTrue(any("累计内容替换" in p
                                for p in _anchor_guard_problems(anchor, {"all.json": eleven})))
            permanent = _make_guard_anchor({"all.json": original},
                                           int(time.time()) - 3650 * 86400)
            self.assertTrue(_guard_anchor_valid(permanent))

        def test_cumulative_guard_rebaseline_is_explicit_and_one_shot(self):
            def mk(i):
                return {"factoryId": "web-selector", "version": 2,
                        "arguments": {"name": f"B{i}", "description": "",
                                      "searchConfig": {"searchUrl": f"https://b{i}.com"}}}
            original = [mk(i) for i in range(100)]
            anchor = _make_guard_anchor({"all.json": original})
            churned = copy.deepcopy(original)
            for item in churned[:11]:
                item["arguments"]["description"] = "changed"
            outputs = {"all.json": churned}

            # 没有授权时照旧拒绝
            with mock.patch.dict(os.environ, {REBASELINE_ENV: ""}):
                self.assertEqual(_rebaseline_budget(), 0)
                kept, problems = _anchor_guard_with_rebaseline(anchor, outputs)
                self.assertTrue(any("累计内容替换" in p for p in problems))
                self.assertIs(kept, anchor)

            # 授权额度不足：继续拒绝，并说明差多少
            with mock.patch.dict(os.environ, {REBASELINE_ENV: "10"}):
                _, problems = _anchor_guard_with_rebaseline(copy.deepcopy(anchor), outputs)
                self.assertTrue(any("额度不足" in p for p in problems), problems)

            # 授权额度足够：放行，且基线推进到本轮产物（同批次不会二次要求授权）
            with mock.patch.dict(os.environ, {REBASELINE_ENV: "30"}):
                kept, problems = _anchor_guard_with_rebaseline(copy.deepcopy(anchor), outputs)
                self.assertEqual(problems, [])
                self.assertEqual(kept["created"], anchor["created"])
                self.assertEqual(set(kept["fingerprints"]),
                                 set(_make_guard_anchor(outputs)["fingerprints"]))
                self.assertEqual(_anchor_guard_with_rebaseline(kept, outputs)[1], [])

            # 非法额度一律按未授权处理
            for bad in ("0", "-5", "abc", "99999999999"):
                with mock.patch.dict(os.environ, {REBASELINE_ENV: bad}):
                    self.assertEqual(_rebaseline_budget(), 0, bad)
                    self.assertTrue(_anchor_guard_with_rebaseline(
                        copy.deepcopy(anchor), outputs)[1])

        @mock.patch.object(requests, "Session")
        def test_github_api_always_ignores_env_proxy(self, session_cls):
            api = mock.MagicMock()
            response = mock.MagicMock()
            response.status_code = 404
            api.get.return_value = response
            session_cls.return_value.__enter__.return_value = api
            with mock.patch.dict(os.environ, {
                    "ALLOW_ENV_PROXY": "1", "HTTPS_PROXY": "http://proxy.invalid"}), \
                 mock.patch(__name__ + "._resolve_ref_via_http",
                            return_value=("c" * 40, "resolved-ref-service")):
                _, status = resolve_commit_shas(["https://raw.githubusercontent.com/o/r/main/x.json"])
            self.assertFalse(api.trust_env)
            self.assertEqual(next(iter(status.values())), "resolved-ref-service")

        @mock.patch.object(requests, "Session")
        def test_github_api_invalid_sha_rejected(self, session_cls):
            api = mock.MagicMock()
            response = mock.MagicMock()
            response.status_code = 200
            response.content = b'{"sha":"not-a-sha"}'
            api.get.return_value = response
            session_cls.return_value.__enter__.return_value = api
            canon = "https://raw.githubusercontent.com/o/r/main/x.json"
            with mock.patch(__name__ + "._resolve_ref_via_http",
                            return_value=(None, "ref-service-ref-not-found")):
                out, status = resolve_commit_shas([canon])
            self.assertTrue(status[canon].startswith("snapshot-unresolved:api-invalid-response:"))
            self.assertEqual(out[canon], canon)

        def test_ref_service_fallback_uses_pinned_fetch_stack(self):
            payload = ("e" * 40 + " refs/heads/main\n").encode()
            advertisement = (b"001e# service=git-upload-pack\n0000"
                             + f"{len(payload) + 4:04x}".encode() + payload + b"0000")
            meta = {"redirects": [
                "https://github.com/Owner/Repo.git/info/refs?service=git-upload-pack"]}
            with mock.patch(__name__ + ".fetch_url", return_value=(advertisement, meta)) as fetcher:
                sha, status = _resolve_ref_via_http("Owner", "Repo", "main")
            self.assertEqual(sha, "e" * 40)
            self.assertEqual(status, "resolved-ref-service")
            self.assertTrue(fetcher.call_args.args[0].startswith("https://github.com/"))
            bad_meta = {"redirects": [
                "https://github.com/Other/Repo.git/info/refs?service=git-upload-pack"]}
            with mock.patch(__name__ + ".fetch_url", return_value=(advertisement, bad_meta)):
                sha, status = _resolve_ref_via_http("Owner", "Repo", "main")
            self.assertIsNone(sha)
            self.assertEqual(status, "ref-service-trust-boundary")

        def test_github_snapshot_urls_are_immutable(self):
            canon = "https://raw.githubusercontent.com/o/r/main/path/x.json"
            pinned = "https://raw.githubusercontent.com/o/r/" + "f" * 40 + "/path/x.json"
            urls = _github_snapshot_urls(canon, pinned)
            self.assertEqual(urls[0], pinned)
            self.assertIn("@" + "f" * 40 + "/", urls[1])
            self.assertNotIn("/main/", "\n".join(urls))

        @mock.patch.object(requests, "Session")
        def test_github_api_strict_json_rejected(self, session_cls):
            api = mock.MagicMock()
            response = mock.MagicMock()
            response.status_code = 200
            api.get.return_value = response
            session_cls.return_value.__enter__.return_value = api
            canon = "https://raw.githubusercontent.com/o/r/main/x.json"
            for body in (b'{"sha":"' + b'a' * 40 + b'","sha":"' + b'b' * 40 + b'"}',
                         b'{"sha":"' + b'a' * 40 + b'","x":NaN}',
                         b'{"sha":"' + b'a' * 40 + b'","x":1e9999}'):
                response.content = body
                with mock.patch(__name__ + "._resolve_ref_via_http",
                                return_value=(None, "ref-service-failed")):
                    _, status = resolve_commit_shas([canon])
                self.assertIn("api-invalid-json", status[canon])

        @mock.patch.object(requests, "Session")
        def test_github_api_case_insensitive_repo_dedup(self, session_cls):
            api = mock.MagicMock()
            response = mock.MagicMock()
            response.status_code = 200
            response.content = json.dumps({"sha": "a" * 40}).encode()
            api.get.return_value = response
            session_cls.return_value.__enter__.return_value = api
            a = "https://raw.githubusercontent.com/Owner/Repo/main/a.json"
            b = "https://raw.githubusercontent.com/owner/repo/main/b.json"
            out, status = resolve_commit_shas([a, b])
            self.assertEqual(session_cls.call_count, 1)
            self.assertEqual(status[a], "resolved-api")
            self.assertEqual(status[b], "resolved-api")
            self.assertIn("/" + "a" * 40 + "/", out[a])

        @mock.patch.object(requests, "Session")
        def test_abbreviated_sha_is_resolved(self, session_cls):
            api = mock.MagicMock()
            response = mock.MagicMock()
            response.status_code = 200
            response.content = json.dumps({"sha": "b" * 40}).encode()
            api.get.return_value = response
            session_cls.return_value.__enter__.return_value = api
            canon = "https://raw.githubusercontent.com/o/r/abcdef1/x.json"
            out, status = resolve_commit_shas([canon])
            self.assertEqual(status[canon], "resolved-api")
            self.assertIn("/" + "b" * 40 + "/", out[canon])

        @mock.patch.object(requests, "Session")
        def test_all_refs_attempt_api_before_ref_service(self, session_cls):
            api = mock.MagicMock()
            response = mock.MagicMock()
            response.status_code = 404
            api.get.return_value = response
            session_cls.return_value.__enter__.return_value = api
            canons = [f"https://raw.githubusercontent.com/o{i}/r/main/x.json" for i in range(3)]
            with mock.patch(__name__ + "._resolve_ref_via_http",
                            return_value=("d" * 40, "resolved-ref-service")) as resolver:
                _, status = resolve_commit_shas(canons)
            self.assertEqual(session_cls.call_count, 3)
            self.assertEqual(resolver.call_count, 3)
            self.assertTrue(all(v == "resolved-ref-service" for v in status.values()))

        def test_nonfinite_json_rejected(self):
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            for constant in ("NaN", "Infinity", "-Infinity", "1e9999", "-1e9999"):
                body = ("{\"exportedMediaSourceDataList\":{\"mediaSources\":["
                        "{\"factoryId\":\"web-selector\",\"version\":2,"
                        "\"arguments\":{\"name\":\"X\",\"searchConfig\":{"
                        "\"searchUrl\":\"https://x.com\",\"x\":" + constant + "}}}]}}")
                seg, valid = try_parse(body.encode(), canon)
                self.assertFalse(valid)
                self.assertEqual(seg, [])

        def test_malformed_export_wrapper_not_bypassed(self):
            obj = {"exportedMediaSourceDataList": None, "mediaSources": [{"x": 1}]}
            self.assertIsNone(extract(obj))
            with self.assertRaisesRegex(ValueError, "UTF-8 JSON 结构无效"):
                load_json_bytes(json.dumps(obj).encode())

        def test_utf8_json_errors_do_not_fall_through_to_gbk(self):
            invalid_structure = json.dumps({"x": "中文"}, ensure_ascii=False).encode("utf-8")
            with self.assertRaisesRegex(ValueError, "UTF-8 JSON 结构无效"):
                load_json_bytes(invalid_structure)
            with self.assertRaisesRegex(ValueError, "UTF-8 JSON 语法"):
                load_json_bytes(b'{"x":')

        def test_gbk_json_fallback_preserves_text(self):
            obj = {"exportedMediaSourceDataList": {"mediaSources": [{"name": "中文"}]}}
            encoded = json.dumps(obj, ensure_ascii=False).encode("gbk")
            self.assertEqual(load_json_bytes(encoded), obj)

        def test_duplicate_json_keys_rejected(self):
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            body = (b'{"exportedMediaSourceDataList":{"mediaSources":['
                    b'{"factoryId":"web-selector","version":2,"arguments":{'
                    b'"name":"X","name":"Y","description":"","iconUrl":"",'
                    b'"searchConfig":{"searchUrl":"https://x.com"}}}]}}')
            failures = []
            seg, valid = try_parse(body, canon, failures)
            self.assertFalse(valid)
            self.assertEqual(seg, [])
            self.assertTrue(any("JSON" in str(x) for x in failures))

        def test_source_item_limit(self):
            body = json.dumps({"exportedMediaSourceDataList": {
                "mediaSources": [None] * (MAX_ITEMS_PER_SOURCE + 1)}}).encode()
            failures = []
            seg, valid = try_parse(body, "https://raw.githubusercontent.com/a/b/main/x.json", failures)
            self.assertFalse(valid)
            self.assertEqual(seg, [])
            self.assertTrue(any("too-many-items" in str(x) for x in failures))

        def test_source_item_valid_ratio(self):
            good = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "description": "", "iconUrl": "",
                                  "searchConfig": {"searchUrl": "https://x.com"}}}
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            failures = []
            low = [good] * 49 + [None] * 51
            body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": low}}).encode()
            seg, valid = try_parse(body, canon, failures)
            self.assertFalse(valid)
            self.assertEqual(seg, [])
            self.assertTrue(any("valid-items-ratio-too-low" in str(x) for x in failures))
            below = [good] * 89 + [None] * 11
            body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": below}}).encode()
            self.assertFalse(try_parse(body, canon, [])[1])
            edge = [good] * 90 + [None] * 10
            body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": edge}}).encode()
            seg, valid = try_parse(body, canon, [])
            self.assertTrue(valid)
            self.assertEqual(len(seg), 90)

        def test_animeko_live_format_fixtures(self):
            fixture_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "tests", "fixtures")
            canon_base = "https://sub.creamycake.org/v1"
            with open(os.path.join(fixture_dir, "animeko-css1-schema-v2.json"), "rb") as fixture:
                css_payload = fixture.read()
            with open(os.path.join(fixture_dir, "animeko-bt1-schema-v2.json"), "rb") as fixture:
                bt_payload = fixture.read()

            # schemaVersion 2 means the complete list lives at the top level; the
            # exportedMediaSourceDataList mirror is upstream's trimmed build for
            # pre-6.3.0 clients and omits sources needing newer client features.
            source_failures = []
            source_segment, source_valid = try_parse(
                css_payload, canon_base + "/css1.json", source_failures)
            self.assertTrue(source_valid, source_failures)
            self.assertEqual(len(source_segment), 20)
            source_by_id = {item[2].get("id"): item[2] for item in source_segment}
            # Exactly the two entries upstream withholds from the compatible list.
            self.assertIn("2k-dongman", source_by_id)
            self.assertIn("xifan-dongman-next", source_by_id)

            # Dropping schemaVersion must fall back to the compatible list.
            legacy_payload = json.loads(css_payload)
            legacy_payload.pop("schemaVersion", None)
            legacy_segment, legacy_valid = try_parse(
                json.dumps(legacy_payload, ensure_ascii=False).encode(),
                canon_base + "/css1.json", [])
            self.assertTrue(legacy_valid)
            self.assertEqual(len(legacy_segment), 18)
            self.assertNotIn("xifan-dongman-next",
                             {item[2].get("id") for item in legacy_segment})
            self.assertIn("linkTemplate", source_by_id["girigiri-ai-dongman"]["arguments"]["searchConfig"][
                "selectorSubjectFormatJsonPathIndexed"])
            json_api = source_by_id["xifan-dongman-next"]
            self.assertEqual(json_api["factoryId"], "json-api")
            self.assertEqual(url_of(json_api), "https://api.xifanacg.com")
            # Its newline-separated headers must survive the control-char sweep.
            self.assertIn("\n", json_api["arguments"]["searchConfig"]["headers"])
            self.assertFalse([x for x in source_failures if "json-api" in str(x)], source_failures)

            valid_item = source_by_id["girigiri-ai-dongman"]
            valid_client_versions = json.loads(json.dumps(valid_item))
            valid_client_versions["clientVersions"] = ">=6.3.0"
            self.assertTrue(validate_item(valid_client_versions)[0])
            malformed_client_versions = json.loads(json.dumps(valid_item))
            malformed_client_versions["clientVersions"] = {"unexpected": "shape"}
            self.assertFalse(validate_item(malformed_client_versions)[0])
            unknown_field = json.loads(json.dumps(valid_item))
            unknown_field["unexpectedPayload"] = "must remain rejected"
            self.assertFalse(validate_item(unknown_field)[0])

            bt_segment, bt_valid = try_parse(bt_payload, canon_base + "/bt1.json", [])
            self.assertTrue(bt_valid)
            self.assertEqual(len(bt_segment), 2)
            self.assertTrue(all(item[2]["factoryId"] == "rss" for item in bt_segment))

        def _json_api_item(self, **overrides):
            fixture_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "tests", "fixtures")
            with open(os.path.join(fixture_dir, "animeko-css1-schema-v2.json"), "rb") as fixture:
                payload = json.loads(fixture.read())
            item = next(m for m in payload["mediaSources"] if m.get("factoryId") == "json-api")
            item = json.loads(json.dumps(item))
            item["arguments"]["searchConfig"].update(overrides)
            return item

        def test_extract_prefers_complete_list_on_schema_v2(self):
            modern = {"schemaVersion": 2, "mediaSources": [1, 2, 3, 4, 5],
                      "exportedMediaSourceDataList": {"mediaSources": [1, 2, 3]}}
            self.assertEqual(extract(modern), [1, 2, 3, 4, 5])
            # Older envelopes keep the previous precedence exactly as before.
            self.assertEqual(extract({"schemaVersion": 1, "mediaSources": [1, 2, 3, 4, 5],
                                      "exportedMediaSourceDataList": {"mediaSources": [1, 2, 3]}}),
                             [1, 2, 3])
            self.assertEqual(extract({"exportedMediaSourceDataList": {"mediaSources": [1, 2]}}),
                             [1, 2])
            self.assertEqual(extract({"mediaSources": [7]}), [7])
            self.assertEqual(extract([9]), [9])
            # A bogus schemaVersion must not route around the compatible list.
            for bad in (True, "2", 2.0, None):
                self.assertEqual(
                    extract({"schemaVersion": bad, "mediaSources": [1, 2, 3, 4, 5],
                             "exportedMediaSourceDataList": {"mediaSources": [1, 2, 3]}}),
                    [1, 2, 3], f"schemaVersion={bad!r}")

        def test_json_api_source_is_accepted_and_shipped(self):
            item = self._json_api_item()
            ok, problems = validate_item(normalize_item(item))
            self.assertTrue(ok, problems)
            # Not rss, so it belongs in online.json alongside the web sources.
            self.assertNotEqual(item["factoryId"], "rss")
            self.assertEqual(url_of(item), "https://api.xifanacg.com")

        def test_json_api_rejects_unsafe_payloads(self):
            # Everything a hostile subscription could try to smuggle through a
            # config we hand to the client but never execute ourselves.
            cases = {
                "私有地址": {"baseUrl": "http://127.0.0.1:8080"},
                "非法协议": {"baseUrl": "file:///etc/passwd"},
                "缺少 baseUrl": {"baseUrl": None},
                "未知顶层段": {"somethingNew": {"a": 1}},
                "嵌套 URL 指向内网": {"search": {"request": {
                    "url": "https://169.254.169.254/latest/meta-data", "method": "GET"}}},
                "CRLF 头注入": {"headers": "apikey: x\r\nX-Evil: 1"},
                "method 非法": {"play": {"request": {
                    "url": "https://api.example.com/x", "method": "DELETE!!"}}},
            }
            for label, override in cases.items():
                item = self._json_api_item(**override)
                if override.get("baseUrl", "") is None:
                    item["arguments"]["searchConfig"].pop("baseUrl")
                ok, problems = validate_item(normalize_item(item))
                self.assertFalse(ok, f"{label} 应被拒绝")
                self.assertTrue(problems, label)

            # A plain \n inside the newline-separated fields stays legal.
            ok, problems = validate_item(normalize_item(
                self._json_api_item(headers="apikey: x\nOrigin: https://a.example")))
            self.assertTrue(ok, problems)

        def test_json_api_bounds_structure(self):
            deep = cur = {}
            for _ in range(JSON_API_MAX_DEPTH + 3):
                cur["search"] = {}
                cur = cur["search"]
            ok, problems = validate_item(normalize_item(self._json_api_item(**deep)))
            self.assertFalse(ok)
            self.assertTrue(any("嵌套过深" in p for p in problems), problems)

            ok, problems = validate_item(normalize_item(
                self._json_api_item(defaultResolution="x" * (MAX_LEN_JSON_API_STRING + 1))))
            self.assertFalse(ok)
            self.assertTrue(any("超长" in p for p in problems), problems)

        def test_schema_drift_warns_while_source_still_publishes(self):
            # The 2026-10 failure mode in miniature: upstream adds a field we do not
            # know. With only one entry carrying it the source stays above
            # MIN_SOURCE_ITEM_VALID_RATIO and keeps shipping — and that is exactly
            # when we want to hear about it, not days later when it has spread.
            fixture_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "tests", "fixtures")
            with open(os.path.join(fixture_dir, "animeko-css1-schema-v2.json"), "rb") as fixture:
                payload = json.loads(fixture.read())
            base = next(m for m in payload["mediaSources"] if m.get("id") == "girigiri-ai-dongman")

            items = []
            for i in range(20):
                clone = json.loads(json.dumps(base))
                clone["id"] = f"drift-probe-{i}"
                clone["arguments"]["name"] = f"漂移探针{i}"
                items.append(clone)
            items[0]["arguments"]["searchConfig"]["futureSelectorField"] = "x"
            items[1]["someFutureTopLevelKey"] = "y"

            canon = "https://sub.creamycake.org/v1/css1.json"
            failures = []
            segment, valid = try_parse(
                json.dumps({"schemaVersion": 2, "mediaSources": items},
                           ensure_ascii=False).encode(), canon, failures)

            # 18/20 = 90% still clears the ratio, so the source publishes as normal.
            self.assertTrue(valid, failures)
            self.assertEqual(len(segment), 18)

            drift = collect_schema_drift(failures, {})
            self.assertIn(canon, drift)
            joined = " | ".join(drift[canon])
            self.assertIn("futureSelectorField", joined)
            self.assertIn("someFutureTopLevelKey", joined)
            # A broken value is not drift: it must not raise a schema alarm.
            self.assertNotIn("tier", joined)

        def test_schema_drift_collected_from_both_parse_paths(self):
            drift = collect_schema_drift(
                [("https://a/x.json", "schema-drift:未知 searchConfig 字段: linkTemplate ×3"),
                 ("https://a/x.json", "schema-drift:未知 searchConfig 字段: linkTemplate ×3"),
                 ("https://a/x.json", "item-4-invalid:name 超长"),
                 ("https://a/x.json", "partial-invalid-items:1/20")],
                {"https://b/y.json": {
                    "error": "fresh-content-invalid",
                    "parse_diagnostics": ["schema-drift:未知条目字段: ['id'] ×19",
                                          "valid-items-ratio-too-low:0/19"]}})
            self.assertEqual(sorted(drift), ["https://a/x.json", "https://b/y.json"])
            # Deduplicated, and ordinary parse failures stay out of the drift channel.
            self.assertEqual(drift["https://a/x.json"],
                             ["未知 searchConfig 字段: linkTemplate ×3"])
            self.assertEqual(drift["https://b/y.json"], ["未知条目字段: ['id'] ×19"])
            self.assertEqual(collect_schema_drift([], {}), {})
            self.assertEqual(collect_schema_drift(None, None), {})

        def test_client_versions_accepts_future_upstream_ranges(self):
            # Regression guard for the 2026-10 outage. `clientVersions` is an
            # upstream-owned range expression: 6.3.0 shipped ">=6.3.0" and 6.4.0 is
            # already in beta, so validation has to check shape, never an allowlist
            # of the literals that happened to exist when this code was written.
            fixture_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "tests", "fixtures")
            with open(os.path.join(fixture_dir, "animeko-css1-schema-v2.json"), "rb") as fixture:
                payload = json.loads(fixture.read())
            base = next(m for m in payload["mediaSources"] if m.get("id") == "girigiri-ai-dongman")

            def with_client_versions(value):
                probe = json.loads(json.dumps(base))
                probe["clientVersions"] = value
                return validate_item(normalize_item(probe))

            for accepted in (">=6.3.0", "<6.3.0", ">=6.4.0", ">=6.4.0-beta01",
                             ">=6.3.0 <7.0.0", ">=6.3.0 || <6.0.0", "6.3",
                             "1.2.3+build.5", "~6.3.0", "^6.4", "6.*"):
                ok, problems = with_client_versions(accepted)
                self.assertTrue(ok, f"{accepted!r} 应被接受，却报 {problems}")

            for rejected in ({"unexpected": "shape"}, [">=6.3.0"], 630, None, True,
                             "", "   ", ">=6.3.0\n<7.0.0", ">=6.3.0; rm -rf /",
                             "<script>alert(1)</script>", "x" * 200):
                ok, _ = with_client_versions(rejected)
                self.assertFalse(ok, f"{rejected!r} 应被拒绝")

            # The field stays optional, and an item without it is untouched.
            ok, problems = validate_item(normalize_item(json.loads(json.dumps(base))))
            self.assertTrue(ok, problems)

        def test_item_tags_accepted_and_shape_checked(self):
            # Regression guard for the 2026-11-29 publish stall. Upstream added
            # item-level `tags: ["hls-ads"]` six entries into css1.json; the item
            # allowlist rejected them, the tier-0 default subscription fell below
            # MIN_SOURCE_ITEM_VALID_RATIO, and dropping its entries tripped the
            # 10% content-replacement fuse. A publication froze on metadata we
            # only forward, never execute — so validate shape, not vocabulary.
            fixture_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "tests", "fixtures")
            with open(os.path.join(fixture_dir, "animeko-css1-schema-v2.json"), "rb") as fixture:
                payload = json.loads(fixture.read())
            base = next(m for m in payload["mediaSources"] if m.get("id") == "girigiri-ai-dongman")

            def with_tags(value):
                probe = json.loads(json.dumps(base))
                probe["tags"] = value
                return validate_item(normalize_item(probe))

            # Tags are third-party-maintained and cannot be renamed upstream, so
            # unknown spellings (Chinese, namespaced) must stay valid: an entry
            # is never worth losing over tag vocabulary.
            for accepted in (["hls-ads"], [], ["hls-ads", "no-danmaku"],
                             ["无弹幕"], ["ads:hls"], ["hls ads"],
                             ["x" * MAX_LEN_TAG], ["tag-%d" % i for i in range(MAX_TAGS)]):
                ok, problems = with_tags(accepted)
                self.assertTrue(ok, f"{accepted!r} 应被接受，却报 {problems}")

            for rejected in ("hls-ads", {"t": 1}, [1], [""], ["   "], [None], [True],
                             ["a\nb"], ["a\x00b"],
                             ["a" * (MAX_LEN_TAG + 1)],
                             ["t%d" % i for i in range(MAX_TAGS + 1)]):
                ok, _ = with_tags(rejected)
                self.assertFalse(ok, f"{rejected!r} 应被拒绝")

            # Absent field keeps the item untouched.
            ok, problems = validate_item(normalize_item(json.loads(json.dumps(base))))
            self.assertTrue(ok, problems)

        def test_auto_match_object_and_nullable_fields(self):
            # Regression guard for the third stall of the same family (run #479):
            # upstream 6.2 moved the search options into `searchConfig.autoMatch`
            # and writes `linkTemplate: null` inside the subject format configs.
            # Both were read as errors, so wan0ge's H.json went 1/4 and counted
            # as a hard failure on every one of its mirror URLs.
            fixture_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "tests", "fixtures")
            with open(os.path.join(fixture_dir, "animeko-css1-schema-v2.json"), "rb") as fixture:
                payload = json.loads(fixture.read())
            base = next(m for m in payload["mediaSources"] if m.get("id") == "girigiri-ai-dongman")

            auto_match = {
                "enabled": True, "searchUseOnlyFirstWord": False, "searchRemoveSpecial": True,
                "searchUseSubjectNamesCount": 3, "preferShorterName": True,
                "filterBySubjectName": False, "filterByEpisodeSort": False,
            }

            def probe(mutate):
                item = json.loads(json.dumps(base))
                mutate(item["arguments"]["searchConfig"])
                return validate_item(normalize_item(item))

            ok, problems = probe(lambda sc: sc.setdefault("autoMatch", dict(auto_match)))
            self.assertTrue(ok, problems)

            # The 6.2 object legitimately coexists with the legacy flat keys.
            ok, problems = probe(lambda sc: sc.update(auto_match, autoMatch=dict(auto_match)))
            self.assertTrue(ok, problems)

            # A null value means "not set" — linkTemplate is String? in the client.
            ok, problems = probe(lambda sc: sc.setdefault("selectorSubjectFormatA", {}).update(
                linkTemplate=None))
            self.assertTrue(ok, problems)

            # The object itself still has to be an object, and bools stay bools.
            for bad in (True, "autoMatch", [1], {"enabled": "yes"},
                        {"searchUseSubjectNamesCount": "3"}, {"searchUseSubjectNamesCount": 0}):
                ok, _ = probe(lambda sc, bad=bad: sc.update(autoMatch=bad))
                self.assertFalse(ok, f"autoMatch={bad!r} 应被拒绝")

        def test_streaming_output_limit(self):
            import tempfile
            d = tempfile.mkdtemp()
            try:
                obj = {"x": "中文" * 100}
                expected = json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
                p = os.path.join(d, "ok.json")
                _write_json_limited(p, obj, len(expected))
                with open(p, "rb") as f:
                    self.assertEqual(f.read(), expected)
                with self.assertRaises(ValueError):
                    _write_json_limited(os.path.join(d, "large.json"), obj, len(expected) - 1)
                self.assertLessEqual(os.path.getsize(os.path.join(d, "large.json")), len(expected) - 1)
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_output_file_size_limit(self):
            import tempfile
            d = tempfile.mkdtemp()
            try:
                with open(os.path.join(d, OUTPUT_FILES[0]), "wb") as f:
                    f.truncate(MAX_OUTPUT_FILE_SIZE + 1)
                self.assertTrue(_output_size_problems(d))
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_total_output_size_limit(self):
            d = tempfile.mkdtemp()
            try:
                for filename in OUTPUT_FILES[:2]:
                    with open(os.path.join(d, filename), "wb") as handle:
                        handle.write(b"abcd")
                with mock.patch(__name__ + ".MAX_TOTAL_OUTPUT_SIZE", 7):
                    problems = _output_size_problems(d)
                self.assertTrue(any("总大小" in problem for problem in problems))
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_dir_hash_frames_files(self):
            import tempfile
            d1 = tempfile.mkdtemp()
            d2 = tempfile.mkdtemp()
            try:
                with open(os.path.join(d1, OUTPUT_FILES[0]), "wb") as f:
                    f.write(b"ab")
                with open(os.path.join(d1, OUTPUT_FILES[1]), "wb") as f:
                    f.write(b"c")
                with open(os.path.join(d2, OUTPUT_FILES[0]), "wb") as f:
                    f.write(b"a")
                with open(os.path.join(d2, OUTPUT_FILES[1]), "wb") as f:
                    f.write(b"bc")
                self.assertNotEqual(_dir_hash(d1), _dir_hash(d2))
            finally:
                shutil.rmtree(d1, ignore_errors=True)
                shutil.rmtree(d2, ignore_errors=True)

        def test_recover_preserves_pending_dist_without_valid_backup(self):
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                write_valid_output_dir("dist", "pending")
                with open(os.path.join("dist", ".txn-pending"), "w", encoding="utf-8") as handle:
                    handle.write("invalid-transaction\n")
                with self.assertRaisesRegex(RuntimeError, "已保留 dist"):
                    _recover_stale_backup()
                self.assertTrue(_output_dir_valid("dist"))
                self.assertTrue(os.path.isfile(os.path.join("dist", ".txn-pending")))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_recover_finalizes_reported_transaction(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                write_valid_output_dir("dist", "new")
                write_valid_output_dir("dist.bak-1", "old")
                transaction_id = "a" * 32
                with open(os.path.join("dist", ".txn-pending"), "w", encoding="utf-8") as f:
                    f.write(transaction_id + "\n")
                os.makedirs("reports")
                _write_json_atomic(os.path.join("reports", "latest.json"), {
                    "transaction_id": transaction_id,
                    "aborted_reason": None,
                    "output_sha256": _dir_hash("dist"),
                })
                with mock.patch("builtins.print"):
                    self.assertTrue(_recover_stale_backup())
                restored = extract(load_json_file(os.path.join("dist", "all.json")))
                self.assertEqual(restored[0]["arguments"]["name"], "Wnew")
                self.assertFalse(os.path.exists(os.path.join("dist", ".txn-pending")))
                self.assertFalse(os.path.exists("dist.bak-1"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_recover_prefers_newest_complete_backup(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                for i in (1, 2):
                    bak = f"dist.bak-{i}"
                    write_valid_output_dir(bak, i)
                    os.utime(bak, (i, i))
                with mock.patch("builtins.print"):
                    _recover_stale_backup()
                restored = load_json_file(os.path.join("dist", OUTPUT_FILES[0]))
                self.assertEqual(extract(restored)[0]["arguments"]["name"], "W2")
                self.assertFalse(os.path.exists("dist.bak-1"))
                self.assertFalse(os.path.exists("dist.bak-2"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_regex_aggregate_limit(self):
            with mock.patch(__name__ + ".MAX_UNIQUE_REGEXES", 1):
                failures, mode = java_check_regexes(["a", "b"])
            self.assertEqual(mode, "limit")
            self.assertTrue(failures)
            with mock.patch(__name__ + ".MAX_TOTAL_REGEX_CHARS", 1):
                failures, mode = java_check_regexes(["ab"])
            self.assertEqual(mode, "limit")
            self.assertTrue(failures)

        def test_java_validation_fails_closed(self):
            with mock.patch.object(shutil, "which", return_value=None):
                failures, mode = java_check_regexes([".*"])
            self.assertEqual(mode, "unavailable")
            self.assertTrue(failures)

        def test_regex_validation_modes_have_reachable_messages(self):
            import tempfile
            d = tempfile.mkdtemp()
            try:
                write_valid_output_dir(d, "mode")
                outputs = {
                    fn: extract(load_json_file(os.path.join(d, fn)))
                    for fn in OUTPUT_FILES
                }
                cases = {
                    "java": "Java 正则校验失败",
                    "limit": "正则资源限制",
                    "unavailable": "Java 正则校验不可用",
                }
                for mode, prefix in cases.items():
                    with self.subTest(mode=mode), mock.patch(
                            __name__ + ".java_check_regexes",
                            return_value=(["detail"], mode)):
                        problems, returned_mode = validate_outputs(outputs)
                    self.assertEqual(returned_mode, mode)
                    self.assertTrue(any(problem == f"{prefix}: detail" for problem in problems))
            finally:
                shutil.rmtree(d, ignore_errors=True)

        def test_non_global_addresses_rejected(self):
            for ip in ("100.64.0.1", "100.127.255.254", "::ffff:100.64.0.1"):
                self.assertTrue(is_private_ip(ip), ip)
                self.assertTrue(is_literal_private_host(ip), ip)
            with self.assertRaises(ValueError):
                normalize("https://100.64.0.1/source.json")
            for host in ("localhost", "metadata.service.internal", "printer.local", "router.lan"):
                self.assertTrue(is_private_hostname(host))
                self.assertEqual(url_shallow_ok(f"https://{host}/x")[1], "private-hostname")

        def test_cache_nonstandard_and_incomplete_rejected(self):
            import tempfile
            td = tempfile.mkdtemp()
            old = CACHE_DIR
            globals()["CACHE_DIR"] = td
            canon = "https://raw.githubusercontent.com/a/b/main/x.json"
            try:
                p = cache_path(canon)
                data = b'{}'
                base = {"canon": canon, "ts": time.time(), "sha256": sha256_bytes(data),
                        "data_gz_b64": base64.b64encode(gzip.compress(data)).decode("ascii")}
                for value in (float("nan"), float("inf"), float("-inf")):
                    payload = dict(base)
                    payload["ts"] = value
                    with open(p, "w", encoding="utf-8") as f:
                        json.dump(payload, f)
                    self.assertIsNone(load_cache(canon))
                payload = dict(base)
                payload.pop("data_gz_b64")
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(payload, f)
                self.assertIsNone(load_cache(canon))
            finally:
                globals()["CACHE_DIR"] = old
                shutil.rmtree(td, ignore_errors=True)

        def test_arguments_pair_list_not_coerced(self):
            item = {"factoryId": "web-selector", "version": 2,
                    "arguments": [["name", "X"], ["description", ""], ["iconUrl", ""],
                                  ["searchConfig", {"searchUrl": "https://x.com"}]]}
            normalized = normalize_item(item)
            self.assertIsInstance(normalized["arguments"], list)
            self.assertFalse(validate_item(normalized)[0])

        def test_duplicate_top_level_tier_removed(self):
            item = {"factoryId": "web-selector", "version": 2, "tier": 9,
                    "arguments": {"name": "X", "description": "", "iconUrl": "", "tier": 1,
                                  "searchConfig": {"searchUrl": "https://x.com"}}}
            normalized = normalize_item(item)
            self.assertNotIn("tier", normalized)
            self.assertEqual(normalized["arguments"]["tier"], 1)

        def test_pathless_github_links_rejected(self):
            for value in ("https://github.com/o/r/blob/main", "https://github.com/o/r/raw/main",
                          "https://gh-proxy.com/raw.githubusercontent.com/",
                          "https://gh-proxy.com/https://example.com/x.json",
                          "https://gh-proxy.com/https://raw.githubusercontent.com/o/r/main"):
                with self.assertRaises(ValueError, msg=value):
                    normalize(value)

        def test_selector_and_regex_types_checked(self):
            base = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "description": "", "iconUrl": "",
                                  "searchConfig": {"searchUrl": "https://x.com"}}}
            for field in SELECTOR_FIELDS + KNOWN_REGEX_FIELDS:
                item = copy.deepcopy(base)
                item["arguments"]["searchConfig"][field] = 123
                self.assertFalse(validate_item(item)[0], field)

        def test_known_search_config_field_types(self):
            base = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "description": "", "iconUrl": "",
                                  "searchConfig": {"searchUrl": "https://x.com"}}}
            cases = [
                (KNOWN_BOOL_FIELDS[0], 1),
                (KNOWN_INT_FIELDS[0], True),
                (KNOWN_INT_FIELDS[1], -1),
                (KNOWN_STRING_LIST_FIELDS[0], ["mpv", 3]),
                (KNOWN_OBJECT_FIELDS[0], []),
                (KNOWN_PLAIN_STRING_FIELDS[0], 3),
            ]
            for field, value in cases:
                item = copy.deepcopy(base)
                item["arguments"]["searchConfig"][field] = value
                self.assertFalse(validate_item(item)[0], field)
            item = copy.deepcopy(base)
            item["arguments"]["searchConfig"]["searchUseSubjectNamesCount"] = 0
            self.assertFalse(validate_item(item)[0])
            for target in ("item", "arguments", "searchConfig"):
                item = copy.deepcopy(base)
                if target == "item":
                    item["unknown"] = 1
                elif target == "arguments":
                    item["arguments"]["unknown"] = 1
                else:
                    item["arguments"]["searchConfig"]["unknown"] = 1
                ok, issues = validate_item(item)
                self.assertFalse(ok)
                self.assertTrue(any("未知" in issue for issue in issues))

        def test_control_characters_rejected_in_all_string_fields(self):
            base = {"factoryId": "web-selector", "version": 2,
                    "arguments": {"name": "X", "description": "", "iconUrl": "",
                                  "searchConfig": {"searchUrl": "https://x.com"}}}
            for path in ("name", "description", "userAgent", "matchVideoUrl"):
                item = copy.deepcopy(base)
                if path in {"name", "description"}:
                    item["arguments"][path] = "bad\r\nvalue"
                else:
                    item["arguments"]["searchConfig"][path] = "bad\x00value"
                valid, issues = validate_item(item)
                self.assertFalse(valid, path)
                self.assertTrue(any("控制字符" in issue for issue in issues), path)

        def test_retry_after_huge_integer_safe(self):
            self.assertEqual(parse_retry_after("9" * (MAX_RETRY_AFTER_DIGITS + 1), 1.25), 1.25)
            self.assertEqual(parse_retry_after("9" * MAX_RETRY_AFTER_DIGITS, 1.25), 15)
            if hasattr(sys, "set_int_max_str_digits"):
                old_limit = sys.get_int_max_str_digits()
                try:
                    sys.set_int_max_str_digits(0)
                    self.assertEqual(parse_retry_after("9" * 10000, 1.25), 1.25)
                finally:
                    sys.set_int_max_str_digits(old_limit)

        def test_public_dns_addresses_rotate(self):
            host = "multi.example"
            infos = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700:4700::1111", 0, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            ]
            with _dns_rotation_lock:
                _dns_rotation.pop(host, None)
            self.assertEqual(_choose_public_ip(host, infos), "93.184.216.34")
            self.assertEqual(_choose_public_ip(host, infos), "1.1.1.1")
            self.assertEqual(_choose_public_ip(host, infos), "93.184.216.34")
            changed_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))]
            self.assertEqual(_choose_public_ip(host, changed_infos), "8.8.8.8")
            self.assertEqual(_choose_public_ip(host, infos), "93.184.216.34")

        def test_dns_resolution_respects_deadline(self):
            worker = mock.MagicMock()
            worker.query.side_effect = TimeoutError("blocked")
            pool = queue.LifoQueue(maxsize=1)
            pool.put(worker)
            with mock.patch(__name__ + "._get_dns_pool", return_value=pool):
                started = time.monotonic()
                infos, error = _bounded_getaddrinfo("example.com", started + 0.01)
                elapsed = time.monotonic() - started
            self.assertIsNone(infos)
            self.assertEqual(error, "dns-timeout")
            self.assertLess(elapsed, 0.1)
            worker.start.assert_called_once()

        def test_dns_outstanding_limit_respects_deadline(self):
            pool = queue.LifoQueue(maxsize=1)
            with mock.patch(__name__ + "._get_dns_pool", return_value=pool):
                infos, error = _bounded_getaddrinfo("example.com", time.monotonic() + 0.01)
            self.assertIsNone(infos)
            self.assertEqual(error, "dns-timeout")

        def test_dns_resolver_environment_is_minimal(self):
            with mock.patch.dict(os.environ, {
                "GITHUB_TOKEN": "secret",
                "HTTPS_PROXY": "http://proxy.invalid",
                "HTTP_PROXY": "http://proxy.invalid",
            }, clear=False):
                resolver_env = _resolver_environment()
            self.assertNotIn("GITHUB_TOKEN", resolver_env)
            self.assertNotIn("HTTPS_PROXY", resolver_env)
            self.assertNotIn("HTTP_PROXY", resolver_env)
            self.assertEqual(resolver_env["PYTHONUTF8"], "1")

        def test_dns_resolver_command_uses_fixed_script_entrypoint(self):
            command = _resolver_command()
            self.assertEqual(command[:3], [sys.executable, "-I", "-u"])
            self.assertEqual(os.path.realpath(command[3]), os.path.realpath(__file__))
            self.assertEqual(command[4:], ["--dns-resolver-worker"])
            self.assertNotIn("-c", command)

        def test_dns_resolver_worker_rejects_overlong_line(self):
            request = json.dumps("a" * DNS_MAX_QUERY_LINE) + "\n"
            result = subprocess.run(
                _resolver_command(), input=request, capture_output=True, text=True,
                timeout=5, check=False, env=_resolver_environment())
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout), {"error": "RequestTooLong"})

        def test_dns_worker_runs_without_site_packages(self):
            script = os.path.realpath(os.path.abspath(__file__))
            command = [
                sys.executable, "-I", "-S", "-u", script, _DNS_RESOLVER_WORKER_ARG]
            request = json.dumps("a" * DNS_MAX_QUERY_LINE) + "\n"
            result = subprocess.run(
                command, input=request, capture_output=True, text=True,
                timeout=5, check=False, env=_resolver_environment())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {"error": "RequestTooLong"})
            self.assertNotIn("缺少依赖", result.stderr)

        def test_dns_process_worker_restarts_after_timeout(self):
            import tempfile
            td = tempfile.mkdtemp()
            blocking_path = os.path.join(td, "blocking_worker.py")
            responsive_path = os.path.join(td, "responsive_worker.py")
            with open(blocking_path, "w", encoding="utf-8") as f:
                f.write("import sys,time\nfor line in sys.stdin:\n time.sleep(10)\n")
            with open(responsive_path, "w", encoding="utf-8") as f:
                f.write(
                    "import json,sys\nfor line in sys.stdin:\n"
                    " print(json.dumps({'addresses':['93.184.216.34']}),flush=True)\n"
                )
            blocking_command = [sys.executable, "-I", "-u", blocking_path]
            responsive_command = [sys.executable, "-I", "-u", responsive_path]
            worker = None
            try:
                with mock.patch(__name__ + "._resolver_command", return_value=blocking_command):
                    worker = _DNSResolverWorker()
                    old_proc = worker.proc
                    pool = queue.LifoQueue(maxsize=1)
                    pool.put(worker)
                    with mock.patch(__name__ + "._get_dns_pool", return_value=pool):
                        infos, error = _bounded_getaddrinfo(
                            "blocked.example", time.monotonic() + 0.05)
                    self.assertIsNone(infos)
                    self.assertEqual(error, "dns-timeout")
                    self.assertIsNot(worker.proc, old_proc)
                    self.assertIsNotNone(old_proc.poll())
                with mock.patch(__name__ + "._resolver_command", return_value=responsive_command):
                    worker.start()
                    with mock.patch(__name__ + "._get_dns_pool", return_value=pool):
                        infos, error = _bounded_getaddrinfo(
                            "recovered.example", time.monotonic() + 1)
                self.assertIsNone(error)
                self.assertEqual(infos[0][4][0], "93.184.216.34")
            finally:
                if worker is not None:
                    reader = worker.reader
                    worker.close()
                    if reader is not None:
                        self.assertFalse(reader.is_alive())
                shutil.rmtree(td, ignore_errors=True)

        def test_dns_workers_recover_after_full_saturation(self):
            release = threading.Event()
            all_entered = threading.Event()
            entered = 0
            entered_lock = threading.Lock()

            class BlockingWorker:
                def __init__(self):
                    self.recovered = False
                    self.restarts = 0

                def query(self, _host, _timeout):
                    nonlocal entered
                    if self.recovered:
                        return ["93.184.216.34"], None
                    with entered_lock:
                        entered += 1
                        if entered == DNS_MAX_OUTSTANDING:
                            all_entered.set()
                    release.wait(2)
                    raise TimeoutError("blocked")

                def start(self):
                    self.restarts += 1

                def close(self):
                    pass

            workers = [BlockingWorker() for _ in range(DNS_MAX_OUTSTANDING)]
            pool = queue.LifoQueue(maxsize=DNS_MAX_OUTSTANDING)
            for worker in workers:
                pool.put(worker)
            with mock.patch(__name__ + "._get_dns_pool", return_value=pool):
                with ThreadPoolExecutor(max_workers=DNS_MAX_OUTSTANDING) as ex:
                    futures = [ex.submit(_bounded_getaddrinfo, f"h{i}.example",
                                         time.monotonic() + 1)
                               for i in range(DNS_MAX_OUTSTANDING)]
                    self.assertTrue(all_entered.wait(1))
                    infos, error = _bounded_getaddrinfo("overflow.example",
                                                       time.monotonic() + 0.01)
                    self.assertIsNone(infos)
                    self.assertEqual(error, "dns-timeout")
                    release.set()
                    self.assertTrue(all(f.result()[1] == "dns-timeout" for f in futures))
                self.assertTrue(all(worker.restarts == 1 for worker in workers))
                for worker in workers:
                    worker.recovered = True
                infos, error = _bounded_getaddrinfo("recovered.example", time.monotonic() + 1)
            self.assertIsNone(error)
            self.assertEqual(infos[0][4][0], "93.184.216.34")

        def test_host_slot_wait_respects_deadline(self):
            sem = mock.MagicMock()
            sem.acquire.return_value = False
            with mock.patch(__name__ + ".host_semaphore", return_value=sem):
                data, meta, location = single_hop("https://example.com/x", None,
                                                  time.monotonic() + 0.01)
            self.assertIsNone(data)
            self.assertIsNone(location)
            self.assertEqual(meta["error"], "host-slot-timeout")
            self.assertLessEqual(sem.acquire.call_args.kwargs["timeout"], 0.02)

        @mock.patch.object(requests.Session, "get")
        def test_request_timeout_respects_deadline(self, mget):
            mget.return_value = self._resp(200, b'{}')
            deadline = time.monotonic() + 0.05
            data, _, _ = single_hop("https://example.com/x", None, deadline)
            self.assertEqual(data, b'{}')
            timeout = mget.call_args.kwargs["timeout"]
            self.assertLessEqual(timeout[0], 0.05)
            self.assertLessEqual(timeout[1], 0.05)

        def test_integrity_levels(self):
            self.assertEqual(_integrity_state(10, 10, 0, 0), ("strict", []))
            level, reasons = _integrity_state(10, 9, 1, 0)
            self.assertEqual(level, "degraded")
            self.assertTrue(any("stale" in reason for reason in reasons))
            level, reasons = _integrity_state(10, 9, 0, 1)
            self.assertEqual(level, "degraded")
            self.assertTrue(any("failed" in reason for reason in reasons))

        def test_publish_tolerance_thresholds(self):
            # 容差内：硬失败数量与占比同时达标
            self.assertEqual(_publish_tolerance_problems(20, 0, 1, True, "strict"), [])
            self.assertEqual(_publish_tolerance_problems(100, 0, 4, True, "strict"), [])
            self.assertEqual(_publish_tolerance_problems(77, 0, 0, True, "strict"), [])
            # 硬失败占比超标
            self.assertTrue(_publish_tolerance_problems(20, 0, 2, True, "strict"))
            self.assertTrue(_publish_tolerance_problems(10, 0, 1, True, "strict"))
            # 硬失败绝对数量超标（占比达标也不放行）
            self.assertTrue(_publish_tolerance_problems(200, 0, 5, True, "strict"))
            # stale 兜底不丢条目，限额更宽，但越线同样拒绝
            self.assertEqual(_publish_tolerance_problems(20, 5, 0, True, "strict"), [])
            self.assertTrue(_publish_tolerance_problems(20, 6, 0, True, "strict"))
            # 核心官方源与 snapshot 完整性仍是硬门槛
            self.assertTrue(_publish_tolerance_problems(20, 0, 1, False, "strict"))
            self.assertTrue(_publish_tolerance_problems(20, 0, 1, True, "degraded"))
            # 计数非法一律拒绝
            self.assertTrue(_publish_tolerance_problems(0, 0, 0, True, "strict"))
            self.assertTrue(_publish_tolerance_problems(5, 3, 3, True, "strict"))
            self.assertTrue(_publish_tolerance_problems(5, -1, 0, True, "strict"))

        def _tolerance_fixture(self, canon_items):
            """按 canon 分配条目，返回 (links, bodies, resolve_return)。"""
            core = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            bodies = {}
            index = 0
            sha_map, status = {}, {}
            for position, (canon, count) in enumerate(canon_items):
                items = []
                for _ in range(count):
                    if index == 0:
                        items.append({"factoryId": "rss", "version": 1,
                                      "arguments": {"name": "R0", "description": "", "iconUrl": "",
                                                    "searchConfig": {"searchUrl": "https://r0.com/rss"}}})
                    else:
                        items.append({"factoryId": "web-selector", "version": 2,
                                      "arguments": {"name": f"N{index}", "description": "",
                                                    "iconUrl": "",
                                                    "searchConfig": {
                                                        "searchUrl": f"https://n{index}.com"}}})
                    index += 1
                bodies[canon] = json.dumps(
                    {"exportedMediaSourceDataList": {"mediaSources": items}}).encode()
                if canon == core:
                    sha_map[canon] = canon.replace("/main/", "/" + "a" * 40 + "/")
                    status[canon] = "resolved-api"
                else:
                    sha_map[canon] = canon
                    status[canon] = "not-github"
                del position
            return bodies, (sha_map, status)

        def _run_main_once(self, bodies, resolve_return, broken=()):
            def fetch(canon, urls, cache_meta, expected=None, budget=None):
                del urls, cache_meta, expected, budget
                if canon in broken:
                    return None, {"error": "simulated-upstream-down"}
                return bodies[canon], {"url": canon, "final_url": canon}

            with mock.patch(__name__ + ".acquire_run_lock"), \
                 mock.patch(__name__ + ".resolve_commit_shas", return_value=resolve_return), \
                 mock.patch(__name__ + ".load_cache", return_value=None), \
                 mock.patch(__name__ + ".fetch_group_worker", side_effect=fetch), \
                 mock.patch(__name__ + ".save_cache", return_value=True), \
                 mock.patch(__name__ + ".MIN_OUTPUT_COUNT", 1), \
                 mock.patch("builtins.print"):
                main()

        def test_tolerated_degraded_publishes_changed_output(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            core = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            canons = [core] + [f"https://s{i}.example.com/a.json" for i in range(1, 20)]
            bodies, resolve_return = self._tolerance_fixture([(c, 5) for c in canons])
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write("\n".join(canons) + "\n")
                # 第一轮：全部 fresh → strict 发布基线
                self._run_main_once(bodies, resolve_return)
                baseline = load_json_file(os.path.join("reports", "latest.json"))
                self.assertEqual(baseline["integrity_level"], "strict")
                self.assertEqual(len(extract(load_json_file(os.path.join("dist", "all.json")))), 100)
                self.assertEqual(
                    load_json_file(os.path.join("dist", "latest.json"))["integrity_level"],
                    "strict")
                # 第二轮：1/20 上游彻底失联且无缓存兜底 → 仍在容差内，必须照常出货
                self._run_main_once(bodies, resolve_return, broken={canons[-1]})
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertEqual(report["integrity_level"], "tolerated")
                self.assertTrue(report["changed"])
                self.assertIsNone(report["aborted_reason"])
                self.assertTrue(any("publish-tolerance" in reason
                                    for reason in report["integrity_reasons"]))
                self.assertEqual(len(extract(load_json_file(os.path.join("dist", "all.json")))), 95)
                self.assertTrue(_output_dir_valid("dist"))
                self.assertFalse(os.path.exists(os.path.join("dist", ".txn-pending")))
                self.assertEqual(
                    load_json_file(os.path.join("dist", "latest.json"))["integrity_level"],
                    "tolerated")
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_degraded_beyond_tolerance_still_blocks_changed_output(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            core = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            canons = [core] + [f"https://s{i}.example.com/a.json" for i in range(1, 5)]
            # 失联源只贡献 1 条，确保删除比例不触发 count/content 熔断，
            # 从而精确验证“超出容差必须拒绝改产物”这一条门禁。
            bodies, resolve_return = self._tolerance_fixture(
                list(zip(canons, (50, 24, 24, 1, 1))))
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write("\n".join(canons) + "\n")
                self._run_main_once(bodies, resolve_return)
                self.assertEqual(len(extract(load_json_file(os.path.join("dist", "all.json")))), 100)
                before = _dir_hash("dist")
                # 1/5 缺席 = 20% > 5% 容差 → 必须拒绝覆盖
                with self.assertRaises(SystemExit):
                    self._run_main_once(bodies, resolve_return, broken={canons[-1]})
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertEqual(report["integrity_level"], "degraded")
                self.assertIn("不允许修改产物", report["aborted_reason"])
                self.assertEqual(_dir_hash("dist"), before)
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_first_generation_absolute_minimum(self):
            low = {fn: 1 for fn in OUTPUT_FILES}
            low["all.json"] = MIN_OUTPUT_COUNT - 1
            self.assertTrue(_count_guard_problems({}, low))
            low["all.json"] = MIN_OUTPUT_COUNT
            self.assertFalse(_count_guard_problems({}, low))

        def test_aborted_output_does_not_poison_cache(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            items = []
            for i in range(MIN_OUTPUT_COUNT - 1):
                fid = "rss" if i == 0 else "web-selector"
                items.append({"factoryId": fid, "version": 1 if fid == "rss" else 2,
                              "arguments": {"name": f"X{i}", "description": "", "iconUrl": "",
                                            "searchConfig": {
                                                "searchUrl":
                                                    f"https://x{i}.com"}}})
            body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": items}}).encode()
            save = mock.MagicMock()
            touch = mock.MagicMock()
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + "._recover_stale_backup", return_value=False), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: canon.replace("/main/", "/" + "a" * 40 + "/")},
                                              {canon: "resolved-api"})), \
                     mock.patch(__name__ + ".load_cache", return_value=None), \
                     mock.patch(__name__ + ".fetch_group_worker",
                                return_value=(body, {"url": canon, "final_url": canon})), \
                     mock.patch(__name__ + ".save_cache", save), \
                     mock.patch(__name__ + ".touch_cache", touch), \
                     mock.patch("builtins.print"):
                    with self.assertRaises(SystemExit):
                        main()
                save.assert_not_called()
                touch.assert_not_called()
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_report_failure_rolls_back_swapped_dist(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            pinned = canon.replace("/main/", "/" + "a" * 40 + "/")
            try:
                os.chdir(d)
                write_valid_output_dir("seed", "reportfail")
                items = extract(load_json_file(os.path.join("seed", "all.json")))
                body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": items}}).encode()
                shutil.rmtree("seed")
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                self.assertTrue(save_cache(canon, b"old-cache", {}, canon, "b" * 64, "c" * 40))
                cache_file = cache_path(canon)
                with open(cache_file, "rb") as handle:
                    old_cache = handle.read()
                real_write = _write_json_atomic

                def fail_report(path, obj):
                    if path.endswith(os.path.join("reports", "latest.json")):
                        raise OSError("injected-report-failure")
                    return real_write(path, obj)

                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: pinned}, {canon: "resolved-api"})), \
                     mock.patch(__name__ + ".fetch_group_worker",
                                return_value=(body, {"url": pinned, "final_url": pinned})), \
                     mock.patch(__name__ + ".load_cache", return_value=None), \
                     mock.patch(__name__ + "._write_json_atomic", side_effect=fail_report), \
                     mock.patch(__name__ + ".MIN_OUTPUT_COUNT", 1), \
                     mock.patch("builtins.print"):
                    with self.assertRaises(SystemExit):
                        main()
                self.assertFalse(os.path.exists("dist"))
                with open(cache_file, "rb") as handle:
                    self.assertEqual(handle.read(), old_cache)
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_marker_failure_rolls_back_and_rewrites_report(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            pinned = canon.replace("/main/", "/" + "a" * 40 + "/")
            try:
                os.chdir(d)
                write_valid_output_dir("seed", "markerfail")
                items = extract(load_json_file(os.path.join("seed", "all.json")))
                body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": items}}).encode()
                shutil.rmtree("seed")
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                real_remove = os.remove

                def fail_marker(path):
                    if str(path).endswith(".txn-pending"):
                        raise OSError("injected-marker-failure")
                    return real_remove(path)

                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: pinned}, {canon: "resolved-api"})), \
                     mock.patch(__name__ + ".fetch_group_worker",
                                return_value=(body, {"url": pinned, "final_url": pinned})), \
                     mock.patch(__name__ + ".load_cache", return_value=None), \
                     mock.patch(__name__ + ".save_cache", return_value=True), \
                     mock.patch.object(os, "remove", side_effect=fail_marker), \
                     mock.patch(__name__ + ".MIN_OUTPUT_COUNT", 1), \
                     mock.patch("builtins.print"):
                    with self.assertRaises(SystemExit):
                        main()
                self.assertFalse(os.path.exists("dist"))
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertEqual(report["transaction_status"], "aborted")
                self.assertIsNone(report["actual_dist_sha256"])
                self.assertIn("标记清理失败", report["aborted_reason"])
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_cache_failure_rolls_back_swapped_dist(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            pinned = canon.replace("/main/", "/" + "a" * 40 + "/")
            try:
                os.chdir(d)
                write_valid_output_dir("seed", "cachefail")
                items = extract(load_json_file(os.path.join("seed", "all.json")))
                body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": items}}).encode()
                shutil.rmtree("seed")
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: pinned}, {canon: "resolved-api"})), \
                     mock.patch(__name__ + ".fetch_group_worker",
                                return_value=(body, {"url": pinned, "final_url": pinned})), \
                     mock.patch(__name__ + ".load_cache", return_value=None), \
                     mock.patch(__name__ + ".save_cache", return_value=False), \
                     mock.patch(__name__ + ".MIN_OUTPUT_COUNT", 1), \
                     mock.patch("builtins.print"):
                    with self.assertRaises(SystemExit):
                        main()
                self.assertFalse(os.path.exists("dist"))
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertIn("cache 事务失败", report["aborted_reason"])
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_swap_failure_keeps_cache_unmodified(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            items = []
            for i in range(MIN_OUTPUT_COUNT):
                fid = "rss" if i == 0 else "web-selector"
                items.append({"factoryId": fid, "version": 1 if fid == "rss" else 2,
                              "arguments": {"name": f"S{i}", "description": "", "iconUrl": "",
                                            "searchConfig": {
                                                "searchUrl":
                                                    f"https://s{i}.com"}}})
            body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": items}}).encode()
            save = mock.MagicMock()
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                real_rename = os.rename

                def fail_newdir(src, dst):
                    if str(src).startswith("dist.new-") and dst == "dist":
                        raise OSError("injected-swap-failure")
                    return real_rename(src, dst)

                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: canon.replace("/main/", "/" + "a" * 40 + "/")},
                                              {canon: "resolved-api"})), \
                     mock.patch(__name__ + ".load_cache", return_value=None), \
                     mock.patch(__name__ + ".fetch_group_worker",
                                return_value=(body, {"url": canon, "final_url": canon})), \
                     mock.patch(__name__ + ".save_cache", save), \
                     mock.patch.object(os, "rename", side_effect=fail_newdir), \
                     mock.patch("builtins.print"):
                    with self.assertRaises(SystemExit):
                        main()
                save.assert_not_called()
                self.assertFalse(os.path.exists("dist"))
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertIn("原子 swap 失败", report["aborted_reason"])
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_verified_history_snapshot_is_degraded_and_cannot_commit(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            previous_sha = "a" * 40
            try:
                os.chdir(d)
                write_valid_output_dir("dist", "history")
                old_hash = _dir_hash("dist")
                old_outputs = {}
                counts = {}
                for fn in OUTPUT_FILES:
                    ms = extract(load_json_file(os.path.join("dist", fn)))
                    old_outputs[fn] = ms
                    counts[fn] = len(ms)
                with open(os.path.join("dist", "log"), "w", encoding="utf-8") as f:
                    f.write("old\n")
                with open(os.path.join("dist", "latest.json"), "w", encoding="utf-8") as f:
                    json.dump({"output_sha256": old_hash, "counts": counts,
                               "guard_anchor": _make_guard_anchor(old_outputs),
                               "source_snapshots": {canon: previous_sha},
                               "source_snapshots_created": int(time.time()),
                               "source_snapshot_methods": {canon: "resolved-api"},
                               "integrity_level": "strict"}, f)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                body = json.dumps({"exportedMediaSourceDataList": {
                    "mediaSources": old_outputs["all.json"]}}).encode()
                fetcher = mock.MagicMock(return_value=(body, {"url": canon, "final_url": canon}))
                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: canon},
                                              {canon: "snapshot-unresolved:api-error:ref-service-timeout"})), \
                     mock.patch(__name__ + ".fetch_group_worker", fetcher), \
                     mock.patch(__name__ + ".load_cache", return_value=None), \
                     mock.patch(__name__ + ".MIN_OUTPUT_COUNT", 1), \
                     mock.patch("builtins.print"):
                    main()
                fetcher.assert_not_called()
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertEqual(report["integrity_level"], "degraded")
                self.assertFalse(report["changed"])
                self.assertEqual(_dir_hash("dist"), old_hash)
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_unresolved_github_snapshot_aborts_before_fetch(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/o/r/main/x.json"
            fetcher = mock.MagicMock()
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: canon},
                                              {canon: "snapshot-unresolved:api-error:ref-service-timeout"})), \
                     mock.patch(__name__ + ".fetch_group_worker", fetcher), \
                     mock.patch("builtins.print"):
                    with self.assertRaises(SystemExit):
                        main()
                fetcher.assert_not_called()
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertIn("snapshot 解析失败", report["aborted_reason"])
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_early_abort_report_failure_falls_back_to_stderr(self):
            import contextlib
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            stderr = io.StringIO()
            stdout = io.StringIO()
            try:
                os.chdir(d)
                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + "._write_json_atomic",
                                side_effect=OSError("read-only-report")), \
                     contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
                    with self.assertRaises(SystemExit):
                        main()
                self.assertIn("report_write_error", stderr.getvalue())
                self.assertIn("上游链接读取失败", stderr.getvalue())
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_unique_source_limit_before_network(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            resolve = mock.MagicMock()
            try:
                os.chdir(d)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    for i in range(MAX_UNIQUE_SOURCES + 1):
                        f.write(f"https://raw.githubusercontent.com/o{i}/r/main/x.json\n")
                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + "._recover_stale_backup", return_value=False), \
                     mock.patch(__name__ + ".resolve_commit_shas", resolve), \
                     mock.patch("builtins.print"):
                    with self.assertRaises(SystemExit):
                        main()
                resolve.assert_not_called()
                self.assertFalse(os.path.exists("dist"))
                report = load_json_file(os.path.join("reports", "latest.json"))
                self.assertEqual(report["phase"], "startup")
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_total_input_budget_is_enforced_before_each_read(self):
            class Raw:
                def __init__(self, data):
                    self.data = data
                    self.reads = 0

                def read(self, amount, decode_content=True):
                    self.reads += 1
                    chunk, self.data = self.data[:amount], self.data[amount:]
                    return chunk

            class Response:
                def __init__(self, data):
                    self.raw = Raw(data)

            budget = _InputBudget(6)
            first = Response(b"abcd")
            self.assertEqual(b"".join(_iter_response_chunks(
                first, time.monotonic() + 1, budget)), b"abcd")
            self.assertEqual(budget.totals(), (0, 4))
            second = Response(b"efgh")
            with self.assertRaises(_InputBudgetExceeded):
                b"".join(_iter_response_chunks(second, time.monotonic() + 1, budget))
            self.assertEqual(budget.totals(), (0, 6))
            self.assertEqual(second.raw.reads, 1)
            third = Response(b"z")
            with self.assertRaises(_InputBudgetExceeded):
                next(_iter_response_chunks(third, time.monotonic() + 1, budget))
            self.assertEqual(third.raw.reads, 0)

        def test_304_cache_bytes_are_not_charged_as_network(self):
            budget = _InputBudget(10)
            self.assertTrue(budget.reserve_cache(6))
            self.assertEqual(budget.totals(), (6, 0))
            self.assertEqual(budget.claim_network(4), 4)
            self.assertEqual(budget.totals(), (6, 4))

        def test_invalid_old_dist_does_not_block_regeneration(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            canon = "https://raw.githubusercontent.com/MajoSissi/animeko-source/main/dist/all.json"
            items = []
            for i in range(MIN_OUTPUT_COUNT):
                fid = "rss" if i == 0 else "web-selector"
                items.append({"factoryId": fid, "version": 1 if fid == "rss" else 2,
                              "arguments": {"name": f"N{i}", "description": "", "iconUrl": "",
                                            "searchConfig": {
                                                "searchUrl":
                                                    f"https://n{i}.com"}}})
            body = json.dumps({"exportedMediaSourceDataList": {"mediaSources": items}}).encode()
            try:
                os.chdir(d)
                os.makedirs("dist")
                for fn in OUTPUT_FILES:
                    with open(os.path.join("dist", fn), "w", encoding="utf-8") as f:
                        json.dump({"exportedMediaSourceDataList": {"mediaSources": [fn] * 500}}, f)
                with open("all_animeko_links.txt", "w", encoding="utf-8") as f:
                    f.write(canon + "\n")
                with mock.patch(__name__ + ".acquire_run_lock"), \
                     mock.patch(__name__ + ".resolve_commit_shas",
                                return_value=({canon: canon.replace("/main/", "/" + "a" * 40 + "/")},
                                              {canon: "resolved-api"})), \
                     mock.patch(__name__ + ".load_cache", return_value=None), \
                     mock.patch(__name__ + ".fetch_group_worker",
                                return_value=(body, {"url": canon, "final_url": canon})), \
                     mock.patch(__name__ + ".save_cache"), \
                     mock.patch("builtins.print"):
                    main()
                restored = extract(load_json_file(os.path.join("dist", "all.json")))
                self.assertEqual(len(restored), MIN_OUTPUT_COUNT)
                self.assertTrue(_output_dir_valid("dist"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_rollback_dist_swap_restores_backup(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                os.makedirs("dist")
                with open(os.path.join("dist", "current"), "w", encoding="utf-8") as f:
                    f.write("new")
                os.makedirs("dist.bak-1")
                with open(os.path.join("dist.bak-1", "current"), "w", encoding="utf-8") as f:
                    f.write("old")
                self.assertTrue(_rollback_dist_swap("dist.bak-1", True))
                with open(os.path.join("dist", "current"), encoding="utf-8") as f:
                    self.assertEqual(f.read(), "old")
                self.assertFalse(os.path.lexists("dist.bak-1"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_rollback_dist_swap_reports_restore_failure(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                os.makedirs("dist")
                os.makedirs("dist.bak-1")
                real_rename = os.rename

                def fail_restore(src, dst):
                    if src == "dist.bak-1" and dst == "dist":
                        raise OSError("blocked")
                    return real_rename(src, dst)

                with mock.patch("os.rename", side_effect=fail_restore):
                    self.assertFalse(_rollback_dist_swap("dist.bak-1", True))
                self.assertFalse(os.path.lexists("dist"))
                self.assertTrue(os.path.isdir("dist.bak-1"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_recover_ignores_schema_invalid_backup(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                os.makedirs("dist.bak-1")
                for fn in OUTPUT_FILES:
                    with open(os.path.join("dist.bak-1", fn), "w", encoding="utf-8") as f:
                        json.dump({"exportedMediaSourceDataList": {"mediaSources": [fn]}}, f)
                with mock.patch("builtins.print"):
                    _recover_stale_backup()
                self.assertFalse(os.path.exists("dist"))
                self.assertTrue(os.path.exists("dist.bak-1"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

        def test_recover_replaces_corrupt_complete_dist(self):
            import tempfile
            d = tempfile.mkdtemp()
            cwd = os.getcwd()
            try:
                os.chdir(d)
                os.makedirs("dist")
                for fn in OUTPUT_FILES:
                    with open(os.path.join("dist", fn), "w", encoding="utf-8") as f:
                        f.write("not-json")
                write_valid_output_dir("dist.bak-1", "backup")
                with mock.patch("builtins.print"):
                    _recover_stale_backup()
                restored = extract(load_json_file(os.path.join("dist", OUTPUT_FILES[0])))
                self.assertEqual(restored[0]["arguments"]["name"], "Wbackup")
                self.assertFalse(os.path.exists("dist.bak-1"))
            finally:
                os.chdir(cwd)
                shutil.rmtree(d, ignore_errors=True)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(T)
    print(f"selftests: {suite.countTestCases()}")
    runner = unittest.TextTestRunner(verbosity=1)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--test":
        run_selftests()
    elif len(sys.argv) == 2 and sys.argv[1] == "--validate":
        size_problems = _output_size_problems("dist")
        if size_problems:
            print("❌ 产物文件过大：", size_problems)
            sys.exit(1)
        out = {}
        try:
            for fn in OUTPUT_FILES:
                p = os.path.join("dist", fn)
                if os.path.exists(p):
                    out[fn] = load_json_file(p)["exportedMediaSourceDataList"]["mediaSources"]
        except Exception as exc:
            print(f"❌ 产物读取失败: {type(exc).__name__}: {exc}")
            sys.exit(1)
        missing = [fn for fn in OUTPUT_FILES if fn not in out]
        if missing:
            print("❌ 缺少产物:", missing)
            sys.exit(1)
        try:
            problems, regex_mode = validate_outputs(out)
        except Exception as exc:
            print(f"❌ 产物校验异常: {type(exc).__name__}: {exc}")
            sys.exit(1)
        if problems:
            print("❌ 校验失败：")
            for p_ in problems[:30]:
                print("  -", p_)
            sys.exit(1)
        print(f"✅ 校验通过（正则模式: {regex_mode}）")
    elif len(sys.argv) > 1:
        print(f"未知参数: {sys.argv[1]}", file=sys.stderr)
        sys.exit(2)
    else:
        main()
