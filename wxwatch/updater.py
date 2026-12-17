"""应用内轻量更新检查：查询 GitHub Latest Release，供 Windows / Linux / macOS 界面共用。

- 纯标准库实现（urllib.request + json），零额外依赖；
- 默认只在后台线程按需调用，超时短（默认 6 秒），网络不可用时静默返回 None，不影响离线使用；
- 设置环境变量 WECHAT_EXPORT_OFFLINE=1 或 WXWATCH_NO_UPDATE_CHECK=1 时跳过联网检查。
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from dataclasses import dataclass

from wxwatch import __version__

GITHUB_REPO = "esaowandyacob/WeChat-outputer"
LATEST_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases/latest"

_VER_NUM_RE = re.compile(r"\d+")


@dataclass(frozen=True)
class UpdateInfo:
    current_version: str
    latest_version: str
    tag_name: str
    release_name: str
    html_url: str
    body: str
    has_update: bool


def parse_version_tuple(version: str) -> tuple[int, ...]:
    """将形如 'v1.2.0' / '1.2.0-beta.1' 的版本字符串解析为可比较的整数元组。"""
    s = (version or "").strip().lstrip("vV")
    core = s.split("-", 1)[0].split("+", 1)[0]
    nums = [int(n) for n in _VER_NUM_RE.findall(core)]
    return tuple(nums) if nums else (0,)


def is_newer_version(latest: str, current: str = __version__) -> bool:
    """判断 latest 是否严格高于 current。"""
    a = parse_version_tuple(latest)
    b = parse_version_tuple(current)
    max_len = max(len(a), len(b))
    a_pad = a + (0,) * (max_len - len(a))
    b_pad = b + (0,) * (max_len - len(b))
    if a_pad != b_pad:
        return a_pad > b_pad
    # 主版本号相同时，正式版高于预发布版（如 1.2.0 > 1.2.0-rc1）
    latest_pre = "-" in latest.strip()
    current_pre = "-" in current.strip()
    return current_pre and not latest_pre


def check_for_updates(
    current_version: str = __version__,
    *,
    api_url: str = LATEST_RELEASE_API,
    timeout: float = 6.0,
    ignore_offline_env: bool = False,
) -> UpdateInfo | None:
    """查询 GitHub 最新 Release。离线或请求失败时返回 None。"""
    if not ignore_offline_env and (
        os.environ.get("WECHAT_EXPORT_OFFLINE")
        or os.environ.get("WXWATCH_NO_UPDATE_CHECK")
    ):
        return None
    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"wxwatch/{current_version}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
    except Exception:
        return None

    if not isinstance(payload, dict):
        return None
    tag_name = str(payload.get("tag_name") or "").strip()
    if not tag_name:
        return None
    latest_ver = tag_name.lstrip("vV")
    release_name = str(payload.get("name") or tag_name).strip()
    html_url = str(payload.get("html_url") or RELEASES_PAGE_URL).strip()
    body = str(payload.get("body") or "").strip()
    return UpdateInfo(
        current_version=current_version.lstrip("vV"),
        latest_version=latest_ver,
        tag_name=tag_name,
        release_name=release_name,
        html_url=html_url,
        body=body,
        has_update=is_newer_version(latest_ver, current_version),
    )
