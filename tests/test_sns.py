"""P2 朋友圈解析与导出单元测试：覆盖代理对 XML 清洗、负数 uint64 tid 排序、二进制 pack_info_buf 容错、
v3_...@stranger 陌生人真实昵称恢复、CDN 联网下载 + ISAAC64 解密（整图 & 视频前 128KB）、
真实朋友圈时间线卡片 UI、进度条与成功/失败弹窗回调。"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import struct
import threading
import urllib.parse
from pathlib import Path

import pytest
import zstandard as zstd
from Crypto.Cipher import AES
from Crypto.Util import Padding

from wxwatch.imagedat import V1_KEY, V1_MAGIC
from wxwatch.sns import (
    SnsParser,
    build_sns_cdn_url,
    export_moments_to_dir,
    isaac64_decrypt_media,
    isaac64_keystream,
    parse_sns_xml,
    resolve_or_fetch_sns_media,
    sanitize_sns_xml,
)

JPEG_SAMPLE = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00sns-img-body\xff\xd9"
MP4_SAMPLE = b"\x00\x00\x00\x1cftypmp42\x00\x00\x00\x01mp42isom" + (b"video-frame-bytes-" * 9000)


def _encode_v1_dat(plain: bytes) -> bytes:
    return (
        V1_MAGIC
        + struct.pack("<II", len(plain), 0)
        + b"\x00"
        + AES.new(V1_KEY, AES.MODE_ECB).encrypt(Padding.pad(plain, 16))
    )


def _encrypt_isaac64(plain: bytes, key: int, *, prefix_only: int | None = None) -> bytes:
    n = len(plain) if prefix_only is None else min(len(plain), prefix_only)
    ks = isaac64_keystream(key, n)
    enc = (int.from_bytes(plain[:n], "big") ^ int.from_bytes(ks, "big")).to_bytes(n, "big")
    return enc + plain[n:]


def test_isaac64_cdn_download_and_stranger_nickname_resolution(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("WECHAT_EXPORT_OFFLINE", raising=False)
    img_key_seed = 16475994240874345386
    vid_key_seed = 2142785532

    enc_jpeg = _encrypt_isaac64(JPEG_SAMPLE, img_key_seed)
    assert not enc_jpeg.startswith(b"\xff\xd8")
    assert isaac64_decrypt_media(enc_jpeg, img_key_seed, is_video=False) == JPEG_SAMPLE

    # 视频超过 128KB，仅加密前 131072 字节
    assert len(MP4_SAMPLE) > 140000
    enc_mp4 = _encrypt_isaac64(MP4_SAMPLE, vid_key_seed, prefix_only=131072)
    assert enc_mp4[4:8] != b"ftyp"
    assert isaac64_decrypt_media(enc_mp4, vid_key_seed, is_video=True) == MP4_SAMPLE

    # 启动本地模拟腾讯朋友圈 CDN HTTP 服务，强制校验 ?token=...&idx=... 参数
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            sp = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(sp.query)
            if sp.path == "/mmsns/photo/0":
                if qs.get("token") != ["WSEN_TOK_88"] or qs.get("idx") != ["1"]:
                    self.send_response(400)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.end_headers()
                self.wfile.write(enc_jpeg)
            elif sp.path == "/mmsns/video/0":
                self.send_response(200)
                self.send_header("Content-Type", "video/mp4")
                self.end_headers()
                self.wfile.write(enc_mp4)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base_img_url = f"http://127.0.0.1:{port}/mmsns/photo/0"
        full_img_url = build_sns_cdn_url(base_img_url, "WSEN_TOK_88", "1")
        assert "token=WSEN_TOK_88" in full_img_url and "idx=1" in full_img_url

        cache_dir = tmp_path / ".snscache"
        img_file = resolve_or_fetch_sns_media(
            "feed_100",
            0,
            {
                "id": "m1",
                "media_type": "image",
                "url": base_img_url,
                "full_url": full_img_url,
                "url_key": img_key_seed,
            },
            cache_dir,
            kind="full",
            allow_network=True,
        )
        assert img_file is not None and img_file.read_bytes() == JPEG_SAMPLE

        vid_file = resolve_or_fetch_sns_media(
            "feed_101",
            0,
            {
                "id": "m2",
                "media_type": "video",
                "url": f"http://127.0.0.1:{port}/mmsns/video/0",
                "full_url": f"http://127.0.0.1:{port}/mmsns/video/0",
                "url_key": vid_key_seed,
            },
            cache_dir,
            kind="full",
            allow_network=True,
        )
        assert vid_file is not None and vid_file.read_bytes() == MP4_SAMPLE
    finally:
        server.shutdown()
        server.server_close()

    # 验证 v3_...@stranger 陌生人动态：当 Parser.display_name 原样回退长 ID 时，绝不覆盖 XML 内的真实昵称
    stranger_id = (
        "v3_020b3826fd03010000000000f5b2367e6c4591000000501ea9a3dba12f95f6b60a0536"
        "a1adb68bb4d2cf560386798afb5988666c33a30f20899006ab9aa336edf59d6450@stranger"
    )
    stranger_xml = (
        "<SnsDataItem><TimelineObject>"
        f"<id>1500001</id><username>{stranger_id}</username><nickname>Zora.L💫</nickname>"
        "<createTime>1767081600</createTime><contentDesc>陌生人可见动态</contentDesc>"
        "<ContentObject><type>2</type></ContentObject></TimelineObject></SnsDataItem>"
    )
    parsed_stranger = parse_sns_xml(
        stranger_xml,
        tid=-3615248622437592502,
        fallback_username=stranger_id,
        name_resolver=lambda u: u,  # 模拟 Parser.display_name 未命中联系人时原样返回 username
    )
    assert parsed_stranger is not None
    assert parsed_stranger["display_name"] == "Zora.L💫"
    assert "v3_" not in parsed_stranger["display_name"]


def test_sanitize_and_parse_sns_xml_with_surrogates_and_livephoto():
    raw_xml = (
        "<SnsDataItem>"
        "<TimelineObject>"
        "<id>15087119861359325730</id>"
        "<username>wxid_alice</username>"
        "<createTime>1767081600</createTime>"
        "<contentDesc>周末好心情 &#55357;&#56832;&#1;&#x1f;</contentDesc>"
        '<location city="上海" poiName="外滩"/>'
        "<ContentObject><type>54</type>"
        "<mediaList><media>"
        "<id>15087119862089658909</id><type>2</type>"
        '<url md5="aabbccddeeff00112233445566778899" token="tok123" enc_idx="1" key="9988">http://shmmsns.qpic.cn/mmsns/abc/0</url>'
        "<LivePhoto><liveMedia><id>15087119862089658910</id><type>6</type>"
        '<url md5="f815543033b9cb78dcc971d8a0afaefd">http://shmmsns.qpic.cn/mmsns/vid/0</url>'
        '<size totalSize="399591" width="1080" height="1920"/>'
        "<videoDuration>2.8</videoDuration>"
        "</liveMedia></LivePhoto>"
        "</media></mediaList>"
        "</ContentObject>"
        "</TimelineObject>"
        "<LocalExtraInfo>"
        "<nickname>Alice</nickname>"
        "<like_user_list><user_comment><username>wxid_bob</username><nickname>Bob</nickname></user_comment></like_user_list>"
        "<comment_user_list>"
        "<user_comment><username>wxid_bob</username><nickname>Bob</nickname><content>真好看！</content><create_time>1767081700</create_time></user_comment>"
        "<user_comment><b_deleted>1</b_deleted><username>wxid_bob</username><content>已删评论</content></user_comment>"
        "</comment_user_list>"
        "</LocalExtraInfo>"
        "</SnsDataItem>"
    )
    cleaned = sanitize_sns_xml(raw_xml)
    assert "😀" in cleaned
    assert "&#1;" not in cleaned

    item = parse_sns_xml(
        raw_xml,
        tid=-3359624212350225886,
        name_resolver=lambda u: {"wxid_alice": "爱丽丝备注", "wxid_bob": "鲍勃备注"}.get(u),
    )
    assert item is not None
    assert item["feed_id"] == "15087119861359325730"
    assert item["display_name"] == "爱丽丝备注"
    assert "周末好心情 😀" in item["content"]
    assert item["location"] == "上海 · 外滩"
    assert item["type"] == "live_photo"
    assert len(item["media"]) == 2
    assert item["media"][0]["url_key"] == "9988"
    assert "idx=1" in item["media"][0]["full_url"]
    assert item["media"][1]["media_type"] == "video"
    assert item["media"][1]["is_live_photo"] is True
    assert [lk["display_name"] for lk in item["likes"]] == ["鲍勃备注"]
    assert len(item["comments"]) == 1
    assert item["comments"][0]["content"] == "真好看！"


def test_encrypted_sns_db_filter_export_and_moments_feed_gui(tmp_path: Path):
    sqlcipher = pytest.importorskip("sqlcipher3")
    sc_sqlite = sqlcipher.dbapi2

    key_hex = "55" * 31 + "66"
    acct_root = tmp_path / "xwechat_files" / "wxid_me_01"
    ds = acct_root / "db_storage"
    (ds / "sns").mkdir(parents=True)
    (ds / "contact").mkdir(parents=True)
    (ds / "session").mkdir(parents=True)

    img_md5 = "61a6b0f6fe505d924404245e0c352ee0"
    img_cache = acct_root / "cache" / "2026-12" / "Sns" / "Img" / img_md5[:2] / img_md5[2:]
    img_cache.parent.mkdir(parents=True)
    img_cache.write_bytes(_encode_v1_dat(JPEG_SAMPLE))

    vid_md5 = hashlib.md5(MP4_SAMPLE).hexdigest()
    vid_cache = acct_root / "cache" / "2026-12" / "Sns" / "Video" / "e4" / ("8" * 30 + ".mp4")
    vid_cache.parent.mkdir(parents=True)
    vid_cache.write_bytes(MP4_SAMPLE)

    stranger_u = "v3_020b3826fd03010000000000f5b2367e6c4591000000501ea9a3dba12f95f6b6@stranger"

    def _make_db(path: Path, stmts: list[tuple[str, tuple]]):
        c = sc_sqlite.connect(str(path))
        c.execute(f"PRAGMA key=\"x'{key_hex}'\"")
        c.execute("PRAGMA journal_mode=WAL")
        for sql, params in stmts:
            c.execute(sql, params)
        c.commit()
        c.close()

    _make_db(
        ds / "contact" / "contact.db",
        [
            (
                "CREATE TABLE contact (id INTEGER PRIMARY KEY, username TEXT, alias TEXT,"
                " encrypt_username TEXT, remark TEXT, nick_name TEXT)",
                (),
            ),
            ("INSERT INTO contact VALUES (1, 'wxid_alice', 'a', '', '爱丽丝', 'Alice')", ()),
            ("INSERT INTO contact VALUES (2, 'wxid_bob', 'b', '', '鲍勃', 'Bob')", ()),
        ],
    )
    _make_db(
        ds / "session" / "session.db",
        [
            (
                "CREATE TABLE SessionTable (username TEXT, type INTEGER, unread_count INTEGER,"
                " summary TEXT, last_timestamp INTEGER, last_msg_sender TEXT,"
                " last_sender_display_name TEXT, is_hidden INTEGER)",
                (),
            ),
        ],
    )

    utid_1 = (1 << 63) + 100
    utid_2 = (1 << 63) + 200
    utid_3 = (1 << 63) + 300
    tid_1 = utid_1 - (1 << 64)
    tid_2 = utid_2 - (1 << 64)
    tid_3 = utid_3 - (1 << 64)

    xml_1 = (
        f"<SnsDataItem><TimelineObject><id>{utid_1}</id><username>{stranger_u}</username>"
        "<nickname>顶呱呱</nickname>"
        "<createTime>1763184000</createTime><contentDesc>十一月的秋天</contentDesc>"
        "<ContentObject><type>2</type></ContentObject></TimelineObject></SnsDataItem>"
    )
    xml_2 = zstd.ZstdCompressor().compress(
        (
            f"<SnsDataItem><TimelineObject><id>{utid_2}</id><username>wxid_alice</username>"
            "<createTime>1766208000</createTime><contentDesc>十二月滑雪照片 &#55356;&#57282;</contentDesc>"
            "<ContentObject><type>1</type><mediaList><media><id>9001</id><type>2</type>"
            f'<url md5="{img_md5}">http://shmmsns.qpic.cn/mmsns/1/0</url>'
            "</media></mediaList></ContentObject></TimelineObject></SnsDataItem>"
        ).encode("utf-8")
    )
    xml_3 = (
        f"<SnsDataItem><TimelineObject><id>{utid_3}</id><username>wxid_bob</username>"
        "<createTime>1766640000</createTime><contentDesc>圣诞节短视频</contentDesc>"
        "<ContentObject><type>15</type><mediaList><media><id>9002</id><type>6</type>"
        f'<url md5="{vid_md5}">http://shmmsns.qpic.cn/mmsns/2/0</url>'
        "</media></mediaList></ContentObject></TimelineObject></SnsDataItem>"
    )
    bad_protobuf = b"\x0a\x11\x08\xfe\xa5\xd4\xfa\xb9\xd0\xa4\xb0\xd1\x01\xff\xfe"

    _make_db(
        ds / "sns" / "sns.db",
        [
            ("CREATE TABLE SnsTimeLine(tid INTEGER PRIMARY KEY DESC, user_name TEXT, content TEXT, pack_info_buf TEXT)", ()),
            ("INSERT INTO SnsTimeLine VALUES (?, ?, ?, ?)", (tid_1, stranger_u, xml_1, bad_protobuf)),
            ("INSERT INTO SnsTimeLine VALUES (?, ?, ?, ?)", (tid_2, "wxid_alice", xml_2, bad_protobuf)),
            ("INSERT INTO SnsTimeLine VALUES (?, ?, ?, ?)", (tid_3, "wxid_bob", xml_3, bad_protobuf)),
            (
                "CREATE TABLE SnsMessage_tmp3 (local_id INTEGER, create_time INTEGER, type INTEGER, feed_id INTEGER,"
                " from_username TEXT, from_nickname TEXT, to_username TEXT, to_nickname TEXT, content TEXT, del_status INTEGER)",
                (),
            ),
            ("INSERT INTO SnsMessage_tmp3 VALUES (1, 1766208100, 2, ?, 'wxid_bob', 'Bob', '', '', '雪景太赞了', 0)", (tid_2,)),
        ],
    )

    from wxwatch.decryptor import Decryptor
    from wxwatch.parser import Parser

    keys = {
        "contact/contact.db": {"key": key_hex},
        "session/session.db": {"key": key_hex},
        "sns/sns.db": {"key": key_hex},
    }
    dec = Decryptor(ds, keys, tmp_path / "mirror")
    parser = Parser(dec, acct_root)
    sp = SnsParser(dec, parser, acct_root)

    # 验证 authors 列表已为 v3_...@stranger 提取出 XML 真实昵称 "顶呱呱"，不含 v3_ 乱码
    authors = sp.authors()
    by_u = {a["username"]: a["display_name"] for a in authors}
    assert by_u["wxid_alice"] == "爱丽丝"
    assert by_u["wxid_bob"] == "鲍勃"
    assert by_u[stranger_u] == "顶呱呱"

    dec_all = list(sp.iter_moments(start_ts=1764547200))
    assert len(dec_all) == 2

    progress_steps: list[tuple[int, int]] = []
    html_res = export_moments_to_dir(
        dec_all,
        tmp_path / "exp_html",
        fmt="html",
        allow_network=False,
        cache_dir=tmp_path / "snscache",
        on_media_progress=lambda d, t: progress_steps.append((d, t)),
    )
    assert html_res["feed_count"] == 2
    assert html_res["media_count"] == 2
    assert progress_steps and progress_steps[-1] == (2, 2)
    html_text = html_res["out_file"].read_text(encoding="utf-8")
    assert "十二月滑雪照片" in html_text
    assert "圣诞节短视频" in html_text
    assert "雪景太赞了" in html_text

    # GUI MomentsPage 真实朋友圈时间线卡片流 + 进度条 + 导出完成结果通知验证
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    QtCore = pytest.importorskip("PySide6.QtCore")
    from wxwatch.gui.backend import Backend
    from wxwatch.gui.page_moments import MomentsPage

    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    backend = object.__new__(Backend)
    backend.db_storage = ds
    backend.dec = dec
    backend.parser = parser
    backend._img_keys = (None, None)
    backend._sns_cache_dir = tmp_path / "gui_snscache"

    class _StubMain:
        pass

    stub = _StubMain()
    stub.backend = backend

    page = MomentsPage(stub)
    page.on_show()
    timer = QtCore.QElapsedTimer()
    timer.start()
    while (page.author_list.count() < 3 or page.card_count < 3) and timer.elapsed() < 4000:
        app.processEvents()
    assert page.author_list.count() == 3
    assert page.card_count == 3

    # 勾选陌生人 "顶呱呱"，验证导出的 HTML 用户栏是 "顶呱呱" 而不是 v3_...@stranger，且进度条与结果弹窗数据就绪
    for idx in range(page.author_list.count()):
        it = page.author_list.item(idx)
        if it.data(QtCore.Qt.ItemDataRole.UserRole) == stranger_u:
            it.setCheckState(QtCore.Qt.CheckState.Checked)
    gui_out = tmp_path / "gui_moments_out"
    page.out_edit.setText(str(gui_out))
    page.start_export()
    timer.restart()
    while page._export_worker and page._export_worker.isRunning() and timer.elapsed() < 5000:
        app.processEvents()
    app.processEvents()

    assert page.progress_bar.value() == 100
    assert page._last_export_dialog is not None
    assert page._last_export_dialog["success"] is True
    out_html = (gui_out / "moments.html").read_text(encoding="utf-8")
    assert "用户：顶呱呱" in out_html
    assert "v3_020b" not in out_html
    assert "十一月的秋天" in out_html

    page.on_close()
    page.close()
    page.deleteLater()
    app.processEvents()


def test_full_vs_thumb_isolation_link_finder_cards_livephoto_click_and_emojis(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("WECHAT_EXPORT_OFFLINE", raising=False)
    from wxwatch.emoji import render_wechat_text_html, replace_wechat_text_emojis

    # 1. 验证微信内置 [表情] 渲染（不再残留 [烟花] / [旺柴] / [微笑] 方括号文本）
    plain_em = replace_wechat_text_emojis("新年快乐[烟花][旺柴][微笑]普通[非表情词]")
    assert "[烟花]" not in plain_em and "[旺柴]" not in plain_em and "[微笑]" not in plain_em
    assert "[非表情词]" in plain_em
    html_em = render_wechat_text_html("庆祝一下[烟花][破涕为笑]")
    assert "[烟花]" not in html_em or "data:image/png;base64," in html_em

    # 2. 验证缩略图缓存 thm_ 与高清原图 img_ 严格隔离：先下 thumb 再取 full 必须命中高清大图而非模糊小图
    small_thumb = JPEG_SAMPLE
    big_full = JPEG_SAMPLE[:-2] + (b"HD_PAYLOAD" * 400) + b"\xff\xd9"

    class _DualHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if "/expired/0" in self.path:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.end_headers()
            if "/150" in self.path:
                self.wfile.write(small_thumb)
            else:
                self.wfile.write(big_full)

        def log_message(self, format, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DualHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cdir = tmp_path / "dual_cache"
        med_entry = {
            "id": "m_hd",
            "media_type": "image",
            "url": f"http://127.0.0.1:{port}/mmsns/pic/0",
            "full_url": f"http://127.0.0.1:{port}/mmsns/pic/0",
            "url_key": 0,
            "thumb_url": f"http://127.0.0.1:{port}/mmsns/pic/150",
            "full_thumb_url": f"http://127.0.0.1:{port}/mmsns/pic/150",
            "thumb_key": 0,
        }
        p_thm = resolve_or_fetch_sns_media("f_hd", 0, med_entry, cdir, kind="thumb", allow_network=True)
        p_full = resolve_or_fetch_sns_media("f_hd", 0, med_entry, cdir, kind="full", allow_network=True)
        assert p_thm is not None and p_thm.read_bytes() == small_thumb
        assert p_full is not None and p_full.read_bytes() == big_full
        assert len(p_full.read_bytes()) > len(p_thm.read_bytes())

        # 当原图已在微信 CDN 404 过期淘汰时，kind="full" 优雅回退返回保留的 thm_ 图片（不报错扑空，也不污染 img_ 缓存）
        exp_med = {
            "id": "m_exp",
            "media_type": "image",
            "url": f"http://127.0.0.1:{port}/mmsns/expired/0",
            "full_url": f"http://127.0.0.1:{port}/mmsns/expired/0",
            "url_key": 0,
            "thumb_url": f"http://127.0.0.1:{port}/mmsns/expired/150",
            "full_thumb_url": f"http://127.0.0.1:{port}/mmsns/expired/150",
            "thumb_key": 0,
        }
        p_exp = resolve_or_fetch_sns_media("f_exp", 0, exp_med, cdir, kind="full", allow_network=True)
        assert p_exp is not None and p_exp.name.startswith("thm_") and p_exp.read_bytes() == small_thumb
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. 验证公众号链接（card_kind == 'link_card'）与视频号（card_kind == 'finder_card'）结构化解析与一体式 HTML 渲染
    link_xml = (
        "<SnsDataItem><TimelineObject><id>8001</id><username>wxid_a</username><createTime>1767080000</createTime>"
        "<contentDesc>推荐好文[烟花]</contentDesc><sourceNickName>技术公众号</sourceNickName>"
        "<ContentObject><type>3</type><title>深度解析系统架构</title>"
        "<contentUrl>https://mp.weixin.qq.com/s/demo123</contentUrl>"
        "<mediaList><media><id>91</id><type>2</type><thumb>http://example.com/t.jpg</thumb><url>http://example.com/u.jpg</url></media></mediaList>"
        "</ContentObject></TimelineObject></SnsDataItem>"
    )
    finder_xml = (
        "<SnsDataItem><TimelineObject><id>8002</id><username>wxid_b</username><createTime>1767080100</createTime>"
        "<ContentObject><type>28</type><title>当前微信版本不支持展示该内容，请升级至最新版本。</title>"
        "<mediaList/>"
        "<finderFeed><objectId>99001</objectId><nickname>摄影频道</nickname><desc>日落延时摄影[旺柴]</desc>"
        "<mediaList><media><mediaType>4</mediaType>"
        "<url>https://finder.video.qq.com/stodownload?encfilekey=abc</url>"
        "<coverUrl>https://finder.video.qq.com/cover.jpg</coverUrl>"
        "</media></mediaList></finderFeed></ContentObject></TimelineObject></SnsDataItem>"
    )
    link_feed = parse_sns_xml(link_xml, tid=8001)
    finder_feed = parse_sns_xml(finder_xml, tid=8002)
    assert link_feed is not None and link_feed["card_kind"] == "link_card"
    assert link_feed["media"][0]["role"] == "link_cover"
    assert finder_feed is not None and finder_feed["card_kind"] == "finder_card"
    # 过滤掉 '当前微信版本不支持...' 占位废话标题
    assert "当前微信版本不支持" not in finder_feed["title"]
    assert finder_feed["finder"]["nickname"] == "摄影频道"
    assert finder_feed["media"][0]["role"] == "finder_cover"

    exp = export_moments_to_dir([link_feed, finder_feed], tmp_path / "cards_html", fmt="html", include_media=False)
    rendered_html = exp["out_file"].read_text(encoding="utf-8")
    assert "class='link-card'" in rendered_html
    assert "深度解析系统架构" in rendered_html
    assert "当前微信版本不支持" not in rendered_html

    # 4. 验证 GUI MomentCardWidget 点击实况照片（LivePhoto）格子时触发的是实况视频（is_live_photo=True）而非静态图
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    QtWidgets = pytest.importorskip("PySide6.QtWidgets")
    from wxwatch.gui.page_moments import MomentCardWidget

    _app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    live_feed = {
        "feed_id": "8003",
        "username": "wxid_c",
        "display_name": "测试实况",
        "type_label": "实况图文",
        "card_kind": "timeline_media",
        "content": "实况测试[烟花]",
        "time": "2026-12-30 18:00:00",
        "media": [
            {"id": "s1", "media_type": "image", "has_live_video": True},
            {"id": "s1_live", "media_type": "video", "is_live_photo": True},
        ],
        "likes": [],
        "comments": [],
    }
    opened: list[tuple[str, int, dict, object]] = []
    card = MomentCardWidget(
        live_feed,
        lambda fid, idx, med, **kw: opened.append((fid, idx, med, kw.get("fallback"))),
    )
    assert len(card.media_tiles) == 1
    card.media_tiles[0].clicked.emit()
    assert len(opened) == 1
    assert opened[0][1] == 1 and opened[0][2]["is_live_photo"] is True
    assert opened[0][3] is not None and opened[0][3][0] == 0
    card.deleteLater()

    # 5. 回归验证：url_key 超过有符号 int64 上限 (> 2^63 - 1) 穿过 Qt 跨线程 QueuedConnection 后，
    #    点击图片仍须完整保留 64 位无符号密钥并解出高清原图 img_*，绝不溢出为 -1 退化成缩略图！
    QtCore = pytest.importorskip("PySide6.QtCore")
    QtGui = pytest.importorskip("PySide6.QtGui")
    from wxwatch.gui.backend import Backend
    from wxwatch.gui.page_moments import MomentsPage

    huge_uint64_key = 16474642311461171994  # > 2^63 - 1
    hd_plain = JPEG_SAMPLE[:-2] + (b"FULL_HD_IMAGE_BYTES" * 300) + b"\xff\xd9"
    thm_plain = JPEG_SAMPLE
    hd_cipher = _encrypt_isaac64(hd_plain, huge_uint64_key)
    thm_cipher = _encrypt_isaac64(thm_plain, huge_uint64_key)

    class _Uint64CdnHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "image/jpeg")
            self.end_headers()
            if "/150" in self.path:
                self.wfile.write(thm_cipher)
            else:
                self.wfile.write(hd_cipher)

        def log_message(self, format, *args):
            pass

    srv64 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Uint64CdnHandler)
    p64 = srv64.server_address[1]
    threading.Thread(target=srv64.serve_forever, daemon=True).start()
    orig_open_url = QtGui.QDesktopServices.openUrl
    opened_files: list[str] = []
    try:
        xml_u64 = (
            "<SnsDataItem><TimelineObject><id>9090</id><username>wxid_u64</username>"
            "<nickname>高清测试员</nickname><createTime>1767150000</createTime>"
            "<ContentObject><type>1</type><mediaList><media><id>90901</id><type>2</type>"
            f'<url key="{huge_uint64_key}" token="tok" enc_idx="1">http://127.0.0.1:{p64}/mmsns/hd/0</url>'
            f'<thumb key="{huge_uint64_key}" token="tok" enc_idx="1">http://127.0.0.1:{p64}/mmsns/hd/150</thumb>'
            "</media></mediaList></ContentObject></TimelineObject></SnsDataItem>"
        )
        parsed_u64 = parse_sns_xml(xml_u64, tid=9090)
        assert parsed_u64 is not None
        assert parsed_u64["media"][0]["url_key"] == str(huge_uint64_key)

        class _FakeSnsParser:
            def available(self):
                return True

            def authors(self):
                return [{"username": "wxid_u64", "display_name": "高清测试员", "feed_count": 1}]

            def iter_moments(self, **kwargs):
                import copy

                yield copy.deepcopy(parsed_u64)

        b64 = object.__new__(Backend)
        b64._sns_parser = _FakeSnsParser()
        b64._img_keys = (None, None)
        b64._sns_cache_dir = tmp_path / "u64_snscache"

        class _Main64:
            backend = b64

        QtGui.QDesktopServices.openUrl = lambda u: (opened_files.append(u.toLocalFile()), True)[1]
        page64 = MomentsPage(_Main64())
        page64.on_show()
        tmr = QtCore.QElapsedTimer()
        tmr.start()
        while page64.card_count == 0 and tmr.elapsed() < 3000:
            _app.processEvents()
        assert page64.card_count == 1

        # 模拟用户在 GUI 点击该图片格子
        first_card = next(iter(page64._cards_by_feed.values()))
        first_card.media_tiles[0].clicked.emit()
        tmr.restart()
        while not opened_files and tmr.elapsed() < 4000:
            _app.processEvents()
        assert len(opened_files) == 1
        opened_p = Path(opened_files[0])
        assert opened_p.name.startswith("img_"), f"Expected full HD img_*, got {opened_p.name}"
        assert opened_p.read_bytes() == hd_plain

        page64.on_close()
        page64.close()
        page64.deleteLater()
        _app.processEvents()
    finally:
        QtGui.QDesktopServices.openUrl = orig_open_url
        srv64.shutdown()
        srv64.server_close()
