"""P2 朋友圈解析与导出单元测试：覆盖代理对 XML 清洗、负数 uint64 tid 排序、二进制 pack_info_buf 容错、
按日期+好友筛选、本地缓存图片/视频解密导出（HTML/JSON/TXT）及 MomentsPage GUI 交互。"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path

import pytest
import zstandard as zstd
from Crypto.Cipher import AES
from Crypto.Util import Padding

from wxwatch.imagedat import V1_KEY, V1_MAGIC
from wxwatch.sns import (
    SnsParser,
    export_moments_to_dir,
    parse_sns_xml,
    sanitize_sns_xml,
)

JPEG_SAMPLE = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00sns-img\xff\xd9"
MP4_SAMPLE = b"\x00\x00\x00\x1cftypmp42\x00\x00\x00\x01mp42isomfake-video-body"


def _encode_v1_dat(plain: bytes) -> bytes:
    return (
        V1_MAGIC
        + struct.pack("<II", len(plain), 0)
        + b"\x00"
        + AES.new(V1_KEY, AES.MODE_ECB).encrypt(Padding.pad(plain, 16))
    )


def test_sanitize_and_parse_sns_xml_with_surrogates_and_livephoto():
    # &#55357;&#56832; 是 UTF-16 代理对 😀 (U+1F600)，&#1; 是 XML 1.0 非法控制字符实体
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
        '<url md5="aabbccddeeff00112233445566778899" token="tok123">http://shmmsns.qpic.cn/mmsns/abc/0</url>'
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
    assert item["media"][0]["media_type"] == "image"
    assert item["media"][1]["media_type"] == "video"
    assert item["media"][1]["is_live_photo"] is True
    assert [lk["display_name"] for lk in item["likes"]] == ["鲍勃备注"]
    assert len(item["comments"]) == 1
    assert item["comments"][0]["content"] == "真好看！"


def test_encrypted_sns_db_filter_export_and_moments_gui(tmp_path: Path):
    sqlcipher = pytest.importorskip("sqlcipher3")
    sc_sqlite = sqlcipher.dbapi2

    key_hex = "55" * 31 + "66"
    acct_root = tmp_path / "xwechat_files" / "wxid_me_01"
    ds = acct_root / "db_storage"
    (ds / "sns").mkdir(parents=True)
    (ds / "contact").mkdir(parents=True)
    (ds / "session").mkdir(parents=True)

    # 准备本地缓存图片（V1 .dat 存为 Img/<2hex>/<30hex>）与明文视频（Video/<2hex>/<30hex>.mp4）
    img_md5 = "61a6b0f6fe505d924404245e0c352ee0"
    img_cache = acct_root / "cache" / "2026-12" / "Sns" / "Img" / img_md5[:2] / img_md5[2:]
    img_cache.parent.mkdir(parents=True)
    img_cache.write_bytes(_encode_v1_dat(JPEG_SAMPLE))

    vid_md5 = hashlib.md5(MP4_SAMPLE).hexdigest()
    vid_cache = acct_root / "cache" / "2026-12" / "Sns" / "Video" / "e4" / ("8" * 30 + ".mp4")
    vid_cache.parent.mkdir(parents=True)
    vid_cache.write_bytes(MP4_SAMPLE)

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
            ("CREATE TABLE contact (id INTEGER PRIMARY KEY, username TEXT, alias TEXT, remark TEXT, nick_name TEXT)", ()),
            ("INSERT INTO contact VALUES (1, 'wxid_alice', 'a', '爱丽丝', 'Alice')", ()),
            ("INSERT INTO contact VALUES (2, 'wxid_bob', 'b', '鲍勃', 'Bob')", ()),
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

    # 3 条朋友圈：
    # 1) Alice 2026-11-15 (ts=1763184000) - 早期文字动态
    # 2) Alice 2026-12-20 (ts=1766208000) - 带缓存图片动态（zstd 压缩 + 非 UTF-8 二进制 pack_info_buf）
    # 3) Bob   2026-12-25 (ts=1766640000) - 带缓存视频动态
    utid_1 = (1 << 63) + 100
    utid_2 = (1 << 63) + 200
    utid_3 = (1 << 63) + 300
    tid_1 = utid_1 - (1 << 64)
    tid_2 = utid_2 - (1 << 64)
    tid_3 = utid_3 - (1 << 64)

    xml_1 = (
        f"<SnsDataItem><TimelineObject><id>{utid_1}</id><username>wxid_alice</username>"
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
    # 故意放入非法 UTF-8 原始 protobuf 字节到 TEXT 列 pack_info_buf，检验不会触发 OperationalError
    bad_protobuf = b"\x0a\x11\x08\xfe\xa5\xd4\xfa\xb9\xd0\xa4\xb0\xd1\x01\xff\xfe"

    _make_db(
        ds / "sns" / "sns.db",
        [
            ("CREATE TABLE SnsTimeLine(tid INTEGER PRIMARY KEY DESC, user_name TEXT, content TEXT, pack_info_buf TEXT)", ()),
            ("INSERT INTO SnsTimeLine VALUES (?, ?, ?, ?)", (tid_1, "wxid_alice", xml_1, bad_protobuf)),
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

    authors = sp.authors()
    assert [(a["username"], a["display_name"], a["feed_count"]) for a in authors] == [
        ("wxid_alice", "爱丽丝", 2),
        ("wxid_bob", "鲍勃", 1),
    ]

    # 1. 按无符号 tid 严格从新到旧排序（tid_3 -> tid_2 -> tid_1）
    all_feeds = list(sp.iter_moments())
    assert [f["feed_id"] for f in all_feeds] == [str(utid_3), str(utid_2), str(utid_1)]
    # SnsMessage_tmp3 里的评论已自动合并到 Alice 的第 2 条动态
    assert len(all_feeds[1]["comments"]) == 1
    assert all_feeds[1]["comments"][0]["display_name"] == "鲍勃"
    assert all_feeds[1]["comments"][0]["content"] == "雪景太赞了"

    # 2. 筛选：仅导出 2026-12 月 + 指定用户 wxid_alice -> 只命中 tid_2
    dec_alice = list(
        sp.iter_moments(
            usernames=["wxid_alice"],
            start_ts=1764547200,  # 2026-12-01
            end_ts=1767225599,    # 2026-12-31
        )
    )
    assert len(dec_alice) == 1
    assert dec_alice[0]["feed_id"] == str(utid_2)
    assert dec_alice[0]["media"][0]["local_path"] == str(img_cache)

    # 3. 导出全部 2026-12 动态到 HTML / JSON / TXT，验证图片解密与视频复制
    dec_all = list(sp.iter_moments(start_ts=1764547200))
    assert len(dec_all) == 2

    html_res = export_moments_to_dir(dec_all, tmp_path / "exp_html", fmt="html")
    assert html_res["feed_count"] == 2
    assert html_res["media_count"] == 2
    html_text = html_res["out_file"].read_text(encoding="utf-8")
    assert "十二月滑雪照片" in html_text
    assert "圣诞节短视频" in html_text
    assert "雪景太赞了" in html_text
    exported_jpgs = list((tmp_path / "exp_html" / "media").glob("*.jpg"))
    exported_mp4s = list((tmp_path / "exp_html" / "media").glob("*.mp4"))
    assert len(exported_jpgs) == 1 and exported_jpgs[0].read_bytes() == JPEG_SAMPLE
    assert len(exported_mp4s) == 1 and exported_mp4s[0].read_bytes() == MP4_SAMPLE

    json_res = export_moments_to_dir(dec_alice, tmp_path / "exp_json", fmt="json", include_media=False)
    assert json.loads(json_res["out_file"].read_text(encoding="utf-8"))["count"] == 1

    txt_res = export_moments_to_dir(dec_alice, tmp_path / "exp_txt", fmt="txt", include_media=False)
    assert "雪景太赞了" in txt_res["out_file"].read_text(encoding="utf-8")

    # 4. GUI MomentsPage 交互验证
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

    class _StubMain:
        pass

    stub = _StubMain()
    stub.backend = backend

    page = MomentsPage(stub)
    page.on_show()
    timer = QtCore.QElapsedTimer()
    timer.start()
    while (page.author_list.count() < 2 or page.table.rowCount() < 3) and timer.elapsed() < 4000:
        app.processEvents()
    assert page.author_list.count() == 2
    assert page.table.rowCount() == 3

    # 勾选鲍勃并导出到独立目录
    for idx in range(page.author_list.count()):
        it = page.author_list.item(idx)
        if it.data(QtCore.Qt.ItemDataRole.UserRole) == "wxid_bob":
            it.setCheckState(QtCore.Qt.CheckState.Checked)
    gui_out = tmp_path / "gui_moments_out"
    page.out_edit.setText(str(gui_out))
    page.start_export()
    timer.restart()
    while page._export_worker and page._export_worker.isRunning() and timer.elapsed() < 5000:
        app.processEvents()
    app.processEvents()
    assert (gui_out / "moments.html").is_file()
    assert "圣诞节短视频" in (gui_out / "moments.html").read_text(encoding="utf-8")
    assert "十一月的秋天" not in (gui_out / "moments.html").read_text(encoding="utf-8")

    page.on_close()
    page.close()
    page.deleteLater()
    app.processEvents()
