# 微信本地聊天记录工具

本机工具，面向微信 4.x。不上传聊天记录、数据库或密钥。

仓库：<https://github.com/esaowandyacob/WeChat-outputer>

| 系统 | 入口 | 能力 |
| --- | --- | --- |
| macOS | `./run_gui.sh` 或 `python main.py gui`（兼容 `python app.py`） | 三端统一现代 PySide6 界面：自动扫描内存采集全部密钥（免手动点会话、支持 Touch ID 授权）、会话气泡、全文搜索、批量导出（HTML/TXT/CSV/JSON）、实时监听 |
| Linux、Windows | `python main.py` | 从进程内存提取 SQLCipher 密钥，解析、监听、完整现代 PySide6 图形界面 |

## 界面预览

以下截图使用匿名演示数据生成，联系人、微信号、PID、数据目录和消息内容均已脱敏。截图覆盖密钥状态、会话浏览、批量导出、消息查询、实时监听和运行日志等核心页面。

| 首页状态 | 会话浏览 |
| --- | --- |
| ![首页状态](docs/screenshots/home.png) | ![会话浏览](docs/screenshots/conversations.png) |

| 批量导出 | 消息查询 |
| --- | --- |
| ![批量导出](docs/screenshots/export.png) | ![消息查询](docs/screenshots/search.png) |

| 实时监听 | 运行日志 |
| --- | --- |
| ![实时监听](docs/screenshots/live.png) | ![运行日志](docs/screenshots/log.png) |

不支持旧版 Windows 微信 3.x（`WeChat Files/<wxid>/Msg`）。

## 小白：macOS 从零跑起来

需要 64 位 Python 3.11 或更新。先看版本：

```bash
python3 --version
```

在项目目录里：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements-macos.txt
python -c "import PySide6, watchdog, zstandard, sqlcipher3, Crypto; print('依赖已就绪')"
./run_gui.sh   # 或 python main.py gui / python app.py
```

最后一行会打开三端统一的现代 PySide6 主界面（首页总览、会话气泡、批量导出、消息查询、实时监听、运行日志）。微信还没登录或还没采到密钥时，会自动进入首次引导向导并提示下一步，这是正常的。如需回退旧版 Tkinter 导出器，可运行 `python app.py --legacy-tk`。

确认测试也通过：

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

macOS 上推荐直接运行 `./run_gui.sh`、`python main.py gui` 或 `python app.py`（三者均启动现代 PySide6 界面，且普通用户即可直接运行，仅在提取密钥时弹出一次原生系统管理员/Touch ID 授权）。

不想装 Python 时，用打包好的 `WeChatExport.app`。构建命令：

```bash
python3 -m venv .build/mac
source .build/mac/bin/activate
python -m pip install -r requirements-macos.txt pyinstaller
pyinstaller --noconfirm --distpath packaging/dist --workpath packaging/build packaging/macos.spec
```

产物是 `packaging/dist/WeChatExport.app`，旁边可以放 `packaging/使用说明-mac.txt`。第一次打开需要在 Finder 里按住 Control 再点「打开」。完全磁盘访问权限要授给这个 App，不是终端。采集密钥仍然要关闭 SIP。

Windows 单文件包使用 `wxwatch.spec` 构建，macOS 安装包使用 `packaging/macos.spec` 构建。最新 Windows 和 macOS 安装包见 GitHub Releases。<https://github.com/esaowandyacob/WeChat-outputer/releases>

装不上依赖时：

- `python3` 若是 python.org 安装的 3.10，pip 可能报 `CERTIFICATE_VERIFY_FAILED`。双击 `/Applications/Python 3.10/Install Certificates.command`。仍然失败就改用 Python 3.12 或 3.13。
- `requirements-macos.txt` 默认包含完整现代界面依赖（PySide6 + watchdog）；如仅需旧版轻量 Tkinter 导出器，可只装 `zstandard sqlcipher3 pycryptodome fpdf2` 并运行 `python app.py --legacy-tk`。
- 如需导出语音转码或旧版 PDF/SQLite，可安装 `brew install ffmpeg`。只有文字与图片导出时可以先不装。

## 安装

### macOS

用上面的 `requirements-macos.txt`。

### Linux、Windows

```bash
python -m venv .venv
```

```bash
# Linux
source .venv/bin/activate
python -m pip install -r requirements.txt
```

```bat
REM Windows
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

`environment.yml` 是可选的 conda 测试环境，不是小白路径。Linux / Windows 界面仍要再装 `requirements.txt`。

## macOS

1. 在“系统设置 → 隐私与安全性 → 完全磁盘访问权限”中给 Terminal / Python 或 `WeChatExport.app` 授权。
2. 自动扫描微信进程内存需要关闭 SIP：恢复模式终端执行 `csrutil disable` 后重启。程序不会改 SIP；若已有有效密钥，不关 SIP 也能正常离线浏览与导出。
3. 启动并登录微信，然后运行 `./run_gui.sh`（或 `python main.py gui` / `python app.py`）。
4. 首次进入点击“开始扫描”（或在首页点击“重新提取密钥”）。程序会自动检测并迁移旧版 `~/Library/Application Support/WeChatExport/wechat_cccryptor_keys.json` 里的有效密钥；对缺失的分库自动弹出一次 macOS 原生管理员授权（支持 Touch ID / 密码）并主动扫描微信内存，**无需手动点开会话**，完成后统一保存至 `keys.json` 并反向同步旧版密钥文件。
5. 选择会话后导出（可按起止时间段筛选，留空为全部，不存在或无消息的时间段自动跳过）。HTML 生成 `index.html` 和 `media/`，TXT 生成 `chat.txt`，
   PDF 生成 `chat.pdf`，SQLite 仅在点击“导出 SQLite”时生成 `chat.sqlite`。
   密钥页的“一键设置依赖”会安装缺失的 Python 包，并在没有 ffmpeg 时执行 `brew install ffmpeg`。

找不到数据库时，在界面选择数据目录，或设置 `WECHAT_DATA_ROOT`。

导出并发按本机 CPU 自动计算，不用再选线程或进程数。
单个会话把核数用于媒体解密和转码，最多 16 路。一次导出多个会话时，同时读取的会话不超过 4 个，
每个会话再分到剩余的媒体线程。媒体处理大部分时间在等 ffmpeg，所以用线程。
HEVC 视频转成 H.264、wxgf 图片转成 JPEG 的结果缓存在 `~/Library/Application Support/WeChatExport/media_cache/`，
再次导出同一会话时直接复用；占用空间过大时可以整个删掉。

图片和表情：

- V2 图片密钥在 macOS / Windows / Linux 上均优先从本机 `kvcomm` 统计文件名（`key_<code>_*.statistic` / `key_reportnow_<code>_*.statistic` 等）和 wxid 离线推导：
  `md5(code + wxid)` 前 16 位十六进制字符为 AES 密钥，`code & 0xFF` 为尾段 XOR 密钥（零交互、免提权）。导出或执行 `extract-image-key` 时会自动推导并写入 `config.json`，推导结果会先用本地 V2 图片验证。
- 部分图片是微信的 `wxgf`（HEVC）格式，HEVC 视频也需要 ffmpeg。从 Finder 启动时，还会查找 `/opt/homebrew/bin`、`/usr/local/bin` 和 `/opt/local/bin`。SILK 语音的依赖见下节。
- 本地表情缓存用的是另一把未公开的密钥。导出时按消息里的 `cdnurl` / `encrypturl` 从微信 CDN
  下载表情，缓存到 `~/Library/Application Support/WeChatExport/emoji_cache/`。只请求 `*.qq.com`、
  `*.qpic.cn` 地址。不想联网时设置 `WECHAT_EXPORT_OFFLINE=1`，表情只显示 `[表情]`。

## 语音导出（SILK → MP3）

在「导出记录」选择 **HTML**，勾选「同时导出图片 / 表情 / 语音 / 视频 / 文件」后重新导出。工具优先读取本地语音文件，找不到时会查询可读的 `message/media_*.db`；导出后双击 HTML 可直接播放，移动时请把 HTML 和 `media/` 一起带走。

- 用 [kn007/silk-v3-decoder](https://github.com/kn007/silk-v3-decoder) 的原生 `decoder` 将 SILK 解码为 PCM，再由独立的 **LAME**（macOS 可用 `brew install lame`）或带 `libmp3lame` 的 **FFmpeg** 编码为 MP3。LAME 较轻，不需要为语音额外安装 FFmpeg。
- v1.1.1 的官方 macOS / Windows 安装包内置 **SILK 解码器**，默认可导出可播放的 WAV；若要优先导出 **MP3**，请另外安装 LAME 或 FFmpeg，并确保应用能在 `PATH` 中找到它。应用不会自动下载工具。
- 从源码运行或自行打包时，可把上游原生解码器重命名为 `silk_v3_decoder`（Windows 为 `silk_v3_decoder.exe`）并放进 `PATH`，或用 `WXWATCH_SILK_DECODER` 指向完整路径。请使用接收「SILK 输入、PCM 输出」的原生 `decoder`，不要指向 `converter.sh` 或 `silk2mp3.exe`。打包时可用 `WXWATCH_BUNDLE_SILK_DECODER` 指向已按上述名称保存的二进制。
- 在 macOS / Linux 的构建环境中，可按下方命令从固定版本编译原生解码器。macOS 从 Finder 启动时，可将编译好的程序放到 `/opt/homebrew/bin`、`/usr/local/bin` 或 `/opt/local/bin`；如果使用环境变量，请从设置了该变量的终端启动应用。

```bash
# 在一个独立目录构建，不必把上游源码加入 wxwatch 仓库。
git clone https://github.com/kn007/silk-v3-decoder.git
cd silk-v3-decoder
git checkout 507be6bca8ce1fb977a061481f1d79e8c610e309
make -C silk lib CFLAGS='-O2 -Iinterface -Isrc -Itest'
make -C silk decoder CFLAGS='-O2 -Iinterface -Isrc -Itest'
export WXWATCH_SILK_DECODER="$PWD/silk/decoder"
# 在同一终端回到 wxwatch 项目，运行 ./run_gui.sh。
```

已有的 MP3 / WAV / Ogg 不重复转码。若能解码但无法编码 MP3，则导出可播放的 WAV；若没有解码器或解码失败，则保留原始语音并提供下载链接，不影响其它消息导出。若提示语音未能播放且没有原文件，请检查对应媒体库或语音缓存是否可读。转换全程在本机完成。

## Linux / Windows

已登录进程里的数据库密钥被一段固定异或掩码盖住。扫描时解开掩码，再按各库
文件头 salt 做 page-1 HMAC 校验。Linux 读 `/proc/<pid>/mem`，Windows 对
`Weixin.exe` 调用 `ReadProcessMemory`。

```bash
# Linux：提取密钥需要 root
sudo .venv/bin/python main.py extract-keys
.venv/bin/python main.py status
.venv/bin/python main.py parse
.venv/bin/python main.py watch
./run_gui.sh
```

```bat
REM Windows：提取密钥需要管理员
.venv\Scripts\python.exe main.py extract-keys
.venv\Scripts\python.exe main.py status
run_gui.bat
```

常用子命令：`extract-keys`、`status`、`parse`、`watch`、`gui`、`decrypt`、
`collect-media`、`extract-image-key`（全平台优先从本机 `kvcomm` 离线推导，免提权；未命中时 Linux 回落进程内存扫描）。

数据目录默认是 `~/Documents/xwechat_files/wxid_*/db_storage`。
`keys.json`、`output/`、`mirror/`、`decrypted/` 在程序目录，里面是明文聊天，不要提交。

实时预览仅维护内存游标，不读写命令行导出的进度文件。命令行每会话 JSONL 文件名固定为
`会话名__会话ID的完整MD5.jsonl`，避免同名会话在重启后混写。旧版本生成的文件原样保留，
后续增量消息写入新命名文件；不会自动合并或修复旧文件中已经混入的消息。

Windows 上若 `sqlcipher3` 轮子不可用，打包时改用 SQLCipher 版 `sqlite3.dll`，
`wxwatch.decryptor` 会回退到标准库 `sqlite3`。单文件构建：

```bash
pip install pyinstaller
pyinstaller --noconfirm wxwatch.spec
```

## 开发检查

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

测试使用临时数据库，不会读取真实微信数据。2026-11-19 在一台新的 Python 3.13 虚拟环境里，只装 `requirements-dev.txt`（没有 PySide6），49 项测试通过，隐藏窗口能创建，依赖检查显示「依赖已就绪」（本机已有 ffmpeg）。

参与改动见 [CONTRIBUTING.md](CONTRIBUTING.md)。不要把密钥和聊天记录提交上来，说明见 [SECURITY.md](SECURITY.md)。
