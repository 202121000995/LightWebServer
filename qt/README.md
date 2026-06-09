# 轻量网页服务器 Qt 版

这是轻量网页服务器的 Qt/C++ 主版本，用于在 Windows 上快速搭建简单静态网页服务，并兼容 Windows 7、Windows Server 2008 R2 及以上老系统。

## 技术基线

- Qt 5.12.12 Widgets + Qt Network
- MinGW 7.3 32-bit
- Windows 7 SP1 / Windows Server 2008 R2 及以上
- C++11
- 静态 Qt 与静态 OpenSSL

Qt 6 不支持 Windows 7，因此本项目不能升级到 Qt 6。

## 当前已实现

- 图形界面
- HTTP 静态文件服务器
- HTTPS 静态文件服务器
- MIME 类型
- URL 解码和路径穿越防护
- 配置保存
- Windows 开机启动
- 首次运行释放默认网站
- Let's Encrypt ACME v2
- ZeroSSL EAB 和 IP 证书
- 内置 RSA 私钥、CSR、JWS 生成
- HTTP-01 challenge 和自动续签
- 一键申请并启用 HTTPS 证书
- 证书和私钥本地保存复用
- HTTP 80 自动跳转 HTTPS 443

HTTPS 直接读取 PEM 证书和私钥，不使用 Windows 证书库、`netsh` 或 `http.sys`。

这些功能会使用链接进 EXE 的 OpenSSL API 实现，不调用 `openssl.exe`、`certreq.exe` 或
`certutil.exe`。

## 普通构建

在安装 Qt 5.12.12 MinGW 32-bit 的 Windows 开发机上：

```bat
cd qt
qmake LightWebServer.pro CONFIG+=release
mingw32-make -j4
```

普通 Qt 安装会生成依赖 Qt DLL 的版本，适合开发调试。

## 单文件发布

“不依赖其他程序”需要自行静态编译 Qt 5.12.12，并在编译 Qt 时静态链接 OpenSSL。
建议配置：

```bat
configure -static -release -opensource -confirm-license ^
  -platform win32-g++ -opengl desktop -openssl-linked ^
  -nomake examples -nomake tests -prefix C:\Qt\5.12.12-static
mingw32-make -j4
mingw32-make install
```

然后使用静态 Qt 的 `qmake` 重新构建本项目。最终应只有：

```text
LightWebServer.exe
www\
```

如果软件不公开源代码，静态链接 Qt 前需要确认 Qt 商业许可或 LGPLv3 的合规方式。

## 在 Apple Silicon Mac 上生成 Win7 测试包

当前开发机可复用“轻量化定时备份”项目中的 Zig 和 Windows Qt 工具链：

```bash
cd qt
sh build-win7.sh
```

输出目录为 `release-win7`。这是 32 位 Windows GUI 程序，可用于 Windows 7 SP1
测试。测试包是 EXE 加随附 DLL 的目录形式；真正单 EXE 仍需要静态 Qt。
