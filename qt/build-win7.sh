#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TOOLS_ROOT=${TOOLS_ROOT:-/Users/apple/Documents/轻量化定时备份/tools}
ZIG=${ZIG:-"$TOOLS_ROOT/zig-macos-aarch64-0.11.0/zig"}
QT_WIN=${QT_WIN:-"$TOOLS_ROOT/Qt/5.12.12/mingw73_32"}
QT_HOST=${QT_HOST:-/Users/apple/Qt5.12.12/5.12.12/clang_64}
BUILD="$ROOT/build-win"
RELEASE="$ROOT/release-win7"

for file in "$ZIG" "$QT_HOST/bin/moc" "$QT_HOST/bin/rcc" \
    "$QT_WIN/lib/libQt5Core.a" "$QT_WIN/bin/Qt5Core.dll" \
    "$ROOT/runtime/win32/libcrypto-1_1.dll" \
    "$ROOT/runtime/win32/libssl-1_1.dll" \
    "$ROOT/app.ico" "$ROOT/tools/make_icon_res.py"; do
    if [ ! -e "$file" ]; then
        echo "Missing build dependency: $file" >&2
        exit 1
    fi
done

mkdir -p "$BUILD/moc" "$BUILD/rcc" "$BUILD/obj" \
    "$BUILD/zig-cache" "$BUILD/zig-global-cache" \
    "$RELEASE/platforms" "$RELEASE/www"

DEFINES="-DUNICODE -D_UNICODE -DWIN32 -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 \
-DQT_NO_DEBUG -DQT_WIDGETS_LIB -DQT_GUI_LIB -DQT_NETWORK_LIB -DQT_CORE_LIB"
INCLUDES="-I$ROOT -I$ROOT/src -I$BUILD/moc -I$QT_WIN/include \
-I$QT_WIN/include/QtCore -I$QT_WIN/include/QtGui \
-I$QT_WIN/include/QtWidgets -I$QT_WIN/include/QtNetwork"

"$QT_HOST/bin/moc" $DEFINES $INCLUDES \
    "$ROOT/src/acmeclient.h" -o "$BUILD/moc/moc_acmeclient.cpp"
"$QT_HOST/bin/moc" $DEFINES $INCLUDES \
    "$ROOT/src/certificateworker.h" -o "$BUILD/moc/moc_certificateworker.cpp"
"$QT_HOST/bin/moc" $DEFINES $INCLUDES \
    "$ROOT/src/mainwindow.h" -o "$BUILD/moc/moc_mainwindow.cpp"
"$QT_HOST/bin/moc" $DEFINES $INCLUDES \
    "$ROOT/src/webserver.h" -o "$BUILD/moc/moc_webserver.cpp"
"$QT_HOST/bin/rcc" -name resources "$ROOT/resources.qrc" \
    -o "$BUILD/rcc/qrc_resources.cpp"

export ZIG_LOCAL_CACHE_DIR="$BUILD/zig-cache"
export ZIG_GLOBAL_CACHE_DIR="$BUILD/zig-global-cache"

compile()
{
    source_file=$1
    object_file=$2
    "$ZIG" c++ -target x86-windows-gnu -std=c++11 -O2 \
        -Wno-ignored-attributes $DEFINES $INCLUDES \
        -c "$source_file" -o "$object_file"
}

compile "$ROOT/src/main.cpp" "$BUILD/obj/main.obj"
compile "$ROOT/src/acmeclient.cpp" "$BUILD/obj/acmeclient.obj"
compile "$ROOT/src/certificateworker.cpp" "$BUILD/obj/certificateworker.obj"
compile "$ROOT/src/cryptoutils.cpp" "$BUILD/obj/cryptoutils.obj"
compile "$ROOT/src/mainwindow.cpp" "$BUILD/obj/mainwindow.obj"
compile "$ROOT/src/win7compat.cpp" "$BUILD/obj/win7compat.obj"
compile "$ROOT/src/webserver.cpp" "$BUILD/obj/webserver.obj"
compile "$BUILD/moc/moc_acmeclient.cpp" "$BUILD/obj/moc_acmeclient.obj"
compile "$BUILD/moc/moc_certificateworker.cpp" "$BUILD/obj/moc_certificateworker.obj"
compile "$BUILD/moc/moc_mainwindow.cpp" "$BUILD/obj/moc_mainwindow.obj"
compile "$BUILD/moc/moc_webserver.cpp" "$BUILD/obj/moc_webserver.obj"
compile "$BUILD/rcc/qrc_resources.cpp" "$BUILD/obj/qrc_resources.obj"

python3 "$ROOT/tools/make_icon_res.py" "$ROOT/app.ico" "$BUILD/obj/app_icon.res"

"$ZIG" c++ -target x86-windows-gnu -O2 \
    "$BUILD/obj/main.obj" \
    "$BUILD/obj/acmeclient.obj" \
    "$BUILD/obj/certificateworker.obj" \
    "$BUILD/obj/cryptoutils.obj" \
    "$BUILD/obj/mainwindow.obj" \
    "$BUILD/obj/win7compat.obj" \
    "$BUILD/obj/webserver.obj" \
    "$BUILD/obj/moc_acmeclient.obj" \
    "$BUILD/obj/moc_certificateworker.obj" \
    "$BUILD/obj/moc_mainwindow.obj" \
    "$BUILD/obj/moc_webserver.obj" \
    "$BUILD/obj/qrc_resources.obj" \
    "$BUILD/obj/app_icon.res" \
    -L"$QT_WIN/lib" \
    -lqtmain -lQt5Widgets -lQt5Gui -lQt5Network -lQt5Core \
    -Wl,--subsystem=windows \
    -o "$RELEASE/LightWebServer.exe"

for dll in Qt5Core.dll Qt5Gui.dll Qt5Widgets.dll Qt5Network.dll \
    libgcc_s_dw2-1.dll libstdc++-6.dll libwinpthread-1.dll; do
    cp "$QT_WIN/bin/$dll" "$RELEASE/$dll"
done

cp "$QT_WIN/plugins/platforms/qwindows.dll" "$RELEASE/platforms/qwindows.dll"
cp "$ROOT/runtime/win32/libcrypto-1_1.dll" "$RELEASE/libcrypto-1_1.dll"
cp "$ROOT/runtime/win32/libssl-1_1.dll" "$RELEASE/libssl-1_1.dll"
cp "$ROOT/../www/index.html" "$RELEASE/www/index.html"
cp "$ROOT/WIN7-TEST.txt" "$RELEASE/README.txt"

echo "Windows 7 x86 package created at: $RELEASE"
