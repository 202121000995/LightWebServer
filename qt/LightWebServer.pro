QT += core gui widgets network

CONFIG += c++11
TEMPLATE = app
TARGET = LightWebServer

DEFINES += QT_DEPRECATED_WARNINGS
win32:DEFINES += _WIN32_WINNT=0x0601 WINVER=0x0601

SOURCES += \
    src/acmeclient.cpp \
    src/certificateworker.cpp \
    src/cryptoutils.cpp \
    src/main.cpp \
    src/mainwindow.cpp \
    src/win7compat.cpp \
    src/webserver.cpp

HEADERS += \
    src/acmeclient.h \
    src/certificateworker.h \
    src/cryptoutils.h \
    src/mainwindow.h \
    src/webserver.h

RESOURCES += resources.qrc

win32 {
    RC_FILE = app.rc
    LIBS += -luser32
}

win32-g++ {
    QMAKE_LFLAGS += -static-libgcc -static-libstdc++
}

DESTDIR = bin
OBJECTS_DIR = build/obj
MOC_DIR = build/moc
RCC_DIR = build/rcc
UI_DIR = build/ui
