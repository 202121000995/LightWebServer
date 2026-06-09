#include "mainwindow.h"

#include <QApplication>
#include <QDir>
#include <QFile>

static void installDefaultWebsite()
{
    const QString root = QCoreApplication::applicationDirPath() + QStringLiteral("/www");
    QDir().mkpath(root);

    const QString target = root + QStringLiteral("/index.html");
    if (QFile::exists(target))
        return;

    QFile source(QStringLiteral(":/www/index.html"));
    if (!source.open(QIODevice::ReadOnly))
        return;

    QFile output(target);
    if (output.open(QIODevice::WriteOnly))
        output.write(source.readAll());
}

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("LightWebServer"));
    QApplication::setApplicationVersion(QStringLiteral("5.0.0"));
    QApplication::setOrganizationName(QStringLiteral("LightWebServer"));

    installDefaultWebsite();

    MainWindow window;
    window.show();
    return app.exec();
}
