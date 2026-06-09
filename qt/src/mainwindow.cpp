#include "mainwindow.h"
#include "acmeclient.h"
#include "certificateworker.h"
#include "webserver.h"

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QColor>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QFont>
#include <QGroupBox>
#include <QHostAddress>
#include <QHostInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QSettings>
#include <QSizePolicy>
#include <QSslCertificate>
#include <QSpinBox>
#include <QStackedWidget>
#include <QStyle>
#include <QTabWidget>
#include <QThread>
#include <QTimer>
#include <QVBoxLayout>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

static void setStatusLabelState(QLabel *label, const QString &text, const QColor &color)
{
    label->setText(text);
    label->setStyleSheet(QStringLiteral(
        "QLabel#StateBadge { background: transparent; color: %1; font-weight: bold; }")
        .arg(color.name()));
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent),
      m_webServer(new WebServer(applicationDirectory() + QStringLiteral("/www"), this)),
      m_challengeServer(0),
      m_redirectServer(0),
      m_renewTimer(new QTimer(this)),
      m_certificateRequestRunning(false)
{
    buildUi();
    loadSettings();
    setRunningState(false);
    connect(m_webServer, SIGNAL(logMessage(QString)), this, SLOT(appendLog(QString)));
    connect(m_renewTimer, SIGNAL(timeout()), this, SLOT(checkAutoRenew()));
    m_renewTimer->start(6 * 60 * 60 * 1000);
    QTimer::singleShot(5000, this, SLOT(checkAutoRenew()));
}

MainWindow::~MainWindow()
{
}

void MainWindow::buildUi()
{
    setWindowTitle(QStringLiteral("轻量网页服务器"));
    resize(760, 500);
    setMinimumSize(700, 460);
    setFont(QFont(QStringLiteral("Microsoft YaHei"), 9));

    setStyleSheet(QStringLiteral(
        "* { font-family: \"Microsoft YaHei\", \"Microsoft YaHei UI\", SimSun; }"
        "QMainWindow { background: #edf2f7; }"
        "QWidget#Root { background: #edf2f7; }"
        "QWidget#Sidebar { background: #17263b; }"
        "QLabel { background: transparent; }"
        "QLabel#AppTitle { color: white; font-size: 16px; font-weight: bold; }"
        "QLabel#AppSubTitle { color: #9eacc0; font-size: 12px; }"
        "QPushButton#NavButton { background: #22334d; border: 1px solid #304764; border-radius: 6px; color: #eef4fb; padding: 8px 11px; text-align: left; font-size: 13px; }"
        "QPushButton#NavButton:hover { background: #2b405d; border-color: #42658e; color: white; }"
        "QPushButton#NavButton:checked { background: #2785ff; border-color: #2785ff; color: white; font-weight: bold; }"
        "QWidget#Card { background: white; border: 1px solid #dde4ee; border-radius: 8px; }"
        "QLabel#PageTitle { color: #17263b; font-size: 21px; font-weight: bold; }"
        "QLabel#PageHint { color: #78869a; font-size: 12px; }"
        "QLabel#CardTitle { color: #17263b; font-size: 15px; font-weight: bold; }"
        "QLabel#Muted { color: #78869a; font-size: 12px; }"
        "QLabel#StateBadge { border: none; padding: 0; background: transparent; color: #65748a; font-weight: bold; }"
        "QLineEdit, QSpinBox { min-height: 26px; border: 1px solid #cfd8e4; border-radius: 5px; padding: 2px 7px; background: #fbfcfe; color: #293a51; }"
        "QRadioButton, QCheckBox { color: #425167; font-size: 13px; }"
        "QPushButton { min-height: 26px; border-radius: 5px; border: 1px solid #cfd8e4; padding: 4px 10px; background: #ffffff; color: #34445b; }"
        "QPushButton:hover { border-color: #2785ff; color: #2679df; }"
        "QPushButton#PrimaryButton { background: #2785ff; color: white; border: 1px solid #2785ff; font-weight: bold; }"
        "QPushButton#DangerButton { background: #ffffff; color: #d94b55; border: 1px solid #e45a62; font-weight: bold; }"
        "QPlainTextEdit { background: #111b29; border: none; border-radius: 6px; color: #4ee092; font-family: Consolas, Courier New, monospace; font-size: 12px; padding: 8px; }"
    ));

    QWidget *root = new QWidget(this);
    root->setObjectName(QStringLiteral("Root"));
    QHBoxLayout *rootLayout = new QHBoxLayout(root);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    QWidget *sidebar = new QWidget(root);
    sidebar->setObjectName(QStringLiteral("Sidebar"));
    sidebar->setFixedWidth(170);
    QVBoxLayout *sideLayout = new QVBoxLayout(sidebar);
    sideLayout->setContentsMargins(14, 20, 14, 14);
    sideLayout->setSpacing(8);

    QLabel *appTitle = new QLabel(QStringLiteral("轻量网页服务器"), sidebar);
    appTitle->setObjectName(QStringLiteral("AppTitle"));
    QLabel *appSubTitle = new QLabel(QStringLiteral("简单建站 · SSL 证书"), sidebar);
    appSubTitle->setObjectName(QStringLiteral("AppSubTitle"));
    sideLayout->addWidget(appTitle);
    sideLayout->addWidget(appSubTitle);
    sideLayout->addSpacing(18);

    QPushButton *serverNav = new QPushButton(QStringLiteral("  服务器控制台"), sidebar);
    QPushButton *certNav = new QPushButton(QStringLiteral("  HTTPS 证书"), sidebar);
    QPushButton *zeroNav = new QPushButton(QStringLiteral("  ZeroSSL IP 证书"), sidebar);
    QPushButton *logNav = new QPushButton(QStringLiteral("  运行日志"), sidebar);
    QList<QPushButton *> navButtons;
    navButtons << serverNav << certNav << zeroNav << logNav;
    for (int i = 0; i < navButtons.size(); ++i) {
        navButtons.at(i)->setObjectName(QStringLiteral("NavButton"));
        navButtons.at(i)->setCheckable(true);
        navButtons.at(i)->setCursor(Qt::PointingHandCursor);
        sideLayout->addWidget(navButtons.at(i));
    }
    serverNav->setChecked(true);
    sideLayout->addStretch();
    QLabel *footer = new QLabel(QStringLiteral("●  组件运行正常"), sidebar);
    footer->setStyleSheet(QStringLiteral("color: #9eacc0; font-size: 13px;"));
    sideLayout->addWidget(footer);

    QStackedWidget *stack = new QStackedWidget(root);
    stack->setObjectName(QStringLiteral("Pages"));
    rootLayout->addWidget(sidebar);
    rootLayout->addWidget(stack, 1);

    QWidget *serverPage = new QWidget(stack);
    QVBoxLayout *serverLayout = new QVBoxLayout(serverPage);
    serverLayout->setContentsMargins(20, 18, 20, 18);
    serverLayout->setSpacing(12);

    QHBoxLayout *serverHeader = new QHBoxLayout;
    QVBoxLayout *serverTitleBox = new QVBoxLayout;
    QLabel *serverTitle = new QLabel(QStringLiteral("服务器控制台"), serverPage);
    serverTitle->setObjectName(QStringLiteral("PageTitle"));
    QLabel *serverHint = new QLabel(QStringLiteral("管理网站服务、协议、端口和启动状态"), serverPage);
    serverHint->setObjectName(QStringLiteral("PageHint"));
    serverTitleBox->addWidget(serverTitle);
    serverTitleBox->addWidget(serverHint);
    serverHeader->addLayout(serverTitleBox);
    serverHeader->addStretch();
    m_statusLabel = new QLabel(QStringLiteral("状态: 已停止"), serverPage);
    m_statusLabel->setObjectName(QStringLiteral("StateBadge"));
    m_statusLabel->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    serverHeader->addWidget(m_statusLabel);
    serverLayout->addLayout(serverHeader);

    QWidget *stateCard = new QWidget(serverPage);
    stateCard->setObjectName(QStringLiteral("Card"));
    QHBoxLayout *stateLayout = new QHBoxLayout(stateCard);
    stateLayout->setContentsMargins(18, 15, 18, 15);
    stateLayout->setSpacing(12);
    m_serverStateIcon = new QLabel(QStringLiteral("●"), stateCard);
    m_serverStateIcon->setStyleSheet(QStringLiteral("color: #e45a62; font-size: 22px;"));
    stateLayout->addWidget(m_serverStateIcon);
    QVBoxLayout *stateTextLayout = new QVBoxLayout;
    m_serverStateTitle = new QLabel(QStringLiteral("网站服务器未启动"), stateCard);
    m_serverStateTitle->setObjectName(QStringLiteral("CardTitle"));
    m_serverStateHint = new QLabel(QStringLiteral("点击启动后可访问：http://127.0.0.1:8080/"), stateCard);
    m_serverStateHint->setObjectName(QStringLiteral("Muted"));
    stateTextLayout->addWidget(m_serverStateTitle);
    stateTextLayout->addWidget(m_serverStateHint);
    stateLayout->addLayout(stateTextLayout, 1);
    m_toggleButton = new QPushButton(QStringLiteral("启动服务器"), stateCard);
    m_toggleButton->setObjectName(QStringLiteral("PrimaryButton"));
    m_toggleButton->setMinimumWidth(98);
    stateLayout->addWidget(m_toggleButton);
    serverLayout->addWidget(stateCard);

    QWidget *serverCard = new QWidget(serverPage);
    serverCard->setObjectName(QStringLiteral("Card"));
    QFormLayout *serverForm = new QFormLayout(serverCard);
    serverForm->setContentsMargins(18, 15, 18, 15);
    serverForm->setHorizontalSpacing(18);
    serverForm->setVerticalSpacing(16);
    QLabel *serverCardTitle = new QLabel(QStringLiteral("基本设置"), serverCard);
    serverCardTitle->setObjectName(QStringLiteral("CardTitle"));
    serverForm->addRow(serverCardTitle);

    QWidget *portRow = new QWidget(serverCard);
    QHBoxLayout *portLayout = new QHBoxLayout(portRow);
    portLayout->setContentsMargins(0, 0, 0, 0);
    m_portEdit = new QLineEdit(QStringLiteral("8080"), portRow);
    m_portEdit->setMaximumWidth(96);
    m_httpRadio = new QRadioButton(QStringLiteral("HTTP"), portRow);
    m_httpsRadio = new QRadioButton(QStringLiteral("HTTPS"), portRow);
    m_httpRadio->setChecked(true);
    portLayout->addWidget(m_portEdit);
    portLayout->addSpacing(24);
    portLayout->addWidget(m_httpRadio);
    portLayout->addWidget(m_httpsRadio);
    portLayout->addStretch();
    serverForm->addRow(QStringLiteral("监听端口:"), portRow);

    m_autoStartCheck = new QCheckBox(QStringLiteral("开机自动启动"), serverCard);
    serverForm->addRow(QStringLiteral("启动选项:"), m_autoStartCheck);
    serverLayout->addWidget(serverCard);
    serverLayout->addStretch();

    QWidget *certPage = new QWidget(stack);
    QVBoxLayout *certLayout = new QVBoxLayout(certPage);
    certLayout->setContentsMargins(20, 18, 20, 18);
    certLayout->setSpacing(12);
    QLabel *certTitle = new QLabel(QStringLiteral("HTTPS 证书"), certPage);
    certTitle->setObjectName(QStringLiteral("PageTitle"));
    QLabel *certHint = new QLabel(QStringLiteral("申请 Let's Encrypt 域名证书，或加载已有 PEM 证书"), certPage);
    certHint->setObjectName(QStringLiteral("PageHint"));
    certLayout->addWidget(certTitle);
    certLayout->addWidget(certHint);

    QWidget *certCard = new QWidget(certPage);
    certCard->setObjectName(QStringLiteral("Card"));
    QFormLayout *certificateForm = new QFormLayout(certCard);
    certificateForm->setContentsMargins(18, 15, 18, 15);
    certificateForm->setHorizontalSpacing(18);
    certificateForm->setVerticalSpacing(14);
    m_domainEdit = new QLineEdit(certCard);
    certificateForm->addRow(QStringLiteral("域名:"), m_domainEdit);

    m_requestCertificateButton = new QPushButton(QStringLiteral("一键申请并启用 HTTPS"), certCard);
    m_requestCertificateButton->setObjectName(QStringLiteral("PrimaryButton"));
    certificateForm->addRow(QString(), m_requestCertificateButton);

    QLabel *autoCertNote = new QLabel(
        QStringLiteral("证书和私钥由程序自动生成并保存；申请时会使用 80 端口验证，成功后自动启用 443 HTTPS，并用 80 跳转。"),
        certCard);
    autoCertNote->setObjectName(QStringLiteral("Muted"));
    certificateForm->addRow(QStringLiteral("说明:"), autoCertNote);

    m_certificateEdit = new QLineEdit(certCard);
    m_privateKeyEdit = new QLineEdit(certCard);
    m_certificateButton = new QPushButton(QStringLiteral("选择"), certCard);
    m_privateKeyButton = new QPushButton(QStringLiteral("选择"), certCard);
    m_certificateEdit->hide();
    m_privateKeyEdit->hide();
    m_certificateButton->hide();
    m_privateKeyButton->hide();

    QWidget *renewRow = new QWidget(certCard);
    QHBoxLayout *renewLayout = new QHBoxLayout(renewRow);
    renewLayout->setContentsMargins(0, 0, 0, 0);
    m_autoRenewCheck = new QCheckBox(QStringLiteral("自动续签"), renewRow);
    m_renewDaysSpin = new QSpinBox(renewRow);
    m_renewDaysSpin->setRange(1, 60);
    m_renewDaysSpin->setValue(10);
    renewLayout->addWidget(m_autoRenewCheck);
    renewLayout->addWidget(m_renewDaysSpin);
    renewLayout->addWidget(new QLabel(QStringLiteral("天前续签"), renewRow));
    renewLayout->addStretch();
    certificateForm->addRow(QStringLiteral("续签:"), renewRow);

    m_certificateStatus = new QLabel(QStringLiteral("证书: 未申请"), certCard);
    m_certificateStatus->setObjectName(QStringLiteral("StateBadge"));
    m_certificateStatus->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    certificateForm->addRow(QStringLiteral("状态:"), m_certificateStatus);
    certLayout->addWidget(certCard);
    certLayout->addStretch();

    QWidget *zeroPage = new QWidget(stack);
    QVBoxLayout *zeroLayout = new QVBoxLayout(zeroPage);
    zeroLayout->setContentsMargins(20, 18, 20, 18);
    zeroLayout->setSpacing(12);
    QLabel *zeroTitle = new QLabel(QStringLiteral("ZeroSSL IP 证书"), zeroPage);
    zeroTitle->setObjectName(QStringLiteral("PageTitle"));
    QLabel *zeroHint = new QLabel(QStringLiteral("为公网 IP 申请浏览器信任证书，需要 ZeroSSL EAB 凭据"), zeroPage);
    zeroHint->setObjectName(QStringLiteral("PageHint"));
    zeroLayout->addWidget(zeroTitle);
    zeroLayout->addWidget(zeroHint);

    QWidget *zeroCard = new QWidget(zeroPage);
    zeroCard->setObjectName(QStringLiteral("Card"));
    QFormLayout *zeroForm = new QFormLayout(zeroCard);
    zeroForm->setContentsMargins(18, 15, 18, 15);
    zeroForm->setHorizontalSpacing(18);
    zeroForm->setVerticalSpacing(14);
    m_eabKeyEdit = new QLineEdit(zeroCard);
    m_eabHmacEdit = new QLineEdit(zeroCard);
    m_zeroIpEdit = new QLineEdit(localIpv4Address(), zeroCard);
    m_zeroRequestButton = new QPushButton(QStringLiteral("申请 ZeroSSL IP 证书"), zeroCard);
    m_zeroRequestButton->setObjectName(QStringLiteral("PrimaryButton"));
    m_zeroStatusLabel = new QLabel(QStringLiteral("状态: 未申请"), zeroCard);
    m_zeroStatusLabel->setObjectName(QStringLiteral("StateBadge"));
    m_zeroStatusLabel->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    m_zeroAutoRenewCheck = new QCheckBox(QStringLiteral("自动续签"), zeroCard);
    m_zeroRenewDaysSpin = new QSpinBox(zeroCard);
    m_zeroRenewDaysSpin->setRange(1, 60);
    m_zeroRenewDaysSpin->setValue(10);
    QWidget *zeroRenewRow = new QWidget(zeroCard);
    QHBoxLayout *zeroRenewLayout = new QHBoxLayout(zeroRenewRow);
    zeroRenewLayout->setContentsMargins(0, 0, 0, 0);
    zeroRenewLayout->addWidget(m_zeroAutoRenewCheck);
    zeroRenewLayout->addWidget(m_zeroRenewDaysSpin);
    zeroRenewLayout->addWidget(new QLabel(QStringLiteral("天前续签"), zeroRenewRow));
    zeroRenewLayout->addStretch();
    zeroForm->addRow(QStringLiteral("EAB Key:"), m_eabKeyEdit);
    zeroForm->addRow(QStringLiteral("EAB HMAC Key:"), m_eabHmacEdit);
    zeroForm->addRow(QStringLiteral("目标公网 IP:"), m_zeroIpEdit);
    zeroForm->addRow(QString(), m_zeroRequestButton);
    zeroForm->addRow(QStringLiteral("状态:"), m_zeroStatusLabel);
    zeroForm->addRow(QStringLiteral("续签:"), zeroRenewRow);
    zeroLayout->addWidget(zeroCard);
    QLabel *zeroNote = new QLabel(
        QStringLiteral("提示：请先在 app.zerossl.com 注册账号，并在 Developer → EAB Credentials 获取密钥。"),
        zeroPage);
    zeroNote->setObjectName(QStringLiteral("PageHint"));
    zeroNote->setWordWrap(true);
    zeroLayout->addWidget(zeroNote);
    zeroLayout->addStretch();

    QWidget *logPage = new QWidget(stack);
    QVBoxLayout *logPageLayout = new QVBoxLayout(logPage);
    logPageLayout->setContentsMargins(20, 18, 20, 18);
    logPageLayout->setSpacing(12);
    QLabel *logTitle = new QLabel(QStringLiteral("运行日志"), logPage);
    logTitle->setObjectName(QStringLiteral("PageTitle"));
    QLabel *logHint = new QLabel(QStringLiteral("查看访问记录、证书申请进度和错误信息"), logPage);
    logHint->setObjectName(QStringLiteral("PageHint"));
    logPageLayout->addWidget(logTitle);
    logPageLayout->addWidget(logHint);
    QWidget *logCard = new QWidget(logPage);
    logCard->setObjectName(QStringLiteral("Card"));
    QVBoxLayout *logLayout = new QVBoxLayout(logCard);
    logLayout->setContentsMargins(12, 12, 12, 12);
    m_logEdit = new QPlainTextEdit(logCard);
    m_logEdit->setReadOnly(true);
    logLayout->addWidget(m_logEdit);
    logPageLayout->addWidget(logCard, 1);

    stack->addWidget(serverPage);
    stack->addWidget(certPage);
    stack->addWidget(zeroPage);
    stack->addWidget(logPage);
    setCentralWidget(root);

    for (int i = 0; i < navButtons.size(); ++i) {
        QPushButton *button = navButtons.at(i);
        connect(button, &QPushButton::clicked, this, [stack, navButtons, i]() {
            stack->setCurrentIndex(i);
            for (int n = 0; n < navButtons.size(); ++n)
                navButtons.at(n)->setChecked(n == i);
        });
    }

    connect(m_toggleButton, SIGNAL(clicked()), this, SLOT(toggleServer()));
    connect(m_certificateButton, SIGNAL(clicked()), this, SLOT(chooseCertificate()));
    connect(m_privateKeyButton, SIGNAL(clicked()), this, SLOT(choosePrivateKey()));
    connect(m_requestCertificateButton, SIGNAL(clicked()), this, SLOT(requestLetsEncrypt()));
    connect(m_zeroRequestButton, SIGNAL(clicked()), this, SLOT(requestZeroSsl()));
    connect(m_autoStartCheck, SIGNAL(toggled(bool)), this, SLOT(updateAutoStart(bool)));
}

void MainWindow::toggleServer()
{
    if (m_webServer->isRunning()) {
        stopRedirectServer();
        m_webServer->stop();
        setRunningState(false);
        return;
    }

    bool ok = false;
    const uint portValue = m_portEdit->text().trimmed().toUInt(&ok);
    if (!ok || portValue == 0 || portValue > 65535) {
        QMessageBox::warning(this, QStringLiteral("端口错误"), QStringLiteral("请输入 1 到 65535 的端口。"));
        return;
    }

    const bool https = m_httpsRadio->isChecked();
    if (https && (m_certificateEdit->text().trimmed().isEmpty() ||
                  m_privateKeyEdit->text().trimmed().isEmpty())) {
        QMessageBox::warning(this, QStringLiteral("缺少证书"),
                             QStringLiteral("请先到“HTTPS 证书”页面一键申请并启用证书。"));
        return;
    }

    if (m_webServer->start(static_cast<quint16>(portValue), https,
                           m_certificateEdit->text().trimmed(),
                           m_privateKeyEdit->text().trimmed())) {
        setRunningState(true);
        if (https)
            startRedirectServer();
    } else {
        QMessageBox::critical(this, QStringLiteral("启动失败"),
                              QStringLiteral("服务器无法启动，请查看日志。"));
    }
}

void MainWindow::chooseCertificate()
{
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择 PEM 证书"), applicationDirectory(),
        QStringLiteral("PEM 证书 (*.pem *.crt *.cer);;所有文件 (*.*)"));
    if (!path.isEmpty())
        m_certificateEdit->setText(QDir::toNativeSeparators(path));
}

void MainWindow::choosePrivateKey()
{
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("选择 PEM 私钥"), applicationDirectory(),
        QStringLiteral("PEM 私钥 (*.pem *.key);;所有文件 (*.*)"));
    if (!path.isEmpty())
        m_privateKeyEdit->setText(QDir::toNativeSeparators(path));
}

void MainWindow::requestLetsEncrypt()
{
    const QString domain = m_domainEdit->text().trimmed();
    if (domain.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("缺少域名"),
                             QStringLiteral("请输入已经解析到本机公网 IP 的域名。"));
        return;
    }
    startCertificateRequest(
        QStringLiteral("https://acme-v02.api.letsencrypt.org/directory"),
        QStringList() << domain);
}

void MainWindow::requestZeroSsl()
{
    const QString keyId = m_eabKeyEdit->text().trimmed();
    const QString hmac = m_eabHmacEdit->text().trimmed();
    const QString ip = m_zeroIpEdit->text().trimmed();
    QHostAddress address;
    if (keyId.isEmpty() || hmac.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("缺少 EAB 密钥"),
                             QStringLiteral("请填写 EAB Key 和 EAB HMAC Key。"));
        return;
    }
    if (!address.setAddress(ip)) {
        QMessageBox::warning(this, QStringLiteral("IP 无效"),
                             QStringLiteral("请输入有效的公网 IPv4 地址。"));
        return;
    }
    if (QMessageBox::question(this, QStringLiteral("确认申请"),
                              QStringLiteral("将通过 ZeroSSL 为 %1 申请 IP 证书，继续吗？").arg(ip))
        != QMessageBox::Yes)
        return;
    startCertificateRequest(QStringLiteral("https://acme.zerossl.com/v2/DV90"),
                            QStringList() << ip, keyId, hmac, true);
}

bool MainWindow::startChallengeServer()
{
    if (m_webServer->isRunning() && m_webServer->port() == 80 && !m_webServer->usesHttps()) {
        appendLog(QStringLiteral("主服务器端口 80 将直接提供 HTTP-01 验证"));
        return true;
    }
    if (m_redirectServer && m_redirectServer->isRunning()) {
        appendLog(QStringLiteral("HTTP 重定向服务器将提供 HTTP-01 验证"));
        return true;
    }
    if (m_challengeServer && m_challengeServer->isRunning())
        return true;

    m_challengeServer = new WebServer(applicationDirectory() + QStringLiteral("/www"), this);
    connect(m_challengeServer, SIGNAL(logMessage(QString)), this, SLOT(appendLog(QString)));
    if (!m_challengeServer->start(80, false)) {
        m_challengeServer->deleteLater();
        m_challengeServer = 0;
        QMessageBox::critical(this, QStringLiteral("端口 80 不可用"),
                              QStringLiteral("证书验证必须使用公网端口 80，请关闭占用端口的程序。"));
        return false;
    }
    appendLog(QStringLiteral("临时 HTTP-01 验证服务器已启动"));
    return true;
}

void MainWindow::stopChallengeServer()
{
    if (!m_challengeServer)
        return;
    m_challengeServer->stop();
    m_challengeServer->deleteLater();
    m_challengeServer = 0;
}

void MainWindow::startCertificateRequest(const QString &directoryUrl,
                                         const QStringList &identifiers,
                                         const QString &eabKey,
                                         const QString &eabHmac,
                                         bool zeroSsl)
{
    if (m_certificateRequestRunning)
        return;
    if (!startChallengeServer())
        return;

    const QString challengeDirectory = applicationDirectory() +
        QStringLiteral("/www/.well-known/acme-challenge");
    QDir().mkpath(challengeDirectory);
    const QString storageDirectory = applicationDirectory() +
        (zeroSsl ? QStringLiteral("/certs/zerossl") : QStringLiteral("/certs/letsencrypt"));

    m_certificateRequestRunning = true;
    m_requestCertificateButton->setEnabled(false);
    m_zeroRequestButton->setEnabled(false);
    if (zeroSsl) {
        setStatusLabelState(m_zeroStatusLabel, QStringLiteral("状态: 申请中..."),
                            QColor(QStringLiteral("#2679df")));
    } else {
        setStatusLabelState(m_certificateStatus, QStringLiteral("证书: 申请中..."),
                            QColor(QStringLiteral("#2679df")));
    }
    appendLog(QStringLiteral("开始申请证书: %1").arg(identifiers.join(QStringLiteral(", "))));

    QThread *thread = new QThread(this);
    CertificateWorker *worker = new CertificateWorker(
        directoryUrl, storageDirectory, challengeDirectory, identifiers,
        eabKey, eabHmac, zeroSsl);
    worker->moveToThread(thread);
    connect(thread, SIGNAL(started()), worker, SLOT(run()));
    connect(worker, SIGNAL(logMessage(QString)), this, SLOT(appendLog(QString)));
    connect(worker, SIGNAL(completed(bool,bool,QString,QString,QString)),
            this, SLOT(certificateRequestFinished(bool,bool,QString,QString,QString)));
    connect(worker, SIGNAL(completed(bool,bool,QString,QString,QString)),
            thread, SLOT(quit()));
    connect(worker, SIGNAL(completed(bool,bool,QString,QString,QString)),
            worker, SLOT(deleteLater()));
    connect(thread, SIGNAL(finished()), thread, SLOT(deleteLater()));
    thread->start();
}

void MainWindow::certificateRequestFinished(bool success, bool zeroSsl,
                                            const QString &certificatePath,
                                            const QString &privateKeyPath,
                                            const QString &error)
{
    m_certificateRequestRunning = false;
    m_requestCertificateButton->setEnabled(true);
    m_zeroRequestButton->setEnabled(true);
    stopChallengeServer();
    QDir(applicationDirectory() + QStringLiteral("/www/.well-known")).removeRecursively();

    if (!success) {
        if (zeroSsl)
            setStatusLabelState(m_zeroStatusLabel, QStringLiteral("状态: 申请失败"),
                                QColor(QStringLiteral("#d94b55")));
        else
            setStatusLabelState(m_certificateStatus, QStringLiteral("证书: 申请失败"),
                                QColor(QStringLiteral("#d94b55")));
        appendLog(QStringLiteral("证书申请失败: %1").arg(error));
        QMessageBox::critical(this, QStringLiteral("证书申请失败"), error);
        return;
    }

    m_certificateEdit->setText(QDir::toNativeSeparators(certificatePath));
    m_privateKeyEdit->setText(QDir::toNativeSeparators(privateKeyPath));
    if (zeroSsl) {
        m_zeroSslCertificatePath = certificatePath;
        m_zeroSslPrivateKeyPath = privateKeyPath;
        setStatusLabelState(m_zeroStatusLabel, QStringLiteral("状态: 证书有效"),
                            QColor(QStringLiteral("#17804b")));
    } else {
        m_letsEncryptCertificatePath = certificatePath;
        m_letsEncryptPrivateKeyPath = privateKeyPath;
        setStatusLabelState(m_certificateStatus, QStringLiteral("证书: 有效"),
                            QColor(QStringLiteral("#17804b")));
    }
    m_httpsRadio->setChecked(true);
    m_httpRadio->setChecked(false);
    m_portEdit->setText(QStringLiteral("443"));
    saveSettings();
    appendLog(QStringLiteral("证书已保存，正在启动 HTTPS 443，并启用 HTTP 80 自动跳转"));
    restartAsHttps();
}

void MainWindow::restartAsHttps()
{
    if (m_webServer->isRunning()) {
        stopRedirectServer();
        m_webServer->stop();
        setRunningState(false);
    }
    m_httpsRadio->setChecked(true);
    QTimer::singleShot(500, this, SLOT(toggleServer()));
}

void MainWindow::startRedirectServer()
{
    if (m_webServer->port() == 80)
        return;
    stopRedirectServer();
    m_redirectServer = new WebServer(applicationDirectory() + QStringLiteral("/www"), this);
    connect(m_redirectServer, SIGNAL(logMessage(QString)), this, SLOT(appendLog(QString)));
    if (!m_redirectServer->startRedirect(80, m_webServer->port())) {
        m_redirectServer->deleteLater();
        m_redirectServer = 0;
    }
}

void MainWindow::stopRedirectServer()
{
    if (!m_redirectServer)
        return;
    m_redirectServer->stop();
    m_redirectServer->deleteLater();
    m_redirectServer = 0;
}

void MainWindow::appendLog(const QString &message)
{
    m_logEdit->appendPlainText(message);
}

void MainWindow::setRunningState(bool running)
{
    m_toggleButton->setText(running ? QStringLiteral("停止服务器") : QStringLiteral("启动服务器"));
    m_toggleButton->setObjectName(running ? QStringLiteral("DangerButton")
                                          : QStringLiteral("PrimaryButton"));
    m_toggleButton->style()->unpolish(m_toggleButton);
    m_toggleButton->style()->polish(m_toggleButton);
    m_portEdit->setEnabled(!running);
    m_httpRadio->setEnabled(!running);
    m_httpsRadio->setEnabled(!running);
    m_statusLabel->setText(running
        ? QStringLiteral("状态: 运行中 (%1://0.0.0.0:%2/)")
              .arg(m_webServer->usesHttps() ? QStringLiteral("https") : QStringLiteral("http"))
              .arg(m_webServer->port())
        : QStringLiteral("状态: 已停止"));
    m_statusLabel->setStyleSheet(running
        ? QStringLiteral("QLabel#StateBadge { background: transparent; color: #17804b; font-weight: bold; }")
        : QStringLiteral("QLabel#StateBadge { background: transparent; color: #65748a; font-weight: bold; }"));
    m_serverStateIcon->setStyleSheet(running
        ? QStringLiteral("color: #25bc6a; font-size: 22px;")
        : QStringLiteral("color: #e45a62; font-size: 22px;"));
    m_serverStateTitle->setText(running
        ? QStringLiteral("网站服务器已启动")
        : QStringLiteral("网站服务器未启动"));
    m_serverStateHint->setText(running
        ? QStringLiteral("当前访问地址：%1://127.0.0.1:%2/")
              .arg(m_webServer->usesHttps() ? QStringLiteral("https") : QStringLiteral("http"))
              .arg(m_webServer->port())
        : QStringLiteral("点击启动后可访问：%1://127.0.0.1:%2/")
              .arg(m_httpsRadio->isChecked() ? QStringLiteral("https") : QStringLiteral("http"))
              .arg(m_portEdit->text().trimmed().isEmpty() ? QStringLiteral("8080")
                                                           : m_portEdit->text().trimmed()));
}

void MainWindow::updateCertificateStatus()
{
    const QString path = m_certificateEdit->text().trimmed();
    if (path.isEmpty() || !QFile::exists(path)) {
        setStatusLabelState(m_certificateStatus, QStringLiteral("证书: 未申请"),
                            QColor(QStringLiteral("#65748a")));
        return;
    }
    const QList<QSslCertificate> certificates = QSslCertificate::fromPath(path, QSsl::Pem);
    if (certificates.isEmpty()) {
        setStatusLabelState(m_certificateStatus, QStringLiteral("证书: 文件已保存"),
                            QColor(QStringLiteral("#2679df")));
        return;
    }
    const QDateTime expiry = certificates.first().expiryDate();
    setStatusLabelState(m_certificateStatus,
        QStringLiteral("证书: 有效，到期 %1").arg(expiry.toString(QStringLiteral("yyyy-MM-dd"))),
        QColor(QStringLiteral("#17804b")));
}

void MainWindow::checkAutoRenew()
{
    if (m_certificateRequestRunning)
        return;

    if (m_autoRenewCheck->isChecked() &&
        !m_letsEncryptCertificatePath.isEmpty() &&
        !m_domainEdit->text().trimmed().isEmpty()) {
        const QList<QSslCertificate> certificates =
            QSslCertificate::fromPath(m_letsEncryptCertificatePath, QSsl::Pem);
        if (!certificates.isEmpty() &&
            certificates.first().expiryDate() <=
                QDateTime::currentDateTime().addDays(m_renewDaysSpin->value())) {
            appendLog(QStringLiteral("Let's Encrypt 证书进入续签期"));
            startCertificateRequest(
                QStringLiteral("https://acme-v02.api.letsencrypt.org/directory"),
                QStringList() << m_domainEdit->text().trimmed());
            return;
        }
    }

    if (m_zeroAutoRenewCheck->isChecked() &&
        !m_zeroSslCertificatePath.isEmpty() &&
        !m_zeroIpEdit->text().trimmed().isEmpty() &&
        !m_eabKeyEdit->text().trimmed().isEmpty()) {
        const QList<QSslCertificate> certificates =
            QSslCertificate::fromPath(m_zeroSslCertificatePath, QSsl::Pem);
        if (!certificates.isEmpty() &&
            certificates.first().expiryDate() <=
                QDateTime::currentDateTime().addDays(m_zeroRenewDaysSpin->value())) {
            appendLog(QStringLiteral("ZeroSSL IP 证书进入续签期"));
            startCertificateRequest(
                QStringLiteral("https://acme.zerossl.com/v2/DV90"),
                QStringList() << m_zeroIpEdit->text().trimmed(),
                m_eabKeyEdit->text().trimmed(), m_eabHmacEdit->text().trimmed(), true);
        }
    }
}

QString MainWindow::localIpv4Address() const
{
    const QList<QHostAddress> addresses = QHostInfo::fromName(QHostInfo::localHostName()).addresses();
    for (int i = 0; i < addresses.size(); ++i) {
        if (addresses.at(i).protocol() == QAbstractSocket::IPv4Protocol &&
            !addresses.at(i).isLoopback())
            return addresses.at(i).toString();
    }
    return QStringLiteral("127.0.0.1");
}

QString MainWindow::applicationDirectory() const
{
    return QCoreApplication::applicationDirPath();
}

void MainWindow::loadSettings()
{
    QSettings settings(applicationDirectory() + QStringLiteral("/server.ini"), QSettings::IniFormat);
    settings.setIniCodec("UTF-8");
    m_portEdit->setText(settings.value(QStringLiteral("server/port"), 8080).toString());
    const bool https = settings.value(QStringLiteral("server/https"), false).toBool();
    m_httpsRadio->setChecked(https);
    m_httpRadio->setChecked(!https);
    m_domainEdit->setText(settings.value(QStringLiteral("certificate/domain")).toString());
    m_certificateEdit->setText(settings.value(QStringLiteral("certificate/file")).toString());
    m_privateKeyEdit->setText(settings.value(QStringLiteral("certificate/key")).toString());
    m_letsEncryptCertificatePath =
        settings.value(QStringLiteral("certificate/letsEncryptFile")).toString();
    m_letsEncryptPrivateKeyPath =
        settings.value(QStringLiteral("certificate/letsEncryptKey")).toString();
    m_zeroSslCertificatePath =
        settings.value(QStringLiteral("zerossl/certificateFile")).toString();
    m_zeroSslPrivateKeyPath =
        settings.value(QStringLiteral("zerossl/privateKeyFile")).toString();
    m_autoRenewCheck->setChecked(settings.value(QStringLiteral("certificate/autoRenew"), true).toBool());
    m_renewDaysSpin->setValue(settings.value(QStringLiteral("certificate/renewDays"), 10).toInt());
    m_eabKeyEdit->setText(settings.value(QStringLiteral("zerossl/eabKey")).toString());
    m_eabHmacEdit->setText(settings.value(QStringLiteral("zerossl/eabHmac")).toString());
    m_zeroIpEdit->setText(settings.value(QStringLiteral("zerossl/ip"), localIpv4Address()).toString());
    m_zeroAutoRenewCheck->setChecked(
        settings.value(QStringLiteral("zerossl/autoRenew"), false).toBool());
    m_zeroRenewDaysSpin->setValue(
        settings.value(QStringLiteral("zerossl/renewDays"), 10).toInt());
    if (!m_zeroSslCertificatePath.isEmpty() &&
        !QSslCertificate::fromPath(m_zeroSslCertificatePath, QSsl::Pem).isEmpty())
        setStatusLabelState(m_zeroStatusLabel, QStringLiteral("状态: 证书有效"),
                            QColor(QStringLiteral("#17804b")));
    updateCertificateStatus();

#ifdef Q_OS_WIN
    QSettings runKey(QStringLiteral("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                     QSettings::NativeFormat);
    m_autoStartCheck->blockSignals(true);
    m_autoStartCheck->setChecked(runKey.contains(QStringLiteral("LightWebServer")));
    m_autoStartCheck->blockSignals(false);
#endif
}

void MainWindow::saveSettings()
{
    QSettings settings(applicationDirectory() + QStringLiteral("/server.ini"), QSettings::IniFormat);
    settings.setIniCodec("UTF-8");
    settings.setValue(QStringLiteral("server/port"), m_portEdit->text().trimmed());
    settings.setValue(QStringLiteral("server/https"), m_httpsRadio->isChecked());
    settings.setValue(QStringLiteral("certificate/domain"), m_domainEdit->text().trimmed());
    settings.setValue(QStringLiteral("certificate/file"), m_certificateEdit->text().trimmed());
    settings.setValue(QStringLiteral("certificate/key"), m_privateKeyEdit->text().trimmed());
    settings.setValue(QStringLiteral("certificate/letsEncryptFile"),
                      m_letsEncryptCertificatePath);
    settings.setValue(QStringLiteral("certificate/letsEncryptKey"),
                      m_letsEncryptPrivateKeyPath);
    settings.setValue(QStringLiteral("certificate/autoRenew"), m_autoRenewCheck->isChecked());
    settings.setValue(QStringLiteral("certificate/renewDays"), m_renewDaysSpin->value());
    settings.setValue(QStringLiteral("zerossl/eabKey"), m_eabKeyEdit->text().trimmed());
    settings.setValue(QStringLiteral("zerossl/eabHmac"), m_eabHmacEdit->text().trimmed());
    settings.setValue(QStringLiteral("zerossl/ip"), m_zeroIpEdit->text().trimmed());
    settings.setValue(QStringLiteral("zerossl/certificateFile"), m_zeroSslCertificatePath);
    settings.setValue(QStringLiteral("zerossl/privateKeyFile"), m_zeroSslPrivateKeyPath);
    settings.setValue(QStringLiteral("zerossl/autoRenew"), m_zeroAutoRenewCheck->isChecked());
    settings.setValue(QStringLiteral("zerossl/renewDays"), m_zeroRenewDaysSpin->value());
    settings.sync();
}

void MainWindow::updateAutoStart(bool enabled)
{
#ifdef Q_OS_WIN
    QSettings runKey(QStringLiteral("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                     QSettings::NativeFormat);
    if (enabled) {
        const QString command = QStringLiteral("\"%1\"").arg(
            QDir::toNativeSeparators(QCoreApplication::applicationFilePath()));
        runKey.setValue(QStringLiteral("LightWebServer"), command);
    } else {
        runKey.remove(QStringLiteral("LightWebServer"));
    }
#else
    Q_UNUSED(enabled)
#endif
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    saveSettings();
    stopChallengeServer();
    stopRedirectServer();
    m_webServer->stop();
    QMainWindow::closeEvent(event);
}
