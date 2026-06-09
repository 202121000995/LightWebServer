using System;
using System.Drawing;
using System.Windows.Forms;
using System.IO;
using System.Threading;
using System.Net;
using System.Diagnostics;

public class MainForm : Form
{
    private TabControl _tabs;
    private TabPage _tabHome, _tabZero;
    private TextBox _txtPort, _txtLog, _txtDomain;
    private Button _btnToggle, _btnDomainCert;
    private RadioButton _rbHttp, _rbHttps;
    private CheckBox _chkAutoStart;
    private Label _lblStatus, _lblCert;
    private WebServer _server;
    private bool _running;
    private int _port;
    private string _certThumb = "", _certDomain = "";
    private string _wwwRoot;

    private TextBox _txtEabKey, _txtEabHmac, _txtZeroIp;
    private Button _btnZeroCert;
    private Label _lblZeroStatus;

    private HttpListener _challengeServer;
    private HttpListener _redirectServer;
    private CheckBox _chkAutoRenew, _chkZeroAutoRenew;
    private NumericUpDown _numRenewDays, _numZeroRenewDays;
    private System.Windows.Forms.Timer _autoRenewTimer;
    private DateTime _lastRenewCheck = DateTime.MinValue;

    public MainForm()
    {
        _wwwRoot = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "www");
        if (!Directory.Exists(_wwwRoot)) Directory.CreateDirectory(_wwwRoot);
        InitializeComponent();
        LoadConfig();
        _autoRenewTimer = new System.Windows.Forms.Timer { Interval = 21600000 };
        _autoRenewTimer.Tick += (s, ev) => CheckAutoRenew();
        if (_chkAutoRenew.Checked || _chkZeroAutoRenew.Checked) _autoRenewTimer.Start();
    }

    private void InitializeComponent()
    {
        this.Text = "轻量网页服务器 v4.0";
        this.Size = new Size(530, 620);
        this.MinimumSize = new Size(400, 480);
        this.StartPosition = FormStartPosition.CenterScreen;
        this.Font = new Font("Microsoft YaHei", 9F);
        this.MaximizeBox = true;

        _tabs = new TabControl { Dock = DockStyle.Fill };

        _tabHome = new TabPage(" 服务器设置 ");
        var p1 = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(10) };
        p1.ColumnCount = 1; p1.RowCount = 3;
        p1.RowStyles.Add(new RowStyle(SizeType.Absolute, 170));
        p1.RowStyles.Add(new RowStyle(SizeType.Absolute, 200));
        p1.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var sg = new GroupBox { Text = " 服务器设置 ", Dock = DockStyle.Fill };
        var sl = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12) };
        sl.ColumnCount = 4; sl.RowCount = 3;
        sl.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 155));
        sl.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
        sl.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        sl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        sl.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        sl.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));
        sl.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));

        sl.Controls.Add(new Label { Text = "监听端口:", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
        _txtPort = new TextBox { Text = "8080", Width = 65 };
        sl.Controls.Add(_txtPort, 1, 0);
        _rbHttp = new RadioButton { Text = "HTTP", Checked = true, AutoSize = true };
        sl.Controls.Add(_rbHttp, 2, 0);
        _rbHttps = new RadioButton { Text = "HTTPS", AutoSize = true };
        sl.Controls.Add(_rbHttps, 3, 0);

        _btnToggle = new Button { Text = "启动服务器", Width = 90, Height = 24 };
        _btnToggle.Click += BtnToggle_Click;
        sl.Controls.Add(_btnToggle, 0, 1);
        _chkAutoStart = new CheckBox { Text = "开机自动启动", AutoSize = true };
        _chkAutoStart.CheckedChanged += (s, e) => SetAutoStart(_chkAutoStart.Checked);
        sl.Controls.Add(_chkAutoStart, 3, 1);

        _lblStatus = new Label { Text = "状态: 已停止", AutoSize = true, ForeColor = Color.Gray };
        sl.Controls.Add(_lblStatus, 0, 2); sl.SetColumnSpan(_lblStatus, 4);
        sg.Controls.Add(sl); p1.Controls.Add(sg, 0, 0);

        var cg = new GroupBox { Text = " 证书管理 (Let's Encrypt) ", Dock = DockStyle.Fill };
        var cl = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12) };
        cl.ColumnCount = 4; cl.RowCount = 4;
        cl.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 80));
        cl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        cl.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 135));
        cl.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 135));
        cl.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        cl.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));
        cl.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
        cl.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));

        cl.Controls.Add(new Label { Text = "域名：", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
        _txtDomain = new TextBox { Text = "", Dock = DockStyle.Fill };
        cl.Controls.Add(_txtDomain, 1, 0); cl.SetColumnSpan(_txtDomain, 3);

        _btnDomainCert = new Button { Text = "申请免费证书", Width = 88, Height = 22 };
        _btnDomainCert.Click += BtnDomainCert_Click;
        cl.Controls.Add(_btnDomainCert, 0, 1); cl.SetColumnSpan(_btnDomainCert, 4);

        _lblCert = new Label { Text = "证书: 未申请", AutoSize = true, ForeColor = Color.Gray };
        cl.Controls.Add(_lblCert, 0, 2); cl.SetColumnSpan(_lblCert, 4);

        _chkAutoRenew = new CheckBox { Text = "自动续签", AutoSize = true, Checked = true };
        _numRenewDays = new NumericUpDown { Minimum = 1, Maximum = 60, Value = 10, Width = 55 };
        cl.Controls.Add(_chkAutoRenew, 0, 3);
        cl.Controls.Add(_numRenewDays, 1, 3);
        cl.Controls.Add(new Label { Text = "天前续签", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft }, 2, 3);

        cg.Controls.Add(cl); p1.Controls.Add(cg, 0, 1);

        var lg = new GroupBox { Text = " 日志输出 ", Dock = DockStyle.Fill };
        _txtLog = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
            ScrollBars = ScrollBars.Vertical, BackColor = Color.FromArgb(30, 30, 30),
            ForeColor = Color.FromArgb(0, 255, 0), Font = GetFont("Consolas", 9), WordWrap = true };
        lg.Controls.Add(_txtLog); p1.Controls.Add(lg, 0, 2);

        _tabHome.Controls.Add(p1);
        _tabs.TabPages.Add(_tabHome);

        _tabZero = new TabPage(" ZeroSSL IP证书 ");
        var p2 = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(20) };
        p2.ColumnCount = 1; p2.RowCount = 2;
        p2.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        p2.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var zeroBox = new GroupBox { Text = " ZeroSSL IP 证书配置 ", Dock = DockStyle.Fill, Height = 300 };
        var zl = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(16) };
        zl.ColumnCount = 2; zl.RowCount = 7;
        zl.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
        zl.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        zl.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
        zl.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
        zl.RowStyles.Add(new RowStyle(SizeType.Absolute, 40));
        zl.RowStyles.Add(new RowStyle(SizeType.Absolute, 50));
        zl.RowStyles.Add(new RowStyle(SizeType.Absolute, 6));
        zl.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
        zl.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));

        zl.Controls.Add(new Label { Text = "EAB Key:", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft }, 0, 0);
        _txtEabKey = new TextBox { Text = "", Dock = DockStyle.Fill };
        zl.Controls.Add(_txtEabKey, 1, 0);

        zl.Controls.Add(new Label { Text = "EAB HMAC Key:", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft }, 0, 1);
        _txtEabHmac = new TextBox { Text = "", Dock = DockStyle.Fill };
        zl.Controls.Add(_txtEabHmac, 1, 1);

        zl.Controls.Add(new Label { Text = "目标 IP:", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft }, 0, 2);
        _txtZeroIp = new TextBox { Text = GetLocalIP(), Dock = DockStyle.Fill };
        zl.Controls.Add(_txtZeroIp, 1, 2);

        _btnZeroCert = new Button { Text = "申请 ZeroSSL IP 证书", Width = 148, Height = 24 };
        _btnZeroCert.Click += BtnZeroCert_Click;
        zl.Controls.Add(_btnZeroCert, 0, 3); zl.SetColumnSpan(_btnZeroCert, 2);

        _lblZeroStatus = new Label { Text = "状态: 未申请", AutoSize = true, ForeColor = Color.Gray };
        zl.Controls.Add(_lblZeroStatus, 0, 5); zl.SetColumnSpan(_lblZeroStatus, 2);

        _chkZeroAutoRenew = new CheckBox { Text = "自动续签", AutoSize = true };
        _numZeroRenewDays = new NumericUpDown { Minimum = 1, Maximum = 60, Value = 10, Width = 55 };
        var zRenewPanel = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, Dock = DockStyle.Fill };
        zRenewPanel.Controls.Add(_numZeroRenewDays);
        zRenewPanel.Controls.Add(new Label { Text = "天", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft });
        zl.Controls.Add(_chkZeroAutoRenew, 0, 6);
        zl.Controls.Add(zRenewPanel, 1, 6);

        zeroBox.Controls.Add(zl); p2.Controls.Add(zeroBox, 0, 0);

        var note = new Label { Text = "注意：需要先在 https://app.zerossl.com 注册账号\n在 Developer → EAB Credentials 获取密钥后填入上方\nZeroSSL 支持公网 IP 证书，浏览器信任" };
        p2.Controls.Add(note, 0, 1);

        _tabZero.Controls.Add(p2);
        _tabs.TabPages.Add(_tabZero);

        this.Controls.Add(_tabs);
    }

    // ===== 服务器控制 =====
    private void BtnToggle_Click(object sender, EventArgs e)
    { if (_running) Stop(); else Start(); }

    private void Start()
    {
        if (!int.TryParse(_txtPort.Text.Trim(), out _port) || _port < 1 || _port > 65535)
        { MessageBox.Show("请输入有效端口"); return; }
        bool https = _rbHttps.Checked;
        if (https && string.IsNullOrEmpty(_certThumb))
        { MessageBox.Show("HTTPS 需要证书"); return; }
        _server = new WebServer(_wwwRoot);
        _server.OnLog += AppendLog;
        System.Security.Cryptography.X509Certificates.X509Certificate2 sslCert = null;
        if (https && !string.IsNullOrEmpty(_certThumb))
        {
            _lblStatus.Text = string.Format("状态: 加载证书..."); _lblStatus.ForeColor = Color.Orange;
            AppendLog("加载证书...");
            try {
                var store = new System.Security.Cryptography.X509Certificates.X509Store(
                    System.Security.Cryptography.X509Certificates.StoreName.My,
                    System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine);
                store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
                foreach (var c in store.Certificates)
                {
                    if (c.Thumbprint.Equals(_certThumb, StringComparison.OrdinalIgnoreCase) && c.HasPrivateKey)
                    { sslCert = c; break; }
                }
                store.Close();
            } catch { }
            if (sslCert == null) { MessageBox.Show("无法加载证书"); return; }
            AppendLog("证书已加载: " + sslCert.Subject);
        }
        if (_server.Start(_port, https, sslCert))
        {
            if (https) StartRedirectServer();
            _running = true; _btnToggle.Text = "停止服务器";
            _lblStatus.Text = string.Format("状态: 运行中 ({0}://+:{1}/)", https ? "https" : "http", _port);
            _lblStatus.ForeColor = Color.Green;
            _txtPort.Enabled = false; _rbHttp.Enabled = false; _rbHttps.Enabled = false;
        }
        else { if (https) CertUtil.UnbindCertFromPort(_port); _server.Dispose(); _server = null; }
    }

    private void Stop()
    {
        StopRedirectServer();
        if (_server != null)
        { bool h = _server.UseHttps; int p = _server.Port; _server.Stop(); _server.Dispose(); _server = null; if (h) CertUtil.UnbindCertFromPort(p); }
        _running = false; _btnToggle.Text = "启动服务器"; _lblStatus.Text = "状态: 已停止"; _lblStatus.ForeColor = Color.Gray;
        _txtPort.Enabled = true; _rbHttp.Enabled = true; _rbHttps.Enabled = true;
    }

    // ===== Let's Encrypt 证书 =====
    private void BtnDomainCert_Click(object sender, EventArgs e)
    {
        string d = _txtDomain.Text.Trim();
        if (string.IsNullOrEmpty(d)) { MessageBox.Show("请输入域名"); return; }
        if (!string.IsNullOrEmpty(_certThumb))
        {
            var existing = CertUtil.GetInstalledCertificates();
            foreach (var c in existing)
            {
                if (c.Thumbprint == _certThumb && c.NotAfter > DateTime.Now && c.Subject.Contains(d))
                {
                    _lblCert.Text = "证书: 有效 (无需重新申请)"; _lblCert.ForeColor = Color.Green;
                    _rbHttps.Checked = true;
                    AppendLog("已有有效证书: " + c.Subject + " 到期: " + c.NotAfter.ToString("yyyy-MM-dd"));
                    return;
                }
            }
        }
        _btnDomainCert.Enabled = false;
        _certDomain = d; _lblCert.Text = "证书: 申请中..."; _lblCert.ForeColor = Color.Orange;
        AppendLog("开始申请证书(Let's Encrypt): " + d);
        ThreadPool.QueueUserWorkItem(obj =>
        {
            try { DoAcme(d); }
            finally { this.BeginInvoke((MethodInvoker)delegate { _btnDomainCert.Enabled = true; }); }
        });
    }


    private void StartChallengeServer()
    {
        if (_running && _port == 80)
        {
            AppendLog("主服务器已在端口 80，直接用于验证");
            return;
        }
        try
        {
            _challengeServer = new HttpListener();
            _challengeServer.Prefixes.Add("http://+:80/.well-known/acme-challenge/");
            _challengeServer.Start();
            AppendLog("临时验证服务器已启动 (端口 80)");
            ThreadPool.QueueUserWorkItem(_ =>
            {
                while (_challengeServer != null && _challengeServer.IsListening)
                {
                    try
                    {
                        var ctx = _challengeServer.GetContext();
                        string path = ctx.Request.RawUrl;
                        string localPath = Path.Combine(_wwwRoot, path.TrimStart('/'));
                        if (File.Exists(localPath))
                        {
                            byte[] data = System.IO.File.ReadAllBytes(localPath);
                            ctx.Response.ContentType = "text/plain";
                            ctx.Response.ContentLength64 = data.Length;
                            ctx.Response.OutputStream.Write(data, 0, data.Length);
                        }
                        else { ctx.Response.StatusCode = 404; }
                        ctx.Response.OutputStream.Close();
                    }
                    catch { break; }
                }
            });
        }
        catch (Exception ex) { AppendLog("启动端口 80 验证服务器失败: " + ex.Message); }
    }

    private void StopChallengeServer()
    {
        if (_challengeServer != null)
        {
            try { _challengeServer.Stop(); } catch { }
            try { ((IDisposable)_challengeServer).Dispose(); } catch { }
            _challengeServer = null;
        }
    }

    private void DoAcme(string domain)
    {
        var client = new AcmeClient(false);
        client.OnLog += (m) => AppendLog(m);
        string pem, err;

        StartChallengeServer();

        bool ok = client.RequestCertificate(new[] { domain }, (token, key) =>
        {
            string dir = Path.Combine(_wwwRoot, ".well-known", "acme-challenge");
            try { if (!Directory.Exists(dir)) Directory.CreateDirectory(dir); File.WriteAllText(Path.Combine(dir, token), key); } catch { }
        }, out pem, out err);

        StopChallengeServer();

        try { string d = Path.Combine(_wwwRoot, ".well-known"); if (Directory.Exists(d)) Directory.Delete(d, true); } catch { }
        this.BeginInvoke((MethodInvoker)delegate
        {
            if (ok)
            {
                var certs = CertUtil.GetInstalledCertificates();
                foreach (var c in certs) { if (c.Subject.Contains(domain)) { _certThumb = c.Thumbprint; break; } }
                _lblCert.Text = "证书: 有效"; _lblCert.ForeColor = Color.Green;
                _rbHttps.Checked = true; AppendLog("证书成功！正在启动 HTTPS 服务...");
                AutoStartAfterCert();
            }
            else { _lblCert.Text = "证书: 申请失败"; _lblCert.ForeColor = Color.Red; AppendLog("失败: " + err); }
        });
    }

    private void StartRedirectServer()
    {
        try
        {
            _redirectServer = new HttpListener();
            _redirectServer.Prefixes.Add("http://+:80/");
            _redirectServer.Start();
            AppendLog("HTTP→HTTPS 重定向已启动 (80→443)");
            ThreadPool.QueueUserWorkItem(_ =>
            {
                while (_redirectServer != null && _redirectServer.IsListening)
                {
                    try
                    {
                        var ctx = _redirectServer.GetContext();
                        string url = "https://" + ctx.Request.Url.Host + ctx.Request.Url.PathAndQuery;
                        ctx.Response.StatusCode = 302;
                        ctx.Response.Headers.Add("Location", url);
                        ctx.Response.OutputStream.Close();
                    }
                    catch { break; }
                }
            });
        }
        catch (Exception ex) { AppendLog("启动 HTTP 重定向失败: " + ex.Message); }
    }

    private void StopRedirectServer()
    {
        if (_redirectServer != null)
        {
            try { _redirectServer.Stop(); } catch { }
            try { ((IDisposable)_redirectServer).Dispose(); } catch { }
            _redirectServer = null;
        }
    }

    private void AutoStartAfterCert()
    {
        if (_running)
        {
            AppendLog("服务器正在运行，即将重启为 HTTPS 模式...");
            int oldPort = _server != null ? _server.Port : 80;
            Stop();
            try {
                var p = new ProcessStartInfo("netsh", "http delete urlacl url=http://+:" + oldPort + "/");
                p.UseShellExecute = false; p.CreateNoWindow = true;
                using (var pr = Process.Start(p)) { pr.WaitForExit(5000); }
            } catch { }
            AppendLog("等待端口释放...");
            System.Threading.Thread.Sleep(3000);
        }
        System.Threading.Thread.Sleep(1000);
        Start();
    }

    // ===== ZeroSSL IP 证书 =====
    private void BtnZeroCert_Click(object sender, EventArgs e)
    {
        string eabKey = _txtEabKey.Text.Trim();
        string eabHmac = _txtEabHmac.Text.Trim();
        string ip = _txtZeroIp.Text.Trim();
        if (string.IsNullOrEmpty(eabKey) || string.IsNullOrEmpty(eabHmac)) { MessageBox.Show("请先填入 EAB Key 和 HMAC Key"); return; }
        if (string.IsNullOrEmpty(ip)) { MessageBox.Show("请输入目标 IP"); return; }
        if (!MessageBox.Show("将通过 ZeroSSL 申请 IP 证书:\n" + ip + "\n继续吗?", "", MessageBoxButtons.YesNo).Equals(DialogResult.Yes)) return;
        _lblZeroStatus.Text = "状态: 申请中..."; _lblZeroStatus.ForeColor = Color.Orange;
        _btnZeroCert.Enabled = false;
        AppendLog("开始申请 ZeroSSL IP 证书: " + ip);
        ThreadPool.QueueUserWorkItem(_ => DoZeroSSL(eabKey, eabHmac, ip));
    }

    private void DoZeroSSL(string eabKey, string eabHmac, string ip)
    {
        try
        {
            string zerosslDir = "https://acme.zerossl.com/v2/DV90";
            var client = new AcmeClient(zerosslDir, eabKey, eabHmac);
            client.OnLog += (m) => AppendLog(m);
            string pem, err;

            StartChallengeServer();

            bool ok = client.RequestCertificate(new[] { ip }, (token, key) =>
            {
                string dir = Path.Combine(_wwwRoot, ".well-known", "acme-challenge");
                try { if (!Directory.Exists(dir)) Directory.CreateDirectory(dir); File.WriteAllText(Path.Combine(dir, token), key); } catch { }
            }, out pem, out err);

            StopChallengeServer();

            try { string d = Path.Combine(_wwwRoot, ".well-known"); if (Directory.Exists(d)) Directory.Delete(d, true); } catch { }
            this.BeginInvoke((MethodInvoker)delegate
            {
                _btnZeroCert.Enabled = true;
                if (ok)
                {
                    var certs = CertUtil.GetInstalledCertificates();
                    foreach (var c in certs) { if (c.Subject.Contains(ip)) { _certThumb = c.Thumbprint; break; } }
                    _lblZeroStatus.Text = "状态: 证书有效"; _lblZeroStatus.ForeColor = Color.Green;
                    _rbHttps.Checked = true; AppendLog("ZeroSSL 证书成功！正在启动 HTTPS 服务...");
                    AutoStartAfterCert();
                }
                else { _lblZeroStatus.Text = "状态: 申请失败"; _lblZeroStatus.ForeColor = Color.Red; AppendLog("ZeroSSL 失败: " + err); }
            });
        }
        catch (Exception ex)
        {
            this.BeginInvoke((MethodInvoker)delegate
            { _btnZeroCert.Enabled = true; _lblZeroStatus.Text = "状态: 出错"; _lblZeroStatus.ForeColor = Color.Red; AppendLog("ZeroSSL 异常: " + ex.Message); });
        }
    }

    private void CheckAutoRenew()
    {
        if ((DateTime.Now - _lastRenewCheck).TotalHours < 4) return;
        _lastRenewCheck = DateTime.Now;
        if (_chkAutoRenew.Checked && !string.IsNullOrEmpty(_certThumb) && !string.IsNullOrEmpty(_certDomain))
        {
            int days = (int)_numRenewDays.Value;
            var certs = CertUtil.GetInstalledCertificates();
            foreach (var c in certs)
            {
                if (c.Thumbprint.Equals(_certThumb, StringComparison.OrdinalIgnoreCase) && c.NotAfter < DateTime.Now.AddDays(days))
                {
                    AppendLog("自动续签 LE 证书: " + c.Subject + " (到期 " + c.NotAfter.ToString("yyyy-MM-dd") + ")");
                    ThreadPool.QueueUserWorkItem(_ => DoAcme(_certDomain));
                    break;
                }
            }
        }
        if (_chkZeroAutoRenew.Checked && !string.IsNullOrEmpty(_txtEabKey.Text) && !string.IsNullOrEmpty(_txtZeroIp.Text))
        {
            int days = (int)_numZeroRenewDays.Value;
            string ip = _txtZeroIp.Text.Trim();
            var certs = CertUtil.GetInstalledCertificates();
            foreach (var c in certs)
            {
                if (c.Subject.Contains(ip) && c.NotAfter < DateTime.Now.AddDays(days))
                {
                    AppendLog("自动续签 ZeroSSL 证书: " + ip + " (到期 " + c.NotAfter.ToString("yyyy-MM-dd") + ")");
                    string key = _txtEabKey.Text.Trim(), hmac = _txtEabHmac.Text.Trim();
                    ThreadPool.QueueUserWorkItem(_ => DoZeroSSL(key, hmac, ip));
                    break;
                }
            }
        }
    }

    // ===== 工具方法 =====
    private static Font GetFont(string name, float size)
    {
        try { return new Font(name, size); }
        catch { try { return new Font("Courier New", size); } catch { return SystemFonts.DefaultFont; } }
    }

    private void AppendLog(string msg)
    {
        if (_txtLog.IsDisposed) return;
        if (this.InvokeRequired) { try { this.BeginInvoke((MethodInvoker)delegate { AppendLog(msg); }); } catch { } return; }
        _txtLog.AppendText("[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + msg + "\r\n");
        _txtLog.SelectionStart = _txtLog.Text.Length; _txtLog.ScrollToCaret();
    }

    private static string GetLocalIP()
    { try { var h = Dns.GetHostEntry(Dns.GetHostName()); foreach (var ip in h.AddressList) if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) return ip.ToString(); } catch { } return "127.0.0.1"; }

    private void SetAutoStart(bool en)
    {
        try
        {
            string kn = "LightWebServer";
            string ex = "\"" + Application.ExecutablePath + "\"";
            using (var k = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
            { if (en) k.SetValue(kn, ex); else if (k.GetValue(kn) != null) k.DeleteValue(kn); }
        }
        catch { }
    }

    private void LoadConfig()
    {
        string cf = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "server.cfg");
        if (!File.Exists(cf)) return;
        foreach (string l in File.ReadAllLines(cf))
        {
            int e = l.IndexOf('='); if (e < 0) continue;
            string k = l.Substring(0, e).Trim(), v = l.Substring(e + 1).Trim();
            if (k == "port") _txtPort.Text = v;
            else if (k == "cert_thumbprint") { _certThumb = v; _lblCert.Text = "证书: 有效 (已保存)"; _lblCert.ForeColor = Color.Green; _rbHttps.Checked = true; }
            else if (k == "cert_domain") { _certDomain = v; _txtDomain.Text = v; }
            else if (k == "eab_key") _txtEabKey.Text = v;
            else if (k == "eab_hmac") _txtEabHmac.Text = v;
            else if (k == "zero_ip") _txtZeroIp.Text = v;
            else if (k == "zero_cert_ok") { if (v == "true") { _lblZeroStatus.Text = "状态: 证书有效"; _lblZeroStatus.ForeColor = Color.Green; } }
            else if (k == "auto_renew") _chkAutoRenew.Checked = (v == "true");
            else if (k == "renew_days") { int d; if (int.TryParse(v, out d) && d >= 1 && d <= 60) _numRenewDays.Value = d; }
            else if (k == "zero_auto_renew") _chkZeroAutoRenew.Checked = (v == "true");
            else if (k == "zero_renew_days") { int d; if (int.TryParse(v, out d) && d >= 1 && d <= 60) _numZeroRenewDays.Value = d; }
        }
        if (string.IsNullOrEmpty(_certThumb))
        {
            try {
                var store = new System.Security.Cryptography.X509Certificates.X509Store(
                    System.Security.Cryptography.X509Certificates.StoreName.My,
                    System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine);
                store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
                foreach (var cert in store.Certificates)
                {
                    if (!cert.HasPrivateKey) continue;
                    if (cert.Subject.Contains("Let's Encrypt") || cert.Issuer.Contains("Let's Encrypt"))
                    { _certThumb = cert.Thumbprint; _lblCert.Text = "证书: 有效 (已安装)"; _lblCert.ForeColor = Color.Green; _rbHttps.Checked = true; break; }
                }
                store.Close();
            } catch { }
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        string cfg = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "server.cfg");
        try { using (var w = new StreamWriter(cfg, false)) { w.WriteLine("port=" + _txtPort.Text); w.WriteLine("cert_thumbprint=" + _certThumb); w.WriteLine("cert_domain=" + _certDomain); w.WriteLine("eab_key=" + _txtEabKey.Text); w.WriteLine("eab_hmac=" + _txtEabHmac.Text); w.WriteLine("zero_ip=" + _txtZeroIp.Text); w.WriteLine("zero_cert_ok=" + (_lblZeroStatus.Text.Contains("有效") ? "true" : "false")); w.WriteLine("auto_renew=" + (_chkAutoRenew.Checked ? "true" : "false")); w.WriteLine("renew_days=" + (int)_numRenewDays.Value); w.WriteLine("zero_auto_renew=" + (_chkZeroAutoRenew.Checked ? "true" : "false")); w.WriteLine("zero_renew_days=" + (int)_numZeroRenewDays.Value); } } catch { }
        if (_running) Stop();
        base.OnFormClosing(e);
    }
}
