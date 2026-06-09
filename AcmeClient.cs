using System;
using System.IO;
using System.Net;
using System.Text;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Diagnostics;

public class AcmeClient
{
    private static readonly string LETSENCRYPT_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory";
    private static readonly string LETSENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory";

    private RSACryptoServiceProvider _accountKey;
    private string _kid;
    private Dictionary<string, string> _directoryUrls;
    private bool _useStaging;
    private string _directoryUrl = null;
    private string _eabKid = null;
    private string _eabHmacKey = null;
    private string _certsDir;

    public event Action<string> OnLog;

    public AcmeClient(bool useStaging = false)
    {
        // 启用 TLS 1.2 (.NET 4.0 默认只支持 TLS 1.0, Let's Encrypt 要求 TLS 1.2)
        try { System.Net.ServicePointManager.SecurityProtocol = (System.Net.SecurityProtocolType)(3072 | 768 | 192); } catch { }
        _useStaging = useStaging;
        _certsDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "certs");
        if (!Directory.Exists(_certsDir)) Directory.CreateDirectory(_certsDir);
    }

    public AcmeClient(string directoryUrl, string eabKid = null, string eabHmacKey = null)
    {
        try { System.Net.ServicePointManager.SecurityProtocol = (System.Net.SecurityProtocolType)(3072 | 768 | 192); } catch { }
        _directoryUrl = directoryUrl;
        _eabKid = eabKid;
        _eabHmacKey = eabHmacKey;
        _certsDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "certs");
        if (!Directory.Exists(_certsDir)) Directory.CreateDirectory(_certsDir);
    }

    private string GetDirectoryUrl()
    {
        if (!string.IsNullOrEmpty(_directoryUrl)) return _directoryUrl;
        return _useStaging ? LETSENCRYPT_STAGING : LETSENCRYPT_DIRECTORY;
    }

    public bool RequestCertificate(string[] domains, Action<string, string> serveChallenge,
        out string certPem, out string error)
    {
        certPem = "";
        error = "";

        try
        {
            _accountKey = GetOrCreateAccountKey();
            string dirJson, orderUrl, authUrl, challengeUrl, token, csrB64, finalUrl, certUrl;

            Log("获取 ACME 目录...");
            if (!HttpGetJson(GetDirectoryUrl(), out dirJson, out error)) return false;
            _directoryUrls = ParseDirectoryUrls(dirJson);

            Log("注册 ACME 账户...");
            if (!CreateAccount(out error)) return false;

            Log("创建订单...");
            if (!CreateOrder(domains, out orderUrl, out error)) return false;

            Log("获取授权...");
            if (!GetFirstAuthorization(orderUrl, out authUrl, out error)) return false;

            Log("获取 challenge...");
            if (!GetHttpChallenge(authUrl, out challengeUrl, out token, out error)) return false;

            string ka = token + "." + JwkThumbprint(_accountKey);
            Log("响应挑战...");
            if (serveChallenge != null) serveChallenge(token, ka);
            if (!RespondChallenge(challengeUrl, out error)) return false;

            Log("等待验证...");
            if (!PollAuthorization(authUrl, out error)) return false;

            Log("生成 CSR...");
            if (!GenerateCSR(domains, out csrB64, out error)) return false;

            Log("提交 CSR...");
            if (!GetFinalizeUrl(orderUrl, out finalUrl, out error)) return false;
            if (!FinalizeOrder(finalUrl, csrB64, out error)) return false;

            Log("等待签发...");
            if (!PollOrder(orderUrl, out certUrl, out error)) return false;

            Log("下载证书...");
            if (!DownloadCertificate(certUrl, out certPem, out error)) return false;

            Log("安装证书...");
            if (!InstallCertFromPem(certPem, domains[0], out error)) return false;

            Log("成功！");
            return true;
        }
        catch (Exception ex) { error = "ACME异常: " + ex.Message; return false; }
    }

    private RSACryptoServiceProvider GetOrCreateAccountKey()
    {
        string f = Path.Combine(_certsDir, "acme_account_key.xml");
        var rsa = new RSACryptoServiceProvider(2048);
        rsa.PersistKeyInCsp = false;
        if (File.Exists(f)) { rsa.FromXmlString(File.ReadAllText(f)); }
        else { File.WriteAllText(f, rsa.ToXmlString(true)); }
        return rsa;
    }

    private bool HttpGetJson(string url, out string json, out string error)
    {
        json = ""; error = "";
        try
        {
            // HTTPS get via raw socket + SslStream (绕过 ServicePointManager)
            json = RawHttpsRequest("GET", url, null);
            return true;
        }
        catch (Exception ex) { error = "GET失败: " + ex.Message; return false; }
    }

    private bool HttpPostJson(string url, string payload,
        out string respJson, out string respHdrs, out string error)
    {
        respJson = ""; respHdrs = ""; error = "";
        try
        {
            string nonce = GetNonce();
            if (string.IsNullOrEmpty(nonce)) nonce = Guid.NewGuid().ToString("N");
            string hdr;
            if (!string.IsNullOrEmpty(_kid))
                hdr = "{\"alg\":\"RS256\",\"kid\":\"" + _kid + "\",\"nonce\":\"" + nonce + "\",\"url\":\"" + url + "\"}";
            else
                hdr = "{\"alg\":\"RS256\",\"jwk\":" + JwkToJson(_accountKey) + ",\"nonce\":\"" + nonce + "\",\"url\":\"" + url + "\"}";

            string pb = B64(Encoding.UTF8.GetBytes(hdr));
            string pp = B64(Encoding.UTF8.GetBytes(payload));
            byte[] sig = _accountKey.SignData(Encoding.UTF8.GetBytes(pb + "." + pp), CryptoConfig.MapNameToOID("SHA256"));
            byte[] data = Encoding.UTF8.GetBytes("{\"protected\":\"" + pb + "\",\"payload\":\"" + pp + "\",\"signature\":\"" + B64(sig) + "\"}");

            var req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST"; req.ContentType = "application/jose+json";
            req.Accept = "application/json"; req.UserAgent = "LW/1.0"; req.ContentLength = data.Length;
            using (var s = req.GetRequestStream()) s.Write(data, 0, data.Length);
            using (var r = (HttpWebResponse)req.GetResponse())
            {
                var sb = new StringBuilder();
                foreach (string k in r.Headers.AllKeys) sb.AppendLine(k + ": " + r.Headers[k]);
                respHdrs = sb.ToString();
                using (var sr = new StreamReader(r.GetResponseStream())) respJson = sr.ReadToEnd();
                return true;
            }
        }
        catch (WebException ex)
        {
            if (ex.Response != null)
                using (var sr = new StreamReader(ex.Response.GetResponseStream())) respJson = sr.ReadToEnd();
            error = "POST失败: " + (ex.Response != null ? respJson : ex.Message);
            return false;
        }
        catch (Exception ex) { error = "POST异常: " + ex.Message; return false; }
    }

    private string GetNonce()
    {
        try { var r = (HttpWebRequest)WebRequest.Create(GetDirectoryUrl()); r.Method = "HEAD"; using (var x = (HttpWebResponse)r.GetResponse()) return x.Headers["Replay-Nonce"]; }
        catch { return ""; }
    }

    private Dictionary<string, string> ParseDirectoryUrls(string json)
    {
        var d = new Dictionary<string, string>();
        d["newAccount"] = GetUrl(json, "newAccount");
        d["newOrder"] = GetUrl(json, "newOrder");
        d["newNonce"] = GetUrl(json, "newNonce");
        return d;
    }

    private string GetUrl(string json, string key)
    {
        int idx = 0;
        int pos = json.IndexOf("\"" + key + "\"", idx);
        if (pos < 0) return "";
        int col = json.IndexOf(':', pos); if (col < 0) return "";
        int qs = json.IndexOf('"', col) + 1; int qe = json.IndexOf('"', qs);
        string v = json.Substring(qs, qe - qs);
        if (v.StartsWith("http")) return v;
        return "";
    }

    private bool CreateAccount(out string error)
    {
        error = "";
        string url = _directoryUrls.ContainsKey("newAccount") ? _directoryUrls["newAccount"]
            : GetDirectoryUrl().Replace("/directory", "/acme/new-acct");
        string rj, rh;
        if (!HttpPostJson(url, "{\"termsOfServiceAgreed\":true}", out rj, out rh, out error)) return false;
        foreach (var l in rh.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries))
            if (l.StartsWith("Location:", StringComparison.OrdinalIgnoreCase)) { _kid = l.Substring("Location:".Length).Trim(); break; }
        if (string.IsNullOrEmpty(_kid)) { error = "无kid"; return false; }
        return true;
    }

    private bool CreateOrder(string[] domains, out string orderUrl, out string error)
    {
        orderUrl = ""; error = "";
        string url = _directoryUrls.ContainsKey("newOrder") ? _directoryUrls["newOrder"]
            : GetDirectoryUrl().Replace("/directory", "/acme/new-order");
        var ids = new List<string>();
        foreach (var d in domains) ids.Add("{\"type\":\"" + (IsIP(d) ? "ip" : "dns") + "\",\"value\":\"" + d + "\"}");
        string rj, rh;
        if (!HttpPostJson(url, "{\"identifiers\":[" + string.Join(",", ids) + "]}", out rj, out rh, out error)) return false;
        foreach (var l in rh.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries))
            if (l.StartsWith("Location:", StringComparison.OrdinalIgnoreCase)) { orderUrl = l.Substring("Location:".Length).Trim(); break; }
        if (string.IsNullOrEmpty(orderUrl)) { error = "无order URL"; return false; }
        return true;
    }

    private bool GetFirstAuthorization(string orderUrl, out string authUrl, out string error)
    {
        authUrl = ""; error = "";
        string rj, rh;
        if (!HttpPostJson(orderUrl, "", out rj, out rh, out error)) return false;
        int idx = 0;
        while (true)
        {
            int p = rj.IndexOf("\"authorizations\"", idx); if (p < 0) { error = "无authorizations"; return false; }
            int b = rj.IndexOf('[', p); if (b < 0) { error = "格式错"; return false; }
            int qs = rj.IndexOf('"', b) + 1; int qe = rj.IndexOf('"', qs);
            authUrl = rj.Substring(qs, qe - qs);
            if (authUrl.StartsWith("http")) return true;
            idx = qe + 1;
        }
    }

        private bool GetHttpChallenge(string authUrl, out string url, out string token, out string error)
    {
        url = ""; token = ""; error = "";
        string rj, rh;
        if (!HttpPostJson(authUrl, "", out rj, out rh, out error)) return false;
        int idx = rj.IndexOf("http-01", StringComparison.OrdinalIgnoreCase);
        if (idx < 0) { error = "无http-01挑战"; return false; }
        int braceStart = rj.LastIndexOf('{', idx);
        if (braceStart < 0) { error = "JSON解析失败"; return false; }
        int braceEnd = rj.IndexOf('}', braceStart);
        if (braceEnd < 0) { error = "JSON解析失败"; return false; }
        string block = rj.Substring(braceStart, braceEnd - braceStart + 1);
        int uPos = block.IndexOf("\"url\"");
        if (uPos < 0) { error = "无url"; return false; }
        int uCol = block.IndexOf(':', uPos);
        int uQs = block.IndexOf('"', uCol + 1);
        int uQe = block.IndexOf('"', uQs + 1);
        url = block.Substring(uQs + 1, uQe - uQs - 1);
        int tPos = block.IndexOf("\"token\"");
        if (tPos < 0) { error = "无token"; return false; }
        int tCol = block.IndexOf(':', tPos);
        int tQs = block.IndexOf('"', tCol + 1);
        int tQe = block.IndexOf('"', tQs + 1);
        token = block.Substring(tQs + 1, tQe - tQs - 1);
        return true;
    }
private bool RespondChallenge(string challengeUrl, out string error)
    {
        error = ""; string rj, rh;
        return HttpPostJson(challengeUrl, "{}", out rj, out rh, out error);
    }

    private bool PollAuthorization(string authUrl, out string error)
    {
        error = "";
        for (int i = 0; i < 30; i++)
        {
            System.Threading.Thread.Sleep(2000);
            string rj, rh;
            if (!HttpPostJson(authUrl, "", out rj, out rh, out error)) return false;
            string s = GetJsonValue(rj, "status");
            if (s == "valid") return true;
            if (s == "invalid") { error = "验证失败"; return false; }
        }
        error = "授权超时"; return false;
    }

    private bool GetFinalizeUrl(string orderUrl, out string finalizeUrl, out string error)
    {
        finalizeUrl = ""; error = ""; string rj, rh;
        if (!HttpPostJson(orderUrl, "", out rj, out rh, out error)) return false;
        finalizeUrl = GetUrl(rj, "finalize");
        if (string.IsNullOrEmpty(finalizeUrl)) { error = "无finalize"; return false; }
        return true;
    }

    private bool FinalizeOrder(string finalizeUrl, string csrB64, out string error)
    {
        error = ""; string rj, rh;
        return HttpPostJson(finalizeUrl, "{\"csr\":\"" + csrB64 + "\"}", out rj, out rh, out error);
    }

    private bool PollOrder(string orderUrl, out string certUrl, out string error)
    {
        certUrl = ""; error = "";
        for (int i = 0; i < 30; i++)
        {
            System.Threading.Thread.Sleep(3000);
            string rj, rh;
            if (!HttpPostJson(orderUrl, "", out rj, out rh, out error))
            { if (error.Contains("403")) continue; return false; }
            string s = GetJsonValue(rj, "status");
            if (s == "valid") { certUrl = GetUrl(rj, "certificate"); return !string.IsNullOrEmpty(certUrl); }
            if (s == "invalid") { error = "订单失败"; return false; }
        }
        error = "订单超时"; return false;
    }

    private bool DownloadCertificate(string certUrl, out string pem, out string error)
    {
        pem = ""; error = "";
        try
        {
            var req = (HttpWebRequest)WebRequest.Create(certUrl);
            req.Method = "GET"; req.Accept = "application/pem-certificate-chain";
            using (var r = (HttpWebResponse)req.GetResponse())
            using (var s = new StreamReader(r.GetResponseStream())) { pem = s.ReadToEnd(); return !string.IsNullOrEmpty(pem); }
        }
        catch (Exception ex) { error = "下载失败: " + ex.Message; return false; }
    }

    private bool InstallCertFromPem(string pem, string domain, out string error)
    {
        error = "";
        try
        {
            string pf = Path.Combine(_certsDir, domain + "_le.pem");
            File.WriteAllText(pf, pem);
            string[] parts = pem.Split(new[] { "-----BEGIN CERTIFICATE-----" }, StringSplitOptions.None);
            if (parts.Length < 2) { error = "PEM格式错"; return false; }
            string b64 = parts[1].Split(new[] { "-----END CERTIFICATE-----" }, StringSplitOptions.None)[0].Trim();
            string cf = Path.Combine(_certsDir, domain + "_le.cer");
            File.WriteAllText(cf, pem.Replace("\n", "\r\n"));
            var p = new ProcessStartInfo("certreq", "-accept -q -machine \"" + cf + "\"") { UseShellExecute = false, CreateNoWindow = true };
            using (var pr = Process.Start(p)) { pr.WaitForExit(30000); }
            Log("PEM包含 " + (parts.Length - 1) + " 个证书");
            for (int i = 2; i < parts.Length; i++)
            {
                string cb64 = parts[i].Split(new[] { "-----END CERTIFICATE-----" }, StringSplitOptions.None)[0].Trim();
                if (string.IsNullOrEmpty(cb64)) continue;
                string ccf = Path.Combine(_certsDir, domain + "_ca_" + (i - 1) + ".cer");
                File.WriteAllText(ccf, "-----BEGIN CERTIFICATE-----\r\n" + cb64 + "\r\n-----END CERTIFICATE-----\r\n");
                var pi2 = new ProcessStartInfo("certutil", "-addstore -f CA \"" + ccf + "\"") { UseShellExecute = false, CreateNoWindow = true };
                using (var pr2 = Process.Start(pi2)) { pr2.WaitForExit(30000); }
                Log("已安装中间证书 #" + (i - 1));
            }
            Log("证书已安装到本机存储");
            return true;
        }
        catch (Exception ex) { error = "安装异常: " + ex.Message; return false; }
    }

    private bool GenerateCSR(string[] domains, out string csrB64Url, out string error)
    {
        csrB64Url = ""; error = "";
        try
        {
            string d = domains[0];
            string inf = Path.Combine(_certsDir, d + "_csr.inf");
            string req = Path.Combine(_certsDir, d + "_csr.req");
            var sb = new StringBuilder();
            sb.AppendLine("[NewRequest]");
            sb.AppendLine("Subject = \"CN=" + d + "\"");
            sb.AppendLine("KeySpec = 1"); sb.AppendLine("KeyLength = 2048");
            sb.AppendLine("Exportable = TRUE"); sb.AppendLine("MachineKeySet = TRUE");
            sb.AppendLine("SMIME = FALSE"); sb.AppendLine("PrivateKeyArchive = FALSE");
            sb.AppendLine("UserProtected = FALSE"); sb.AppendLine("UseExistingKeySet = FALSE");
            sb.AppendLine("ProviderName = \"Microsoft Enhanced RSA and AES Cryptographic Provider\"");
            sb.AppendLine("ProviderType = 24"); sb.AppendLine("RequestType = PKCS10");
            sb.AppendLine("KeyUsage = 0xa0"); sb.AppendLine("HashAlgorithm = sha256");
            sb.AppendLine(); sb.AppendLine("[EnhancedKeyUsageExtension]");
            sb.AppendLine("OID = 1.3.6.1.5.5.7.3.1");
            sb.AppendLine(); sb.AppendLine("[Extensions]");
            sb.AppendLine("2.5.29.17 = \"{text}\"");
            foreach (var dm in domains)
                sb.AppendLine("_continue_ = \"" + (IsIP(dm) ? "IPAddress" : "DNS") + "=" + dm + "\"");
            File.WriteAllText(inf, sb.ToString(), Encoding.ASCII);
            try { if (File.Exists(req)) File.Delete(req); } catch { }
            var pi = new ProcessStartInfo("certreq", "-new \"" + inf + "\" \"" + req + "\"") { UseShellExecute = false, CreateNoWindow = true };
            using (var p = Process.Start(pi)) { p.WaitForExit(30000); }
            if (!File.Exists(req)) { error = "CSR生成失败"; return false; }
            string c = File.ReadAllText(req);
            string b = c.Replace("-----BEGIN NEW CERTIFICATE REQUEST-----", "").Replace("-----END NEW CERTIFICATE REQUEST-----", "").Replace("\r","").Replace("\n","").Trim();
            csrB64Url = B64(Convert.FromBase64String(b)); return true;
        }
        catch (Exception ex) { error = "CSR异常: " + ex.Message; return false; }
    }

    private static string B64(byte[] d) { return Convert.ToBase64String(d).Replace('+','-').Replace('/','_').TrimEnd('='); }
    private static string JwkToJson(RSACryptoServiceProvider r)
    { var p = r.ExportParameters(false); return "{\"e\":\"" + B64(p.Exponent) + "\",\"kty\":\"RSA\",\"n\":\"" + B64(p.Modulus) + "\"}"; }
    private static string JwkThumbprint(RSACryptoServiceProvider r)
    { using (var sha = SHA256.Create()) return B64(sha.ComputeHash(Encoding.UTF8.GetBytes(JwkToJson(r)))); }
    private string RawHttpsRequest(string method, string url, string body, string contentType = null)
    {
        var uri = new Uri(url);
        using (var tcp = new System.Net.Sockets.TcpClient())
        {
            tcp.Connect(uri.Host, uri.Port);
            using (var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false,
                (sender, certificate, chain, sslPolicyErrors) => true))
            {
                // 尝试 TLS 1.2 协商
                try { ssl.AuthenticateAsClient(uri.Host, null, (System.Security.Authentication.SslProtocols)3072, false); }
                catch { ssl.AuthenticateAsClient(uri.Host); }

                string req = method + " " + uri.PathAndQuery + " HTTP/1.1\r\nHost: " + uri.Host + "\r\nConnection: close\r\n";
                if (contentType != null) req += "Content-Type: " + contentType + "\r\n";
                if (body != null) req += "Content-Length: " + body.Length + "\r\n";
                req += "User-Agent: LW/1.0\r\n\r\n";
                if (body != null) req += body;

                byte[] reqData = Encoding.UTF8.GetBytes(req);
                ssl.Write(reqData, 0, reqData.Length);

                var ms = new System.IO.MemoryStream();
                byte[] buf = new byte[8192];
                int read;
                while ((read = ssl.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, read);
                string resp = Encoding.UTF8.GetString(ms.ToArray());
                int idx = resp.IndexOf("\r\n\r\n");
                if (idx < 0) return resp;
                return resp.Substring(idx + 4);
            }
        }
    }

    private string CreateEABJWS(string kid, string hmacB64)
    {
        byte[] key = Convert.FromBase64String(hmacB64);
        string jwk = JwkToJson(_accountKey);
        string hdr = "{\"alg\":\"HS256\",\"kid\":\"" + kid + "\",\"url\":\"" + _directoryUrls["newAccount"] + "\"}";
        string pb = B64(Encoding.UTF8.GetBytes(hdr));
        string pp = B64(Encoding.UTF8.GetBytes(jwk));
        using (var hmac = new System.Security.Cryptography.HMACSHA256(key))
        {
            byte[] sig = hmac.ComputeHash(Encoding.UTF8.GetBytes(pb + "." + pp));
            return "{\"protected\":\"" + pb + "\",\"payload\":\"" + pp + "\",\"signature\":\"" + B64(sig) + "\"}";
        }
    }

    private static string GetJsonValue(string json, string key)
    {
        int i = json.IndexOf("\"" + key + "\"", StringComparison.OrdinalIgnoreCase); if (i < 0) return "";
        int c = json.IndexOf(':', i); if (c < 0) return "";
        int qs = json.IndexOf('"', c + 1) + 1; int qe = json.IndexOf('"', qs); return qe > qs ? json.Substring(qs, qe - qs) : "";
    }
    private static bool IsIP(string s) { IPAddress a; return IPAddress.TryParse(s, out a); }
    private void Log(string m) { if (OnLog != null) OnLog("[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + m); }
}
