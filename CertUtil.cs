using System;
using System.IO;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Collections.Generic;
using Microsoft.Win32;

/// <summary>
/// 证书工具类 — 自签名证书生成、netsh 绑定
/// </summary>
public static class CertUtil
{
    private static readonly string CertStorePath = Path.Combine(
        AppDomain.CurrentDomain.BaseDirectory, "certs");

    /// <summary>
    /// 生成自签名证书（IP 证书）
    /// 使用 certreq 方式兼容 Win7/2008R2
    /// </summary>
    public static bool CreateSelfSignedCert(string subjectName, out string thumbprint, out string error)
    {
        thumbprint = "";
        error = "";

        try
        {
            if (!Directory.Exists(CertStorePath))
                Directory.CreateDirectory(CertStorePath);

            string certName = subjectName.Replace("*", "star").Replace(".", "-").Replace(":", "-");
            string infPath = Path.Combine(CertStorePath, certName + ".inf");
            string reqPath = Path.Combine(CertStorePath, certName + ".req");
            string cerPath = Path.Combine(CertStorePath, certName + ".cer");
            string pfxPath = Path.Combine(CertStorePath, certName + ".pfx");

            // 清理旧文件
            foreach (var f in new[] { infPath, reqPath, cerPath, pfxPath })
                try { if (File.Exists(f)) File.Delete(f); } catch { }

            // 生成 INF 文件
            string inf = string.Format(@"
[NewRequest]
Subject = ""CN={0}""
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = TRUE
SMIME = FALSE
PrivateKeyArchive = FALSE
UserProtected = FALSE
UseExistingKeySet = FALSE
ProviderName = ""Microsoft Enhanced RSA and AES Cryptographic Provider""
ProviderType = 24
RequestType = PKCS10
KeyUsage = 0xa0

[EnhancedKeyUsageExtension]
OID = 1.3.6.1.5.5.7.3.1

[Extensions]
2.5.29.17 = ""{text}""
_continue_ = ""IPAddress={1}""
", subjectName, subjectName);

            // 如果是域名，用 DNS 条目
            if (!IsIPAddress(subjectName))
            {
                inf = string.Format(@"
[NewRequest]
Subject = ""CN={0}""
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = TRUE
SMIME = FALSE
PrivateKeyArchive = FALSE
UserProtected = FALSE
UseExistingKeySet = FALSE
ProviderName = ""Microsoft Enhanced RSA and AES Cryptographic Provider""
ProviderType = 24
RequestType = PKCS10
KeyUsage = 0xa0

[EnhancedKeyUsageExtension]
OID = 1.3.6.1.5.5.7.3.1

[Extensions]
2.5.29.17 = ""{text}""
_continue_ = ""DNS={0}""
", subjectName);
            }

            File.WriteAllText(infPath, inf.TrimStart(), Encoding.ASCII);

            // 1. certreq -new 生成证书请求
            RunProcess("certreq", string.Format("-new \"{0}\" \"{1}\"", infPath, reqPath));

            if (!File.Exists(reqPath))
            {
                error = "certreq -new 失败";
                return false;
            }

            // 2. certreq -submit 自签名
            RunProcess("certreq", string.Format("-submit -q \"{0}\" \"{1}\"", reqPath, cerPath));

            if (!File.Exists(cerPath))
            {
                error = "certreq -submit 失败";
                return false;
            }

            // 3. 安装到 LocalMachine\My
            RunProcess("certreq", string.Format("-accept -q \"{0}\"", cerPath));

            // 4. 导出为 PFX
            string pfxPwd = Guid.NewGuid().ToString("N").Substring(0, 12);
            RunProcess("certreq", string.Format("-export -q -p \"{0}\" \"{1}\" \"{2}\"", pfxPwd, cerPath, pfxPath));

            // 5. 从证书存储读取指纹
            var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);

            foreach (var cert in store.Certificates)
            {
                if (cert.Subject.Contains("CN=" + subjectName))
                {
                    thumbprint = cert.Thumbprint;
                    break;
                }
            }
            store.Close();

            if (string.IsNullOrEmpty(thumbprint))
            {
                error = "未找到生成的证书";
                return false;
            }

            // 保存 PFX 路径
            File.WriteAllText(Path.Combine(CertStorePath, certName + ".thumbprint"), thumbprint);
            File.WriteAllText(Path.Combine(CertStorePath, certName + ".pfxpwd"), pfxPwd);

            return true;
        }
        catch (Exception ex)
        {
            error = "生成证书异常: " + ex.Message;
            return false;
        }
    }

    /// <summary>
    /// 安装证书到本地（从 PFX 导入）
    /// </summary>
    public static bool InstallPfxCertificate(string pfxPath, string password, out string thumbprint, out string error)
    {
        thumbprint = "";
        error = "";
        try
        {
            var cert = new X509Certificate2(pfxPath, password,
                X509KeyStorageFlags.MachineKeySet |
                X509KeyStorageFlags.PersistKeySet |
                X509KeyStorageFlags.Exportable);

            var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            store.Add(cert);
            store.Close();

            thumbprint = cert.Thumbprint;
            return true;
        }
        catch (Exception ex)
        {
            error = "安装证书失败: " + ex.Message;
            return false;
        }
    }

    /// <summary>
    /// 使用 netsh 将证书绑定到端口（HTTPS）
    /// </summary>
    public static string BindCertToPort(int port, string thumbprint)
    {
        try
        {
            // 先删除旧绑定
            string delCmd = string.Format("http delete sslcert ipport=0.0.0.0:{0}", port);
            RunProcess("netsh", delCmd);

            // 添加新绑定
            string addCmd = string.Format("http add sslcert ipport=0.0.0.0:{0} certhash={1} appid={{{2}}}",
                port, thumbprint, "12345678-1234-1234-1234-123456789abc");
            string output = RunProcess("netsh", addCmd);
            return output;
        }
        catch (Exception ex)
        {
            return "绑定证书失败: " + ex.Message;
        }
    }

    /// <summary>
    /// 删除端口证书绑定
    /// </summary>
    public static void UnbindCertFromPort(int port)
    {
        try
        {
            RunProcess("netsh", string.Format("http delete sslcert ipport=0.0.0.0:{0}", port));
        }
        catch { }
    }

    /// <summary>
    /// 获取已安装的证书列表
    /// </summary>
    public static List<CertInfo> GetInstalledCertificates()
    {
        var list = new List<CertInfo>();
        try
        {
            var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            foreach (var cert in store.Certificates)
            {
                if (!cert.HasPrivateKey) continue;
                list.Add(new CertInfo
                {
                    Subject = cert.Subject,
                    Thumbprint = cert.Thumbprint,
                    NotAfter = cert.NotAfter,
                    NotBefore = cert.NotBefore,
                    Issuer = cert.Issuer
                });
            }
            store.Close();
        }
        catch { }
        return list;
    }

    /// <summary>
    /// 从文件导入证书 PFX
    /// </summary>
    public static bool ImportCertificate(string pfxPath, string password, out string thumbprint, out string error)
    {
        return InstallPfxCertificate(pfxPath, password, out thumbprint, out error);
    }

    private static string RunProcess(string exe, string args)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            Verb = "runas"
        };
        using (var p = Process.Start(psi))
        {
            string output = p.StandardOutput.ReadToEnd();
            string error = p.StandardError.ReadToEnd();
            p.WaitForExit(30000);
            return output + error;
        }
    }

    private static bool IsIPAddress(string s)
    {
        System.Net.IPAddress ip;
        return System.Net.IPAddress.TryParse(s, out ip);
    }

    public class CertInfo
    {
        public string Subject { get; set; }
        public string Thumbprint { get; set; }
        public DateTime NotAfter { get; set; }
        public DateTime NotBefore { get; set; }
        public string Issuer { get; set; }
    }
}
