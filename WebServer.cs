using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Collections.Generic;

/// <summary>
/// 轻量 HTTP/HTTPS 静态文件服务器
/// </summary>
public class WebServer : IDisposable
{
    private HttpListener _listener;
    private Thread _thread;
    private volatile bool _running;
    private string _wwwRoot;
    private int _port;
    private bool _useHttps;

    public int Port { get { return _port; } }
    public bool IsRunning { get { return _running; } }
    public bool UseHttps { get { return _useHttps; } }
    public string WwwRoot { get { return _wwwRoot; } }

    public event Action<string> OnLog;

    public WebServer(string wwwRoot)
    {
        _wwwRoot = wwwRoot;
        if (!Directory.Exists(_wwwRoot))
            Directory.CreateDirectory(_wwwRoot);
    }

    private System.Net.Sockets.TcpListener _tcpListener;
    private System.Security.Cryptography.X509Certificates.X509Certificate2 _cert;
    private static readonly byte[] _newline = Encoding.ASCII.GetBytes("\r\n");

    public bool Start(int port, bool useHttps = false)
    {
        return Start(port, useHttps, null);
    }

    public bool Start(int port, bool useHttps, System.Security.Cryptography.X509Certificates.X509Certificate2 certificate)
    {
        if (_running) return false;

        try
        {
            _port = port;
            _useHttps = useHttps;
            _cert = certificate;

            if (useHttps && certificate != null)
            {
                // 使用 TcpListener + SslStream（绕过 http.sys/SChannel，不需重启）
                _tcpListener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Any, port);
                _tcpListener.Start();
                _running = true;
                _thread = new Thread(SslListenerLoop);
                _thread.IsBackground = true;
                _thread.Start();
                Log(string.Format("服务器已启动: https://+:{0}/ (SSL直连)  (网站目录: {1})", port, _wwwRoot));
                return true;
            }

            _listener = new HttpListener();
            string prefix = useHttps ? "https" : "http";
            _listener.Prefixes.Add(string.Format("{0}://+:{1}/", prefix, port));

            _listener.Start();
            _running = true;
            _thread = new Thread(ListenerLoop);
            _thread.IsBackground = true;
            _thread.Start();

            Log(string.Format("服务器已启动: {0}://+:{1}/  (网站目录: {2})", prefix, port, _wwwRoot));
            return true;
        }
        catch (Exception ex)
        {
            Log(string.Format("启动失败: {0}", ex.Message));
            return false;
        }
    }

    public void Stop()
    {
        _running = false;
        try
        {
            if (_listener != null && _listener.IsListening)
                _listener.Stop();
        }
        catch { }
        try
        {
            if (_tcpListener != null)
                _tcpListener.Stop();
        }
        catch { }
        _cert = null;
        Log("服务器已停止");
    }

    private void ListenerLoop()
    {
        while (_running)
        {
            try
            {
                var context = _listener.GetContext();
                ThreadPool.QueueUserWorkItem(HandleRequest, context);
            }
            catch (HttpListenerException)
            {
                break;
            }
            catch (Exception ex)
            {
                Log(string.Format("监听异常: {0}", ex.Message));
            }
        }
    }

    private void SslListenerLoop()
    {
        while (_running)
        {
            try
            {
                var client = _tcpListener.AcceptTcpClient();
                ThreadPool.QueueUserWorkItem(SslHandle, client);
            }
            catch { break; }
        }
    }

    private void SslHandle(object obj)
    {
        var client = (System.Net.Sockets.TcpClient)obj;
        try
        {
            using (var ssl = new System.Net.Security.SslStream(client.GetStream(), false))
            {
                ssl.AuthenticateAsServer(_cert, false, System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls11 | System.Security.Authentication.SslProtocols.Tls, false);

                // 读取 HTTP 请求
                var buf = new byte[8192];
                int read = ssl.Read(buf, 0, buf.Length);
                if (read <= 0) return;
                string req = Encoding.UTF8.GetString(buf, 0, read);

                // 解析请求行
                int eol1 = req.IndexOf("\r\n");
                if (eol1 < 0) return;
                string reqLine = req.Substring(0, eol1);
                string[] parts = reqLine.Split(' ');
                string method = parts.Length > 0 ? parts[0] : "";
                string path = parts.Length > 1 ? parts[1] : "/";
                if (method != "GET") { ssl.Write(Encoding.UTF8.GetBytes("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")); return; }

                // 处理请求
                int qIdx = path.IndexOf('?');
                if (qIdx >= 0) path = path.Substring(0, qIdx);
                path = Uri.UnescapeDataString(path);
                if (path == "/") path = "/index.html";
                string localPath = Path.GetFullPath(Path.Combine(_wwwRoot, path.TrimStart('/')));
                if (!localPath.StartsWith(Path.GetFullPath(_wwwRoot), StringComparison.OrdinalIgnoreCase))
                { ssl.Write(Encoding.UTF8.GetBytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")); return; }

                if (File.Exists(localPath))
                {
                    byte[] data = File.ReadAllBytes(localPath);
                    string mime = "application/octet-stream";
                    string ext = Path.GetExtension(localPath).ToLowerInvariant();
                    if (MimeTypes.TryGetValue(ext, out mime)) { }
                    string hdr = "HTTP/1.1 200 OK\r\nContent-Type: " + mime + "\r\nContent-Length: " + data.Length + "\r\n\r\n";
                    ssl.Write(Encoding.UTF8.GetBytes(hdr));
                    ssl.Write(data);
                    Log(string.Format("[{0}] GET {1} (SSL)", client.Client.RemoteEndPoint, path));
                }
                else
                {
                    string body = "<h1>404 Not Found</h1>";
                    byte[] b = Encoding.UTF8.GetBytes(body);
                    ssl.Write(Encoding.UTF8.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + b.Length + "\r\n\r\n"));
                    ssl.Write(b);
                    Log(string.Format("[{0}] GET {1} - 404", client.Client.RemoteEndPoint, path));
                }
            }
        }
        catch (Exception ex)
        {
            if (!ex.Message.Contains("disposed") && !ex.Message.Contains("aborted"))
                Log("SSL处理异常: " + ex.Message);
        }
        finally
        {
            try { client.Close(); } catch { }
        }
    }

    private void HandleRequest(object obj)
    {
        var ctx = (HttpListenerContext)obj;
        var req = ctx.Request;
        var resp = ctx.Response;

        try
        {
            string rawUrl = req.RawUrl;
            // 去掉查询字符串
            int qIdx = rawUrl.IndexOf('?');
            if (qIdx >= 0) rawUrl = rawUrl.Substring(0, qIdx);

            // URL 解码
            string path = Uri.UnescapeDataString(rawUrl);
            if (path == "/") path = "/index.html";

            // 安全校验：防止路径穿越
            string localPath = Path.GetFullPath(Path.Combine(_wwwRoot, path.TrimStart('/')));
            if (!localPath.StartsWith(Path.GetFullPath(_wwwRoot), StringComparison.OrdinalIgnoreCase))
            {
                ReturnError(resp, 403, "Forbidden");
                return;
            }

            if (File.Exists(localPath))
            {
                ServeFile(resp, localPath);
                Log(string.Format("[{0}] {1} {2}", req.RemoteEndPoint, req.HttpMethod, path));
            }
            else
            {
                ReturnError(resp, 404, "Not Found");
                Log(string.Format("[{0}] {1} {2} - 404", req.RemoteEndPoint, req.HttpMethod, path));
            }
        }
        catch (Exception ex)
        {
            try { ReturnError(resp, 500, "Internal Error: " + ex.Message); } catch { }
            Log(string.Format("处理请求异常: {0}", ex.Message));
        }
    }

    private void ServeFile(HttpListenerResponse resp, string localPath)
    {
        string ext = Path.GetExtension(localPath).ToLowerInvariant();
        string mime;
        if (!MimeTypes.TryGetValue(ext, out mime))
            mime = "application/octet-stream";

        resp.ContentType = mime;
        resp.StatusCode = 200;

        try
        {
            using (var fs = File.OpenRead(localPath))
            {
                long length = fs.Length;
                resp.ContentLength64 = length;
                if (length > 0)
                    fs.CopyTo(resp.OutputStream);
            }
        }
        catch (Exception ex)
        {
            ReturnError(resp, 500, "Error reading file: " + ex.Message);
        }
    }

    private void ReturnError(HttpListenerResponse resp, int code, string msg)
    {
        try
        {
            string html = string.Format(
                "<html><body><h1>{0} {1}</h1><hr><p>{2}</p></body></html>",
                code, (HttpStatusCode)code, msg);
            byte[] buf = Encoding.UTF8.GetBytes(html);
            resp.StatusCode = code;
            resp.ContentType = "text/html; charset=utf-8";
            resp.ContentLength64 = buf.Length;
            resp.OutputStream.Write(buf, 0, buf.Length);
        }
        catch { }
        finally
        {
            try { resp.OutputStream.Close(); } catch { }
            try { resp.Close(); } catch { }
        }
    }

    private void Log(string msg)
    {
        string ts = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
        string line = string.Format("[{0}] {1}", ts, msg);
        if (OnLog != null)
            OnLog(line);
    }

    public void Dispose()
    {
        Stop();
        if (_listener != null)
        {
            try { (_listener as IDisposable).Dispose(); } catch { }
            _listener = null;
        }
    }

    private static readonly Dictionary<string, string> MimeTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        { ".html", "text/html; charset=utf-8" },
        { ".htm", "text/html; charset=utf-8" },
        { ".css", "text/css" },
        { ".js", "application/javascript" },
        { ".json", "application/json" },
        { ".xml", "application/xml" },
        { ".txt", "text/plain; charset=utf-8" },
        { ".png", "image/png" },
        { ".jpg", "image/jpeg" },
        { ".jpeg", "image/jpeg" },
        { ".gif", "image/gif" },
        { ".svg", "image/svg+xml" },
        { ".ico", "image/x-icon" },
        { ".webp", "image/webp" },
        { ".bmp", "image/bmp" },
        { ".pdf", "application/pdf" },
        { ".zip", "application/zip" },
        { ".gz", "application/gzip" },
        { ".mp3", "audio/mpeg" },
        { ".mp4", "video/mp4" },
        { ".woff", "font/woff" },
        { ".woff2", "font/woff2" },
        { ".ttf", "font/ttf" },
        { ".otf", "font/otf" },
        { ".eot", "application/vnd.ms-fontobject" },
    };
}
