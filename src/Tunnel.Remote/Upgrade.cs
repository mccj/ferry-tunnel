using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using Tunnel.Shared;

namespace Tunnel.Remote;

public sealed class UpgradeResult
{
    public bool Success { get; set; }
    public string From { get; set; } = "";
    public string To { get; set; } = "";
    public string Message { get; set; } = "";
    public DateTimeOffset Time { get; set; } = DateTimeOffset.Now;
}

public sealed class UpgradePending
{
    public string From { get; set; } = "";
    public string To { get; set; } = "";
    public int Attempts { get; set; }
}

/// <summary>
/// Receives an upgrade package from the local console, self-tests it, swaps files and rolls back if the new version is unhealthy.
/// </summary>
public sealed class UpgradeManager
{
    public const long MaxPackageBytes = 300L * 1024 * 1024;
    public const int ServiceRestartExitCode = 75;
    private const string EntryAssembly = "Tunnel.Remote.dll";
    private const int MaxStartAttempts = 3;

    private readonly RemoteRuntime _rt;
    private readonly object _gate = new();
    private Upload? _upload;
    private string _stagedVersion = "";
    private int _applying;

    public string Root { get; }
    public string AppDirectory { get; } = AppContext.BaseDirectory;
    public bool Requested { get; private set; }
    public event Action? RestartRequested;

    private string Staged => Path.Combine(Root, "staged");
    private string Backup => Path.Combine(Root, "backup");
    private string ResultPath => Path.Combine(Root, "result.json");
    private string PendingPath => Path.Combine(Root, "pending.json");

    private sealed class Upload
    {
        public required string Id;
        public required string Path;
        public required long Size;
        public required string Sha256;
        public required FileStream Stream;
        public long Received;
    }

    public UpgradeManager(RemoteRuntime rt)
    {
        _rt = rt;
        Root = Path.Combine(rt.DataDir, "upgrade");
    }

    public object Status() => new
    {
        nodeId = _rt.NodeId,
        leader = _rt.Consensus.Leader,
        version = C.Version,
        mode = Mode(_rt.Options),
        staged = _stagedVersion,
        last = File.Exists(ResultPath) ? Store.Load<UpgradeResult>(ResultPath) : null
    };

    public static string Mode(RemoteOptions o) => string.Equals(o.UpgradeMode, "service", StringComparison.OrdinalIgnoreCase) ? "service" : "self";

    public string Begin(long size, string sha256)
    {
        if (size <= 0 || size > MaxPackageBytes) throw new ArgumentException($"升级包大小应在 1 字节到 {MaxPackageBytes / 1024 / 1024} MB 之间");
        if (sha256.Length != 64) throw new ArgumentException("升级包 SHA-256 无效");
        lock (_gate)
        {
            if (Volatile.Read(ref _applying) != 0) throw new InvalidOperationException("远端正在升级");
            CloseUpload();
            Directory.CreateDirectory(Root);
            var path = Path.Combine(Root, "incoming.zip");
            _upload = new Upload
            {
                Id = C.Id(8),
                Path = path,
                Size = size,
                Sha256 = sha256.ToLowerInvariant(),
                Stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None)
            };
            _stagedVersion = "";
            return _upload.Id;
        }
    }

    public long Chunk(string id, long offset, byte[] data)
    {
        lock (_gate)
        {
            var u = _upload ?? throw new InvalidOperationException("没有正在进行的上传");
            if (u.Id != id) throw new InvalidOperationException("上传已被新的上传替换");
            if (offset != u.Received) throw new InvalidOperationException($"上传偏移不连续：期望 {u.Received}，收到 {offset}");
            if (u.Received + data.Length > u.Size) throw new InvalidOperationException("上传内容超过声明的大小");
            u.Stream.Write(data);
            u.Received += data.Length;
            return u.Received;
        }
    }

    public string Commit(string id)
    {
        Upload u;
        lock (_gate)
        {
            u = _upload ?? throw new InvalidOperationException("没有正在进行的上传");
            if (u.Id != id) throw new InvalidOperationException("上传已被新的上传替换");
            _upload = null;
            u.Stream.Dispose();
        }
        try
        {
            if (u.Received != u.Size) throw new InvalidOperationException($"升级包不完整：{u.Received}/{u.Size} 字节");
            using (var fs = File.OpenRead(u.Path))
            {
                var hash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                if (hash != u.Sha256) throw new InvalidOperationException("升级包 SHA-256 校验失败");
            }

            var extract = Path.Combine(Root, "extract");
            if (Directory.Exists(extract)) Directory.Delete(extract, true);
            ZipFile.ExtractToDirectory(u.Path, extract);
            var root = FindPackageRoot(extract) ?? throw new InvalidOperationException($"升级包中找不到 {EntryAssembly}，请上传 Tunnel.Remote 的发布目录压缩包");
            var version = C.NormalizeVersion(FileVersionInfo.GetVersionInfo(Path.Combine(root, EntryAssembly)).ProductVersion);
            if (string.IsNullOrEmpty(version)) throw new InvalidOperationException("无法读取升级包版本");
            CheckPackage(root, version);

            lock (_gate)
            {
                if (Directory.Exists(Staged)) Directory.Delete(Staged, true);
                Directory.Move(root, Staged);
                _stagedVersion = version;
            }
            if (Directory.Exists(extract)) Directory.Delete(extract, true);
            _rt.Log.Info("升级", $"已接收升级包，版本 {version}，当前版本 {C.Version}");
            return version;
        }
        finally
        {
            try { File.Delete(u.Path); } catch { }
        }
    }

    public object Apply()
    {
        string version;
        lock (_gate)
        {
            if (string.IsNullOrEmpty(_stagedVersion) || !Directory.Exists(Staged)) throw new InvalidOperationException("请先上传升级包");
            if (Interlocked.Exchange(ref _applying, 1) != 0) throw new InvalidOperationException("远端正在升级");
            version = _stagedVersion;
        }
        if (RestartRequested == null)
        {
            Volatile.Write(ref _applying, 0);
            throw new InvalidOperationException("当前运行方式不支持远端升级");
        }
        _rt.Log.Audit($"开始升级远端：{C.Version} → {version}，重启方式 {Mode(_rt.Options)}");
        Requested = true;
        _ = Task.Run(async () =>
        {
            await Task.Delay(500);
            RestartRequested?.Invoke();
        });
        return new { from = C.Version, to = version, mode = Mode(_rt.Options) };
    }

    private void CloseUpload()
    {
        if (_upload == null) return;
        try { _upload.Stream.Dispose(); } catch { }
        try { File.Delete(_upload.Path); } catch { }
        _upload = null;
    }

    public const string SelfTestArg = "--upgrade-selftest";

    // Runs inside the new version when started with SelfTestArg: load every bundled Tunnel assembly, print the version.
    public static int SelfTest()
    {
        try
        {
            foreach (var file in Directory.GetFiles(AppContext.BaseDirectory, "Tunnel.*.dll"))
                _ = System.Reflection.Assembly.LoadFrom(file).GetTypes();
            Console.WriteLine("selftest-ok " + C.Version);
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("selftest-failed " + ex.Message);
            return 1;
        }
    }

    // Starts the staged version once in self-test mode so a broken package is rejected before anything is replaced.
    private static void CheckPackage(string dir, string version)
    {
        var host = Environment.ProcessPath ?? throw new InvalidOperationException("无法确定程序路径");
        ProcessStartInfo psi;
        if (IsDotnetHost(host))
        {
            psi = new ProcessStartInfo(host);
            psi.ArgumentList.Add(Path.Combine(dir, EntryAssembly));
        }
        else
        {
            var apphost = Path.Combine(dir, Path.GetFileName(host));
            if (!File.Exists(apphost))
                throw new InvalidOperationException($"升级包中缺少 {Path.GetFileName(host)}，请使用与当前远端相同的操作系统和发布方式打包");
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(apphost, File.GetUnixFileMode(apphost) | UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute);
            psi = new ProcessStartInfo(apphost);
        }
        psi.ArgumentList.Add(SelfTestArg);
        psi.WorkingDirectory = dir;
        psi.UseShellExecute = false;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("无法启动升级包自检");
        var stdout = p.StandardOutput.ReadToEndAsync();
        var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(30_000))
        {
            try { p.Kill(true); } catch { }
            throw new InvalidOperationException("升级包自检超时，新版本可能无法正常启动");
        }
        var output = stdout.Result.Trim();
        if (p.ExitCode != 0 || !output.Contains("selftest-ok " + version))
        {
            var detail = (output + " " + stderr.Result).Trim();
            var line = detail.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "";
            throw new InvalidOperationException($"升级包自检失败（退出码 {p.ExitCode}）：{line}");
        }
    }

    private static bool IsDotnetHost(string processPath) =>
        string.Equals(Path.GetFileNameWithoutExtension(processPath), "dotnet", StringComparison.OrdinalIgnoreCase);

    private static string? FindPackageRoot(string dir)
    {
        if (File.Exists(Path.Combine(dir, EntryAssembly))) return dir;
        var subs = Directory.GetDirectories(dir);
        var files = Directory.GetFiles(dir);
        return subs.Length == 1 && files.Length == 0 ? FindPackageRoot(subs[0]) : null;
    }

    // Runs after the runtime has released every port; returns the process exit code.
    public async Task<int> RunAsync(RemoteOptions options)
    {
        var to = _stagedVersion;
        var from = C.Version;
        try
        {
            if (Directory.Exists(Backup)) Directory.Delete(Backup, true);
            Install(Staged, AppDirectory, Backup);
        }
        catch (Exception ex)
        {
            TryRestore();
            WriteResult(false, from, to, "替换程序文件失败，已恢复原版本：" + ex.Message);
            return Mode(options) == "service" ? ServiceRestartExitCode : Restart() ? 0 : 1;
        }

        if (Mode(options) == "service")
        {
            Store.Save(PendingPath, new UpgradePending { From = from, To = to });
            Console.WriteLine($"升级文件已替换为 {to}，退出并由服务管理器重新启动");
            return ServiceRestartExitCode;
        }

        Process? next = null;
        var error = "";
        try
        {
            next = Start();
            if (next == null) error = "无法启动新版本";
            else if (!await WaitHealthyAsync(options, next, TimeSpan.FromSeconds(60))) error = next.HasExited ? $"新版本启动后退出，退出码 {next.ExitCode}" : "新版本 60 秒内未通过健康检查";
        }
        catch (Exception ex) { error = ex.Message; }

        if (error == "")
        {
            WriteResult(true, from, to, "升级成功");
            Console.WriteLine($"已升级到 {to}，新进程 {next!.Id} 正在运行");
            return 0;
        }

        try { if (next is { HasExited: false }) next.Kill(true); } catch { }
        if (next != null) try { await next.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10)); } catch { }
        TryRestore();
        WriteResult(false, from, to, error + "，已回滚到 " + from);
        Console.WriteLine($"升级到 {to} 失败：{error}，已回滚到 {from}");
        return Restart() ? 0 : 1;
    }

    // Called on every start, before anything binds a port.
    public static void OnStartup(string dataDir)
    {
        var root = Path.Combine(Path.GetFullPath(dataDir), "upgrade");
        CleanLeftovers(AppContext.BaseDirectory);
        // The previous process may still hold its renamed files for a moment after handing over.
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30));
            CleanLeftovers(AppContext.BaseDirectory);
        });
        var pendingPath = Path.Combine(root, "pending.json");
        if (!File.Exists(pendingPath)) return;
        var pending = Store.Load<UpgradePending>(pendingPath);
        pending.Attempts++;
        if (pending.Attempts <= MaxStartAttempts)
        {
            Store.Save(pendingPath, pending);
            return;
        }
        try { Restore(Path.Combine(root, "backup"), AppContext.BaseDirectory); }
        catch (Exception ex) { Console.Error.WriteLine("回滚失败：" + ex.Message); }
        Store.Save(Path.Combine(root, "result.json"), new UpgradeResult
        {
            Success = false, From = pending.From, To = pending.To,
            Message = $"新版本连续 {MaxStartAttempts} 次启动失败，已回滚到 {pending.From}"
        });
        File.Delete(pendingPath);
        Console.Error.WriteLine($"升级到 {pending.To} 后连续启动失败，已回滚到 {pending.From}，退出并由服务管理器重新启动");
        Environment.Exit(ServiceRestartExitCode);
    }

    // Service mode: the new version counts as healthy once it has stayed up for a while.
    public async Task ConfirmStartupAsync(CancellationToken ct)
    {
        if (!File.Exists(PendingPath)) return;
        try { await Task.Delay(TimeSpan.FromSeconds(30), ct); }
        catch (OperationCanceledException) { return; }
        var pending = Store.Load<UpgradePending>(PendingPath);
        WriteResult(true, pending.From, pending.To, "升级成功");
        File.Delete(PendingPath);
        _rt.Log.Info("升级", $"已升级到 {C.Version}");
    }

    private void WriteResult(bool success, string from, string to, string message) =>
        Store.Save(ResultPath, new UpgradeResult { Success = success, From = from, To = to, Message = message });

    private void TryRestore()
    {
        try { Restore(Backup, AppDirectory); }
        catch (Exception ex) { Console.Error.WriteLine("回滚失败：" + ex.Message); }
    }

    private static bool Excluded(string rel, string appDir)
    {
        var name = Path.GetFileName(rel);
        if (rel.StartsWith("data" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return true;
        if (name.EndsWith(".upgrade-old") || name.EndsWith(".upgrade-new")) return true;
        // Keep the operator's configuration.
        return name.StartsWith("appsettings", StringComparison.OrdinalIgnoreCase) &&
               name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) &&
               File.Exists(Path.Combine(appDir, rel));
    }

    private sealed class BackupManifest
    {
        public List<string> Added { get; set; } = [];
    }

    private static void Install(string source, string appDir, string backup)
    {
        Directory.CreateDirectory(backup);
        var manifest = new BackupManifest();
        var manifestPath = Path.Combine(backup, "manifest.json");
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(source, file);
            if (Excluded(rel, appDir)) continue;
            var target = Path.Combine(appDir, rel);
            if (File.Exists(target))
            {
                var saved = Path.Combine(backup, "files", rel);
                Directory.CreateDirectory(Path.GetDirectoryName(saved)!);
                File.Copy(target, saved, true);
            }
            else
            {
                manifest.Added.Add(rel);
            }
            Store.Save(manifestPath, manifest);
            Replace(file, target);
        }
    }

    private static void Restore(string backup, string appDir)
    {
        var files = Path.Combine(backup, "files");
        if (Directory.Exists(files))
        {
            foreach (var file in Directory.EnumerateFiles(files, "*", SearchOption.AllDirectories))
                Replace(file, Path.Combine(appDir, Path.GetRelativePath(files, file)));
        }
        var manifest = Store.Load<BackupManifest>(Path.Combine(backup, "manifest.json"));
        foreach (var rel in manifest.Added)
        {
            var target = Path.Combine(appDir, rel);
            if (!File.Exists(target)) continue;
            try { File.Delete(target); }
            catch { File.Move(target, target + ".upgrade-old", true); }
        }
    }

    // Loaded assemblies cannot be overwritten on Windows, but they can be renamed out of the way.
    private static void Replace(string source, string target)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var temp = target + ".upgrade-new";
        File.Copy(source, temp, true);
        if (!File.Exists(target))
        {
            File.Move(temp, target);
            return;
        }
        try { File.Move(temp, target, true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            File.Move(target, target + ".upgrade-old", true);
            File.Move(temp, target);
        }
    }

    private static void CleanLeftovers(string appDir)
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(appDir, "*.upgrade-*", SearchOption.AllDirectories))
                try { File.Delete(file); } catch { }
        }
        catch { }
    }

    private static string[] OneShotArgs => ["--reset-binding", "--renew-ticket"];

    private static Process? Start()
    {
        var args = Environment.GetCommandLineArgs().ToList();
        var process = Environment.ProcessPath ?? throw new InvalidOperationException("无法确定程序路径");
        // Under "dotnet Tunnel.Remote.dll" the first argument is the assembly path and must be kept.
        if (!IsDotnetHost(process)) args.RemoveAt(0);
        var psi = new ProcessStartInfo(process)
        {
            UseShellExecute = false,
            WorkingDirectory = Environment.CurrentDirectory
        };
        foreach (var a in args.Where(a => !OneShotArgs.Contains(a))) psi.ArgumentList.Add(a);
        return Process.Start(psi);
    }

    private static bool Restart()
    {
        try { return Start() != null; }
        catch (Exception ex)
        {
            Console.Error.WriteLine("重新启动失败：" + ex.Message);
            return false;
        }
    }

    private static async Task<bool> WaitHealthyAsync(RemoteOptions o, Process process, TimeSpan timeout)
    {
        var host = o.BindAddress switch
        {
            "0.0.0.0" => "127.0.0.1",
            "::" => "[::1]",
            var a when a.Contains(':') => $"[{a}]",
            var a => a
        };
        var scheme = string.IsNullOrEmpty(o.ControlCertificatePath) ? "http" : "https";
        using var handler = new HttpClientHandler
        {
            UseProxy = false,
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(3) };
        var end = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < end)
        {
            if (process.HasExited) return false;
            try
            {
                using var response = await client.GetAsync($"{scheme}://{host}:{o.ControlPort}/healthz");
                // 503 only means the cluster has no majority yet; the process itself is up.
                if (response.IsSuccessStatusCode || (int)response.StatusCode == 503)
                {
                    await Task.Delay(3000);
                    return !process.HasExited;
                }
            }
            catch { }
            await Task.Delay(1000);
        }
        return false;
    }
}
