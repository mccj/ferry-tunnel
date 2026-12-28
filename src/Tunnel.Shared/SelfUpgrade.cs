using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;

namespace Tunnel.Shared;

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
/// Replaces the running program with a staged release: self-test, file swap with backup, restart and rollback.
/// Files live in one upgrade directory: staged, backup, extract, result.json and pending.json.
/// </summary>
public sealed class SelfUpgrade(string root, string entryAssembly)
{
    public const int ServiceRestartExitCode = 75;
    public const string SelfTestArg = "--upgrade-selftest";
    private const int MaxStartAttempts = 3;

    private static readonly string[] OneShotArgs = ["--reset-binding", "--renew-ticket"];

    public string Root { get; } = root;
    public string EntryAssembly { get; } = entryAssembly;
    public string AppDirectory { get; } = AppContext.BaseDirectory;

    private string Staged => Path.Combine(Root, "staged");
    private string Backup => Path.Combine(Root, "backup");
    private string ResultPath => Path.Combine(Root, "result.json");
    private string PendingPath => Path.Combine(Root, "pending.json");

    public static bool IsServiceMode(string mode) => string.Equals(mode, "service", StringComparison.OrdinalIgnoreCase);

    /// <summary>The release package flavour this process was installed from: "portable" or a runtime identifier such as "linux-x64".</summary>
    public static string Platform()
    {
        if (IsDotnetHost(Environment.ProcessPath ?? "")) return "portable";
        var os = OperatingSystem.IsWindows() ? "win" : OperatingSystem.IsMacOS() ? "osx" : OperatingSystem.IsLinux() ? "linux" : "unknown";
        return $"{os}-{RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant()}";
    }

    /// <summary>Compares release versions such as 2.0.1 and 2.1.0-beta.1; a pre-release sorts before its release.</summary>
    public static int CompareVersions(string a, string b)
    {
        static (Version v, string pre) Parse(string s)
        {
            s = C.NormalizeVersion(s).TrimStart('v', 'V');
            var dash = s.IndexOf('-');
            var core = dash >= 0 ? s[..dash] : s;
            return (Version.TryParse(core, out var v) ? v : new Version(0, 0), dash >= 0 ? s[(dash + 1)..] : "");
        }
        var (va, pa) = Parse(a);
        var (vb, pb) = Parse(b);
        var c = va.CompareTo(vb);
        if (c != 0) return c;
        if (pa == pb) return 0;
        if (pa == "") return 1;
        if (pb == "") return -1;
        return string.CompareOrdinal(pa, pb);
    }

    public UpgradeResult? LastResult() => File.Exists(ResultPath) ? Store.Load<UpgradeResult>(ResultPath) : null;

    /// <summary>Extracts and self-tests a package, then makes it the staged version; returns that version.</summary>
    public string Stage(string zipPath)
    {
        var extract = Path.Combine(Root, "extract");
        try
        {
            Directory.CreateDirectory(Root);
            if (Directory.Exists(extract)) Directory.Delete(extract, true);
            try { ZipFile.ExtractToDirectory(zipPath, extract); }
            catch (InvalidDataException) { throw new InvalidOperationException("升级包不是有效的 zip 文件"); }
            var dir = FindPackageRoot(extract) ?? throw new InvalidOperationException($"升级包中找不到 {EntryAssembly}");
            var version = C.NormalizeVersion(FileVersionInfo.GetVersionInfo(Path.Combine(dir, EntryAssembly)).ProductVersion);
            if (string.IsNullOrEmpty(version)) throw new InvalidOperationException("无法读取升级包版本");
            CheckPackage(dir, version);
            if (Directory.Exists(Staged)) Directory.Delete(Staged, true);
            Directory.Move(dir, Staged);
            return version;
        }
        finally
        {
            try { if (Directory.Exists(extract)) Directory.Delete(extract, true); } catch { }
        }
    }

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
    private void CheckPackage(string dir, string version)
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
                throw new InvalidOperationException($"升级包中缺少 {Path.GetFileName(host)}，请使用与当前程序相同的操作系统和发布方式的包");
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

    private string? FindPackageRoot(string dir)
    {
        if (File.Exists(Path.Combine(dir, EntryAssembly))) return dir;
        var subs = Directory.GetDirectories(dir);
        var files = Directory.GetFiles(dir);
        return subs.Length == 1 && files.Length == 0 ? FindPackageRoot(subs[0]) : null;
    }

    /// <summary>Runs after the host has released every port; returns the process exit code.</summary>
    public async Task<int> RunAsync(string to, bool serviceMode, string healthUrl)
    {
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
            return serviceMode ? ServiceRestartExitCode : Restart() ? 0 : 1;
        }

        if (serviceMode)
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
            else if (!await WaitHealthyAsync(healthUrl, next, TimeSpan.FromSeconds(60))) error = next.HasExited ? $"新版本启动后退出，退出码 {next.ExitCode}" : "新版本 60 秒内未通过健康检查";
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

    /// <summary>Called on every start, before anything binds a port.</summary>
    public void OnStartup()
    {
        CleanLeftovers(AppDirectory);
        // The previous process may still hold its renamed files for a moment after handing over.
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30));
            CleanLeftovers(AppDirectory);
        });
        if (!File.Exists(PendingPath)) return;
        var pending = Store.Load<UpgradePending>(PendingPath);
        pending.Attempts++;
        if (pending.Attempts <= MaxStartAttempts)
        {
            Store.Save(PendingPath, pending);
            return;
        }
        try { Restore(Backup, AppDirectory); }
        catch (Exception ex) { Console.Error.WriteLine("回滚失败：" + ex.Message); }
        WriteResult(false, pending.From, pending.To, $"新版本连续 {MaxStartAttempts} 次启动失败，已回滚到 {pending.From}");
        File.Delete(PendingPath);
        Console.Error.WriteLine($"升级到 {pending.To} 后连续启动失败，已回滚到 {pending.From}，退出并由服务管理器重新启动");
        Environment.Exit(ServiceRestartExitCode);
    }

    /// <summary>Service mode: the new version counts as healthy once it has stayed up for a while. Returns true when an upgrade was confirmed.</summary>
    public async Task<bool> ConfirmStartupAsync(CancellationToken ct)
    {
        if (!File.Exists(PendingPath)) return false;
        try { await Task.Delay(TimeSpan.FromSeconds(30), ct); }
        catch (OperationCanceledException) { return false; }
        var pending = Store.Load<UpgradePending>(PendingPath);
        WriteResult(true, pending.From, pending.To, "升级成功");
        File.Delete(PendingPath);
        return true;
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
        var manifestPath = Path.Combine(backup, "manifest.json");
        if (!File.Exists(manifestPath)) return;
        var manifest = Store.Load<BackupManifest>(manifestPath);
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

    private static Process? Start()
    {
        var args = Environment.GetCommandLineArgs().ToList();
        var process = Environment.ProcessPath ?? throw new InvalidOperationException("无法确定程序路径");
        // Under "dotnet Tunnel.X.dll" the first argument is the assembly path and must be kept.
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

    private static async Task<bool> WaitHealthyAsync(string url, Process process, TimeSpan timeout)
    {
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
                using var response = await client.GetAsync(url);
                // 503 only means the cluster has no majority yet; the process itself is up.
                if ((int)response.StatusCode < 500 || (int)response.StatusCode == 503)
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

    /// <summary>Loopback address for a listener's bind address, for local health checks.</summary>
    public static string LoopbackHost(string bindAddress) => bindAddress switch
    {
        "0.0.0.0" => "127.0.0.1",
        "::" => "[::1]",
        var a when a.Contains(':') => $"[{a}]",
        var a => a
    };
}
