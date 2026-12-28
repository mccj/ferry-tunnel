using Microsoft.Extensions.Primitives;
using Tunnel.Remote;
using Tunnel.Shared;

if (args.Contains(SelfUpgrade.SelfTestArg))
{
    Environment.ExitCode = SelfUpgrade.SelfTest();
    return;
}

var builder = WebApplication.CreateBuilder(args);
var configInvalid = false;
foreach (var source in builder.Configuration.Sources.OfType<FileConfigurationSource>())
    source.OnLoadException = e => { configInvalid = true; e.Ignore = true; };
var options = ReadOptions();

if (args.Contains("--help") || args.Contains("-h"))
{
    Console.WriteLine("""
    ferry-tunnel - 远端
      --Remote:PublicHost=<地址>       公网地址
      --Remote:DataDirectory=<目录>    数据目录
      --reset-binding                 启动前解除当前绑定并生成新的配对信息
      --renew-ticket                  启动时为未绑定设备生成新的配对信息
    """);
    return;
}

UpgradeManager.ForDataDirectory(options.DataDirectory).OnStartup();
await using var host = await RemoteHost.StartAsync(options);
var rt = host.Runtime;
var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
rt.Upgrades.RestartRequested += () => stopped.TrySetResult();
host.Restarted += r =>
{
    r.Upgrades.RestartRequested += () => stopped.TrySetResult();
    Console.WriteLine($"远端已重新加载：节点 {r.NodeId}，设备编号 {r.DeviceId}");
};
using var confirmUpgrade = new CancellationTokenSource();
_ = rt.Upgrades.ConfirmStartupAsync(confirmUpgrade.Token);

CancellationTokenSource? pendingReload = null;
using var watch = ChangeToken.OnChange(() => ((IConfiguration)builder.Configuration).GetReloadToken(), () =>
{
    var cts = new CancellationTokenSource();
    Interlocked.Exchange(ref pendingReload, cts)?.Cancel();
    _ = Task.Run(async () =>
    {
        try { await Task.Delay(500, cts.Token); }
        catch (OperationCanceledException) { return; }
        if (configInvalid || !builder.Configuration.GetSection("Remote").Exists())
        {
            configInvalid = false;
            host.Runtime.Log.Warn("配置", "appsettings.json 格式错误或缺少 Remote 节，本次修改未生效");
            return;
        }
        try { await host.ReloadAsync(ReadOptions()); }
        catch (Exception ex) { host.Runtime.Log.Warn("配置", "配置修改未生效：" + ex.Message); }
    });
});

if (args.Contains("--reset-binding") || args.Contains("--renew-ticket"))
{
    for (var i = 0; i < 50 && !rt.Consensus.Available; i++) await Task.Delay(200);
    if (args.Contains("--reset-binding") || string.IsNullOrEmpty(rt.Consensus.State.OwnerClusterId))
        await rt.ResetBindingAsync();
    else
        Console.WriteLine("设备已绑定，未更新配对信息。");
}

if (rt.Consensus.Clustered)
{
    for (var i = 0; i < 30 && !rt.Consensus.Available; i++) await Task.Delay(200);
    await Task.Delay(500);
}

rt.WriteTicketFiles();
var ticket = rt.CreateTicket();
Console.WriteLine("========================================");
Console.WriteLine($"ferry-tunnel 远端 {C.Version}  节点 {rt.NodeId}");
Console.WriteLine($"设备编号: {rt.DeviceId}");
if (string.IsNullOrEmpty(rt.Consensus.State.OwnerClusterId))
{
    Console.WriteLine("加密请求信息:");
    Console.WriteLine(ticket.Ticket);
}
else
{
    Console.WriteLine($"已绑定本地集群: {rt.Consensus.State.OwnerClusterName}");
}
var settings = rt.Consensus.State.Config.Settings;
Console.WriteLine($"控制端口: {options.ControlPort}");
var pageScheme = string.IsNullOrEmpty(options.ControlCertificatePath) ? "http" : "https";
Console.WriteLine($"系统信息页: {pageScheme}://{Net.HostPort(options.PublicHost, options.ControlPort)}/  {(settings.ShowSystemInfo ? "详细信息已开启" : "详细信息未开启")}");
Console.WriteLine($"业务端口由本地管理台的转发映射决定，绑定后按需开放；P2P UDP {options.P2PPort}");
Console.WriteLine("========================================");

Console.CancelKeyPress += (_, e) => { e.Cancel = true; stopped.TrySetResult(); };
AppDomain.CurrentDomain.ProcessExit += (_, _) => stopped.TrySetResult();
using var sigterm = System.Runtime.InteropServices.PosixSignalRegistration.Create(
    System.Runtime.InteropServices.PosixSignal.SIGTERM, c => { c.Cancel = true; stopped.TrySetResult(); });
await stopped.Task;
confirmUpgrade.Cancel();

if (host.Runtime.Upgrades.Requested)
{
    var upgrades = host.Runtime.Upgrades;
    await host.DisposeAsync();
    Environment.ExitCode = await upgrades.RunAsync(options);
}

RemoteOptions ReadOptions()
{
    var o = builder.Configuration.GetSection("Remote").Get<RemoteOptions>() ?? new RemoteOptions();
    if (!Path.IsPathRooted(o.DataDirectory))
        o.DataDirectory = Path.Combine(builder.Environment.ContentRootPath, o.DataDirectory);
    return o;
}
