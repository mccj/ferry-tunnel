using Tunnel.Local;
using Tunnel.Shared;

var builder = WebApplication.CreateBuilder(args);
var options = builder.Configuration.GetSection("Local").Get<LocalOptions>() ?? new LocalOptions();

if (args.Contains("--help") || args.Contains("-h"))
{
    Console.WriteLine("""
    ferry-tunnel - 本地
      --Local:AdminPort=19100          管理台端口
      --Local:BindAddress=127.0.0.1    管理台监听地址
      --Local:DataDirectory=data       数据目录
    """);
    return;
}

if (!Path.IsPathRooted(options.DataDirectory))
    options.DataDirectory = Path.Combine(builder.Environment.ContentRootPath, options.DataDirectory);

var webRoot = Path.Combine(builder.Environment.ContentRootPath, "wwwroot");
if (!Directory.Exists(webRoot)) webRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");

var debugLogin = false;
#if DEBUG
debugLogin = true;
#endif
await using var host = await LocalHost.StartAsync(options, webRoot, debugLogin: debugLogin);
Console.WriteLine($"ferry-tunnel 本地 {C.Version}  节点 {host.Runtime.NodeId}");
Console.WriteLine($"管理台: http://{Net.HostPort(options.BindAddress is "0.0.0.0" or "::" ? "127.0.0.1" : options.BindAddress, options.AdminPort)}");
if (host.Runtime.InitialPassword != null)
    Console.WriteLine($"初始管理密码: {host.Runtime.InitialPassword}");

var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
Console.CancelKeyPress += (_, e) => { e.Cancel = true; stopped.TrySetResult(); };
using var sigterm = System.Runtime.InteropServices.PosixSignalRegistration.Create(
    System.Runtime.InteropServices.PosixSignal.SIGTERM, c => { c.Cancel = true; stopped.TrySetResult(); });
await stopped.Task;
