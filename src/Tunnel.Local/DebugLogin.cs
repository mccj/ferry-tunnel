using Tunnel.Shared;

namespace Tunnel.Local;

public sealed partial class LocalRuntime
{
    private sealed record DebugPasswordData(string Password, string Hash);

    private bool _debugLogin;
    private string DebugPasswordPath => Path.Combine(DataDir, "debug-login-v2");

    public void EnableDebugLogin()
    {
#if DEBUG
        lock (_gate)
        {
            _debugLogin = true;
            if (InitialPassword != null) RememberDebugPassword(InitialPassword);
            else if (!string.IsNullOrEmpty(Options.AdminPassword)) RememberDebugPassword(Options.AdminPassword);
        }
#endif
    }

    public void RememberDebugPassword(string password)
    {
#if DEBUG
        lock (_gate)
        {
            if (!_debugLogin || string.IsNullOrEmpty(password)) return;
            try
            {
                var hash = _state.AdminPasswordHash;
                if (!C.VerifyPassword(password, hash)) return;
                File.WriteAllText(DebugPasswordPath,
                    C.SealText(C.Key(NodeId, "debug-login-v2"), new DebugPasswordData(password, hash)));
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(DebugPasswordPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Log.Warn("启动", "无法保存调试登录密码：" + ex.Message);
            }
        }
#endif
    }

    public string? GetDebugPassword()
    {
#if DEBUG
        lock (_gate)
        {
            if (!_debugLogin) return null;
            try
            {
                if (!File.Exists(DebugPasswordPath)) return null;
                var data = C.OpenText<DebugPasswordData>(C.Key(NodeId, "debug-login-v2"), File.ReadAllText(DebugPasswordPath));
                return C.Eq(data.Hash, _state.AdminPasswordHash) ? data.Password : null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                System.Security.Cryptography.CryptographicException or FormatException or
                System.Text.Json.JsonException or InvalidDataException)
            {
                return null;
            }
        }
#else
        return null;
#endif
    }
}
