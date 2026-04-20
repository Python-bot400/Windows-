#include "../include/scanner.h"

// ================== 2. Windows 安全状态 ==================

static bool ReadDword(HKEY root, const char* sub, const char* name, DWORD* out) {
    HKEY hKey;
    if (RegOpenKeyExA(root, sub, 0, KEY_READ, &hKey) != ERROR_SUCCESS) return false;
    DWORD type, sz = sizeof(DWORD);
    bool ok = (RegQueryValueExA(hKey, name, NULL, &type, (LPBYTE)out, &sz) == ERROR_SUCCESS);
    RegCloseKey(hKey);
    return ok;
}

void Scan_SecurityStatus() {
    Report_Section("二、Windows 安全状态");

    // --- UAC ---
    Report_SubSection("UAC (用户账户控制)");
    DWORD val = 0;
    if (ReadDword(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "EnableLUA", &val)) {
        if (val == 1) {
            Report_Finding(RISK_INFO, "UAC 已启用 (推荐)");
        } else {
            Report_Finding(RISK_HIGH, "UAC 已禁用！恶意程序可任意提权，强烈建议启用");
        }
    } else {
        Report_Finding(RISK_LOW, "无法读取 UAC 配置");
    }

    // --- Windows Defender ---
    Report_SubSection("Windows Defender");
    DWORD disabled = 0;
    bool defOff = ReadDword(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows Defender",
        "DisableAntiSpyware", &disabled) && disabled == 1;
    if (defOff) {
        Report_Finding(RISK_HIGH, "Windows Defender 已被禁用 (DisableAntiSpyware=1)");
    } else {
        Report_Finding(RISK_INFO, "Windows Defender 配置正常 (未被显式禁用)");
    }

    DWORD rtOff = 0;
    if (ReadDword(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
        "DisableRealtimeMonitoring", &rtOff)) {
        if (rtOff == 1) {
            Report_Finding(RISK_HIGH, "Defender 实时保护已关闭！");
        } else {
            Report_Finding(RISK_INFO, "Defender 实时保护已启用");
        }
    }

    // --- Windows 防火墙 ---
    Report_SubSection("Windows 防火墙");
    const char* profiles[] = {
        "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\StandardProfile",
        "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile",
        "SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile",
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile",
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile",
        "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile"
    };
    const char* names[] = {
        "策略-标准配置文件", "策略-公用配置文件", "策略-域配置文件",
        "标准(专用)配置文件", "公用配置文件", "域配置文件"
    };
    for (int i = 0; i < 6; i++) {
        DWORD enable = 0;
        if (ReadDword(HKEY_LOCAL_MACHINE, profiles[i], "EnableFirewall", &enable)) {
            if (enable) {
                Report_Finding(RISK_INFO, "防火墙 [%s] 已启用", names[i]);
            } else {
                Report_Finding(RISK_HIGH, "防火墙 [%s] 已关闭", names[i]);
            }
        }
    }

    // --- 远程桌面 ---
    Report_SubSection("远程桌面 (RDP)");
    DWORD rdpOff = 1;
    if (ReadDword(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
        "fDenyTSConnections", &rdpOff)) {
        if (rdpOff == 0) {
            Report_Finding(RISK_MEDIUM, "远程桌面已开启 - 若非必要请关闭，并确保使用强密码");
        } else {
            Report_Finding(RISK_INFO, "远程桌面已关闭");
        }
    }

    // --- 自动更新 ---
    Report_SubSection("Windows 自动更新");
    DWORD auOff = 0;
    if (ReadDword(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
        "NoAutoUpdate", &auOff)) {
        if (auOff == 1) {
            Report_Finding(RISK_MEDIUM, "Windows 自动更新已被策略禁用");
        } else {
            Report_Finding(RISK_INFO, "自动更新策略正常");
        }
    } else {
        Report_Finding(RISK_INFO, "未发现禁用自动更新的策略");
    }
}
