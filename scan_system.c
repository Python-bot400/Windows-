#include "../include/scanner.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <shlwapi.h>

bool IsAdmin() {
    BOOL fRet = FALSE;
    HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elevation;
        DWORD cbSize = sizeof(TOKEN_ELEVATION);
        if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &cbSize)) {
            fRet = elevation.TokenIsElevated;
        }
    }
    if (hToken) CloseHandle(hToken);
    return fRet != 0;
}

void Scan_SystemInfo() {
    Report_Section("系统与硬件信息");

    // 计算机名
    char computerName[256];
    DWORD size = sizeof(computerName);
    if (GetComputerNameA(computerName, &size)) {
        Report_Line("计算机名      : %s", computerName);
    }

    // 用户名
    char userName[256];
    size = sizeof(userName);
    if (GetUserNameA(userName, &size)) {
        Report_Line("当前用户      : %s", userName);
    }

    // 系统目录
    char sysDir[MAX_PATH];
    if (GetSystemDirectoryA(sysDir, MAX_PATH)) {
        Report_Line("系统目录      : %s", sysDir);
    }

    // OS 版本（通过注册表读取，避免 GetVersionEx 弃用）
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        char buf[512]; DWORD bsz;
        DWORD dwVal; DWORD dsz = sizeof(dwVal);

        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "ProductName", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("操作系统      : %s", buf);

        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "DisplayVersion", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("版本号        : %s", buf);

        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "CurrentBuild", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("内部版本      : %s", buf);

        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "RegisteredOwner", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("注册用户      : %s", buf);

        if (RegQueryValueExA(hKey, "InstallDate", NULL, NULL, (LPBYTE)&dwVal, &dsz) == ERROR_SUCCESS) {
            time_t t = (time_t)dwVal;
            struct tm* lt = localtime(&t);
            if (lt) {
                Report_Line("安装日期      : %04d-%02d-%02d %02d:%02d:%02d",
                    lt->tm_year+1900, lt->tm_mon+1, lt->tm_mday,
                    lt->tm_hour, lt->tm_min, lt->tm_sec);
            }
        }
        RegCloseKey(hKey);
    }

    // CPU 与内存
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    const char* arch = "未知";
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: arch = "x64 (AMD/Intel 64位)"; break;
        case PROCESSOR_ARCHITECTURE_INTEL: arch = "x86 (32位)"; break;
        case PROCESSOR_ARCHITECTURE_ARM:   arch = "ARM"; break;
        case PROCESSOR_ARCHITECTURE_ARM64: arch = "ARM64"; break;
    }
    Report_Line("CPU 架构      : %s", arch);
    Report_Line("CPU 核心数    : %lu", si.dwNumberOfProcessors);

    // CPU 型号
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        char buf[512]; DWORD bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "ProcessorNameString", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("CPU 型号      : %s", buf);
        RegCloseKey(hKey);
    }

    // 内存
    MEMORYSTATUSEX ms; ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        Report_Line("总内存        : %.2f GB", ms.ullTotalPhys / 1073741824.0);
        Report_Line("可用内存      : %.2f GB", ms.ullAvailPhys / 1073741824.0);
        Report_Line("内存使用率    : %lu%%", ms.dwMemoryLoad);
    }

    // BIOS / 主板信息
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "HARDWARE\\DESCRIPTION\\System\\BIOS",
        0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        char buf[512]; DWORD bsz;
        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "SystemManufacturer", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("制造商        : %s", buf);
        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "SystemProductName", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("产品型号      : %s", buf);
        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "BIOSVendor", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("BIOS 厂商     : %s", buf);
        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "BIOSVersion", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS)
            Report_Line("BIOS 版本     : %s", buf);
        RegCloseKey(hKey);
    }

    // 磁盘信息
    Report_SubSection("磁盘分区");
    DWORD drives = GetLogicalDrives();
    for (int i = 0; i < 26; i++) {
        if (drives & (1 << i)) {
            char drive[4] = { (char)('A'+i), ':', '\\', 0 };
            UINT type = GetDriveTypeA(drive);
            const char* tname = "未知";
            switch (type) {
                case DRIVE_FIXED:     tname = "本地磁盘"; break;
                case DRIVE_REMOVABLE: tname = "可移动磁盘"; break;
                case DRIVE_CDROM:     tname = "光盘"; break;
                case DRIVE_REMOTE:    tname = "网络驱动器"; break;
                case DRIVE_RAMDISK:   tname = "内存盘"; break;
            }
            ULARGE_INTEGER freeBytes, totalBytes;
            if (GetDiskFreeSpaceExA(drive, &freeBytes, &totalBytes, NULL)) {
                Report_Line("  %s [%s] 总容量: %.2f GB, 可用: %.2f GB", drive, tname,
                    totalBytes.QuadPart / 1073741824.0,
                    freeBytes.QuadPart / 1073741824.0);
            } else {
                Report_Line("  %s [%s]", drive, tname);
            }
        }
    }
}
