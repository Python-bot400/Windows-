#include "../include/scanner.h"
#include <shlobj.h>

static void ListRunKey(HKEY root, const char* sub, const char* label) {
    HKEY hKey;
    if (RegOpenKeyExA(root, sub, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    Report_SubSection(label);
    Report_Line("  路径: %s", sub);

    char name[1024]; BYTE data[2048]; DWORD type, idx = 0;
    DWORD nameSz, dataSz;
    int count = 0;

    while (1) {
        nameSz = sizeof(name);
        dataSz = sizeof(data);
        LONG r = RegEnumValueA(hKey, idx++, name, &nameSz, NULL, &type, data, &dataSz);
        if (r != ERROR_SUCCESS) break;
        Report_Line("  %-30s -> %s", name, (char*)data);
        count++;
    }
    if (count == 0) Report_Line("  (无启动项)");
    else Report_Line("  共 %d 项", count);
    RegCloseKey(hKey);
}

static void ListStartupFolder(int csidl, const char* label) {
    char path[MAX_PATH];
    if (SHGetFolderPathA(NULL, csidl, NULL, 0, path) != S_OK) return;

    Report_SubSection(label);
    Report_Line("  路径: %s", path);

    char search[MAX_PATH];
    snprintf(search, MAX_PATH, "%s\\*.*", path);

    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(search, &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        Report_Line("  (无文件)");
        return;
    }
    int count = 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        Report_Line("  %s", fd.cFileName);
        count++;
    } while (FindNextFileA(hf, &fd));
    FindClose(hf);
    if (count == 0) Report_Line("  (无启动文件)");
}

void Scan_Startup() {
    Report_Section("五、启动项分析 (持久化检测)");

    ListRunKey(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKLM Run");
    ListRunKey(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKLM RunOnce");
    ListRunKey(HKEY_CURRENT_USER,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKCU Run");
    ListRunKey(HKEY_CURRENT_USER,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "HKCU RunOnce");
    ListRunKey(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        "HKLM Run (WOW6432Node)");

    // Winlogon Shell / Userinit 
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
        0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        Report_SubSection("Winlogon (高风险持久化位置)");
        char buf[1024]; DWORD bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "Shell", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS) {
            Report_Line("  Shell    : %s", buf);
            if (strstr(buf, "explorer.exe") == NULL) {
                Report_Finding(RISK_HIGH, "Winlogon Shell 异常: %s (默认应为 explorer.exe)", buf);
            }
        }
        bsz = sizeof(buf);
        if (RegQueryValueExA(hKey, "Userinit", NULL, NULL, (LPBYTE)buf, &bsz) == ERROR_SUCCESS) {
            Report_Line("  Userinit : %s", buf);
            if (strstr(buf, "userinit.exe") == NULL) {
                Report_Finding(RISK_HIGH, "Userinit 异常: %s", buf);
            }
        }
        RegCloseKey(hKey);
    }

    // 启动文件夹 (CSIDL_STARTUP=0x07, CSIDL_COMMON_STARTUP=0x18)
    ListStartupFolder(0x07, "当前用户启动文件夹");
    ListStartupFolder(0x18, "所有用户启动文件夹");
}
