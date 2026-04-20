// ==============================================
// 项目名称：Windows系统安全扫描工具
// 开发者：[宋长安]
// 生成时间：2026年
// 功能：系统安全检测、生成安全报告
// ==============================================

#include <iostream>
#include <windows.h>
#include "../include/scanner.h"
#include <ctype.h>


static void CheckHosts() {
    Report_SubSection("hosts 文件检测");
    char path[MAX_PATH];
    GetSystemDirectoryA(path, MAX_PATH);
    strncat(path, "\\drivers\\etc\\hosts", MAX_PATH - strlen(path) - 1);
    Report_Line("  位置: %s", path);

    FILE* f = fopen(path, "r");
    if (!f) {
        Report_Finding(RISK_LOW, "无法读取 hosts 文件");
        return;
    }
    char line[2048];
    int lineNo = 0, custom = 0, suspicious = 0;
    // 已知被劫持的常见域名关键词
    const char* sensitive[] = {
        "microsoft.com", "windowsupdate", "google", "baidu",
        "alipay", "weixin", "qq.com", "taobao", "github",
        "kaspersky", "360", "avast", "norton", NULL
    };
    while (fgets(line, sizeof(line), f)) {
        lineNo++;
        // 去掉前导空白
        char* p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\r' || *p == '\n' || *p == 0) continue;

        // 是非默认条目
        // 默认 hosts 大都是空/注释
        Report_Line("  L%d: %s", lineNo, p);
        custom++;

        // 检测常见劫持关键词
        char low[2048]; strncpy(low, p, 2047); low[2047]=0;
        for (char* q = low; *q; q++) *q = (char)tolower((unsigned char)*q);
        for (int i = 0; sensitive[i]; i++) {
            if (strstr(low, sensitive[i])) {
                Report_Finding(RISK_HIGH,
                    "hosts 文件包含敏感域名重定向: %s (可能被劫持)", sensitive[i]);
                suspicious++;
                break;
            }
        }
    }
    fclose(f);

    if (custom == 0) {
        Report_Finding(RISK_INFO, "hosts 文件未发现自定义条目");
    } else {
        Report_Finding(custom > 5 ? RISK_MEDIUM : RISK_LOW,
            "hosts 文件包含 %d 条自定义条目，请确认", custom);
    }
}

static void CheckSensitiveFile(const char* path, const char* desc) {
    DWORD attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        Report_Finding(RISK_HIGH, "关键文件缺失: %s (%s)", path, desc);
        return;
    }
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        Report_Finding(RISK_LOW, "无法打开 %s (%s)", path, desc);
        return;
    }
    LARGE_INTEGER fsz; GetFileSizeEx(h, &fsz);
    FILETIME ftCreate, ftWrite;
    GetFileTime(h, &ftCreate, NULL, &ftWrite);
    SYSTEMTIME stW; FileTimeToSystemTime(&ftWrite, &stW);
    CloseHandle(h);

    Report_Line("  %-40s (%s) 大小: %lld 字节, 修改: %04d-%02d-%02d %02d:%02d",
        path, desc, fsz.QuadPart,
        stW.wYear, stW.wMonth, stW.wDay, stW.wHour, stW.wMinute);
}

void Scan_SensitiveFiles() {
    Report_Section("八、敏感文件与配置检测");

    CheckHosts();

    Report_SubSection("关键系统文件状态");
    char sysDir[MAX_PATH]; GetSystemDirectoryA(sysDir, MAX_PATH);
    char path[MAX_PATH];

    snprintf(path, MAX_PATH, "%s\\cmd.exe", sysDir);
    CheckSensitiveFile(path, "命令解释器");
    snprintf(path, MAX_PATH, "%s\\notepad.exe", sysDir);
    CheckSensitiveFile(path, "记事本 (常被替换)");
    snprintf(path, MAX_PATH, "%s\\sethc.exe", sysDir);
    CheckSensitiveFile(path, "粘滞键 (常用后门替换)");
    snprintf(path, MAX_PATH, "%s\\osk.exe", sysDir);
    CheckSensitiveFile(path, "屏幕键盘 (常用后门替换)");
    snprintf(path, MAX_PATH, "%s\\Utilman.exe", sysDir);
    CheckSensitiveFile(path, "辅助管理器 (常用后门替换)");

    // 临时目录可疑可执行文件
    Report_SubSection("用户临时目录可执行文件扫描");
    char tmp[MAX_PATH]; GetTempPathA(MAX_PATH, tmp);
    Report_Line("  路径: %s", tmp);

    char search[MAX_PATH];
    snprintf(search, MAX_PATH, "%s*.exe", tmp);
    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(search, &fd);
    int exe_count = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            Report_Finding(RISK_MEDIUM,
                "临时目录发现可执行文件: %s (%llu 字节)",
                fd.cFileName,
                ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
            exe_count++;
        } while (FindNextFileA(hf, &fd) && exe_count < 20);
        FindClose(hf);
    }
    if (exe_count == 0) {
        Report_Finding(RISK_INFO, "临时目录无可执行文件");
    }
}
