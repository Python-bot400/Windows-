#include "../include/scanner.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <ctype.h>

static const char* SUSPICIOUS_NAMES[] = {
    "mimikatz", "psexec", "nc.exe", "ncat", "netcat",
    "cobaltstrike", "meterpreter", "beacon",
    "xmrig", "minerd", "cgminer", "ethminer",
    "darkcomet", "njrat", "remcos", "quasar",
    "teamviewer_service", "anydesk", "todesk", "sunlogin",  // 远程控制 
    NULL
};

static const char* SUSPICIOUS_PATHS[] = {
    "\\Temp\\", "\\AppData\\Local\\Temp\\", "\\Downloads\\",
    "\\Public\\", "\\ProgramData\\Temp\\", NULL
};


static const char* REMOTE_TOOLS[] = {
    "teamviewer", "anydesk", "todesk", "sunlogin",
    "rustdesk", "vncserver", "vnc", "ammyy",
    "logmein", "splashtop", "supremo", NULL
};

static void to_lower(char* s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static bool contains(const char* haystack_lower, const char* needle) {
    return strstr(haystack_lower, needle) != NULL;
}

void Scan_Processes() {
    Report_Section("进程审计与可疑进程检测");

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        Report_Finding(RISK_LOW, "无法创建进程快照");
        return;
    }
    PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
    if (!Process32First(snap, &pe)) { CloseHandle(snap); return; }

    int total = 0, suspicious = 0, remote_tool = 0, no_path = 0;

    Report_SubSection("所有进程列表");
    Report_Line("%-6s %-30s %s", "PID", "进程名", "可执行路径");

    do {
        total++;
        char path[MAX_PATH] = "<无法获取>";
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        if (hp) {
            DWORD sz = MAX_PATH;
            if (!QueryFullProcessImageNameA(hp, 0, path, &sz)) {
                strcpy(path, "<拒绝访问>");
            }
            CloseHandle(hp);
        }
        Report_Line("%-6lu %-30s %s", pe.th32ProcessID, pe.szExeFile, path);

        // 可疑名匹配
        char name_lower[260]; strncpy(name_lower, pe.szExeFile, 259); name_lower[259]=0;
        to_lower(name_lower);
        char path_lower[MAX_PATH]; strncpy(path_lower, path, MAX_PATH-1); path_lower[MAX_PATH-1]=0;
        to_lower(path_lower);

        for (int i = 0; SUSPICIOUS_NAMES[i]; i++) {
            if (contains(name_lower, SUSPICIOUS_NAMES[i])) {
                Report_Finding(RISK_HIGH, "可疑进程: %s (PID %lu) 路径: %s", pe.szExeFile, pe.th32ProcessID, path);
                suspicious++;
                break;
            }
        }
        for (int i = 0; REMOTE_TOOLS[i]; i++) {
            if (contains(name_lower, REMOTE_TOOLS[i])) {
                Report_Finding(RISK_MEDIUM, "远程控制工具: %s (PID %lu) - 若非主动安装请立即排查", pe.szExeFile, pe.th32ProcessID);
                remote_tool++;
                break;
            }
        }
        // 异常路径
        for (int i = 0; SUSPICIOUS_PATHS[i]; i++) {
            char keyword_lower[64]; strncpy(keyword_lower, SUSPICIOUS_PATHS[i], 63);
            to_lower(keyword_lower);
            if (contains(path_lower, keyword_lower)) {
                Report_Finding(RISK_MEDIUM, "进程从临时/可疑目录运行: %s -> %s", pe.szExeFile, path);
                break;
            }
        }
        // 无路径但非系统进程
        if (strcmp(path, "<无法获取>") == 0 && pe.th32ProcessID > 4) {
            no_path++;
        }
    } while (Process32Next(snap, &pe));
    CloseHandle(snap);

    Report_Line("");
    Report_Both("总进程数: %d, 高危可疑: %d, 远控工具: %d, 路径不明: %d",
        total, suspicious, remote_tool, no_path);
}
