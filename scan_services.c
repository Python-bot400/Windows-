#include "../include/scanner.h"
#include <ctype.h>

static void to_lower2(char* s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

void Scan_Services() {
    Report_Section("六、系统服务审计");

    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        Report_Finding(RISK_LOW, "无法打开服务管理器，需要管理员权限");
        return;
    }

    DWORD bytesNeeded = 0, servicesReturned = 0, resumeHandle = 0;
    EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        NULL, 0, &bytesNeeded, &servicesReturned, &resumeHandle, NULL);

    if (GetLastError() != ERROR_MORE_DATA) {
        CloseServiceHandle(scm);
        Report_Finding(RISK_LOW, "无法枚举服务");
        return;
    }

    BYTE* buffer = (BYTE*)malloc(bytesNeeded);
    if (!buffer) { CloseServiceHandle(scm); return; }

    if (!EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        buffer, bytesNeeded, &bytesNeeded, &servicesReturned, &resumeHandle, NULL)) {
        free(buffer); CloseServiceHandle(scm);
        return;
    }

    ENUM_SERVICE_STATUS_PROCESSA* services = (ENUM_SERVICE_STATUS_PROCESSA*)buffer;
    int running = 0, stopped = 0, suspicious = 0;

    Report_SubSection("正在运行的服务 (摘要)");

    const char* sus_keywords[] = {
        "vnc", "teamviewer", "anydesk", "todesk", "sunlogin",
        "rustdesk", "ammyy", "logmein", NULL
    };

    for (DWORD i = 0; i < servicesReturned; i++) {
        if (services[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING) {
            running++;
            // 仅显示前若干以避免冗长 - 但全部检测可疑
            if (running <= 50) {
                Report_Line("  %-40s  [%s]", services[i].lpServiceName, services[i].lpDisplayName);
            } else if (running == 51) {
                Report_Line("  ... (更多运行中服务已省略)");
            }
        } else {
            stopped++;
        }

        char nlow[512]; strncpy(nlow, services[i].lpServiceName, 511); nlow[511]=0;
        to_lower2(nlow);
        for (int k = 0; sus_keywords[k]; k++) {
            if (strstr(nlow, sus_keywords[k])) {
                Report_Finding(RISK_MEDIUM, "发现远控类服务: %s (%s) 状态=%s",
                    services[i].lpServiceName, services[i].lpDisplayName,
                    services[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING ? "运行中" : "已停止");
                suspicious++;
                break;
            }
        }
    }

    Report_Line("");
    Report_Both("服务总数: %lu (运行: %d, 停止: %d, 可疑: %d)",
        servicesReturned, running, stopped, suspicious);

    free(buffer);
    CloseServiceHandle(scm);

   
    Report_SubSection("计划任务目录 (\\Windows\\System32\\Tasks)");
    char taskDir[MAX_PATH];
    GetSystemDirectoryA(taskDir, MAX_PATH);
    strncat(taskDir, "\\Tasks", MAX_PATH - strlen(taskDir) - 1);

    char search[MAX_PATH];
    snprintf(search, MAX_PATH, "%s\\*", taskDir);
    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(search, &fd);
    int task_count = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (fd.cFileName[0] == '.') continue;
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                Report_Line("  %s", fd.cFileName);
                task_count++;
            }
        } while (FindNextFileA(hf, &fd) && task_count < 100);
        FindClose(hf);
    }
    if (task_count == 0) {
        Report_Line("  (未列出根目录任务，子目录任务请手动检查)");
    }
    Report_Line("  提示: 仅显示根目录任务前100项，完整列表请使用 schtasks /query");
}
