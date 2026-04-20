#include "../include/scanner.h"
#include <tlhelp32.h>

// ================== 7. 网络连接 + 远控检测 ==================

// 已知远控/木马常用端口
typedef struct { int port; const char* desc; int risk; } PortInfo;
static const PortInfo KNOWN_PORTS[] = {
    {22,    "SSH",                            RISK_LOW},
    {23,    "Telnet (明文,危险)",             RISK_HIGH},
    {135,   "RPC",                            RISK_INFO},
    {139,   "NetBIOS",                        RISK_LOW},
    {445,   "SMB (勒索病毒常用,需打补丁)",    RISK_MEDIUM},
    {1433,  "MSSQL",                          RISK_LOW},
    {3306,  "MySQL",                          RISK_LOW},
    {3389,  "远程桌面 RDP",                   RISK_MEDIUM},
    {4444,  "Metasploit 默认端口",            RISK_HIGH},
    {4899,  "Radmin 远控",                    RISK_HIGH},
    {5432,  "PostgreSQL",                     RISK_LOW},
    {5800,  "VNC HTTP",                       RISK_HIGH},
    {5900,  "VNC 远控",                       RISK_HIGH},
    {5938,  "TeamViewer",                     RISK_MEDIUM},
    {6379,  "Redis (常被未授权访问)",         RISK_MEDIUM},
    {7070,  "AnyDesk",                        RISK_MEDIUM},
    {8080,  "HTTP代理/Web",                   RISK_INFO},
    {31337, "Back Orifice 木马",              RISK_HIGH},
    {65000, "Lion 木马",                      RISK_HIGH},
    {0, NULL, 0}
};

static const char* TcpStateName(DWORD s) {
    switch (s) {
        case 1:  return "已关闭";
        case 2:  return "监听中";
        case 3:  return "SYN-发送";
        case 4:  return "SYN-接收";
        case 5:  return "已建立";
        case 6:  return "FIN-WAIT1";
        case 7:  return "FIN-WAIT2";
        case 8:  return "CLOSE-WAIT";
        case 9:  return "正在关闭";
        case 10: return "LAST-ACK";
        case 11: return "TIME-WAIT";
        case 12: return "DELETE-TCB";
        default: return "未知";
    }
}

static void ProcessName(DWORD pid, char* out, size_t out_sz) {
    strcpy(out, "?");
    if (pid == 0) { strncpy(out, "<系统>", out_sz); return; }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32 pe; pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                strncpy(out, pe.szExeFile, out_sz - 1);
                out[out_sz - 1] = 0;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
}

void Scan_Network() {
    Report_Section("七、网络连接与远程控制检测");

    DWORD sz = 0;
    PMIB_TCPTABLE2 tab = NULL;
    if (GetTcpTable2(NULL, &sz, TRUE) == ERROR_INSUFFICIENT_BUFFER) {
        tab = (PMIB_TCPTABLE2)malloc(sz);
    }
    if (!tab) { Report_Finding(RISK_LOW, "无法分配内存以读取TCP表"); return; }

    if (GetTcpTable2(tab, &sz, TRUE) != NO_ERROR) {
        Report_Finding(RISK_LOW, "GetTcpTable2 失败");
        free(tab); return;
    }

    Report_SubSection("活跃 TCP 连接");
    Report_Line("%-22s %-8s %-22s %-8s %-12s %-8s %s",
        "本地地址", "端口", "远程地址", "端口", "状态", "PID", "进程");

    int established = 0, listening = 0, suspicious = 0;
    int unique_remote_ips = 0;

    for (DWORD i = 0; i < tab->dwNumEntries; i++) {
        struct in_addr la, ra;
        la.S_un.S_addr = (u_long)tab->table[i].dwLocalAddr;
        ra.S_un.S_addr = (u_long)tab->table[i].dwRemoteAddr;
        char laStr[32], raStr[32];
        strncpy(laStr, inet_ntoa(la), 31); laStr[31] = 0;
        strncpy(raStr, inet_ntoa(ra), 31); raStr[31] = 0;

        WORD lp = ntohs((u_short)tab->table[i].dwLocalPort);
        WORD rp = ntohs((u_short)tab->table[i].dwRemotePort);
        DWORD st = tab->table[i].dwState;
        DWORD pid = tab->table[i].dwOwningPid;

        char pname[260]; ProcessName(pid, pname, sizeof(pname));

        Report_Line("%-22s %-8u %-22s %-8u %-12s %-8lu %s",
            laStr, lp, raStr, rp, TcpStateName(st), pid, pname);

        if (st == 5) established++;
        if (st == 2) listening++;

        // 远控特征端口检测
        for (int k = 0; KNOWN_PORTS[k].port; k++) {
            if (lp == KNOWN_PORTS[k].port && st == 2) { // 监听中
                Report_Finding(KNOWN_PORTS[k].risk,
                    "本机正在监听端口 %d (%s) - 进程: %s (PID %lu)",
                    lp, KNOWN_PORTS[k].desc, pname, pid);
                if (KNOWN_PORTS[k].risk >= RISK_HIGH) suspicious++;
                break;
            }
        }
        // 检测连接到外部 IP 的高危端口
        for (int k = 0; KNOWN_PORTS[k].port; k++) {
            if (rp == KNOWN_PORTS[k].port && st == 5 &&
                KNOWN_PORTS[k].risk >= RISK_HIGH &&
                ra.S_un.S_addr != 0 && ra.S_un.S_addr != 0x0100007F) {
                Report_Finding(RISK_HIGH,
                    "检测到外部连接 -> %s:%d (%s) 进程: %s",
                    raStr, rp, KNOWN_PORTS[k].desc, pname);
                suspicious++;
                break;
            }
        }
    }

    Report_Line("");
    Report_Both("TCP 连接统计: 总数=%lu, 已建立=%d, 监听=%d, 高危=%d",
        tab->dwNumEntries, established, listening, suspicious);
    free(tab);

    // RDP 状态再次确认
    Report_SubSection("远程桌面 (RDP) 端口监听检查");
    HKEY hKey;
    DWORD rdpPort = 3389, sz2 = sizeof(rdpPort), type;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
        0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "PortNumber", NULL, &type, (LPBYTE)&rdpPort, &sz2) == ERROR_SUCCESS) {
            Report_Line("  RDP 端口: %lu", rdpPort);
            if (rdpPort != 3389) {
                Report_Finding(RISK_MEDIUM, "RDP 端口已被修改为 %lu (默认3389)", rdpPort);
            }
        }
        RegCloseKey(hKey);
    }
}
