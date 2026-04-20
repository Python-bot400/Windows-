#include "../include/scanner.h"

// ================== 3. 已安装补丁 ==================
void Scan_Patches() {
    Report_Section("三、已安装的 Windows 补丁 (KB)");

    HKEY hKey;
    const char* path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        Report_Finding(RISK_LOW, "无法访问补丁注册表，请以管理员身份运行");
        return;
    }

    char name[1024];
    DWORD nameSz, idx = 0;
    int kb_count = 0;

    // 收集 KB 编号 (去重)
    char seen[2048][16]; int seen_n = 0;

    while (1) {
        nameSz = sizeof(name);
        if (RegEnumKeyExA(hKey, idx++, name, &nameSz, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;

        // 在包名中查找 "KBxxxxxx"
        const char* p = strstr(name, "KB");
        if (!p) continue;
        char kb[16] = {0};
        int j = 0;
        kb[j++] = 'K'; kb[j++] = 'B';
        p += 2;
        while (*p >= '0' && *p <= '9' && j < 15) { kb[j++] = *p++; }
        if (j <= 4) continue;

        // 去重
        bool dup = false;
        for (int s = 0; s < seen_n; s++)
            if (strcmp(seen[s], kb) == 0) { dup = true; break; }
        if (dup) continue;
        if (seen_n < 2048) { strncpy(seen[seen_n++], kb, 15); }

        Report_Line("  %s", kb);
        kb_count++;
    }
    RegCloseKey(hKey);

    Report_Line("");
    Report_Both("共发现 %d 个已安装补丁", kb_count);

    if (kb_count == 0) {
        Report_Finding(RISK_HIGH, "未检测到任何补丁，系统可能严重缺失安全更新");
    } else if (kb_count < 30) {
        Report_Finding(RISK_MEDIUM, "已安装补丁数量偏少 (%d)，建议检查 Windows Update", kb_count);
    } else {
        Report_Finding(RISK_INFO, "补丁数量正常");
    }
}
