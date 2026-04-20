// ==============================================
// 项目名称：Windows系统安全扫描工具
// 开发者：[宋长安]
// 生成时间：2026年
// 功能：系统安全检测、生成安全报告
// ==============================================

#include <iostream>
#include <windows.h>
#include "../include/scanner.h"

int main(int argc, char* argv[]) {
    const char* report_path = "SecurityReport.txt";
    if (argc >= 2) report_path = argv[1];

    Report_Init(report_path);

    Report_Both("================================================");
    Report_Both("      Windows 电脑安全扫描");
    Report_Both("================================================");

    if (IsAdmin()) {
        Report_Both("[√] 当前以管理员权限运行");
    } else {
        Report_Both("[!] 当前非管理员权限部分项目服务/补丁等可能无法读取");
        Report_Both("    建议右键以管理员身份运行以获得最佳分析效果");
    }

    Scan_SystemInfo();
    Scan_SecurityStatus();
    Scan_Patches();
    Scan_Processes();
    Scan_Startup();
    Scan_Services();
    Scan_Network();
    Scan_SensitiveFiles();
    Scan_Users();

    Report_Summary();

    Report_Both("");
    Report_Both("扫描完成。报告已保存至: %s", report_path);

    Report_Close();
    return 0;
}
