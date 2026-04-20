// ==============================================
// 项目名称：Windows系统安全扫描工具
// 开发者：[宋长安]
// 生成时间：2026年
// 功能：系统安全检测、生成安全报告
// ==============================================

#include <iostream>
#include <windows.h>
#ifndef SCANNER_H
#define SCANNER_H

#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdbool.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

// ========== 报告系统 ==========
// 风险等级
#define RISK_INFO    0   // 信息
#define RISK_LOW     1   // 低风险
#define RISK_MEDIUM  2   // 中风险
#define RISK_HIGH    3   // 高风险

// 初始化/关闭报告（写入 安全扫描报告.txt）
void Report_Init(const char* filepath);
void Report_Close();

// 写入区块标题
void Report_Section(const char* title);
// 写入子标题
void Report_SubSection(const char* title);
// 写入普通行
void Report_Line(const char* fmt, ...);
// 写入风险发现项
void Report_Finding(int risk_level, const char* fmt, ...);
// 同时打印到控制台和报告文件
void Report_Both(const char* fmt, ...);


bool IsAdmin();
void Scan_SystemInfo();      // 1. 系统与硬件
void Scan_SecurityStatus();  // 2. Windows安全状态
void Scan_Patches();         // 3. 已安装补丁
void Scan_Processes();       // 4. 进程审计 + 可疑进程
void Scan_Startup();         // 5. 启动项
void Scan_Services();        // 6. 服务与计划任务
void Scan_Network();         // 7. 网络连接 + 远控检测
void Scan_SensitiveFiles();  // 8. 敏感文件 + hosts
void Scan_Users();           // 9. 用户账户

// 输出最终摘要
void Report_Summary();

#endif
