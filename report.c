// ==============================================
// 项目名称：Windows系统安全扫描工具
// 开发者：[宋长安]
// 生成时间：2026年
// 功能：系统安全检测、生成安全报告
// ==============================================

#include <iostream>
#include <windows.h>
#include "../include/scanner.h"
#include <stdarg.h>
#include <string.h>

static FILE* g_report = NULL;
static int g_count_high = 0;
static int g_count_medium = 0;
static int g_count_low = 0;
static int g_count_info = 0;

// UTF-8 BOM 用于让 Windows 记事本正确识别中文
static const unsigned char UTF8_BOM[3] = { 0xEF, 0xBB, 0xBF };

void Report_Init(const char* filepath) {
    // 控制台输出 UTF-8
    SetConsoleOutputCP(CP_UTF8);

    g_report = fopen(filepath, "wb");
    if (g_report) {
        fwrite(UTF8_BOM, 1, 3, g_report);
        fprintf(g_report, "================================================\n");
        fprintf(g_report, "      Windows 电脑安全扫描\n");
        fprintf(g_report, "================================================\n\n");

        SYSTEMTIME st;
        GetLocalTime(&st);
        fprintf(g_report, "扫描时间: %04d-%02d-%02d %02d:%02d:%02d\n\n",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    }
}

void Report_Close() {
    if (g_report) {
        fclose(g_report);
        g_report = NULL;
    }
}

void Report_Section(const char* title) {
    printf("\n========== %s ==========\n", title);
    if (g_report) {
        fprintf(g_report, "\n================================================\n");
        fprintf(g_report, " %s\n", title);
        fprintf(g_report, "================================================\n");
    }
}

void Report_SubSection(const char* title) {
    printf("\n--- %s ---\n", title);
    if (g_report) {
        fprintf(g_report, "\n--- %s ---\n", title);
    }
}

void Report_Line(const char* fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (g_report) {
        fprintf(g_report, "%s\n", buf);
    }
}

void Report_Both(const char* fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    printf("%s\n", buf);
    if (g_report) {
        fprintf(g_report, "%s\n", buf);
    }
}

void Report_Finding(int risk_level, const char* fmt, ...) {
    char buf[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    const char* tag = "[信息]";
    switch (risk_level) {
        case RISK_HIGH:   tag = "[高危]"; g_count_high++; break;
        case RISK_MEDIUM: tag = "[中危]"; g_count_medium++; break;
        case RISK_LOW:    tag = "[低危]"; g_count_low++; break;
        default:          tag = "[信息]"; g_count_info++; break;
    }

    printf("  %s %s\n", tag, buf);
    if (g_report) {
        fprintf(g_report, "  %s %s\n", tag, buf);
    }
}

void Report_Summary() {
    Report_Section("综合风险摘要");
    Report_Both("高危项: %d", g_count_high);
    Report_Both("中危项: %d", g_count_medium);
    Report_Both("低危项: %d", g_count_low);
    Report_Both("信息项: %d", g_count_info);
    Report_Line("");
    if (g_count_high > 0) {
        Report_Both("整体评估: 严重 - 系统存在高危安全隐患，建议立即处理。");
    } else if (g_count_medium > 0) {
        Report_Both("整体评估: 警告 - 系统存在中等风险，建议尽快排查。");
    } else if (g_count_low > 0) {
        Report_Both("整体评估: 注意 - 发现少量低风险项，建议关注。");
    } else {
        Report_Both("整体评估: 良好 - 未发现明显安全风险。");
    }
}
