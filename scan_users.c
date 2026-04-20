#include "../include/scanner.h"
#include <lm.h>


static char* WideToUtf8(LPCWSTR w) {
    static char buf[512];
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, sizeof(buf)-1, NULL, NULL);
    if (n <= 0) buf[0] = 0;
    return buf;
}

void Scan_Users() {
    Report_Section("九、用户账户审计");

    Report_SubSection("本地用户账户列表");

    LPUSER_INFO_2 pBuf = NULL;
    DWORD entries = 0, total = 0, resume = 0;
    NET_API_STATUS s = NetUserEnum(NULL, 2, FILTER_NORMAL_ACCOUNT,
        (LPBYTE*)&pBuf, MAX_PREFERRED_LENGTH, &entries, &total, &resume);

    int admin_count = 0, disabled = 0, never_pw = 0;
    if ((s == NERR_Success || s == ERROR_MORE_DATA) && pBuf) {
        for (DWORD i = 0; i < entries; i++) {
            LPUSER_INFO_2 u = &pBuf[i];
            char name[256]; strcpy(name, WideToUtf8(u->usri2_name));
            char full[256]; strcpy(full, WideToUtf8(u->usri2_full_name));
            char comment[512]; strcpy(comment, WideToUtf8(u->usri2_comment));

            const char* priv = "用户";
            switch (u->usri2_priv) {
                case USER_PRIV_GUEST: priv = "来宾"; break;
                case USER_PRIV_USER:  priv = "用户"; break;
                case USER_PRIV_ADMIN: priv = "管理员"; admin_count++; break;
            }

            bool is_disabled = (u->usri2_flags & UF_ACCOUNTDISABLE) != 0;
            bool no_pw = (u->usri2_flags & UF_PASSWD_NOTREQD) != 0;
            bool pw_never = (u->usri2_flags & UF_DONT_EXPIRE_PASSWD) != 0;
            if (is_disabled) disabled++;
            if (pw_never) never_pw++;

            Report_Line("  %-20s [%s] %s%s%s 全名: %s",
                name, priv,
                is_disabled ? "[已禁用] " : "",
                no_pw ? "[无密码] " : "",
                pw_never ? "[密码永不过期] " : "",
                full);
            if (comment[0]) Report_Line("      备注: %s", comment);

            // 风险检测
            if (!is_disabled && no_pw) {
                Report_Finding(RISK_HIGH, "用户 [%s] 不要求密码！", name);
            }
            if (!is_disabled && u->usri2_priv == USER_PRIV_ADMIN
                && strcmp(name, "Administrator") != 0) {
                Report_Finding(RISK_MEDIUM, "发现自定义管理员账户: %s (请确认是否为本人创建)", name);
            }
            if (!is_disabled && u->usri2_bad_pw_count > 5) {
                Report_Finding(RISK_MEDIUM, "用户 [%s] 密码错误次数 %d (可能被暴力破解)",
                    name, u->usri2_bad_pw_count);
            }
        }
    } else {
        Report_Finding(RISK_LOW, "枚举用户失败 (错误码 %lu)", s);
    }
    if (pBuf) NetApiBufferFree(pBuf);

    Report_Line("");
    Report_Both("用户账户统计: 总数=%lu, 管理员=%d, 已禁用=%d, 密码永不过期=%d",
        entries, admin_count, disabled, never_pw);

    if (admin_count > 2) {
        Report_Finding(RISK_MEDIUM, "管理员账户数量较多 (%d)，请审查", admin_count);
    }

    // 管理员组成员
    Report_SubSection("管理员组 (Administrators) 成员");
    LOCALGROUP_MEMBERS_INFO_2* members = NULL;
    DWORD mEntries = 0, mTotal = 0;
    DWORD_PTR mResume = 0;
    NET_API_STATUS r = NetLocalGroupGetMembers(NULL, L"Administrators", 2,
        (LPBYTE*)&members, MAX_PREFERRED_LENGTH, &mEntries, &mTotal, &mResume);
    if ((r == NERR_Success || r == ERROR_MORE_DATA) && members) {
        for (DWORD i = 0; i < mEntries; i++) {
            Report_Line("  - %s", WideToUtf8(members[i].lgrmi2_domainandname));
        }
        if (mEntries > 3) {
            Report_Finding(RISK_MEDIUM, "管理员组成员较多 (%lu)，建议精简", mEntries);
        }
    } else {
        Report_Finding(RISK_LOW, "无法读取管理员组 (错误码 %lu)", r);
    }
    if (members) NetApiBufferFree(members);
}
