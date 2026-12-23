/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     A caller without write access finds the products of the machine
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include <apitest.h>
#include <winreg.h>
#include <msi.h>

#define PRODUCT_CODE L"{6B1F2D3C-4E5A-4B6C-8D7E-0F1A2B3C4D5E}"
#define PRODUCT_KEY  L"Software\\Classes\\Installer\\Products\\C3D2F1B6A5E4C6B4D8E7F0A1B2C3D4E5"

static HANDLE create_limited_token(void)
{
    BYTE admins[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(admins);
    SID_AND_ATTRIBUTES disabled;
    HANDLE token, limited = NULL, thread_token = NULL;

    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &size))
        return NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token))
        return NULL;
    disabled.Sid = admins;
    disabled.Attributes = 0;
    if (CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE, 1, &disabled, 0, NULL, 0, NULL, &limited))
    {
        DuplicateTokenEx(limited, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation,
                         &thread_token);
        CloseHandle(limited);
    }
    CloseHandle(token);
    return thread_token;
}

static void check_product(const char *who)
{
    WCHAR value[64];
    DWORD length;
    UINT r;

    length = ARRAYSIZE(value);
    value[0] = 0;
    r = MsiGetProductInfoExW(PRODUCT_CODE, NULL, MSIINSTALLCONTEXT_MACHINE, L"ProductName", value, &length);
    ok(r == ERROR_SUCCESS, "%s: ProductName: %u\n", who, r);
    ok(!wcscmp(value, L"Read Access Fixture"), "%s: ProductName is '%ls'\n", who, value);

    length = ARRAYSIZE(value);
    value[0] = 0;
    r = MsiGetProductInfoExW(PRODUCT_CODE, NULL, MSIINSTALLCONTEXT_MACHINE, L"State", value, &length);
    ok(r == ERROR_SUCCESS, "%s: State: %u\n", who, r);
    ok(!wcscmp(value, L"1"), "%s: State is '%ls'\n", who, value);
}

START_TEST(readaccess)
{
    static const WCHAR name[] = L"Read Access Fixture";
    HANDLE limited;
    HKEY key, probe;
    LONG r;

    r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, PRODUCT_KEY, 0, NULL, 0, KEY_WRITE | KEY_WOW64_64KEY, NULL, &key, NULL);
    if (r != ERROR_SUCCESS)
    {
        skip("no write access to the machine's products: %ld\n", r);
        return;
    }
    RegSetValueExW(key, L"ProductName", 0, REG_SZ, (const BYTE *)name, sizeof(name));
    RegCloseKey(key);

    check_product("full token");

    limited = create_limited_token();
    ok(limited != NULL, "no limited token: %lu\n", GetLastError());
    if (limited && SetThreadToken(NULL, limited))
    {
        r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, PRODUCT_KEY, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &probe);
        ok(r == ERROR_ACCESS_DENIED, "the limited token opens the key with full access: %ld\n", r);
        if (r == ERROR_SUCCESS)
            RegCloseKey(probe);
        check_product("limited token");
        RevertToSelf();
    }
    if (limited)
        CloseHandle(limited);

    r = RegDeleteKeyExW(HKEY_LOCAL_MACHINE, PRODUCT_KEY, KEY_WOW64_64KEY, 0);
    ok(r == ERROR_SUCCESS, "cleanup: %ld\n", r);
}
