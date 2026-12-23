/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Return values reported at the end of actions and installs
 * COPYRIGHT:   Copyright 2026 Ostap Brehin <hello@astroshippers.com>
 */

#include <apitest.h>
#include <windows.h>
#include <msi.h>
#include <msidefs.h>
#include <msiquery.h>
#include <shellapi.h>
#include <strsafe.h>

static const PCWSTR Base[] =
{
    L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)",
    L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
    L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'msi_apitest installend')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'LiberNT')",
    NULL
};

static const PCWSTR Plain[] =
{
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 100)",
    NULL
};

static const PCWSTR Fail[] =
{
    L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('Fail', 19, '', 'msi_apitest installend')",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 100)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('Fail', 200)",
    NULL
};

static const PCWSTR Cancel[] =
{
    L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('SetIt', 51, 'MYPROP', '1')",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 100)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('SetIt', 200)",
    NULL
};

static const PCWSTR Force[] =
{
    L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
    L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
    L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('f', '', '', '', 0, 1, '', 0)",
    L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
    L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('c', '', 'TARGETDIR', 0, '', '')",
    L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
    L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('f', 'c')",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 100)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 200)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 300)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 400)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('ForceReboot', 'NOT AFTERREBOOT', 500)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 600)",
    NULL
};

static const PCWSTR Machine[] =
{
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ALLUSERS', '1')",
    L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
    L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
    L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('f', '', '', '', 0, 1, '', 0)",
    L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('g', '', '', '', 0, 1, '', 0)",
    L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
    L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('c', '{5D1B7E90-26F4-4C38-9A6E-70B1C2D3E4F5}', 'TARGETDIR', 0, '', '')",
    L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('d', '{B3A96C27-7F18-4E05-8D42-1C6E5F0A9B38}', 'TARGETDIR', 0, '', '')",
    L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
    L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('f', 'c')",
    L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('g', 'd')",
    L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 100)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 200)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 300)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 350)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 400)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('ProcessComponents', 410)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('UnpublishFeatures', 420)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 430)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 440)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 450)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 600)",
    NULL
};

static PCWSTR WatchedAction;
static PCWSTR CancelledAction;
static UINT InstallEnds;
static INT InstallEndValue;
static INT InstallEndedValue;
static INT ActionEndedValue;

static BOOL run_queries(MSIHANDLE db, const PCWSTR *queries)
{
    MSIHANDLE view;
    UINT r;

    for (; *queries; queries++)
    {
        r = MsiDatabaseOpenViewW(db, *queries, &view);
        if (r != ERROR_SUCCESS)
            return FALSE;
        r = MsiViewExecute(view, 0);
        MsiViewClose(view);
        MsiCloseHandle(view);
        if (r != ERROR_SUCCESS)
            return FALSE;
    }
    return TRUE;
}

static BOOL create_package(PCWSTR path, const PCWSTR *sequence, PCWSTR product)
{
    WCHAR query[128];
    PCWSTR queries[] = { query, NULL };
    MSIHANDLE db, summary;
    BOOL res;

    StringCbPrintfW(query, sizeof(query),
                    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '%ls')", product);
    DeleteFileW(path);
    if (MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_CREATE, &db) != ERROR_SUCCESS)
        return FALSE;
    res = run_queries(db, Base) && run_queries(db, queries) && run_queries(db, sequence);

    if (res && MsiGetSummaryInformationW(db, NULL, 5, &summary) == ERROR_SUCCESS)
    {
        res = MsiSummaryInfoSetPropertyW(summary, PID_TEMPLATE, VT_LPSTR, 0, NULL, L"Intel;1033") == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_REVNUMBER, VT_LPSTR, 0, NULL,
                                         L"{3B8E2F61-74C9-4A0D-8E15-9C6D2A7F4E03}") == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_PAGECOUNT, VT_I4, 200, NULL, NULL) == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_WORDCOUNT, VT_I4, 2, NULL, NULL) == ERROR_SUCCESS &&
              MsiSummaryInfoPersist(summary) == ERROR_SUCCESS;
        MsiCloseHandle(summary);
    }
    else
    {
        res = FALSE;
    }

    res = res && MsiDatabaseCommit(db) == ERROR_SUCCESS;
    MsiCloseHandle(db);
    return res;
}

static BOOL record_names(MSIHANDLE record, PCWSTR action)
{
    WCHAR name[72];
    DWORD size = ARRAYSIZE(name);

    if (!action || MsiRecordGetStringW(record, 1, name, &size) != ERROR_SUCCESS)
        return FALSE;
    return !wcscmp(name, action);
}

static INT CALLBACK ui_handler(LPVOID context, UINT type, MSIHANDLE record)
{
    INT value;

    switch (type & 0xff000000)
    {
    case INSTALLMESSAGE_INSTALLEND:
        InstallEnds++;
        InstallEndValue = MsiRecordGetInteger(record, 3);
        return 0;
    case INSTALLMESSAGE_ACTIONSTART:
        return record_names(record, CancelledAction) ? IDCANCEL : 0;
    case INSTALLMESSAGE_INFO:
        if (MsiRecordGetFieldCount(record) != 2 || MsiRecordIsNull(record, 2))
            return 0;
        value = MsiRecordGetInteger(record, 2);
        if (record_names(record, L"INSTALL"))
            InstallEndedValue = value;
        else if (record_names(record, WatchedAction))
            ActionEndedValue = value;
        return 0;
    default:
        return (type & 0xf) == MB_YESNO ? IDNO : 0;
    }
}

/* Removes the RunOnce entries a suspended install of the test package leaves. */
static void remove_run_once(PCWSTR package, PCWSTR product)
{
    WCHAR name[64], data[512];
    DWORD name_size, data_size, index = 0, type;
    HKEY entries, run_once;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\RunOnceEntries",
                      0, KEY_ALL_ACCESS, &entries) != ERROR_SUCCESS)
        return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                      0, KEY_ALL_ACCESS, &run_once) != ERROR_SUCCESS)
        run_once = NULL;
    for (;;)
    {
        name_size = ARRAYSIZE(name);
        data_size = sizeof(data) - sizeof(WCHAR);
        ZeroMemory(data, sizeof(data));
        if (RegEnumValueW(entries, index, name, &name_size, NULL, &type, (BYTE *)data, &data_size) != ERROR_SUCCESS)
            break;
        if (type == REG_SZ && (wcsstr(data, package) || wcsstr(data, product)))
        {
            if (run_once)
                RegDeleteValueW(run_once, name);
            if (RegDeleteValueW(entries, name) == ERROR_SUCCESS)
                continue;
        }
        index++;
    }
    if (run_once)
        RegCloseKey(run_once);
    RegCloseKey(entries);
}

static void test_install(PCWSTR package, PCWSTR product, PCWSTR properties, PCWSTR action, PCWSTR cancelled,
                         UINT expected, INT value, INT action_value)
{
    UINT r;

    WatchedAction = action;
    CancelledAction = cancelled;
    InstallEnds = 0;
    InstallEndValue = -1;
    InstallEndedValue = -1;
    ActionEndedValue = -1;
    r = MsiInstallProductW(package, properties);
    remove_run_once(package, product);
    ok(r == expected, "%ls: expected %u, got %u\n", action, expected, r);
    ok(InstallEnds == 1, "%ls: expected 1 install end, got %u\n", action, InstallEnds);
    ok(InstallEndValue == value, "%ls: expected install end %d, got %d\n", action, value, InstallEndValue);
    ok(InstallEndedValue == value, "%ls: expected INSTALL ended %d, got %d\n", action, value, InstallEndedValue);
    if (action_value >= 0)
        ok(ActionEndedValue == action_value, "%ls: expected action ended %d, got %d\n", action, action_value, ActionEndedValue);
}

static HANDLE create_standard_token(void)
{
    BYTE buffer[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(buffer);
    SID_AND_ATTRIBUTES admins = { buffer, 0 };
    HANDLE token, restricted = NULL;
    BOOL member = FALSE;

    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, buffer, &size) ||
        !CheckTokenMembership(NULL, buffer, &member) || !member)
        return NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token))
        return NULL;
    if (!CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE, 1, &admins, 0, NULL, 0, NULL, &restricted))
        restricted = NULL;
    CloseHandle(token);
    return restricted;
}

static UINT install_as(HANDLE token, PCWSTR package, PCWSTR properties)
{
    WCHAR self[MAX_PATH], command[3 * MAX_PATH];
    STARTUPINFOW startup = { sizeof(startup) };
    PROCESS_INFORMATION process;
    DWORD code = ~0u;

    GetModuleFileNameW(NULL, self, ARRAYSIZE(self));
    StringCbPrintfW(command, sizeof(command), L"\"%ls\" installend \"%ls\" %ls", self, package, properties);
    if (!CreateProcessAsUserW(token, self, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process))
    {
        ok(FALSE, "CreateProcessAsUserW: %lu\n", GetLastError());
        return code;
    }
    ok(WaitForSingleObject(process.hProcess, 120000) == WAIT_OBJECT_0, "The install did not end\n");
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return code;
}

static void test_standard_user(PCWSTR package, PCWSTR product)
{
    INSTALLSTATE state;
    HANDLE token;
    UINT r;

    token = create_standard_token();
    if (!token)
    {
        skip("Cannot create a token without administrator rights\n");
        return;
    }

    r = install_as(token, package, L"ACTION=INSTALL");
    ok(r == ERROR_INSTALL_FAILURE, "Install: got %u\n", r);
    state = MsiQueryProductStateW(product);
    ok(state == INSTALLSTATE_UNKNOWN, "Install: got state %d\n", state);

    r = MsiInstallProductW(package, L"ADDLOCAL=f");
    ok(r == ERROR_SUCCESS, "Administrator install: got %u\n", r);

    r = install_as(token, package, L"REMOVE=ALL");
    ok(r == ERROR_INSTALL_FAILURE, "Removal: got %u\n", r);
    state = MsiQueryProductStateW(product);
    ok(state == INSTALLSTATE_DEFAULT, "Removal: got state %d\n", state);

    /* nothing to change needs no rights */
    r = install_as(token, package, L"ADDLOCAL=f");
    ok(r == ERROR_SUCCESS, "No change: got %u\n", r);
    r = install_as(token, package, L"REMOVE=g");
    ok(r == ERROR_SUCCESS, "Removal of an absent feature: got %u\n", r);
    r = install_as(token, package, L"ACTION=INSTALL");
    ok(r == ERROR_SUCCESS, "Second install: got %u\n", r);

    r = MsiInstallProductW(package, L"REMOVE=ALL");
    ok(r == ERROR_SUCCESS, "Administrator removal: got %u\n", r);
    state = MsiQueryProductStateW(product);
    ok(state == INSTALLSTATE_UNKNOWN, "Administrator removal: got state %d\n", state);

    CloseHandle(token);
}

START_TEST(installend)
{
    static const PCWSTR Products[] =
    {
        L"{8A4F2C1E-3D5B-4E69-A7C0-1F2E3D4C5B61}",
        L"{8A4F2C1E-3D5B-4E69-A7C0-1F2E3D4C5B62}",
        L"{8A4F2C1E-3D5B-4E69-A7C0-1F2E3D4C5B63}",
        L"{8A4F2C1E-3D5B-4E69-A7C0-1F2E3D4C5B64}",
        L"{8A4F2C1E-3D5B-4E69-A7C0-1F2E3D4C5B65}",
    };
    static const PCWSTR *Sequences[] = { Plain, Fail, Cancel, Force, Machine };
    WCHAR temp[MAX_PATH], packages[ARRAYSIZE(Products)][MAX_PATH];
    BOOL created = TRUE;
    PWSTR *args;
    INT count;
    UINT i;

    args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (args && count == 4)
    {
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        ExitProcess(MsiInstallProductW(args[2], args[3]));
    }
    LocalFree(args);

    GetTempPathW(ARRAYSIZE(temp), temp);
    for (i = 0; i < ARRAYSIZE(Products); i++)
    {
        StringCbPrintfW(packages[i], sizeof(packages[i]), L"%lsmsi_installend%u.msi", temp, i);
        created = created && create_package(packages[i], Sequences[i], Products[i]);
    }
    if (!created)
    {
        skip("Cannot create the test packages\n");
        goto cleanup;
    }

    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    MsiSetExternalUIRecord(ui_handler, INSTALLLOGMODE_INSTALLEND | INSTALLLOGMODE_ACTIONSTART | INSTALLLOGMODE_INFO |
                           INSTALLLOGMODE_USER | INSTALLLOGMODE_ERROR, NULL, NULL);

    test_install(packages[0], Products[0], L"", L"CostInitialize", NULL, ERROR_SUCCESS, 1, 1);
    test_install(packages[1], Products[1], L"", L"Fail", NULL, ERROR_INSTALL_FAILURE, 3, 3);
    test_install(packages[2], Products[2], L"", L"SetIt", L"SetIt", ERROR_INSTALL_USEREXIT, 2, -1);
    test_install(packages[3], Products[3], L"REBOOT=ReallySuppress", L"ForceReboot", NULL, ERROR_INSTALL_SUSPEND, 4, 4);

    MsiSetExternalUIRecord(NULL, 0, NULL, NULL);

    test_standard_user(packages[4], Products[4]);

cleanup:
    for (i = 0; i < ARRAYSIZE(Products); i++)
        DeleteFileW(packages[i]);
}
