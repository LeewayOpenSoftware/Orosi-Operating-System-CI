/*
 * PROJECT:     Orosi API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     A failed install puts back the files it found
 * COPYRIGHT:   Copyright 2026 Ostap Brehin <osbre@protonmail.com>
 *              Copyright 2026 Leeway Open Software
 */

#include <apitest.h>
#include <windows.h>
#include <msi.h>
#include <msidefs.h>
#include <msiquery.h>
#include <strsafe.h>

static const PCWSTR Tables[] =
{
    L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'msi_apitest rollback')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'LiberNT')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{A41C0E67-52D9-4B7E-8F13-6D0C9B25E7F4}')",
    L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('INSTALLDIR', 'TARGETDIR', '.')",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SystemFolder', 'TARGETDIR', '.')",
    L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
    L"INSERT INTO `Feature` (`Feature`, `Feature_Parent`, `Title`, `Description`, `Display`, `Level`, `Directory_`, `Attributes`) VALUES ('f', '', '', '', 0, 1, '', 0)",
    L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
    L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath`) VALUES ('c', '{E06F5D38-9A1B-4C72-B3E4-7F2A8D50C619}', 'INSTALLDIR', 0, '', 'changed')",
    L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
    L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('f', 'c')",
    L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` LONG NOT NULL PRIMARY KEY `File`)",
    L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('changed', 'c', 'changed.txt', 7, '', '', 8192, 1)",
    L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('same', 'c', 'same.txt', 8, '', '', 8192, 2)",
    L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Version`, `Language`, `Attributes`, `Sequence`) VALUES ('added', 'c', 'added.txt', 9, '', '', 8192, 3)",
    L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` LONG NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
    L"INSERT INTO `Media` (`DiskId`, `LastSequence`, `DiskPrompt`, `Cabinet`, `VolumeLabel`, `Source`) VALUES (1, 3, '', '', 'DISK1', '')",
    L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
    L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('fail', 1058, 'SystemFolder', '[SystemFolder]cmd.exe /c exit 1')",
    L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 100)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 200)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 300)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 400)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 500)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveFiles', 595)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFiles', 600)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('fail', 650)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 700)",
    NULL
};

static const PCWSTR NoFailure[] =
{
    L"DELETE FROM `InstallExecuteSequence` WHERE `Action` = 'fail'",
    NULL
};

enum ending { SUCCEEDS, FAILS, CANCELLED };

static WCHAR SourceDir[MAX_PATH], TargetDir[MAX_PATH], Package[MAX_PATH];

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

static BOOL create_package(BOOL fail)
{
    MSIHANDLE db, summary;
    BOOL res;

    DeleteFileW(Package);
    if (MsiOpenDatabaseW(Package, (LPCWSTR)MSIDBOPEN_CREATE, &db) != ERROR_SUCCESS)
        return FALSE;
    res = run_queries(db, Tables) && (fail || run_queries(db, NoFailure));

    if (res && MsiGetSummaryInformationW(db, NULL, 5, &summary) == ERROR_SUCCESS)
    {
        res = MsiSummaryInfoSetPropertyW(summary, PID_TEMPLATE, VT_LPSTR, 0, NULL, L"Intel;1033") == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_REVNUMBER, VT_LPSTR, 0, NULL,
                                         L"{C9E27B50-3F84-4D16-A2B7-08D5F1693EAC}") == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_PAGECOUNT, VT_I4, 200, NULL, NULL) == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_WORDCOUNT, VT_I4, 0, NULL, NULL) == ERROR_SUCCESS &&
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

static void put_file(PCWSTR dir, PCWSTR name, PCSTR data)
{
    WCHAR path[MAX_PATH];
    HANDLE file;
    DWORD written;
    FILETIME time = { 0, 0x01d80000 };

    StringCbPrintfW(path, sizeof(path), L"%ls\\%ls", dir, name);
    if (!data)
    {
        DeleteFileW(path);
        return;
    }
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    ok(file != INVALID_HANDLE_VALUE, "CreateFile %ls failed: %lu\n", path, GetLastError());
    if (file == INVALID_HANDLE_VALUE)
        return;
    WriteFile(file, data, (DWORD)strlen(data), &written, NULL);
    /* the installer keeps an unversioned file that was modified after it was created */
    SetFileTime(file, &time, &time, &time);
    CloseHandle(file);
}

static INT CALLBACK cancel_at_last_file(LPVOID context, UINT type, LPCWSTR message)
{
    /* a copied file advances the bar by its size; a short copy sends no action data */
    if ((type & 0xff000000) == INSTALLMESSAGE_PROGRESS && message && wcsstr(message, L"1: 2 2: 9 "))
    {
        ++*(UINT *)context;
        return IDCANCEL;
    }
    return 0;
}

static INT CALLBACK count_last_file(LPVOID context, UINT type, LPCWSTR message)
{
    if ((type & 0xff000000) == INSTALLMESSAGE_PROGRESS && message && wcsstr(message, L"1: 2 2: 9 "))
        ++*(UINT *)context;
    return 0;
}

static void check_file(PCWSTR name, PCSTR expected, enum ending ending)
{
    WCHAR path[MAX_PATH];
    CHAR data[16] = "";
    HANDLE file;
    DWORD read = 0;

    StringCbPrintfW(path, sizeof(path), L"%ls\\%ls", TargetDir, name);
    file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file != INVALID_HANDLE_VALUE)
    {
        ReadFile(file, data, sizeof(data) - 1, &read, NULL);
        CloseHandle(file);
    }
    ok((file != INVALID_HANDLE_VALUE) == (expected != NULL), "ending %d: %ls present: %d\n",
       ending, name, file != INVALID_HANDLE_VALUE);
    if (expected)
        ok(!strcmp(data, expected), "ending %d: %ls: expected \"%s\", got \"%s\"\n", ending, name, expected, data);
}

static void test_install(enum ending ending)
{
    BOOL fail = ending != SUCCEEDS;
    UINT expected = ending == SUCCEEDS ? ERROR_SUCCESS : ending == FAILS ? ERROR_INSTALL_FAILURE : ERROR_INSTALL_USEREXIT;
    UINT cancels = 0, moves = 0;
    WCHAR properties[MAX_PATH + 32], path[MAX_PATH];
    DWORD attributes;
    UINT r;

    if (!create_package(ending == FAILS))
    {
        skip("Cannot create the test package\n");
        return;
    }
    put_file(SourceDir, L"changed.txt", "package");
    put_file(SourceDir, L"same.txt", "samesame");
    put_file(SourceDir, L"added.txt", "new\tfile\n");
    put_file(TargetDir, L"changed.txt", "old");
    put_file(TargetDir, L"same.txt", "samesame");
    put_file(TargetDir, L"added.txt", NULL);
    StringCbPrintfW(path, sizeof(path), L"%ls\\changed.txt", TargetDir);
    SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN);

    StringCbPrintfW(properties, sizeof(properties), L"INSTALLDIR=\"%ls\"", TargetDir);
    if (ending == CANCELLED)
        MsiSetExternalUIW(cancel_at_last_file, INSTALLLOGMODE_PROGRESS, &cancels);
    else if (ending == SUCCEEDS)
        MsiSetExternalUIW(count_last_file, INSTALLLOGMODE_PROGRESS, &moves);
    r = MsiInstallProductW(Package, properties);
    MsiSetExternalUIW(NULL, 0, NULL);
    ok(r == expected, "ending %d: got %u\n", ending, r);
    ok((cancels != 0) == (ending == CANCELLED), "ending %d: %u cancels\n", ending, cancels);

    if (ending == SUCCEEDS)
        ok(moves == 1, "The copied file moved the bar %u times\n", moves);

    check_file(L"changed.txt", fail ? "old" : "package", ending);
    check_file(L"same.txt", "samesame", ending);
    check_file(L"added.txt", fail ? NULL : "new\tfile\n", ending);
    if (fail)
    {
        attributes = GetFileAttributesW(path);
        ok((attributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN)) ==
           (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN), "attributes 0x%lx\n", attributes);
    }

    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    put_file(TargetDir, L"changed.txt", NULL);
    put_file(TargetDir, L"same.txt", NULL);
    put_file(TargetDir, L"added.txt", NULL);
}

START_TEST(rollback)
{
    WCHAR temp[MAX_PATH];

    GetTempPathW(ARRAYSIZE(temp), temp);
    StringCbPrintfW(SourceDir, sizeof(SourceDir), L"%lsmsi_rollback", temp);
    StringCbPrintfW(TargetDir, sizeof(TargetDir), L"%lsmsi_rollback_target", temp);
    StringCbPrintfW(Package, sizeof(Package), L"%ls\\rollback.msi", SourceDir);
    CreateDirectoryW(SourceDir, NULL);
    CreateDirectoryW(TargetDir, NULL);

    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);

    test_install(FAILS);
    test_install(CANCELLED);
    test_install(SUCCEEDS);

    put_file(SourceDir, L"changed.txt", NULL);
    put_file(SourceDir, L"same.txt", NULL);
    put_file(SourceDir, L"added.txt", NULL);
    DeleteFileW(Package);
    RemoveDirectoryW(SourceDir);
    RemoveDirectoryW(TargetDir);
}
