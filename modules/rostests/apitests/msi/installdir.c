/*
 * PROJECT:     Orosi API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Folders of an installed product during repair and uninstall
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include <apitest.h>
#include <windows.h>
#include <msi.h>
#include <msidefs.h>
#include <msiquery.h>
#include <strsafe.h>

#define PRODUCT_CODE L"{5D0C7B3A-9E42-4F18-B6D7-2A8C1E4F9035}"

static const PCWSTR Queries[] =
{
    L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)",
    L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL PRIMARY KEY `Directory`)",
    L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
    L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64), `Description` CHAR(255), `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
    L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
    L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)",
    L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64), `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)",
    L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
    L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'msi_apitest installdir')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Orosi')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '" PRODUCT_CODE L"')",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('APPDIR', 'TARGETDIR', '.')",
    L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SUBDIR', 'APPDIR', 'sub')",
    L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('app', '{E1B64C27-0D93-4A5F-8C71-6B2F9D3A7E54}', 'APPDIR', 0, 'key')",
    L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('sub', '{7F2A9D15-C648-4B3E-91A0-D5E8C4B71F26}', 'SUBDIR', 0, 'sub')",
    L"INSERT INTO `Feature` (`Feature`, `Display`, `Level`, `Attributes`) VALUES ('all', 1, 1, 0)",
    L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('all', 'app')",
    L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('all', 'sub')",
    L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('key', 'app', 'msidkey.txt', 4, 8192, 1)",
    L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('other', 'app', 'msidoth.txt', 4, 8192, 2)",
    L"INSERT INTO `File` (`File`, `Component_`, `FileName`, `FileSize`, `Attributes`, `Sequence`) VALUES ('sub', 'sub', 'msidsub.txt', 4, 8192, 3)",
    L"INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 3)",
    L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('SetDir', 51, 'APPDIR', '[FIRSTDIR]')",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Condition`, `Sequence`) VALUES ('SetDir', 'NOT Installed', 950)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 1400)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('ProcessComponents', 1600)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('UnpublishFeatures', 1800)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RemoveFiles', 3500)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFiles', 4000)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('RegisterProduct', 6100)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishFeatures', 6300)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('PublishProduct', 6400)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)",
};

static const PCWSTR Files[] = { L"msidkey.txt", L"msidoth.txt", L"sub\\msidsub.txt" };

static BOOL create_package(PCWSTR path)
{
    MSIHANDLE db, view, summary;
    BOOL res = TRUE;
    UINT i;

    DeleteFileW(path);
    if (MsiOpenDatabaseW(path, (LPCWSTR)MSIDBOPEN_CREATE, &db) != ERROR_SUCCESS)
        return FALSE;
    for (i = 0; res && i < ARRAYSIZE(Queries); i++)
    {
        res = MsiDatabaseOpenViewW(db, Queries[i], &view) == ERROR_SUCCESS;
        if (res)
        {
            res = MsiViewExecute(view, 0) == ERROR_SUCCESS;
            MsiCloseHandle(view);
        }
        if (!res)
            trace("query %u failed\n", i);
    }
    if (res && MsiGetSummaryInformationW(db, NULL, 5, &summary) == ERROR_SUCCESS)
    {
        res = MsiSummaryInfoSetPropertyW(summary, PID_TEMPLATE, VT_LPSTR, 0, NULL, L"Intel;1033") == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_REVNUMBER, VT_LPSTR, 0, NULL,
                                         L"{C94E1F70-2B6D-4837-A5E9-08D7B3C6F142}") == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_PAGECOUNT, VT_I4, 200, NULL, NULL) == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_WORDCOUNT, VT_I4, 8, NULL, NULL) == ERROR_SUCCESS &&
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

static BOOL write_file(PCWSTR dir, PCWSTR name)
{
    WCHAR path[MAX_PATH];
    DWORD written;
    HANDLE file;
    BOOL res;

    StringCchPrintfW(path, ARRAYSIZE(path), L"%ls%ls", dir, name);
    file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return FALSE;
    res = WriteFile(file, "test", 4, &written, NULL);
    CloseHandle(file);
    return res;
}

static BOOL file_exists(PCWSTR dir, PCWSTR name)
{
    WCHAR path[MAX_PATH];

    StringCchPrintfW(path, ARRAYSIZE(path), L"%ls%ls", dir, name);
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static void delete_file(PCWSTR dir, PCWSTR name)
{
    WCHAR path[MAX_PATH];

    StringCchPrintfW(path, ARRAYSIZE(path), L"%ls%ls", dir, name);
    DeleteFileW(path);
}

static void check_target_path(PCWSTR properties, PCWSTR folder, PCWSTR expected)
{
    WCHAR path[MAX_PATH] = L"";
    DWORD size = ARRAYSIZE(path);
    MSIHANDLE package;
    UINT r;

    r = MsiOpenProductW(PRODUCT_CODE, &package);
    ok(r == ERROR_SUCCESS, "MsiOpenProduct: got %u\n", r);
    if (r != ERROR_SUCCESS)
        return;
    if (properties)
        MsiSetPropertyW(package, L"APPDIR", properties);
    MsiDoActionW(package, L"CostInitialize");
    MsiDoActionW(package, L"FileCost");
    r = MsiDoActionW(package, L"CostFinalize");
    ok(r == ERROR_SUCCESS, "CostFinalize: got %u\n", r);
    r = MsiGetTargetPathW(package, folder, path, &size);
    ok(r == ERROR_SUCCESS, "MsiGetTargetPath: got %u\n", r);
    ok(!_wcsicmp(path, expected), "%ls: got '%ls', expected '%ls'\n", folder, path, expected);
    MsiCloseHandle(package);
}

START_TEST(installdir)
{
    WCHAR source[MAX_PATH], source_sub[MAX_PATH], target[MAX_PATH], target_sub[MAX_PATH], moved[MAX_PATH], package[MAX_PATH], properties[MAX_PATH + 32];
    UINT i, r;

    GetTempPathW(ARRAYSIZE(source), source);
    GetLongPathNameW(source, source, ARRAYSIZE(source));
    StringCchPrintfW(target, ARRAYSIZE(target), L"%lsmsid_target\\", source);
    StringCchPrintfW(moved, ARRAYSIZE(moved), L"%lsmsid_moved\\", source);
    StringCchCatW(source, ARRAYSIZE(source), L"msid_source\\");
    StringCchPrintfW(package, ARRAYSIZE(package), L"%lspackage.msi", source);
    StringCchPrintfW(properties, ARRAYSIZE(properties), L"FIRSTDIR=\"%ls\"", target);
    StringCchPrintfW(source_sub, ARRAYSIZE(source_sub), L"%lssub\\", source);
    StringCchPrintfW(target_sub, ARRAYSIZE(target_sub), L"%lssub\\", target);
    CreateDirectoryW(source, NULL);
    CreateDirectoryW(source_sub, NULL);

    if (!create_package(package) || !write_file(source, Files[0]) ||
        !write_file(source, Files[1]) || !write_file(source, Files[2]))
    {
        skip("Cannot create the test package\n");
        goto cleanup;
    }

    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    r = MsiInstallProductW(package, properties);
    ok(r == ERROR_SUCCESS, "install: got %u\n", r);
    if (r != ERROR_SUCCESS)
        goto cleanup;
    for (i = 0; i < ARRAYSIZE(Files); i++)
        ok(file_exists(target, Files[i]), "install: %ls is missing\n", Files[i]);

    check_target_path(NULL, L"APPDIR", target);
    check_target_path(NULL, L"SUBDIR", target_sub);
    check_target_path(moved, L"APPDIR", target);

    for (i = 0; i < ARRAYSIZE(Files); i++)
        delete_file(target, Files[i]);
    r = MsiReinstallProductW(PRODUCT_CODE, REINSTALLMODE_FILEMISSING);
    ok(r == ERROR_SUCCESS, "repair: got %u\n", r);
    for (i = 0; i < ARRAYSIZE(Files); i++)
        ok(file_exists(target, Files[i]), "repair: %ls is missing\n", Files[i]);

    r = MsiConfigureProductW(PRODUCT_CODE, INSTALLLEVEL_DEFAULT, INSTALLSTATE_ABSENT);
    ok(r == ERROR_SUCCESS, "uninstall: got %u\n", r);
    for (i = 0; i < ARRAYSIZE(Files); i++)
        ok(!file_exists(target, Files[i]), "uninstall: %ls is still there\n", Files[i]);
    ok(GetFileAttributesW(target) == INVALID_FILE_ATTRIBUTES, "uninstall: the folder is still there\n");

cleanup:
    for (i = 0; i < ARRAYSIZE(Files); i++)
    {
        delete_file(source, Files[i]);
        delete_file(target, Files[i]);
    }
    DeleteFileW(package);
    RemoveDirectoryW(target_sub);
    RemoveDirectoryW(target);
    RemoveDirectoryW(source_sub);
    RemoveDirectoryW(source);
}
