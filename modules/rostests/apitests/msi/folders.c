/*
 * PROJECT:     Orosi API tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Shell folder properties of per-user and per-machine installs
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include <apitest.h>
#include <windows.h>
#include <msi.h>
#include <msidefs.h>
#include <msiquery.h>
#include <shlobj.h>
#include <strsafe.h>

static const PCWSTR Queries[] =
{
    L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL PRIMARY KEY `Property`)",
    L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
    L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'msi_apitest folders')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Orosi')",
    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{8A4F2C1E-3D5B-4E69-A7C0-1F2E3D4C5B71}')",
    L"INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES ('Show', 19, '', '<[[FOLDER]]>')",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 100)",
    L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('Show', 200)",
};

static WCHAR Shown[1024];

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
    }
    if (res && MsiGetSummaryInformationW(db, NULL, 5, &summary) == ERROR_SUCCESS)
    {
        res = MsiSummaryInfoSetPropertyW(summary, PID_TEMPLATE, VT_LPSTR, 0, NULL, L"Intel;1033") == ERROR_SUCCESS &&
              MsiSummaryInfoSetPropertyW(summary, PID_REVNUMBER, VT_LPSTR, 0, NULL,
                                         L"{3B8E2F61-74C9-4A0D-8E15-9C6D2A7F4E71}") == ERROR_SUCCESS &&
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

static INT CALLBACK ui_handler(LPVOID context, UINT type, PCWSTR message)
{
    PCWSTR start, end;

    if ((type & 0xff000000) != INSTALLMESSAGE_ERROR)
        return 0;
    start = wcschr(message, L'<');
    end = start ? wcschr(start, L'>') : NULL;
    if (end)
        StringCchCopyNW(Shown, ARRAYSIZE(Shown), start + 1, end - start - 1);
    return IDOK;
}

START_TEST(folders)
{
    static const struct
    {
        PCWSTR Property;
        INT User;
        INT Machine;
    } Folders[] =
    {
        { L"AdminToolsFolder", CSIDL_ADMINTOOLS, CSIDL_COMMON_ADMINTOOLS },
        { L"DesktopFolder", CSIDL_DESKTOPDIRECTORY, CSIDL_COMMON_DESKTOPDIRECTORY },
        { L"ProgramMenuFolder", CSIDL_PROGRAMS, CSIDL_COMMON_PROGRAMS },
        { L"StartMenuFolder", CSIDL_STARTMENU, CSIDL_COMMON_STARTMENU },
        { L"StartupFolder", CSIDL_STARTUP, CSIDL_COMMON_STARTUP },
        { L"TemplateFolder", CSIDL_TEMPLATES, CSIDL_COMMON_TEMPLATES },
        { L"FavoritesFolder", CSIDL_FAVORITES, CSIDL_FAVORITES },
        { L"SendToFolder", CSIDL_SENDTO, CSIDL_SENDTO },
        { L"AppDataFolder", CSIDL_APPDATA, CSIDL_APPDATA },
        { L"LocalAppDataFolder", CSIDL_LOCAL_APPDATA, CSIDL_LOCAL_APPDATA },
        { L"PersonalFolder", CSIDL_PERSONAL, CSIDL_PERSONAL },
        { L"CommonAppDataFolder", CSIDL_COMMON_APPDATA, CSIDL_COMMON_APPDATA },
    };
    WCHAR package[MAX_PATH], properties[128], expected[MAX_PATH + 1];
    UINT i, machine, r;

    GetTempPathW(ARRAYSIZE(package), package);
    StringCchCatW(package, ARRAYSIZE(package), L"msi_folders.msi");
    if (!create_package(package))
    {
        skip("Cannot create the test package\n");
        DeleteFileW(package);
        return;
    }

    MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
    MsiSetExternalUIW(ui_handler, INSTALLLOGMODE_ERROR, NULL);
    for (machine = 0; machine < 2; machine++)
    {
        for (i = 0; i < ARRAYSIZE(Folders); i++)
        {
            StringCbPrintfW(properties, sizeof(properties), L"FOLDER=%ls%ls", Folders[i].Property,
                            machine ? L" ALLUSERS=1" : L"");
            SHGetFolderPathW(NULL, machine ? Folders[i].Machine : Folders[i].User, NULL, 0, expected);
            StringCchCatW(expected, ARRAYSIZE(expected), L"\\");
            Shown[0] = 0;
            r = MsiInstallProductW(package, properties);
            ok(r == ERROR_INSTALL_FAILURE, "%ls: got %u\n", properties, r);
            ok(!_wcsicmp(Shown, expected), "%ls: got '%ls', expected '%ls'\n", properties, Shown, expected);
        }
    }
    MsiSetExternalUIW(NULL, 0, NULL);
    DeleteFileW(package);
}
