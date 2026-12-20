/*
 * PROJECT:     LiberNT API Tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Tests the launch interface of the Application Information service
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include "precomp.h"

#include <winuser.h>
#include <lm.h>
#include <sddl.h>
#include <shellapi.h>
#include <userenv.h>
#include <winioctl.h>
#include <appinfo_c.h>
#include <rpcdcep.h>
#include <tlhelp32.h>
#include <winver.h>
#include <til.h>
#include <aclapi.h>

#ifndef TokenElevationTypeLimited
#define TokenElevationTypeLimited 3
#endif

#define ELEV_TEST_USER     L"LntElevationTest"
#define ELEV_TEST_PASSWORD L"Lnt!Elevation#2026q"
#define ELEV_POLICY_KEY    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
#define ELEV_CONSENT_TITLE L"User Account Control"
#define ELEV_IMAGE_DIR     L"\\Temp\\LntElevation"
#define ELEV_STANDARD_USER L"LntElevationStd"
#define ELEV_AUTO_IMAGE    L"lntautoelev.exe"
#define ELEV_AUTO_ENTRY    L"lnt-autoelev-test"
#define ELEV_UIA_IMAGE     L"lntuiaccess.exe"
#define ELEV_UIA_IMAGE2    L"lntuiaccess2.exe"
#define ELEV_UIA_RA_IMAGE  L"lntuiaccessra.exe"
#define ELEV_UIA_ENTRY     L"lnt-uiaccess-test"
#define ELEV_UIA_SUB_ENTRY L"lnt-uiaccess-sub"
#define ELEV_UIA_SUBDIR    L"LntUIA"

/* The facts a uiAccess row reports: what the started process's token holds and how it ended */
#define UIA_UIACCESS       0x001
#define UIA_ELEVATED       0x002
#define UIA_LIMITED        0x004
#define UIA_IL_ABOVE_MEDIUM 0x008
#define UIA_IL_MEDIUM      0x010
#define UIA_PRIVS_CHANGED  0x020
#define UIA_EXITED_ZERO    0x040
#define UIA_GROUPS_CHANGED 0x080
#define UIA_TOKEN_UNREADABLE 0x100
#define UIA_WRITE_ALLOWED  0x200
#define UIA_LABEL_MISSING  0x400
#define UIA_EXIT_CODE      0x1000
#define UIA_GRANTED        (UIA_UIACCESS | UIA_LIMITED | UIA_IL_ABOVE_MEDIUM | UIA_EXITED_ZERO)
#define UIA_GRANTED_STD    (UIA_UIACCESS | UIA_IL_ABOVE_MEDIUM | UIA_EXITED_ZERO)
#define UIA_PLAIN          (UIA_LIMITED | UIA_IL_MEDIUM | UIA_EXITED_ZERO)
#define UIA_THEFT_LABEL_HIGH    0x1
#define UIA_THEFT_DUP_CLEAN     0x2
#define UIA_THEFT_NO_CHILD      0x4
#define UIA_THEFT_DUP_DENIED    0x8
#define UIA_THEFT_ADJUST_DENIED 0x10
#define UIA_THEFT_OK            (UIA_THEFT_LABEL_HIGH | UIA_THEFT_DUP_CLEAN | UIA_THEFT_NO_CHILD | \
                                 UIA_THEFT_DUP_DENIED | UIA_THEFT_ADJUST_DENIED | UIA_EXITED_ZERO)

void __RPC_FAR * __RPC_USER midl_user_allocate(SIZE_T len)
{
    return HeapAlloc(GetProcessHeap(), 0, len);
}

void __RPC_USER midl_user_free(void __RPC_FAR * ptr)
{
    HeapFree(GetProcessHeap(), 0, ptr);
}

/* "WinSta0\\Default" style name of the window station and desktop this thread uses */
static
BOOL
GetCurrentDesktopName(PWSTR Buffer, DWORD Chars)
{
    WCHAR Station[128], Desk[128];
    DWORD Needed;

    if (!GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, Station, sizeof(Station), &Needed) ||
        !GetUserObjectInformationW(GetThreadDesktop(GetCurrentThreadId()), UOI_NAME, Desk, sizeof(Desk), &Needed))
        return FALSE;
    return SUCCEEDED(StringCchPrintfW(Buffer, Chars, L"%ls\\%ls", Station, Desk));
}

/* Child exit codes: the broker's error for the 'call' modes, a bit mask for 'elev' */
#define ELEV_CHILD_UNEXPECTED   0x10000000
#define ELEV_CHILD_PIPE_DENIED  0x20000000   /* 'call': the pipe itself refused the open */

static
DWORD
CallBroker(
    _In_opt_ PCWSTR CommandLine,
    _In_opt_ PCWSTR ApplicationName,
    _Out_ APPINFO_LAUNCH_RESPONSE *Response)
{
    APPINFO_LAUNCH_REQUEST Request = { 0 };
    RPC_WSTR StringBinding = NULL;
    handle_t hBinding = NULL;
    DWORD dwError, Length;

    WCHAR Desktop[256], Current[MAX_PATH];

    ZeroMemory(Response, sizeof(*Response));
    Request.ApplicationName = (WCHAR *)ApplicationName;
    Request.CommandLine = (WCHAR *)CommandLine;
    /* As the shell does: the caller's own directory goes along */
    Length = GetCurrentDirectoryW(_countof(Current), Current);
    if (Length != 0 && Length < _countof(Current))
        Request.CurrentDirectory = Current;
    Request.dwShowCmd = SW_HIDE;
    Request.dwCreationFlags = CREATE_NO_WINDOW;
    Request.dwDesktopInherited = TRUE;
    /* A service runner lives on its own window station; the prompt must come there */
    if (GetCurrentDesktopName(Desktop, _countof(Desktop)) && _wcsnicmp(Desktop, L"WinSta0\\", 8) != 0)
    {
        Request.Desktop = Desktop;
        Request.dwDesktopInherited = FALSE;
    }

    if (RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"appinfo", NULL,
                                 &StringBinding) != RPC_S_OK)
        return ERROR_SERVICE_NOT_ACTIVE;
    if (RpcBindingFromStringBindingW(StringBinding, &hBinding) != RPC_S_OK)
    {
        RpcStringFreeW(&StringBinding);
        return ERROR_SERVICE_NOT_ACTIVE;
    }
    RpcStringFreeW(&StringBinding);

    RpcTryExcept
    {
        RAiLaunchAdminProcess(hBinding, &Request, Response);
        dwError = Response->dwError;
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwError = RpcExceptionCode();
    }
    RpcEndExcept;
    RpcBindingFree(&hBinding);

    if (dwError == RPC_S_SERVER_UNAVAILABLE || dwError == EPT_S_NOT_REGISTERED || dwError == RPC_S_PROCNUM_OUT_OF_RANGE ||
        dwError == RPC_S_UNKNOWN_IF)
        dwError = ERROR_SERVICE_NOT_ACTIVE;
    return dwError;
}

/* Stops the service and waits until it has stopped */
static
BOOL
StopAppInfo(VOID)
{
    SC_HANDLE hManager, hService;
    SERVICE_STATUS_PROCESS Status;
    SERVICE_STATUS Control;
    DWORD Size, Waited;
    BOOL Stopped = FALSE;

    hManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hManager == NULL)
        return FALSE;
    hService = OpenServiceW(hManager, L"Appinfo", SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (hService != NULL)
    {
        ControlService(hService, SERVICE_CONTROL_STOP, &Control);
        for (Waited = 0; Waited <= 10000; Waited += 100)
        {
            if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&Status, sizeof(Status), &Size))
                break;
            if (Status.dwCurrentState == SERVICE_STOPPED)
            {
                Stopped = TRUE;
                break;
            }
            Sleep(100);
        }
        CloseServiceHandle(hService);
    }
    CloseServiceHandle(hManager);
    return Stopped;
}

static
DWORD
QueryAppInfoState(VOID)
{
    SC_HANDLE hManager, hService;
    SERVICE_STATUS_PROCESS Status;
    DWORD Size, State = 0;

    hManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hManager == NULL)
        return 0;
    hService = OpenServiceW(hManager, L"Appinfo", SERVICE_QUERY_STATUS);
    if (hService != NULL)
    {
        if (QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&Status, sizeof(Status), &Size))
            State = Status.dwCurrentState;
        CloseServiceHandle(hService);
    }
    CloseServiceHandle(hManager);
    return State;
}

/* Whether the service's own DACL grants this token SERVICE_START */
static
BOOL
LimitedMayStartAppInfo(HANDLE Token)
{
    static GENERIC_MAPPING Mapping = { STANDARD_RIGHTS_READ | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
                                       STANDARD_RIGHTS_WRITE | SERVICE_CHANGE_CONFIG,
                                       STANDARD_RIGHTS_EXECUTE | SERVICE_START | SERVICE_STOP,
                                       SERVICE_ALL_ACCESS };
    SC_HANDLE hManager, hService;
    BYTE Descriptor[4096], PrivilegeBuffer[sizeof(PRIVILEGE_SET) + 8 * sizeof(LUID_AND_ATTRIBUTES)];
    DWORD Needed, PrivilegeLength = sizeof(PrivilegeBuffer), Granted = 0;
    HANDLE Impersonation = NULL;
    BOOL Allowed = FALSE;

    hManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hManager == NULL)
        return FALSE;
    hService = OpenServiceW(hManager, L"Appinfo", READ_CONTROL);
    if (hService != NULL &&
        QueryServiceObjectSecurity(hService, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                                   DACL_SECURITY_INFORMATION, Descriptor, sizeof(Descriptor), &Needed) &&
        DuplicateTokenEx(Token, TOKEN_QUERY, NULL, SecurityIdentification, TokenImpersonation, &Impersonation) &&
        !AccessCheck(Descriptor, Impersonation, SERVICE_START, &Mapping, (PPRIVILEGE_SET)PrivilegeBuffer,
                     &PrivilegeLength, &Granted, &Allowed))
    {
        Allowed = FALSE;
    }
    if (Impersonation)
        CloseHandle(Impersonation);
    if (hService)
        CloseServiceHandle(hService);
    CloseServiceHandle(hManager);
    return Allowed;
}

/* Starts the service and waits until it runs */
static
BOOL
StartAppInfo(VOID)
{
    SC_HANDLE hManager, hService;
    SERVICE_STATUS_PROCESS Status;
    DWORD Size, Waited;
    BOOL Running = FALSE;

    hManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hManager == NULL)
        return FALSE;
    hService = OpenServiceW(hManager, L"Appinfo", SERVICE_START | SERVICE_QUERY_STATUS);
    if (hService != NULL)
    {
        if (!StartServiceW(hService, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
            trace("StartService(Appinfo) failed with %lu\n", GetLastError());
        for (Waited = 0; Waited <= 10000; Waited += 100)
        {
            if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&Status, sizeof(Status), &Size))
                break;
            if (Status.dwCurrentState == SERVICE_RUNNING)
            {
                Running = TRUE;
                break;
            }
            Sleep(100);
        }
        CloseServiceHandle(hService);
    }
    CloseServiceHandle(hManager);
    return Running;
}

static
BOOL
GetTokenDword(HANDLE Token, TOKEN_INFORMATION_CLASS Class, DWORD *Value)
{
    DWORD Size;

    *Value = 0;
    return GetTokenInformation(Token, Class, Value, sizeof(*Value), &Size);
}

/* Runs a command with our own environment and returns its exit code (control run) */
static
DWORD
RunPlain(PWSTR Cmd)
{
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo;
    DWORD ExitCode = 0xffffffff;

    if (!CreateProcessW(NULL, Cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &StartupInfo, &ProcessInfo))
        return ExitCode;
    if (WaitForSingleObject(ProcessInfo.hProcess, 30000) == WAIT_OBJECT_0)
        GetExitCodeProcess(ProcessInfo.hProcess, &ExitCode);
    else
        TerminateProcess(ProcessInfo.hProcess, 0);
    CloseHandle(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hProcess);
    return ExitCode;
}

/* 'call': return the broker's answer for a harmless command.
 * 'callapp': the same for the image named by Extra (the prompt, when the policy asks for one).
 * 'elev': expect an elevated start and check what came back (bit mask).
 * 'imp': call while impersonating the inherited token of another logon. */
static
DWORD
RunChild(PCSTR Mode, HANDLE Inherited, PCWSTR Extra)
{
    APPINFO_LAUNCH_RESPONSE Response;
    WCHAR SystemDir[MAX_PATH], Cmd[MAX_PATH + 64], Subst[MAX_PATH + 16];
    DWORD dwError, Failures = 0, Value, ExitCode = 0xffffffff;
    HANDLE hProcess, hToken;
    SIZE_T Written;
    BYTE Byte = 0;

    GetSystemDirectoryW(SystemDir, _countof(SystemDir));
    StringCchPrintfW(Cmd, _countof(Cmd), L"\"%ls\\cmd.exe\" /c set LNT_ELEVATION_TEST", SystemDir);

    if (!strcmp(Mode, "call"))
    {
        dwError = CallBroker(Cmd, NULL, &Response);
        if (dwError == ERROR_SERVICE_NOT_ACTIVE)
        {
            /* Not reachable: a service that is gone, or a pipe we may not open */
            hProcess = CreateFileW(L"\\\\.\\pipe\\lrpc\\appinfo", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hProcess == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED)
                return ELEV_CHILD_PIPE_DENIED;
            if (hProcess != INVALID_HANDLE_VALUE)
                CloseHandle(hProcess);
        }
        return dwError;
    }

    if (!strcmp(Mode, "nls"))
    {
        /* Code page 850 is mapped on demand through NtGetNlsSectionPtr; 0x82 is U+00E9 there */
        WCHAR Wide[4] = { 0 };

        if (MultiByteToWideChar(850, 0, "\x82", 1, Wide, _countof(Wide)) != 1 || Wide[0] != 0x00E9)
            return ELEV_CHILD_UNEXPECTED | 1;
        if (CompareStringW(LOCALE_INVARIANT, 0, L"a", 1, L"B", 1) != CSTR_LESS_THAN)
            return ELEV_CHILD_UNEXPECTED | 2;
        return 0;
    }

    if (!strcmp(Mode, "callapp"))
    {
        StringCchPrintfW(Cmd, _countof(Cmd), L"\"%ls\" /c exit 0", Extra);
        return CallBroker(Cmd, Extra, &Response);
    }

    if (!strcmp(Mode, "imp"))
    {
        if (!SetThreadToken(NULL, Inherited))
            return ELEV_CHILD_UNEXPECTED | GetLastError();
        dwError = CallBroker(Cmd, NULL, &Response);
        if (dwError == ERROR_SERVICE_NOT_ACTIVE)
        {
            /* The pipe itself may already refuse the impersonating thread */
            hProcess = CreateFileW(L"\\\\.\\pipe\\lrpc\\appinfo", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (hProcess == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED)
                dwError = ELEV_CHILD_PIPE_DENIED;
            else if (hProcess != INVALID_HANDLE_VALUE)
                CloseHandle(hProcess);
        }
        RevertToSelf();
        return dwError;
    }

    /* inbox, inboxarg: msconfig.exe as listed in til-inbox.inf, with no argument or one; 0 once it runs */
    if (!strcmp(Mode, "inbox") || !strcmp(Mode, "inboxarg"))
    {
        StringCchPrintfW(Cmd, _countof(Cmd), strcmp(Mode, "inbox") ? L"\"%ls\" /module services" : L"\"%ls\"", Extra);
        dwError = CallBroker(Cmd, NULL, &Response);
        if (dwError != ERROR_SUCCESS)
            return dwError == ERROR_CANCELLED || dwError == ERROR_ELEVATION_REQUIRED ? dwError
                                                                                    : ELEV_CHILD_UNEXPECTED | dwError;
        hProcess = (HANDLE)(ULONG_PTR)Response.hProcess;
        if (hProcess == NULL)
            return ELEV_CHILD_UNEXPECTED;
        /* still running after 3 s: the dialog came up */
        ExitCode = WaitForSingleObject(hProcess, 3000) == WAIT_TIMEOUT ? 0 : (ELEV_CHILD_UNEXPECTED | 1);
        TerminateProcess(hProcess, 0);
        CloseHandle(hProcess);
        return ExitCode;
    }

    /* auto, autobad: the autoElevate probe named by Extra, with its listed argument or another
     * one, from the planted directory and with a variable of ours; the probe's exit code */
    if (!strcmp(Mode, "auto") || !strcmp(Mode, "autobad"))
    {
        WCHAR PlantDir[MAX_PATH];

        Value = GetEnvironmentVariableW(L"LNT_PLANT_DIR", PlantDir, _countof(PlantDir));
        if (Value != 0 && Value < _countof(PlantDir))
            SetCurrentDirectoryW(PlantDir);
        SetEnvironmentVariableW(L"LNT_ELEVATION_TEST", L"1");
        StringCchPrintfW(Cmd, _countof(Cmd), L"\"%ls\" %ls", Extra, strcmp(Mode, "auto") ? L"other" : L"probe");
        dwError = CallBroker(Cmd, NULL, &Response);
        if (dwError != ERROR_SUCCESS)
            return dwError == ERROR_CANCELLED || dwError == ERROR_ELEVATION_REQUIRED ? dwError
                                                                                    : ELEV_CHILD_UNEXPECTED | dwError;
        hProcess = (HANDLE)(ULONG_PTR)Response.hProcess;
        if (hProcess == NULL)
            return ELEV_CHILD_UNEXPECTED;
        if (WaitForSingleObject(hProcess, 30000) != WAIT_OBJECT_0 || !GetExitCodeProcess(hProcess, &ExitCode))
            ExitCode = ELEV_CHILD_UNEXPECTED;
        CloseHandle(hProcess);
        return ExitCode;
    }

    if (!strcmp(Mode, "uia") || !strcmp(Mode, "uiachild") || !strcmp(Mode, "uiacwd") || !strcmp(Mode, "uialowbox"))
    {
        BYTE Label[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
        BYTE OwnPriv[1024], NewPriv[1024], OwnGrp[4096], NewGrp[4096];
        DWORD Size;

        if (!strcmp(Mode, "uiacwd"))
        {
            WCHAR PlantDir[MAX_PATH], Path[4096];

            Value = GetEnvironmentVariableW(L"LNT_UIA_PLANT", PlantDir, _countof(PlantDir));
            if (Value == 0 || Value >= _countof(PlantDir))
                return ELEV_CHILD_UNEXPECTED;
            SetCurrentDirectoryW(PlantDir);
            SetEnvironmentVariableW(L"LNT_ELEVATION_TEST", L"1");
            if (GetEnvironmentVariableW(L"PATH", Path, _countof(Path)) < _countof(Path))
            {
                WCHAR NewPath[4608];

                StringCchPrintfW(NewPath, _countof(NewPath), L"%ls\\LntUIAPath;%ls", PlantDir, Path);
                SetEnvironmentVariableW(L"PATH", NewPath);
            }
        }
        StringCchPrintfW(Cmd, _countof(Cmd), L"\"%ls\" %hs", Extra,
                         !strcmp(Mode, "uiachild") ? "child" : !strcmp(Mode, "uialowbox") ? "lowbox" : "hold");
        dwError = CallBroker(Cmd, NULL, &Response);
        if (dwError != ERROR_SUCCESS)
            return ELEV_CHILD_UNEXPECTED | dwError;
        hProcess = (HANDLE)(ULONG_PTR)Response.hProcess;
        if (hProcess == NULL)
            return ELEV_CHILD_UNEXPECTED;
        if (OpenProcessToken(hProcess, TOKEN_QUERY, &hToken))
        {
            HANDLE hOwn = NULL;

            if (GetTokenDword(hToken, TokenUIAccess, &Value) && Value != 0)
                Failures |= UIA_UIACCESS;
            if (GetTokenDword(hToken, TokenElevation, &Value) && Value != 0)
                Failures |= UIA_ELEVATED;
            if (GetTokenDword(hToken, TokenElevationType, &Value) && Value == TokenElevationTypeLimited)
                Failures |= UIA_LIMITED;
            if (GetTokenInformation(hToken, TokenIntegrityLevel, Label, sizeof(Label), &Size))
            {
                PSID Sid = ((PTOKEN_MANDATORY_LABEL)Label)->Label.Sid;
                DWORD Rid = *GetSidSubAuthority(Sid, *GetSidSubAuthorityCount(Sid) - 1);

                Failures |= Rid > SECURITY_MANDATORY_MEDIUM_RID ? UIA_IL_ABOVE_MEDIUM : UIA_IL_MEDIUM;
            }
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hOwn))
            {
                if (GetTokenInformation(hOwn, TokenPrivileges, OwnPriv, sizeof(OwnPriv), &Size) &&
                    GetTokenInformation(hToken, TokenPrivileges, NewPriv, sizeof(NewPriv), &Size) &&
                    ((PTOKEN_PRIVILEGES)OwnPriv)->PrivilegeCount != ((PTOKEN_PRIVILEGES)NewPriv)->PrivilegeCount)
                {
                    Failures |= UIA_PRIVS_CHANGED;
                }
                if (GetTokenInformation(hOwn, TokenGroups, OwnGrp, sizeof(OwnGrp), &Size) &&
                    GetTokenInformation(hToken, TokenGroups, NewGrp, sizeof(NewGrp), &Size) &&
                    ((PTOKEN_GROUPS)OwnGrp)->GroupCount != ((PTOKEN_GROUPS)NewGrp)->GroupCount)
                {
                    Failures |= UIA_GROUPS_CHANGED;
                }
                CloseHandle(hOwn);
            }
            CloseHandle(hToken);
        }
        else
        {
            Failures |= UIA_TOKEN_UNREADABLE;
        }
        if (WriteProcessMemory(hProcess, (PVOID)0x10000, &Byte, 1, &Written) || GetLastError() != ERROR_ACCESS_DENIED)
            Failures |= UIA_WRITE_ALLOWED;
        /* The broker's handle is limited by design; the object label is what must stop a
         * same-user Medium open by pid of a process running above Medium */
        if ((Failures & UIA_IL_ABOVE_MEDIUM) != 0)
        {
            HANDLE hDirect = OpenProcess(PROCESS_VM_WRITE, FALSE, Response.dwProcessId);

            if (hDirect != NULL)
            {
                Failures |= UIA_LABEL_MISSING;
                CloseHandle(hDirect);
            }
        }
        if (WaitForSingleObject(hProcess, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(hProcess, &ExitCode))
        {
            if (ExitCode == 0)
                Failures |= UIA_EXITED_ZERO;
            else
                Failures |= UIA_EXIT_CODE | ((ExitCode & 0xff) << 16);
        }
        CloseHandle(hProcess);
        return Failures;
    }

    if (!strcmp(Mode, "uiacp"))
    {
        STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
        PROCESS_INFORMATION ProcessInfo;

        StringCchPrintfW(Cmd, _countof(Cmd), L"\"%ls\" hold", Extra);
        if (CreateProcessW(NULL, Cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &StartupInfo, &ProcessInfo))
        {
            TerminateProcess(ProcessInfo.hProcess, 0);
            CloseHandle(ProcessInfo.hThread);
            CloseHandle(ProcessInfo.hProcess);
            return ELEV_CHILD_UNEXPECTED;
        }
        return GetLastError();
    }

    /* The grant must not be stealable: the granted token's object label is High, a duplicate
     * made by this Medium caller carries no UIAccess, and no child started from it either */
    if (!strcmp(Mode, "uiatheft"))
    {
        HANDLE hDup = NULL, hChildToken = NULL;
        PSECURITY_DESCRIPTOR Descriptor;
        PACL Sacl;
        BOOL Present, Defaulted;
        BYTE Sd[256];
        DWORD Needed = 0, Value2 = 0;
        STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
        PROCESS_INFORMATION ProcessInfo;

        StringCchPrintfW(Cmd, _countof(Cmd), L"\"%ls\" hold", Extra);
        dwError = CallBroker(Cmd, NULL, &Response);
        if (dwError != ERROR_SUCCESS)
            return ELEV_CHILD_UNEXPECTED | dwError;
        hProcess = (HANDLE)(ULONG_PTR)Response.hProcess;
        if (hProcess == NULL)
            return ELEV_CHILD_UNEXPECTED;

        /* Reading the mandatory label needs READ_CONTROL (NT maps LABEL_SECURITY_INFORMATION to
         * it); the owner holds it and NO_WRITE_UP does not block a read. */
        if (OpenProcessToken(hProcess, TOKEN_QUERY | READ_CONTROL, &hToken))
        {
            Descriptor = (PSECURITY_DESCRIPTOR)Sd;
            if (GetKernelObjectSecurity(hToken, LABEL_SECURITY_INFORMATION, Sd, sizeof(Sd), &Needed) &&
                GetSecurityDescriptorSacl(Descriptor, &Present, &Sacl, &Defaulted) && Present && Sacl != NULL &&
                Sacl->AceCount > 0)
            {
                PSYSTEM_MANDATORY_LABEL_ACE Ace;

                if (GetAce(Sacl, 0, (PVOID *)&Ace))
                {
                    PSID Sid = (PSID)&Ace->SidStart;
                    DWORD Rid = *GetSidSubAuthority(Sid, *GetSidSubAuthorityCount(Sid) - 1);

                    if (Rid == SECURITY_MANDATORY_HIGH_RID)
                        Failures |= UIA_THEFT_LABEL_HIGH;
                }
            }
            CloseHandle(hToken);
            hToken = NULL;
        }
        if (OpenProcessToken(hProcess, TOKEN_DUPLICATE, &hToken))
        {
            if (!DuplicateTokenEx(hToken, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &hDup))
            {
                Failures |= UIA_THEFT_DUP_CLEAN | UIA_THEFT_NO_CHILD;
            }
            else
            {
                if (GetTokenDword(hDup, TokenUIAccess, &Value2) && Value2 == 0)
                    Failures |= UIA_THEFT_DUP_CLEAN;
                if (!CreateProcessWithTokenW(hDup, 0, NULL, Cmd, CREATE_NO_WINDOW, NULL, NULL,
                                             &StartupInfo, &ProcessInfo))
                {
                    Failures |= UIA_THEFT_NO_CHILD;
                }
                else
                {
                    if (OpenProcessToken(ProcessInfo.hProcess, TOKEN_QUERY, &hChildToken))
                    {
                        Value2 = 1;
                        if (GetTokenDword(hChildToken, TokenUIAccess, &Value2) && Value2 == 0)
                            Failures |= UIA_THEFT_NO_CHILD;
                        CloseHandle(hChildToken);
                    }
                    WaitForSingleObject(ProcessInfo.hProcess, 30000);
                    CloseHandle(ProcessInfo.hThread);
                    CloseHandle(ProcessInfo.hProcess);
                }
                CloseHandle(hDup);
            }
            CloseHandle(hToken);
        }
        else
        {
            Failures |= UIA_THEFT_DUP_CLEAN | UIA_THEFT_NO_CHILD;
            trace("The granted token refuses TOKEN_DUPLICATE from this caller\n");
        }
        /* Hardening regression: the granted token is High-labeled, so a Medium same-user caller
         * is denied TOKEN_DUPLICATE and TOKEN_ADJUST_DEFAULT outright */
        if (OpenProcessToken(hProcess, TOKEN_DUPLICATE, &hToken))
        {
            CloseHandle(hToken);
            hToken = NULL;
        }
        else if (GetLastError() == ERROR_ACCESS_DENIED)
        {
            Failures |= UIA_THEFT_DUP_DENIED;
        }
        if (OpenProcessToken(hProcess, TOKEN_ADJUST_DEFAULT, &hToken))
        {
            CloseHandle(hToken);
            hToken = NULL;
        }
        else if (GetLastError() == ERROR_ACCESS_DENIED)
        {
            Failures |= UIA_THEFT_ADJUST_DENIED;
        }
        if (WaitForSingleObject(hProcess, 30000) == WAIT_OBJECT_0 && GetExitCodeProcess(hProcess, &ExitCode) &&
            ExitCode == 0)
        {
            Failures |= UIA_EXITED_ZERO;
        }
        CloseHandle(hProcess);
        return Failures;
    }

    /* shex: what the shell does for "runas", with the service possibly stopped */
    if (!strcmp(Mode, "shex"))
    {
        SHELLEXECUTEINFOW Info = { sizeof(Info) };
        WCHAR CmdExe[MAX_PATH];

        StringCchPrintfW(CmdExe, _countof(CmdExe), L"%ls\\cmd.exe", SystemDir);
        Info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
        Info.lpVerb = L"runas";
        Info.lpFile = CmdExe;
        Info.lpParameters = L"/c exit 0";
        Info.nShow = SW_HIDE;
        if (!ShellExecuteExW(&Info))
            return ELEV_CHILD_UNEXPECTED | GetLastError();
        if (Info.hProcess == NULL)
            return ELEV_CHILD_UNEXPECTED;
        WaitForSingleObject(Info.hProcess, 30000);
        CloseHandle(Info.hProcess);
        return 0;
    }

    /* elev: a variable of ours must not reach the elevated side (cmd's 'set X' exits 1 when X is
     * undefined). The control run with our own environment must see it, or the check is void. */
    SetEnvironmentVariableW(L"LNT_ELEVATION_TEST", L"1");
    if (RunPlain(Cmd) != 0)
        Failures |= 0x100;
    dwError = CallBroker(Cmd, NULL, &Response);
    if (dwError != ERROR_SUCCESS)
        return ELEV_CHILD_UNEXPECTED | dwError;
    hProcess = (HANDLE)(ULONG_PTR)Response.hProcess;
    if (hProcess == NULL)
        return Failures | 0x1;
    if (Response.hThread != 0)
        Failures |= 0x2;

    /* The handle waits and queries, nothing more */
    if (WriteProcessMemory(hProcess, (PVOID)0x10000, &Byte, 1, &Written) || GetLastError() != ERROR_ACCESS_DENIED)
        Failures |= 0x4;
    if (OpenProcessToken(hProcess, TOKEN_QUERY, &hToken))
    {
        if (!GetTokenDword(hToken, TokenElevation, &Value) || Value != 1)
            Failures |= 0x8;
        CloseHandle(hToken);
    }
    else
        Failures |= 0x10;
    if (WaitForSingleObject(hProcess, 30000) != WAIT_OBJECT_0)
        Failures |= 0x20;
    else if (!GetExitCodeProcess(hProcess, &ExitCode) || ExitCode != 1)
        Failures |= 0x40;
    CloseHandle(hProcess);

    /* An image named through a drive letter of our own making: the broker opens it once and
     * judges the file's final path, so a made-up letter is either refused or resolved to the
     * real file on the fixed disk; it is never started under the alias. */
    if (DefineDosDeviceW(0, L"Q:", SystemDir))
    {
        StringCchPrintfW(Subst, _countof(Subst), L"Q:\\cmd.exe");
        dwError = CallBroker(L"cmd.exe /c exit 0", Subst, &Response);
        if (dwError != ERROR_SUCCESS && dwError != ERROR_BAD_PATHNAME &&
            dwError != ERROR_FILE_NOT_FOUND && dwError != ERROR_PATH_NOT_FOUND)
            Failures |= 0x80;
        if (Response.hProcess != 0)
            CloseHandle((HANDLE)(ULONG_PTR)Response.hProcess);
        DefineDosDeviceW(DDD_REMOVE_DEFINITION, L"Q:", NULL);
    }
    return Failures;
}

/* A runner started as a service sits on a non-interactive window station; the children, the
 * prompts and the input-desktop checks all need the console's */
static
void
AttachToConsoleDesktop(void)
{
    HWINSTA hWinSta;
    HDESK hDesktop;
    WCHAR Name[64];
    DWORD Length;

    if (GetUserObjectInformationW(GetProcessWindowStation(), UOI_NAME, Name, sizeof(Name), &Length) &&
        !_wcsicmp(Name, L"WinSta0"))
    {
        return;
    }
    hWinSta = OpenWindowStationW(L"WinSta0", FALSE, MAXIMUM_ALLOWED);
    if (hWinSta == NULL || !SetProcessWindowStation(hWinSta))
    {
        trace("Cannot attach to WinSta0: %lu\n", GetLastError());
        return;
    }
    hDesktop = OpenDesktopW(L"Default", 0, FALSE, MAXIMUM_ALLOWED);
    if (hDesktop == NULL || !SetThreadDesktop(hDesktop))
        trace("Cannot attach to WinSta0\\Default: %lu\n", GetLastError());
}

/* The session of the console user's shell, or the active console session */
static
DWORD
GetConsoleUserSession(void)
{
    PROCESSENTRY32W Entry = { sizeof(Entry) };
    DWORD Session = 0xFFFFFFFF;
    HANDLE hSnapshot;

    hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot != INVALID_HANDLE_VALUE)
    {
        if (Process32FirstW(hSnapshot, &Entry))
        {
            do
            {
                if (!_wcsicmp(Entry.szExeFile, L"explorer.exe") && ProcessIdToSessionId(Entry.th32ProcessID, &Session))
                    break;
                Session = 0xFFFFFFFF;
            } while (Process32NextW(hSnapshot, &Entry));
        }
        CloseHandle(hSnapshot);
    }
    return Session != 0xFFFFFFFF ? Session : WTSGetActiveConsoleSessionId();
}

/* A logon made here belongs to no console session; the session holds its children and prompts */
static
BOOL
MoveTokenToOurSession(HANDLE Token)
{
    DWORD Session;

    return ProcessIdToSessionId(GetCurrentProcessId(), &Session) &&
           SetTokenInformation(Token, TokenSessionId, &Session, sizeof(Session));
}

/* A SYSTEM runner started as a service is in session 0, away from the console user's desktop:
 * the suite reruns itself as SYSTEM on that session's WinSta0\Default and reports its result */
static
BOOL
RerunInConsoleSession(DWORD *ExitCode)
{
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo;
    TOKEN_PRIVILEGES Enable;
    HANDLE Token = NULL, Primary = NULL;
    DWORD Session = 0, Console = GetConsoleUserSession();
    BOOL Ret = FALSE;

    if (!ProcessIdToSessionId(GetCurrentProcessId(), &Session) || Console == 0xFFFFFFFF || Console == Session)
        return FALSE;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &Token))
        return FALSE;
    Enable.PrivilegeCount = 1;
    Enable.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    LookupPrivilegeValueW(NULL, L"SeTcbPrivilege", &Enable.Privileges[0].Luid);
    AdjustTokenPrivileges(Token, FALSE, &Enable, 0, NULL, NULL);
    if (GetLastError() == ERROR_SUCCESS &&
        DuplicateTokenEx(Token, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &Primary) &&
        SetTokenInformation(Primary, TokenSessionId, &Console, sizeof(Console)))
    {
        StartupInfo.lpDesktop = (LPWSTR)L"WinSta0\\Default";
        StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        StartupInfo.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        StartupInfo.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        StartupInfo.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        SetHandleInformation(StartupInfo.hStdOutput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        SetHandleInformation(StartupInfo.hStdError, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        trace("Rerunning in console session %lu (we are in session %lu)\n", Console, Session);
        if (CreateProcessAsUserW(Primary, NULL, GetCommandLineW(), NULL, NULL, TRUE, 0, NULL, NULL, &StartupInfo,
                                 &ProcessInfo))
        {
            CloseHandle(ProcessInfo.hThread);
            WaitForSingleObject(ProcessInfo.hProcess, INFINITE);
            Ret = GetExitCodeProcess(ProcessInfo.hProcess, ExitCode);
            CloseHandle(ProcessInfo.hProcess);
        }
    }
    if (!Ret)
        trace("Cannot rerun in console session %lu: %lu\n", Console, GetLastError());
    if (Primary)
        CloseHandle(Primary);
    CloseHandle(Token);
    return Ret;
}

#define ELEV_DESKTOP_ACCESS (DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU | DESKTOP_HOOKCONTROL | \
                             DESKTOP_JOURNALRECORD | DESKTOP_JOURNALPLAYBACK | DESKTOP_ENUMERATE | \
                             DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | STANDARD_RIGHTS_REQUIRED)

typedef struct _ELEV_DESKTOP_GRANT
{
    HANDLE Object;
    BOOL IsDesktop;
    PSECURITY_DESCRIPTOR Saved;
} ELEV_DESKTOP_GRANT;

static ELEV_DESKTOP_GRANT DesktopGrants[8];
static DWORD DesktopGrantCount;

static
BOOL
GrantWindowObject(HANDLE Object, BOOL IsDesktop, PSID Sid, DWORD Access)
{
    EXPLICIT_ACCESSW Entry = { 0 };
    PSECURITY_DESCRIPTOR Saved = NULL;
    PACL Dacl = NULL, NewDacl = NULL;
    DWORD dwError;

    if (DesktopGrantCount >= _countof(DesktopGrants) ||
        GetSecurityInfo(Object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, &Dacl, NULL, &Saved) !=
            ERROR_SUCCESS)
    {
        return FALSE;
    }
    Entry.grfAccessPermissions = Access;
    Entry.grfAccessMode = GRANT_ACCESS;
    Entry.grfInheritance = NO_INHERITANCE;
    Entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    Entry.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
    Entry.Trustee.ptstrName = (LPWSTR)Sid;
    dwError = SetEntriesInAclW(1, &Entry, Dacl, &NewDacl);
    if (dwError == ERROR_SUCCESS)
        dwError = SetSecurityInfo(Object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NewDacl, NULL);
    if (NewDacl != NULL)
        LocalFree(NewDacl);
    if (dwError != ERROR_SUCCESS)
    {
        LocalFree(Saved);
        return FALSE;
    }
    DesktopGrants[DesktopGrantCount].Object = Object;
    DesktopGrants[DesktopGrantCount].IsDesktop = IsDesktop;
    DesktopGrants[DesktopGrantCount].Saved = Saved;
    DesktopGrantCount++;
    return TRUE;
}

/* Winlogon grants the console's window station and desktop to the interactive logon only; a
 * logon of ours must be granted them too, or the broker rightly refuses the desktop it names */
static
BOOL
GrantConsoleDesktop(HANDLE Token)
{
    BYTE Buffer[4096];
    PTOKEN_GROUPS Groups = (PTOKEN_GROUPS)Buffer;
    PSID LogonSid = NULL;
    HWINSTA hWinSta;
    HDESK hDesktop;
    DWORD Length, i;

    if (!GetTokenInformation(Token, TokenGroups, Buffer, sizeof(Buffer), &Length))
        return FALSE;
    for (i = 0; i < Groups->GroupCount; i++)
    {
        if ((Groups->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
            LogonSid = Groups->Groups[i].Sid;
    }
    if (LogonSid == NULL)
        return FALSE;
    hWinSta = OpenWindowStationW(L"WinSta0", FALSE, READ_CONTROL | WRITE_DAC);
    if (hWinSta == NULL)
        return FALSE;
    if (!GrantWindowObject(hWinSta, FALSE, LogonSid, WINSTA_ALL_ACCESS | STANDARD_RIGHTS_REQUIRED))
    {
        CloseWindowStation(hWinSta);
        return FALSE;
    }
    hDesktop = OpenDesktopW(L"Default", 0, FALSE, READ_CONTROL | WRITE_DAC);
    if (hDesktop == NULL)
        return FALSE;
    if (!GrantWindowObject(hDesktop, TRUE, LogonSid, ELEV_DESKTOP_ACCESS))
    {
        CloseDesktop(hDesktop);
        return FALSE;
    }
    return TRUE;
}

static
void
UndoConsoleDesktopGrants(DWORD Mark)
{
    BOOL Present, Defaulted;
    PACL Dacl;

    while (DesktopGrantCount > Mark)
    {
        ELEV_DESKTOP_GRANT *Grant = &DesktopGrants[--DesktopGrantCount];

        if (GetSecurityDescriptorDacl(Grant->Saved, &Present, &Dacl, &Defaulted))
            SetSecurityInfo(Grant->Object, SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, Dacl, NULL);
        LocalFree(Grant->Saved);
        if (Grant->IsDesktop)
            CloseDesktop((HDESK)Grant->Object);
        else
            CloseWindowStation((HWINSTA)Grant->Object);
    }
}

static
BOOL
StartChildAsync(HANDLE Token, PCSTR Mode, HANDLE Inherited, PCWSTR Extra, HANDLE *phChild)
{
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo;
    WCHAR Exe[MAX_PATH], CommandLine[2 * MAX_PATH + 64];
    HANDLE Dup = NULL;
    BOOL Ret;

    *phChild = NULL;
    if (!GetModuleFileNameW(NULL, Exe, _countof(Exe)))
        return FALSE;
    if (Inherited != NULL &&
        !DuplicateHandle(GetCurrentProcess(), Inherited, GetCurrentProcess(), &Dup, 0, TRUE, DUPLICATE_SAME_ACCESS))
        return FALSE;
    StringCchPrintfW(CommandLine, _countof(CommandLine), L"\"%ls\" Elevation child %hs %p \"%ls\"", Exe, Mode, Dup,
                     Extra ? Extra : L"");
    StartupInfo.lpDesktop = (LPWSTR)L"WinSta0\\Default";
    Ret =CreateProcessAsUserW(Token, Exe, CommandLine, NULL, NULL, Dup != NULL, CREATE_NO_WINDOW, NULL, NULL,
                               &StartupInfo, &ProcessInfo);
    if (Ret)
    {
        CloseHandle(ProcessInfo.hThread);
        *phChild = ProcessInfo.hProcess;
    }
    if (Dup != NULL)
        CloseHandle(Dup);
    return Ret;
}

static
void
WaitChild(HANDLE hChild, DWORD Timeout, DWORD *ExitCode)
{
    *ExitCode = 0xffffffff;
    if (WaitForSingleObject(hChild, Timeout) == WAIT_OBJECT_0)
        GetExitCodeProcess(hChild, ExitCode);
    else
        TerminateProcess(hChild, 0);
    CloseHandle(hChild);
}

static
BOOL
StartChild(HANDLE Token, PCSTR Mode, HANDLE Inherited, DWORD *ExitCode)
{
    HANDLE hChild;

    *ExitCode = 0xffffffff;
    if (!StartChildAsync(Token, Mode, Inherited, NULL, &hChild))
        return FALSE;
    WaitChild(hChild, 60000, ExitCode);
    return TRUE;
}

/* Lowers a copy of our token to Low integrity */
static
HANDLE
MakeLowToken(HANDLE Token)
{
    SID_IDENTIFIER_AUTHORITY LabelAuthority = { SECURITY_MANDATORY_LABEL_AUTHORITY };
    TOKEN_MANDATORY_LABEL Label;
    HANDLE Low = NULL;
    PSID LowSid = NULL;

    if (!CreateRestrictedToken(Token, 0, 0, NULL, 0, NULL, 0, NULL, &Low))
        return NULL;
    if (!AllocateAndInitializeSid(&LabelAuthority, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &LowSid))
    {
        CloseHandle(Low);
        return NULL;
    }
    Label.Label.Sid = LowSid;
    Label.Label.Attributes = SE_GROUP_INTEGRITY;
    if (!SetTokenInformation(Low, TokenIntegrityLevel, &Label, sizeof(Label)))
    {
        CloseHandle(Low);
        Low = NULL;
    }
    FreeSid(LowSid);
    return Low;
}

static
BOOL
SetPolicyDword(PCWSTR Name, DWORD Value, DWORD *Previous, BOOL *HadValue)
{
    HKEY hKey;
    DWORD Size = sizeof(*Previous), Type;
    LONG Result;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, ELEV_POLICY_KEY, 0, NULL, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, NULL, &hKey, NULL) != ERROR_SUCCESS)
        return FALSE;
    *HadValue = (RegQueryValueExW(hKey, Name, NULL, &Type, (LPBYTE)Previous, &Size) == ERROR_SUCCESS && Type == REG_DWORD);
    Result = RegSetValueExW(hKey, Name, 0, REG_DWORD, (const BYTE *)&Value, sizeof(Value));
    RegCloseKey(hKey);
    return Result == ERROR_SUCCESS;
}

static
DWORD
QueryDword(PCWSTR Key, PCWSTR Name, DWORD Default)
{
    HKEY hKey;
    DWORD Value = Default, Size = sizeof(Value), Type;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, Key, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS)
        return Default;
    if (RegQueryValueExW(hKey, Name, NULL, &Type, (LPBYTE)&Value, &Size) != ERROR_SUCCESS || Type != REG_DWORD)
        Value = Default;
    RegCloseKey(hKey);
    return Value;
}

/* The shell's rule: only EnableLUA=1 sends a runas to the broker */
static
BOOL
ShellSeesUacOn(VOID)
{
    return QueryDword(ELEV_POLICY_KEY, L"EnableLUA", 0) == 1;
}

/* The broker's rule for a linked pair: UAC as it was when this boot started */
static
BOOL
UacOnThisBoot(VOID)
{
    DWORD Boot = QueryDword(L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", L"EnableLUABoot", 0xffffffff);

    if (Boot != 0xffffffff)
        return Boot != 0;
    return QueryDword(ELEV_POLICY_KEY, L"EnableLUA", 1) != 0;
}

static
void
RestorePolicyDword(PCWSTR Name, DWORD Previous, BOOL HadValue)
{
    HKEY hKey;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ELEV_POLICY_KEY, 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS)
        return;
    if (HadValue)
        RegSetValueExW(hKey, Name, 0, REG_DWORD, (const BYTE *)&Previous, sizeof(Previous));
    else
        RegDeleteValueW(hKey, Name);
    RegCloseKey(hKey);
}

/* A prompt that is open: the image stays open underneath it (its directory cannot be
 * renamed), a second request of the logon is busy, and closing the prompt is a refusal. */
static
void
TestOpenPrompt(HANDLE Lua)
{
    WCHAR Dir[MAX_PATH], Moved[MAX_PATH], Image[MAX_PATH], Source[MAX_PATH];
    SECURITY_ATTRIBUTES Readable = { sizeof(Readable), NULL, FALSE };
    HANDLE hChild = NULL, hSecond = NULL;
    HWND hwndPrompt = NULL;
    DWORD ExitCode, Previous = 0, PreviousSecure = 0, Tick;
    BOOL HadValue = FALSE, HadSecure = FALSE, Ret;

    if (!GetWindowsDirectoryW(Dir, _countof(Dir)) || !GetSystemDirectoryW(Source, _countof(Source)))
        return;
    StringCchCatW(Dir, _countof(Dir), ELEV_IMAGE_DIR);
    StringCchPrintfW(Moved, _countof(Moved), L"%ls.moved", Dir);
    StringCchPrintfW(Image, _countof(Image), L"%ls\\cmd.exe", Dir);
    StringCchCatW(Source, _countof(Source), L"\\cmd.exe");
    /* Everyone reads and runs, so the limited caller can name the copy */
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;GRGX;;;WD)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)",
                                                              SDDL_REVISION_1, &Readable.lpSecurityDescriptor, NULL))
    {
        skip("Cannot build the image directory's descriptor: %lu\n", GetLastError());
        return;
    }
    RemoveDirectoryW(Moved);
    if (!CreateDirectoryW(Dir, &Readable) && GetLastError() != ERROR_ALREADY_EXISTS)
    {
        skip("Cannot create the image directory: %lu\n", GetLastError());
        goto Cleanup;
    }
    if (!CopyFileW(Source, Image, FALSE))
    {
        skip("Cannot copy the image: %lu\n", GetLastError());
        goto Cleanup;
    }
    /* On the caller's desktop, where this test can see the prompt (2 would force the secure one) */
    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 4, &Previous, &HadValue))
    {
        skip("Cannot set the consent policy\n");
        goto Cleanup;
    }
    if (!SetPolicyDword(L"PromptOnSecureDesktop", 0, &PreviousSecure, &HadSecure))
    {
        skip("Cannot set the secure-desktop policy\n");
        RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
        goto Cleanup;
    }

    Ret = StartChildAsync(Lua, "callapp", NULL, Image, &hChild);
    ok(Ret, "Starting the prompting child failed: %lu\n", GetLastError());
    if (!Ret)
        goto Restore;
    for (Tick = 0; Tick < 300 && hwndPrompt == NULL; Tick++)
    {
        hwndPrompt = FindWindowW(NULL, ELEV_CONSENT_TITLE);
        if (hwndPrompt == NULL)
        {
            if (WaitForSingleObject(hChild, 0) == WAIT_OBJECT_0)
                break;
            Sleep(100);
        }
    }
    if (hwndPrompt == NULL)
    {
        WaitChild(hChild, 1000, &ExitCode);
        ok(FALSE, "No consent prompt appeared (child exit %lu)\n", ExitCode);
        goto Restore;
    }

    Ret = MoveFileW(Dir, Moved);
    ok(!Ret, "The image directory could be renamed while the prompt is open\n");
    if (Ret)
        MoveFileW(Moved, Dir);

    /* Win11 queues a second request of the logon behind the open consent, then prompts it */
    Ret = StartChildAsync(Lua, "call", NULL, NULL, &hSecond);
    ok(Ret, "Starting the second child failed: %lu\n", GetLastError());
    if (Ret)
        ok(WaitForSingleObject(hSecond, 2000) == WAIT_TIMEOUT, "Second request during the prompt did not wait\n");

    PostMessageW(hwndPrompt, WM_CLOSE, 0, 0);
    WaitChild(hChild, 30000, &ExitCode);
    ok(ExitCode == ERROR_CANCELLED, "Closed prompt: expected ERROR_CANCELLED, got %lu\n", ExitCode);

    if (hSecond != NULL)
    {
        hwndPrompt = NULL;
        for (Tick = 0; Tick < 300 && hwndPrompt == NULL; Tick++)
        {
            hwndPrompt = FindWindowW(NULL, ELEV_CONSENT_TITLE);
            if (hwndPrompt == NULL)
            {
                if (WaitForSingleObject(hSecond, 0) == WAIT_OBJECT_0)
                    break;
                Sleep(100);
            }
        }
        ok(hwndPrompt != NULL, "The queued request got no prompt of its own\n");
        if (hwndPrompt != NULL)
            PostMessageW(hwndPrompt, WM_CLOSE, 0, 0);
        WaitChild(hSecond, 30000, &ExitCode);
        ok(ExitCode == ERROR_CANCELLED, "Queued request after its prompt closed: expected ERROR_CANCELLED, got %lu\n",
           ExitCode);
    }

    Ret = MoveFileW(Dir, Moved);
    ok(Ret, "The image directory cannot be renamed after the prompt: %lu\n", GetLastError());
    if (Ret)
        MoveFileW(Moved, Dir);

Restore:
    RestorePolicyDword(L"PromptOnSecureDesktop", PreviousSecure, HadSecure);
    RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
Cleanup:
    DeleteFileW(Image);
    RemoveDirectoryW(Dir);
    LocalFree(Readable.lpSecurityDescriptor);
}

/* Policies 1 and 2 force the secure desktop whatever PromptOnSecureDesktop says, as Win11
 * does. A prompt there can be neither found nor closed from the caller's desktop, so the
 * proof is negative: the request stays pending, nothing shows here, and a second one waits.
 * This runs last: the pending prompt holds the logon's prompt slot until consent times out,
 * and the session sits on the secure desktop until then. */
static
void
TestForcedSecureDesktop(HANDLE Lua)
{
    WCHAR Dir[MAX_PATH], Image[MAX_PATH], Source[MAX_PATH];
    SECURITY_ATTRIBUTES Readable = { sizeof(Readable), NULL, FALSE };
    HANDLE hChild = NULL, hSecond = NULL;
    HWND hwndPrompt;
    DWORD ExitCode = 0, Previous = 0, PreviousPsd = 0, Tick;
    BOOL HadValue = FALSE, HadPsd = FALSE, Ret, Refused = FALSE, Found = FALSE;

    if (!GetWindowsDirectoryW(Dir, _countof(Dir)) || !GetSystemDirectoryW(Source, _countof(Source)))
        return;
    StringCchCatW(Dir, _countof(Dir), ELEV_IMAGE_DIR);
    StringCchPrintfW(Image, _countof(Image), L"%ls\\cmd.exe", Dir);
    StringCchCatW(Source, _countof(Source), L"\\cmd.exe");
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;GRGX;;;WD)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)",
                                                              SDDL_REVISION_1, &Readable.lpSecurityDescriptor, NULL) ||
        (!CreateDirectoryW(Dir, &Readable) && GetLastError() != ERROR_ALREADY_EXISTS) ||
        !CopyFileW(Source, Image, FALSE))
    {
        skip("Cannot set up the forced-desktop image: %lu\n", GetLastError());
        goto Cleanup;
    }
    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 2, &Previous, &HadValue) ||
        !SetPolicyDword(L"PromptOnSecureDesktop", 0, &PreviousPsd, &HadPsd))
    {
        skip("Cannot set the policies\n");
        goto Restore;
    }

    Ret = StartChildAsync(Lua, "callapp", NULL, Image, &hChild);
    ok(Ret, "Starting the forced-desktop child failed: %lu\n", GetLastError());
    if (!Ret)
        goto Restore;
    for (Tick = 0; Tick < 100 && !Refused && !Found; Tick++)
    {
        if (WaitForSingleObject(hChild, 100) == WAIT_OBJECT_0)
        {
            GetExitCodeProcess(hChild, &ExitCode);
            Refused = TRUE;
            break;
        }
        hwndPrompt = FindWindowW(NULL, ELEV_CONSENT_TITLE);
        if (hwndPrompt != NULL)
        {
            Found = TRUE;
            PostMessageW(hwndPrompt, WM_CLOSE, 0, 0);
        }
    }
    if (Found)
    {
        WaitChild(hChild, 30000, &ExitCode);
        ok(FALSE, "Policy 2 with PromptOnSecureDesktop=0 showed the prompt on the caller's desktop\n");
        hChild = NULL;
    }
    else if (Refused)
    {
        CloseHandle(hChild);
        hChild = NULL;
        if (ExitCode == ERROR_ACCESS_DENIED)
            skip("The secure desktop cannot be held in this environment\n");
        else
            ok(FALSE, "The forced-prompt request ended early: %lu\n", ExitCode);
    }
    else
    {
        /* Pending and nothing here: the prompt is up on the secure desktop, so a second request waits */
        Ret = StartChildAsync(Lua, "call", NULL, NULL, &hSecond);
        ok(Ret, "Starting the second child failed: %lu\n", GetLastError());
        if (Ret)
        {
            ok(WaitForSingleObject(hSecond, 2000) == WAIT_TIMEOUT, "Second request during the forced prompt did not wait\n");
            TerminateProcess(hSecond, 0);
            CloseHandle(hSecond);
        }
        TerminateProcess(hChild, 0);
        CloseHandle(hChild);
        hChild = NULL;
    }

Restore:
    RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
    RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);
Cleanup:
    if (hChild != NULL)
        CloseHandle(hChild);
    DeleteFileW(Image);
    RemoveDirectoryW(Dir);
    LocalFree(Readable.lpSecurityDescriptor);
}

/* Runs a child that asks for Image; a consent prompt that shows up is noted and closed */
/* The input desktop is not the caller's: the secure desktop, or one this process may not open */
static
BOOL
InputDesktopIsSecure(void)
{
    WCHAR Name[64];
    DWORD Needed;
    HDESK hDesk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    BOOL Secure;

    if (hDesk == NULL)
        return GetLastError() == ERROR_ACCESS_DENIED;
    Secure = GetUserObjectInformationW(hDesk, UOI_NAME, Name, sizeof(Name), &Needed) && !_wcsicmp(Name, L"Winlogon");
    CloseDesktop(hDesk);
    return Secure;
}

/* A prompt on the secure desktop cannot be closed from here: end consent.exe abnormally (neither
 * yes nor no), which the broker must take as a refusal */
static
BOOL
EndConsentProcess(void)
{
    PROCESSENTRY32W Entry = { sizeof(Entry) };
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0), hProcess;
    BOOL Ended = FALSE;

    if (hSnap == INVALID_HANDLE_VALUE)
        return FALSE;
    if (Process32FirstW(hSnap, &Entry))
    {
        do
        {
            if (_wcsicmp(Entry.szExeFile, L"consent.exe") != 0)
                continue;
            hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, Entry.th32ProcessID);
            if (hProcess != NULL)
            {
                Ended |= TerminateProcess(hProcess, 0xC0000409);
                CloseHandle(hProcess);
            }
        } while (Process32NextW(hSnap, &Entry));
    }
    CloseHandle(hSnap);
    return Ended;
}

static
DWORD
RunAutoChild(HANDLE Token, PCSTR Mode, PCWSTR Image, BOOL *Prompted)
{
    HANDLE hChild;
    HWND hwndPrompt;
    DWORD ExitCode = 0xffffffff, Tick;

    *Prompted = FALSE;
    if (!StartChildAsync(Token, Mode, NULL, Image, &hChild))
        return ExitCode;
    for (Tick = 0; Tick < 300 && WaitForSingleObject(hChild, 100) == WAIT_TIMEOUT; Tick++)
    {
        hwndPrompt = FindWindowW(NULL, ELEV_CONSENT_TITLE);
        if (hwndPrompt != NULL)
        {
            *Prompted = TRUE;
            PostMessageW(hwndPrompt, WM_CLOSE, 0, 0);
        }
    }
    WaitChild(hChild, 30000, &ExitCode);
    return ExitCode;
}

static
void
ExpectSilent(HANDLE Token, PCSTR Mode, PCWSTR Image, PCSTR Row)
{
    BOOL Prompted;
    DWORD ExitCode = RunAutoChild(Token, Mode, Image, &Prompted);

    ok(!Prompted && ExitCode == 0, "%s: prompted %d, exit 0x%lx (1 not elevated, 2 planted DLL loaded, 4 not in the "
       "system directory, 8 caller variable visible, 10000000+err broker error)\n", Row, Prompted, ExitCode);
}

static
void
ExpectPrompt(HANDLE Token, PCSTR Mode, PCWSTR Image, PCSTR Row)
{
    BOOL Prompted;
    DWORD ExitCode = RunAutoChild(Token, Mode, Image, &Prompted);

    ok(Prompted && ExitCode == ERROR_CANCELLED, "%s: prompted %d, exit 0x%lx; expected the closed prompt\n",
       Row, Prompted, ExitCode);
}

/* The prompt must take the secure desktop and its abnormal end must refuse; a silent start would
 * exit 0 without the desktop ever switching. The session must stay unlocked: a locked session is
 * on the Winlogon desktop too. */
static
void
ExpectSecurePrompt(HANDLE Token, PCSTR Mode, PCWSTR Image, PCSTR Row)
{
    HANDLE hChild;
    DWORD ExitCode = 0xffffffff, Tick;
    BOOL Seen = FALSE, Ended = FALSE;

    if (!StartChildAsync(Token, Mode, NULL, Image, &hChild))
    {
        ok(FALSE, "%s: starting the child failed: %lu\n", Row, GetLastError());
        return;
    }
    for (Tick = 0; Tick < 300 && !Seen && WaitForSingleObject(hChild, 100) == WAIT_TIMEOUT; Tick++)
        Seen = InputDesktopIsSecure();
    for (Tick = 0; Seen && Tick < 100 && !(Ended = EndConsentProcess()); Tick++)
        Sleep(100);
    WaitChild(hChild, 30000, &ExitCode);
    ok(Seen && Ended && ExitCode == ERROR_CANCELLED, "%s: secure desktop seen %d, consent.exe ended %d, exit 0x%lx\n",
       Row, Seen, Ended, ExitCode);
}

/* A directory junction, made the way mklink /j does */
static
BOOL
CreateJunction(PCWSTR Link, PCWSTR Target)
{
    struct
    {
        DWORD ReparseTag;
        WORD ReparseDataLength;
        WORD Reserved;
        WORD SubstituteNameOffset;
        WORD SubstituteNameLength;
        WORD PrintNameOffset;
        WORD PrintNameLength;
        WCHAR PathBuffer[2 * MAX_PATH + 8];
    } Reparse = { 0 };
    WCHAR Substitute[MAX_PATH + 8];
    SIZE_T SubstituteChars, PrintChars = wcslen(Target);
    HANDLE hLink;
    DWORD Returned;
    BOOL Ret;

    StringCchPrintfW(Substitute, _countof(Substitute), L"\\??\\%ls", Target);
    SubstituteChars = wcslen(Substitute);
    if (!CreateDirectoryW(Link, NULL))
        return FALSE;
    hLink = CreateFileW(Link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hLink == INVALID_HANDLE_VALUE)
    {
        RemoveDirectoryW(Link);
        return FALSE;
    }
    Reparse.ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    Reparse.SubstituteNameLength = (WORD)(SubstituteChars * sizeof(WCHAR));
    Reparse.PrintNameOffset = (WORD)((SubstituteChars + 1) * sizeof(WCHAR));
    Reparse.PrintNameLength = (WORD)(PrintChars * sizeof(WCHAR));
    CopyMemory(Reparse.PathBuffer, Substitute, SubstituteChars * sizeof(WCHAR));
    CopyMemory(Reparse.PathBuffer + SubstituteChars + 1, Target, PrintChars * sizeof(WCHAR));
    Reparse.ReparseDataLength = (WORD)(4 * sizeof(WORD) + (SubstituteChars + PrintChars + 2) * sizeof(WCHAR));
    Ret = DeviceIoControl(hLink, FSCTL_SET_REPARSE_POINT, &Reparse, Reparse.ReparseDataLength + 8, NULL, 0,
                          &Returned, NULL);
    CloseHandle(hLink);
    if (!Ret)
        RemoveDirectoryW(Link);
    return Ret;
}

static
void
TestStandardUserUiAccess(PCWSTR Listed)
{
    USER_INFO_1 User = { 0 };
    HANDLE Token = NULL;
    DWORD ExitCode;
    BOOL Prompted;

    NetUserDel(NULL, ELEV_STANDARD_USER);
    User.usri1_name = ELEV_STANDARD_USER;
    User.usri1_password = ELEV_TEST_PASSWORD;
    User.usri1_priv = USER_PRIV_USER;
    User.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
    if (NetUserAdd(NULL, 1, (LPBYTE)&User, NULL) != NERR_Success)
    {
        skip("The standard-user uiAccess row needs a local user\n");
        return;
    }
    if (!LogonUserW(ELEV_STANDARD_USER, L".", ELEV_TEST_PASSWORD, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
                    &Token))
    {
        skip("Cannot log the standard user on: %lu\n", GetLastError());
    }
    else
    {
        HANDLE Dup = NULL;

        /* The kernel half of the grant: a duplicated Medium token takes the 0x2010 label and
         * reads it back; only a runner without SeTcb may be refused, and only with that error */
        if (DuplicateTokenEx(Token, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &Dup))
        {
            SID_IDENTIFIER_AUTHORITY MandatoryAuthority = SECURITY_MANDATORY_LABEL_AUTHORITY;
            TOKEN_MANDATORY_LABEL Label;
            PSID LabelSid;
            BYTE LabelBuf[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
            DWORD LabelRid = 0, Size;

            if (AllocateAndInitializeSid(&MandatoryAuthority, 1, 0x2010,
                                         0, 0, 0, 0, 0, 0, 0, &LabelSid))
            {
                Label.Label.Sid = LabelSid;
                Label.Label.Attributes = 0;
                if (SetTokenInformation(Dup, TokenIntegrityLevel, &Label,
                                        (DWORD)(sizeof(Label) + GetLengthSid(LabelSid))))
                {
                    if (GetTokenInformation(Dup, TokenIntegrityLevel, LabelBuf, sizeof(LabelBuf), &Size))
                    {
                        PSID Sid = ((PTOKEN_MANDATORY_LABEL)LabelBuf)->Label.Sid;

                        LabelRid = *GetSidSubAuthority(Sid, *GetSidSubAuthorityCount(Sid) - 1);
                    }
                    ok(LabelRid == 0x2010, "0x2010 integrity label round-trip: read 0x%lx\n", LabelRid);

                    /* The level must reach the process OBJECT, or any Medium process of the
                     * user could inject into it: a suspended child on the 0x2010 token carries
                     * the S-1-16-8208 label with both policies */
                    if (LabelRid == 0x2010)
                    {
                        WCHAR SystemDir[MAX_PATH], Cmd[MAX_PATH + 32];
                        STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
                        PROCESS_INFORMATION ProcessInfo;

                        if (GetSystemDirectoryW(SystemDir, _countof(SystemDir)) &&
                            SUCCEEDED(StringCchPrintfW(Cmd, _countof(Cmd), L"%ls\\cmd.exe /c exit 0", SystemDir)) &&
                            CreateProcessAsUserW(Dup, NULL, Cmd, NULL, NULL, FALSE,
                                                 CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, SystemDir,
                                                 &StartupInfo, &ProcessInfo))
                        {
                            BYTE Sd[256];
                            DWORD Needed = 0;

                            if (GetKernelObjectSecurity(ProcessInfo.hProcess, LABEL_SECURITY_INFORMATION,
                                                        Sd, sizeof(Sd), &Needed))
                            {
                                PACL Sacl;
                                BOOL Present, Defaulted;

                                LabelRid = 0;
                                Size = 0;
                                if (GetSecurityDescriptorSacl((PSECURITY_DESCRIPTOR)Sd, &Present, &Sacl, &Defaulted) &&
                                    Present && Sacl != NULL && Sacl->AceCount > 0)
                                {
                                    PSYSTEM_MANDATORY_LABEL_ACE Ace;

                                    if (GetAce(Sacl, 0, (PVOID *)&Ace))
                                    {
                                        PSID Sid = (PSID)&Ace->SidStart;

                                        LabelRid = *GetSidSubAuthority(Sid, *GetSidSubAuthorityCount(Sid) - 1);
                                        Size = Ace->Mask;
                                    }
                                }
                                ok(LabelRid == 0x2010 &&
                                   (Size & (SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP)) ==
                                   (SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP),
                                   "Process object label: RID 0x%lx, policy 0x%lx; expected 0x2010 with both policies\n",
                                   LabelRid, Size);
                            }
                            else
                            {
                                skip("Cannot read the child process label: %lu\n", GetLastError());
                            }
                            TerminateProcess(ProcessInfo.hProcess, 0);
                            CloseHandle(ProcessInfo.hThread);
                            CloseHandle(ProcessInfo.hProcess);
                        }
                        else
                        {
                            ok(0, "Cannot create the 0x2010 child: %lu\n", GetLastError());
                        }
                    }
                }
                else
                {
                    ok(GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
                       "Setting the 0x2010 label failed: %lu (only a runner without SeTcb may fail)\n",
                       GetLastError());
                }
                FreeSid(LabelSid);
            }
            CloseHandle(Dup);
        }

        ExitCode = RunAutoChild(Token, "uia", Listed, &Prompted);
        ok(!Prompted && ExitCode == UIA_GRANTED_STD,
           "Standard user, listed uiAccess image: prompted %d, facts 0x%lx; expected 0x%x (1 UIAccess, 8 IL above "
           "medium, 40 exited 0 - the 0x2010 grant, Win11 measured)\n",
           Prompted, ExitCode, (unsigned)UIA_GRANTED_STD);
        CloseHandle(Token);
    }
    NetUserDel(NULL, ELEV_STANDARD_USER);
}

/* uiAccess (T15): a listed image in a secure path starts with no prompt on the caller's
 * limited token plus TokenUIAccess and a stepped High label - never the full token, no added
 * privilege or group. Every way of not being that image starts without the grant. A child of
 * a granted process keeps nothing of the grant. The shell path answers CreateProcess with
 * ERROR_ELEVATION_REQUIRED; an elevated caller starts the image directly. */
static
void
TestUiAccess(HANDLE Lua)
{
    WCHAR Source[MAX_PATH], ProbeSrc[MAX_PATH], SystemDir[MAX_PATH], Listed[MAX_PATH], Second[MAX_PATH], RaImage[MAX_PATH];
    WCHAR SubDir[MAX_PATH], SubImage[MAX_PATH], Control[2 * MAX_PATH];
    PSECURITY_DESCRIPTOR Loose = NULL;
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo;
    DWORD Previous = 0, ExitCode = 0, Written, dwError, Value = 0;
    BOOL HadValue = FALSE, PolicySet = FALSE, Prompted;
    HANDLE hFile, hToken;
    PWSTR Slash;
    BYTE Byte = 0;
    static const TIL_ENTRY UiEntry = { L"%SystemRoot%\\System32\\" ELEV_UIA_IMAGE, TIL_ROLE_UI_ACCESS,
                                       TIL_ARGS_LISTED, L"hold\0child\0lowbox\0", NULL, NULL, NULL };
    TIL_ENTRY SubEntry = { NULL, TIL_ROLE_UI_ACCESS, TIL_ARGS_LISTED, L"hold\0", NULL, NULL, NULL };

    if (!GetModuleFileNameW(NULL, Source, _countof(Source)) || (Slash = wcsrchr(Source, L'\\')) == NULL ||
        !GetSystemDirectoryW(SystemDir, _countof(SystemDir)))
    {
        return;
    }
    StringCchPrintfW(Listed, _countof(Listed), L"%ls\\%ls", SystemDir, ELEV_UIA_IMAGE);
    StringCchPrintfW(Second, _countof(Second), L"%ls\\%ls", SystemDir, ELEV_UIA_IMAGE2);
    StringCchPrintfW(RaImage, _countof(RaImage), L"%ls\\%ls", SystemDir, ELEV_UIA_RA_IMAGE);
    StringCchPrintfW(SubDir, _countof(SubDir), L"%ls\\%ls", SystemDir, ELEV_UIA_SUBDIR);
    StringCchPrintfW(SubImage, _countof(SubImage), L"%ls\\%ls", SubDir, ELEV_UIA_IMAGE);

    StringCchCopyW(Slash + 1, _countof(Source) - (Slash + 1 - Source), ELEV_UIA_IMAGE);
    StringCchCopyW(ProbeSrc, _countof(ProbeSrc), Source);
    if (!CopyFileW(ProbeSrc, Listed, FALSE))
    {
        skip("Cannot install the uiAccess probe from %ls: %lu\n", ProbeSrc, GetLastError());
        return;
    }
    CopyFileW(ProbeSrc, Second, FALSE);
    StringCchCopyW(Slash + 1, _countof(Source) - (Slash + 1 - Source), ELEV_UIA_RA_IMAGE);
    CopyFileW(Source, RaImage, FALSE);

    /* The test stands in for the servicing path, which is the only writer of the list */
    dwError = TilWriteEntry(ELEV_UIA_ENTRY, &UiEntry);
    ok(dwError == ERROR_SUCCESS, "Writing the uiAccess entry failed: %lu\n", dwError);
    if (dwError != ERROR_SUCCESS)
        goto Cleanup;
    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 5, &Previous, &HadValue))
    {
        skip("Cannot set the consent policy\n");
        goto Cleanup;
    }
    PolicySet = TRUE;

    ExitCode = RunAutoChild(Lua, "uia", Listed, &Prompted);
    ok(!Prompted && ExitCode == UIA_GRANTED,
       "Listed image: prompted %d, facts 0x%lx; expected 0x%x (1 UIAccess, 2 elevated, 4 limited type, 8 IL above "
       "medium, 10 IL medium, 20 privilege count changed, 40 exited 0, 80 group count changed, 100 token unreadable, "
       "200 write allowed, 1000+ the probe's exit code)\n", Prompted, ExitCode, (unsigned)UIA_GRANTED);

    /* A child the granted process starts keeps nothing of the grant */
    ExitCode = RunAutoChild(Lua, "uiachild", Listed, &Prompted);
    ok(!Prompted && ExitCode == UIA_GRANTED,
       "Child of a granted process: prompted %d, facts 0x%lx; expected 0x%x (probe exit 1 grant inherited, "
       "2 child IL above medium)\n", Prompted, ExitCode, (unsigned)UIA_GRANTED);

    /* The grant cannot be stolen: the token's object label is High, a duplicate made from a
     * Medium caller carries no UIAccess and no child started from it does either */
    ExitCode = RunAutoChild(Lua, "uiatheft", Listed, &Prompted);
    ok(!Prompted && ExitCode == UIA_THEFT_OK,
       "Stealing the grant: prompted %d, facts 0x%lx; expected 0x%x (1 label High, 2 duplicate clean or "
       "refused, 4 no UIAccess child, 8 duplicate denied, 10 adjust-default denied, 40 probe exited 0)\n",
       Prompted, ExitCode, (unsigned)UIA_THEFT_OK);

    /* An AppContainer made from the granted token is a sandbox: it never carries the grant */
    ExitCode = RunAutoChild(Lua, "uialowbox", Listed, &Prompted);
    ok(!Prompted && ExitCode == UIA_GRANTED,
       "Lowbox from the granted token: prompted %d, facts 0x%lx; expected 0x%x (probe exit 1 lowbox kept "
       "UIAccess, 4 not an AppContainer, 100 setup failed, 200 lowbox creation failed)\n",
       Prompted, ExitCode, (unsigned)UIA_GRANTED);

    /* Nothing the caller can write reaches the granted process: a DLL in the caller's current
     * directory, a variable of the caller and a PATH entry of the caller all stay out */
    {
        WCHAR WinDir[MAX_PATH], PlantDir[MAX_PATH], Plant[MAX_PATH], PlantSource[MAX_PATH];
        SECURITY_ATTRIBUTES Readable = { sizeof(Readable), NULL, FALSE };

        if (GetWindowsDirectoryW(WinDir, _countof(WinDir)) &&
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;OICI;GRGX;;;WD)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)", SDDL_REVISION_1,
                &Readable.lpSecurityDescriptor, NULL))
        {
            StringCchPrintfW(PlantDir, _countof(PlantDir), L"%ls\\Temp\\LntUIAPlant", WinDir);
            StringCchPrintfW(Plant, _countof(Plant), L"%ls\\lntplant.dll", PlantDir);
            StringCchPrintfW(PlantSource, _countof(PlantSource), L"%ls\\msimg32.dll", SystemDir);
            if ((CreateDirectoryW(PlantDir, &Readable) || GetLastError() == ERROR_ALREADY_EXISTS) &&
                CopyFileW(PlantSource, Plant, FALSE))
            {
                SetEnvironmentVariableW(L"LNT_UIA_PLANT", PlantDir);
                ExitCode = RunAutoChild(Lua, "uiacwd", Listed, &Prompted);
                ok(!Prompted && ExitCode == UIA_GRANTED,
                   "Planted cwd/DLL/PATH: prompted %d, facts 0x%lx; expected 0x%x (probe exit 2 planted DLL "
                   "loaded, 4 caller variable visible, 8 caller PATH entry visible)\n",
                   Prompted, ExitCode, (unsigned)UIA_GRANTED);
                SetEnvironmentVariableW(L"LNT_UIA_PLANT", NULL);
                DeleteFileW(Plant);
                RemoveDirectoryW(PlantDir);
            }
            else
            {
                skip("Cannot plant the DLL: %lu\n", GetLastError());
            }
            LocalFree(Readable.lpSecurityDescriptor);
        }
        else
        {
            skip("Cannot build the plant directory's descriptor\n");
        }
    }

    /* The shell route: CreateProcess sends the limited caller to the broker */
    {
        HANDLE hChild = NULL;

        if (StartChildAsync(Lua, "uiacp", NULL, Listed, &hChild))
        {
            WaitChild(hChild, 60000, &ExitCode);
            ok(ExitCode == ERROR_ELEVATION_REQUIRED,
               "CreateProcess from a limited caller: error %lu, expected ERROR_ELEVATION_REQUIRED\n", ExitCode);
        }
        else
        {
            ok(FALSE, "Starting the CreateProcess child failed: %lu\n", GetLastError());
        }
    }

    /* An elevated caller starts the image directly, without the grant (Win11 measured) */
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
    {
        if (GetTokenDword(hToken, TokenElevation, &Value) && Value != 0)
        {
            StringCchPrintfW(Control, _countof(Control), L"\"%ls\" hold", Listed);
            if (CreateProcessW(NULL, Control, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &StartupInfo,
                               &ProcessInfo))
            {
                ExitCode = 0xffffffff;
                if (WaitForSingleObject(ProcessInfo.hProcess, 30000) == WAIT_OBJECT_0)
                    GetExitCodeProcess(ProcessInfo.hProcess, &ExitCode);
                ok(ExitCode == 0, "Elevated caller, direct start: exit 0x%lx\n", ExitCode);
                CloseHandle(ProcessInfo.hThread);
                CloseHandle(ProcessInfo.hProcess);
            }
            else
            {
                ok(FALSE, "Elevated caller cannot start the probe: %lu\n", GetLastError());
            }
        }
        else
        {
            skip("The runner is not elevated; the direct-start row needs an elevated runner\n");
        }
        CloseHandle(hToken);
    }

    /* An image that is not listed is untrusted: the broker refuses it, it never starts */
    ExitCode = RunAutoChild(Lua, "uia", Second, &Prompted);
    ok(!Prompted && ExitCode == (ELEV_CHILD_UNEXPECTED | ERROR_CANCELLED),
       "Unlisted image: prompted %d, facts 0x%lx; expected the trust refusal 0x%x\n",
       Prompted, ExitCode, (unsigned)(ELEV_CHILD_UNEXPECTED | ERROR_CANCELLED));

    /* One byte more: the listed path, but not the listed content, so untrusted and refused */
    hFile = CreateFileW(Listed, FILE_APPEND_DATA, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile != INVALID_HANDLE_VALUE && WriteFile(hFile, &Byte, 1, &Written, NULL))
    {
        CloseHandle(hFile);
        ExitCode = RunAutoChild(Lua, "uia", Listed, &Prompted);
        ok(!Prompted && ExitCode == (ELEV_CHILD_UNEXPECTED | ERROR_CANCELLED),
           "One byte changed: prompted %d, facts 0x%lx; expected the trust refusal 0x%x\n",
           Prompted, ExitCode, (unsigned)(ELEV_CHILD_UNEXPECTED | ERROR_CANCELLED));
    }
    else
    {
        if (hFile != INVALID_HANDLE_VALUE)
            CloseHandle(hFile);
        skip("Cannot change the probe: %lu\n", GetLastError());
    }
    ok(CopyFileW(ProbeSrc, Listed, FALSE), "Restoring the probe failed: %lu\n", GetLastError());

    /* A byte-identical copy outside the listed path is not the listed file: the hash alone
     * never decides, so the copy is untrusted and refused, never granted */
    ExitCode = RunAutoChild(Lua, "uia", ProbeSrc, &Prompted);
    ok(!Prompted && ExitCode == (ELEV_CHILD_UNEXPECTED | ERROR_CANCELLED),
       "Byte-identical copy outside the listed path: prompted %d, facts 0x%lx; expected the trust refusal 0x%x\n",
       Prompted, ExitCode, (unsigned)(ELEV_CHILD_UNEXPECTED | ERROR_CANCELLED));

    /* A subdirectory of the system directory is a secure location too - until someone
     * loosens its ACL, after which the grant is withheld and the writer refuses new entries */
    if (CreateDirectoryW(SubDir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS)
    {
        if (CopyFileW(Listed, SubImage, FALSE))
        {
            SubEntry.Path = SubImage;
            dwError = TilWriteEntry(ELEV_UIA_SUB_ENTRY, &SubEntry);
            ok(dwError == ERROR_SUCCESS, "Writing the subdirectory entry failed: %lu\n", dwError);
            if (dwError == ERROR_SUCCESS)
            {
                ExitCode = RunAutoChild(Lua, "uia", SubImage, &Prompted);
                ok(!Prompted && ExitCode == UIA_GRANTED,
                   "Listed image in a secure subdirectory: prompted %d, facts 0x%lx; expected 0x%x\n",
                   Prompted, ExitCode, (unsigned)UIA_GRANTED);

                if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GWGR;;;BU)", SDDL_REVISION_1, &Loose, NULL) &&
                    SetFileSecurityW(SubDir, DACL_SECURITY_INFORMATION, Loose))
                {
                    ExitCode = RunAutoChild(Lua, "uia", SubImage, &Prompted);
                    ok(!Prompted && ExitCode == UIA_PLAIN,
                       "Directory loosened to Users: prompted %d, facts 0x%lx; expected 0x%x\n",
                       Prompted, ExitCode, (unsigned)UIA_PLAIN);

                    dwError = TilWriteEntry(ELEV_UIA_SUB_ENTRY, &SubEntry);
                    ok(dwError == ERROR_ACCESS_DENIED,
                       "Writing an entry into a user-writable directory: %lu, expected ERROR_ACCESS_DENIED\n", dwError);
                }
                else
                {
                    skip("Cannot loosen the subdirectory: %lu\n", GetLastError());
                }
                TilRemoveEntry(ELEV_UIA_SUB_ENTRY, NULL);
            }
            DeleteFileW(SubImage);
        }
        else
        {
            skip("Cannot copy the probe into the subdirectory: %lu\n", GetLastError());
        }
        RemoveDirectoryW(SubDir);
        LocalFree(Loose);
    }
    else
    {
        skip("Cannot create the subdirectory: %lu\n", GetLastError());
    }

    /* uiAccess with requireAdministrator is an elevation like any other: it prompts */
    if (GetFileAttributesW(RaImage) != INVALID_FILE_ATTRIBUTES)
        ExpectPrompt(Lua, "callapp", RaImage, "uiAccess with requireAdministrator");

    TestStandardUserUiAccess(Listed);

Cleanup:
    if (PolicySet)
        RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
    TilRemoveEntry(ELEV_UIA_ENTRY, NULL);
    DeleteFileW(Listed);
    DeleteFileW(Second);
    DeleteFileW(RaImage);
}

struct _PROMPT_TEXT_SEARCH
{
    PCWSTR Needle;
    BOOL Found;
};

static
BOOL
TextContainsNoCase(PCWSTR Text, PCWSTR Needle)
{
    SIZE_T NeedleChars = wcslen(Needle);

    for (; *Text != UNICODE_NULL; Text++)
    {
        if (_wcsnicmp(Text, Needle, NeedleChars) == 0)
            return TRUE;
    }
    return FALSE;
}

static
BOOL
CALLBACK
PromptTextProc(HWND hwnd, LPARAM lParam)
{
    struct _PROMPT_TEXT_SEARCH *Search = (struct _PROMPT_TEXT_SEARCH *)lParam;
    WCHAR Text[512];

    if (GetWindowTextW(hwnd, Text, _countof(Text)) > 0 && TextContainsNoCase(Text, Search->Needle))
    {
        Search->Found = TRUE;
        return FALSE;
    }
    return TRUE;
}

/* A copy of cmd.exe outside the system directories is never auto-approved: the broker prompts,
 * and the prompt names the planted full path, so what the user consents to is the file that runs */
static
void
TestPlantedConsentPath(HANDLE Lua)
{
    WCHAR Copy[MAX_PATH], SystemDir[MAX_PATH], CmdExe[MAX_PATH];
    struct _PROMPT_TEXT_SEARCH Search;
    HANDLE hChild;
    HWND hwndPrompt = NULL;
    DWORD Previous = 0, PreviousPsd = 0, ExitCode = 0xffffffff, Tick;
    BOOL HadValue = FALSE, HadPsd = FALSE, Shown = FALSE;
    PWSTR Slash;

    if (!GetModuleFileNameW(NULL, Copy, _countof(Copy)) || (Slash = wcsrchr(Copy, L'\\')) == NULL ||
        !GetSystemDirectoryW(SystemDir, _countof(SystemDir)))
    {
        return;
    }
    StringCchCopyW(Slash + 1, _countof(Copy) - (Slash + 1 - Copy), L"lntcmdcopy.exe");
    StringCchPrintfW(CmdExe, _countof(CmdExe), L"%ls\\cmd.exe", SystemDir);
    if (!CopyFileW(CmdExe, Copy, FALSE))
    {
        skip("Cannot plant the cmd.exe copy: %lu\n", GetLastError());
        return;
    }

    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 5, &Previous, &HadValue) ||
        !SetPolicyDword(L"PromptOnSecureDesktop", 0, &PreviousPsd, &HadPsd))
    {
        goto Cleanup;
    }

    if (!StartChildAsync(Lua, "callapp", NULL, Copy, &hChild))
        goto Cleanup;
    for (Tick = 0; Tick < 300 && WaitForSingleObject(hChild, 100) == WAIT_TIMEOUT; Tick++)
    {
        if (hwndPrompt == NULL)
            hwndPrompt = FindWindowW(NULL, ELEV_CONSENT_TITLE);
        if (hwndPrompt != NULL && !Shown)
        {
            Search.Needle = Copy;
            Search.Found = FALSE;
            EnumChildWindows(hwndPrompt, PromptTextProc, (LPARAM)&Search);
            Shown = Search.Found;
            PostMessageW(hwndPrompt, WM_CLOSE, 0, 0);
        }
    }
    WaitChild(hChild, 30000, &ExitCode);
    ok(Shown, "The consent prompt does not show the planted path %ls\n", Copy);
    ok(ExitCode == ERROR_CANCELLED, "Planted cmd.exe copy: exit 0x%lx; expected the closed prompt\n", ExitCode);

Cleanup:
    if (HadPsd)
        RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);
    if (HadValue)
        RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
    DeleteFileW(Copy);
}

/* A user with no administrator rights: never a silent start; the broker asks for an
 * administrator's credentials (ConsentPromptBehaviorUser 1 or 3), and closing that prompt refuses.
 * Policy 0 refuses at once with ERROR_ACCESS_DISABLED_BY_POLICY, as Windows does. */
static
void
TestStandardUserAuto(PCWSTR Listed)
{
    USER_INFO_1 User = { 0 };
    HANDLE Token = NULL;
    DWORD ExitCode, Mark = DesktopGrantCount, PreviousUser, PreviousPsd, Ignored;
    BOOL Prompted, HadUser, HadPsd, UserSet, IgnoredHad;

    /* 3 prompts for credentials on the desktop PromptOnSecureDesktop names, set to 0 here so that
     * only policy 1 can take the secure desktop */
    if (!SetPolicyDword(L"PromptOnSecureDesktop", 0, &PreviousPsd, &HadPsd))
    {
        skip("Cannot set PromptOnSecureDesktop\n");
        return;
    }
    UserSet = SetPolicyDword(L"ConsentPromptBehaviorUser", 3, &PreviousUser, &HadUser);
    if (!UserSet)
    {
        skip("Cannot set ConsentPromptBehaviorUser\n");
        RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);
        return;
    }
    NetUserDel(NULL, ELEV_STANDARD_USER);
    User.usri1_name = ELEV_STANDARD_USER;
    User.usri1_password = ELEV_TEST_PASSWORD;
    User.usri1_priv = USER_PRIV_USER;
    User.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
    if (NetUserAdd(NULL, 1, (LPBYTE)&User, NULL) != NERR_Success)
    {
        skip("The standard-user row needs a local user\n");
        RestorePolicyDword(L"ConsentPromptBehaviorUser", PreviousUser, HadUser);
        RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);
        return;
    }
    if (!LogonUserW(ELEV_STANDARD_USER, L".", ELEV_TEST_PASSWORD, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
                    &Token))
    {
        skip("Cannot log the standard user on: %lu\n", GetLastError());
    }
    else
    {
        ok(MoveTokenToOurSession(Token) && GrantConsoleDesktop(Token), "Granting the console desktop to the standard user failed: %lu\n", GetLastError());
        ExitCode = RunAutoChild(Token, "auto", Listed, &Prompted);
        ok(Prompted && ExitCode == ERROR_CANCELLED,
           "Standard user: prompted %d, exit 0x%lx; expected the closed credential prompt\n", Prompted, ExitCode);
        /* 1 is the secure-desktop variant: forced whatever PromptOnSecureDesktop says */
        if (SetPolicyDword(L"ConsentPromptBehaviorUser", 1, &Ignored, &IgnoredHad))
            ExpectSecurePrompt(Token, "auto", Listed, "Standard user, ConsentPromptBehaviorUser 1");
        else
            skip("Cannot set ConsentPromptBehaviorUser 1\n");
        if (SetPolicyDword(L"ConsentPromptBehaviorUser", 0, &Ignored, &IgnoredHad))
        {
            ExitCode = RunAutoChild(Token, "auto", Listed, &Prompted);
            ok(!Prompted && ExitCode == (ELEV_CHILD_UNEXPECTED | ERROR_ACCESS_DISABLED_BY_POLICY),
               "Standard user, ConsentPromptBehaviorUser 0: prompted %d, exit 0x%lx; expected the policy refusal\n",
               Prompted, ExitCode);
            /* The shell's runas must hand the same error to its caller, with no prompt. With UAC
             * off the policy does not apply: the shell runs the program, as Windows does. */
            ExitCode = RunAutoChild(Token, "shex", NULL, &Prompted);
            if (ShellSeesUacOn())
                ok(!Prompted && ExitCode == (ELEV_CHILD_UNEXPECTED | ERROR_ACCESS_DISABLED_BY_POLICY),
                   "Standard user, ConsentPromptBehaviorUser 0, runas: prompted %d, exit 0x%lx; expected the policy refusal\n",
                   Prompted, ExitCode);
            else
                ok(!Prompted && ExitCode == 0,
                   "Standard user, ConsentPromptBehaviorUser 0, runas with UAC off: prompted %d, exit 0x%lx; expected a plain run\n",
                   Prompted, ExitCode);
        }
        else
            skip("Cannot set ConsentPromptBehaviorUser 0\n");
        UndoConsoleDesktopGrants(Mark);
        CloseHandle(Token);
    }
    NetUserDel(NULL, ELEV_STANDARD_USER);
    RestorePolicyDword(L"ConsentPromptBehaviorUser", PreviousUser, HadUser);
    RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);
}

/* One owner per entry: the owner rewrites, nobody else replaces or removes; a package takes
 * over a setup (ownerless) entry only for the same file and without widening it */
static
void
TestOwnership(const TIL_ENTRY *Probe)
{
    static TIL_SNAPSHOT Owned;
    WCHAR Source[MAX_PATH], Other[MAX_PATH], SystemDir[MAX_PATH];
    TIL_ENTRY Entry;
    DWORD dwError;

    if (!ExpandEnvironmentStringsW(Probe->Path, Source, _countof(Source)) ||
        !GetSystemDirectoryW(SystemDir, _countof(SystemDir)))
        return;
    StringCchPrintfW(Other, _countof(Other), L"%ls\\lntautoelev2.exe", SystemDir);

    /* Owned entries */
    Entry = *Probe;
    Entry.Package = L"ln.owner.a";
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_SUCCESS, "Writing an owned entry failed: %lu\n", dwError);
    Entry.Package = L"ln.owner.b";
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_ALREADY_EXISTS, "Another package replacing the entry: %lu\n", dwError);
    Entry.Package = NULL;
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_ALREADY_EXISTS, "A write without a package over an owned entry: %lu\n", dwError);
    ok(TilReadEntry(L"lnt-owner-test", &Owned) == ERROR_SUCCESS && Owned.Present && !wcscmp(Owned.Package, L"ln.owner.a"),
       "The owner changed after a refused write\n");
    Entry.Package = L"ln.owner.a";
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_SUCCESS, "The owner rewriting its entry failed: %lu\n", dwError);
    dwError = TilRemoveEntry(L"lnt-owner-test", L"ln.owner.b");
    ok(dwError == ERROR_ACCESS_DENIED, "Another package removing the entry: %lu\n", dwError);
    dwError = TilRemoveEntry(L"lnt-owner-test", NULL);
    ok(dwError == ERROR_ACCESS_DENIED, "Removing an owned entry without a package: %lu\n", dwError);
    dwError = TilRemoveEntry(L"lnt-owner-test", L"ln.owner.a");
    ok(dwError == ERROR_SUCCESS, "The owner removing its entry failed: %lu\n", dwError);

    /* A setup (ownerless) entry */
    Entry = *Probe;
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_SUCCESS, "Writing a setup entry failed: %lu\n", dwError);
    dwError = TilRemoveEntry(L"lnt-owner-test", L"ln.owner.b");
    ok(dwError == ERROR_ACCESS_DENIED, "A package removing a setup entry: %lu\n", dwError);
    if (CopyFileW(Source, Other, FALSE))
    {
        Entry.Path = L"%SystemRoot%\\System32\\lntautoelev2.exe";
        Entry.Package = L"ln.owner.b";
        dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
        ok(dwError == ERROR_ALREADY_EXISTS, "Taking over a setup entry for another file: %lu\n", dwError);
        DeleteFileW(Other);
    }
    else
    {
        skip("Cannot copy the second image: %lu\n", GetLastError());
    }
    Entry = *Probe;
    Entry.Package = L"ln.owner.b";
    Entry.ArgumentRule = TIL_ARGS_ANY;
    Entry.Arguments = NULL;
    Entry.Audit = L"uac/til-audit/test.md";
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_ALREADY_EXISTS, "Taking over a setup entry with wider arguments: %lu\n", dwError);
    Entry = *Probe;
    Entry.Package = L"ln.owner.b";
    Entry.Roles = TIL_ROLE_AUTO_ELEVATE | TIL_ROLE_COM_AUTO_APPROVE;
    Entry.Clsids = L"{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}\0";
    Entry.Audit = L"uac/til-audit/test.md";
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_ALREADY_EXISTS, "Taking over a setup entry with another role: %lu\n", dwError);
    Entry = *Probe;
    Entry.Package = L"ln.owner.b";
    dwError = TilWriteEntry(L"lnt-owner-test", &Entry);
    ok(dwError == ERROR_SUCCESS, "Taking over a setup entry for the same file failed: %lu\n", dwError);
    ok(TilReadEntry(L"lnt-owner-test", &Owned) == ERROR_SUCCESS && Owned.Present && !wcscmp(Owned.Package, L"ln.owner.b"),
       "The updating package does not own the entry it took over\n");
    TilRemoveEntry(L"lnt-owner-test", L"ln.owner.b");
}

/* COM auto-approval is per class: the server entry only makes the image eligible */
static
void
TestComApproval(const TIL_ENTRY *Probe)
{
    static const WCHAR Clsid[] = L"{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}";
    static const WCHAR Cmstplua[] = L"{3E5FC7F9-9A51-4367-9063-A120244FBEC7}";
    TIL_COM_APPROVAL Approval = { L"lnt-com-server", L"uac/til-audit/probe-com.md", NULL };
    WCHAR Source[MAX_PATH];
    TIL_ENTRY Server;
    HANDLE hServer;
    BOOL Approved = TRUE, Listed = TRUE;
    DWORD dwError;

    Server = *Probe;
    Server.Roles = TIL_ROLE_COM_AUTO_APPROVE;
    Server.Audit = L"uac/til-audit/probe.md";
    Server.Clsids = L"{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}\0";
    Server.Package = NULL;
    dwError = TilWriteEntry(L"lnt-com-server", &Server);
    ok(dwError == ERROR_SUCCESS, "Writing the COM server entry failed: %lu\n", dwError);
    if (dwError != ERROR_SUCCESS || !ExpandEnvironmentStringsW(Probe->Path, Source, _countof(Source)))
        return;

    dwError = TilWriteComApproval(Cmstplua, &Approval);
    ok(dwError == ERROR_ACCESS_DENIED, "Approving CMSTPLUA: %lu\n", dwError);
    dwError = TilWriteComApproval(L"{11111111-2222-3333-4444-555555555555}", &Approval);
    ok(dwError == ERROR_ACCESS_DENIED, "Approving a class the server entry does not host: %lu\n", dwError);
    Approval.Audit = NULL;
    dwError = TilWriteComApproval(Clsid, &Approval);
    ok(dwError == ERROR_INVALID_PARAMETER, "Approving a class without an audit: %lu\n", dwError);
    Approval.Audit = L"uac/til-audit/probe-com.md";
    Approval.Component = ELEV_AUTO_ENTRY;
    dwError = TilWriteComApproval(Clsid, &Approval);
    ok(dwError == ERROR_ACCESS_DENIED, "Approving through an entry without the COM role: %lu\n", dwError);
    Approval.Component = L"lnt-com-server";
    Approval.Package = L"ln.owner.b";
    dwError = TilWriteComApproval(Clsid, &Approval);
    ok(dwError == ERROR_ACCESS_DENIED, "A package approving a class of a setup server entry: %lu\n", dwError);
    Approval.Package = NULL;
    dwError = TilWriteComApproval(Clsid, &Approval);
    ok(dwError == ERROR_SUCCESS, "Approving the class failed: %lu\n", dwError);

    hServer = CreateFileW(Source, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    ok(hServer != INVALID_HANDLE_VALUE, "Cannot open the server image: %lu\n", GetLastError());
    if (hServer != INVALID_HANDLE_VALUE)
    {
        dwError = TilCheckImage(hServer, Source, L"probe", TIL_ROLE_COM_AUTO_APPROVE, &Listed);
        ok(dwError == ERROR_INVALID_PARAMETER && !Listed, "The image role alone approved a class: %lu, %d\n", dwError, Listed);
        dwError = TilCheckComApproval(Clsid, hServer, Source, L"probe", &Approved);
        ok(dwError == ERROR_SUCCESS && Approved, "The approved class: %lu, %d\n", dwError, Approved);
        dwError = TilCheckComApproval(Cmstplua, hServer, Source, L"probe", &Approved);
        ok(dwError == ERROR_SUCCESS && !Approved, "CMSTPLUA: %lu, %d\n", dwError, Approved);
        dwError = TilCheckComApproval(Clsid, hServer, Source, L"other", &Approved);
        ok(dwError == ERROR_SUCCESS && !Approved, "The approved class with unlisted arguments: %lu, %d\n", dwError, Approved);

        /* A package taking over the setup server entry does not inherit the setup approval */
        Server.Package = L"ln.owner.b";
        dwError = TilWriteEntry(L"lnt-com-server", &Server);
        ok(dwError == ERROR_SUCCESS, "Taking over the setup server entry failed: %lu\n", dwError);
        dwError = TilCheckComApproval(Clsid, hServer, Source, L"probe", &Approved);
        ok(dwError == ERROR_SUCCESS && !Approved, "The setup approval on a package's server entry: %lu, %d\n",
           dwError, Approved);
        TilRemoveEntry(L"lnt-com-server", L"ln.owner.b");
        Server.Package = NULL;
        dwError = TilWriteEntry(L"lnt-com-server", &Server);
        ok(dwError == ERROR_SUCCESS, "Writing the setup server entry back failed: %lu\n", dwError);
        dwError = TilCheckComApproval(Clsid, hServer, Source, L"probe", &Approved);
        ok(dwError == ERROR_SUCCESS && Approved, "The setup approval with a setup server entry again: %lu, %d\n",
           dwError, Approved);

        /* Removing the server entry removes its owner's approvals; a new entry starts without them */
        dwError = TilRemoveEntry(L"lnt-com-server", NULL);
        ok(dwError == ERROR_SUCCESS, "Removing the setup server entry failed: %lu\n", dwError);
        dwError = TilWriteEntry(L"lnt-com-server", &Server);
        ok(dwError == ERROR_SUCCESS, "Writing a new setup server entry failed: %lu\n", dwError);
        dwError = TilCheckComApproval(Clsid, hServer, Source, L"probe", &Approved);
        ok(dwError == ERROR_SUCCESS && !Approved, "An approval that outlived its server entry: %lu, %d\n",
           dwError, Approved);
        dwError = TilWriteComApproval(Clsid, &Approval);
        ok(dwError == ERROR_SUCCESS, "Approving the class again failed: %lu\n", dwError);
    }

    dwError = TilRemoveComApproval(Clsid, L"ln.owner.b");
    ok(dwError == ERROR_ACCESS_DENIED, "A package removing a setup approval: %lu\n", dwError);
    dwError = TilRemoveComApproval(Clsid, NULL);
    ok(dwError == ERROR_SUCCESS, "Removing the approval failed: %lu\n", dwError);
    if (hServer != INVALID_HANDLE_VALUE)
    {
        dwError = TilCheckComApproval(Clsid, hServer, Source, L"probe", &Approved);
        ok(dwError == ERROR_SUCCESS && !Approved, "The removed approval: %lu, %d\n", dwError, Approved);
        CloseHandle(hServer);
    }
    TilRemoveEntry(L"lnt-com-server", NULL);
}

/* What the writer refuses: "any" arguments without an audit, a COM approval without its classes,
 * and a uiAccess image in a directory users can write */
static
void
TestWriterRules(const TIL_ENTRY *Probe)
{
    SECURITY_ATTRIBUTES Writable = { sizeof(Writable), NULL, FALSE };
    WCHAR WinDir[MAX_PATH], Dir[MAX_PATH], Image[MAX_PATH], Source[MAX_PATH];
    TIL_ENTRY Bad;
    DWORD dwError;

    Bad = *Probe;
    Bad.ArgumentRule = TIL_ARGS_ANY;
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_INVALID_PARAMETER, "\"any\" arguments without an audit: %lu\n", dwError);
    Bad = *Probe;
    Bad.Roles = TIL_ROLE_COM_AUTO_APPROVE;
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_INVALID_PARAMETER, "COM approval without classes: %lu\n", dwError);
    Bad.Clsids = L"{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}\0";
    Bad.Audit = NULL;
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_INVALID_PARAMETER, "COM approval without an audit: %lu\n", dwError);

    /* The built-in denylist holds with an audit and whatever the hash */
    Bad.Audit = L"uac/til-audit/probe.md";
    Bad.Clsids = L"{0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0}\0{3e5fc7f9-9a51-4367-9063-a120244fbec7}\0";
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_ACCESS_DENIED, "COM approval of CMSTPLUA: %lu\n", dwError);
    Bad = *Probe;
    Bad.Path = L"%SystemRoot%\\System32\\cmstp.exe";
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_ACCESS_DENIED, "autoElevate of cmstp.exe: %lu\n", dwError);
    Bad.Path = L"%SystemRoot%\\System32\\cmd.exe";
    Bad.Roles = TIL_ROLE_UI_ACCESS;
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_ACCESS_DENIED, "uiAccess of cmd.exe: %lu\n", dwError);
    Bad = *Probe;
    Bad.Path = L"%SystemRoot%\\System32\\dllhost.exe";
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_ACCESS_DENIED, "autoElevate of dllhost.exe: %lu\n", dwError);
    Bad = *Probe;
    Bad.Roles |= TIL_ROLE_COM_AUTO_APPROVE;
    Bad.Audit = L"uac/til-audit/probe.md";
    Bad.Clsids = L"0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0\0";
    dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
    ok(dwError == ERROR_INVALID_PARAMETER, "An unbraced class id: %lu\n", dwError);

    /* A renamed copy of an interpreter is caught by its version resource names */
    {
        WCHAR CmdPath[MAX_PATH], CopyPath[MAX_PATH];
        DWORD Ignored;

        if (ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\cmd.exe", CmdPath, _countof(CmdPath)) &&
            ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\lntcmdcopy.exe", CopyPath, _countof(CopyPath)) &&
            GetFileVersionInfoSizeW(CmdPath, &Ignored) != 0 && CopyFileW(CmdPath, CopyPath, FALSE))
        {
            Bad = *Probe;
            Bad.Path = L"%SystemRoot%\\System32\\lntcmdcopy.exe";
            dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
            ok(dwError == ERROR_ACCESS_DENIED, "autoElevate of a renamed cmd.exe: %lu\n", dwError);
            DeleteFileW(CopyPath);
        }
        else
        {
            skip("No versioned cmd.exe to copy: %lu\n", GetLastError());
        }
    }

    TestComApproval(Probe);

    /* Servicing's snapshot: absent is told apart from present, and a snapshot writes back as it was */
    {
        static TIL_SNAPSHOT Snapshot;
        TIL_ENTRY Back;

        dwError = TilReadEntry(L"lnt-no-such-entry", &Snapshot);
        ok(dwError == ERROR_SUCCESS && !Snapshot.Present, "Absent entry: %lu, present %d\n", dwError, Snapshot.Present);
        dwError = TilReadEntry(ELEV_AUTO_ENTRY, &Snapshot);
        ok(dwError == ERROR_SUCCESS && Snapshot.Present && Snapshot.Roles == Probe->Roles &&
           Snapshot.ArgumentRule == Probe->ArgumentRule && !wcscmp(Snapshot.Arguments, L"probe"),
           "Reading the probe entry: %lu, present %d, roles %lu, rule %lu\n", dwError, Snapshot.Present,
           Snapshot.Roles, Snapshot.ArgumentRule);
        if (dwError == ERROR_SUCCESS && Snapshot.Present)
        {
            TilEntryFromSnapshot(&Snapshot, &Back);
            dwError = TilWriteEntry(ELEV_AUTO_ENTRY, &Back);
            ok(dwError == ERROR_SUCCESS, "Writing the snapshot back failed: %lu\n", dwError);
        }
    }

    TestOwnership(Probe);

    if (!GetWindowsDirectoryW(WinDir, _countof(WinDir)) || !ExpandEnvironmentStringsW(Probe->Path, Source, _countof(Source)))
        return;
    trace("The system directory is %san administrator-only location\n", TilIsAdminOnlyLocation(Source) ? "" : "NOT ");
    StringCchPrintfW(Dir, _countof(Dir), L"%ls\\Temp\\LntUiaWritable", WinDir);
    StringCchPrintfW(Image, _countof(Image), L"%ls\\%ls", Dir, ELEV_AUTO_IMAGE);
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;BU)",
                                                             SDDL_REVISION_1, &Writable.lpSecurityDescriptor, NULL) &&
        (CreateDirectoryW(Dir, &Writable) || GetLastError() == ERROR_ALREADY_EXISTS) && CopyFileW(Source, Image, FALSE))
    {
        ok(!TilIsAdminOnlyLocation(Image), "A directory Users can write counts as administrator-only\n");
        Bad = *Probe;
        Bad.Path = Image;
        Bad.Roles = TIL_ROLE_UI_ACCESS;
        dwError = TilWriteEntry(L"lnt-writer-rule", &Bad);
        ok(dwError == ERROR_ACCESS_DENIED, "uiAccess image in a user-writable directory: %lu\n", dwError);
    }
    else
    {
        skip("Cannot create the user-writable directory: %lu\n", GetLastError());
    }
    TilRemoveEntry(L"lnt-writer-rule", NULL);
    DeleteFileW(Image);
    RemoveDirectoryW(Dir);
    LocalFree(Writable.lpSecurityDescriptor);
}

/* A user-writable directory on the machine PATH: a control run with the machine environment
 * loads the DLL planted there; the silently elevated probe does not */
static
void
TestMachinePathPlant(HANDLE Lua, PCWSTR Listed, PCWSTR PlantSource, SECURITY_ATTRIBUTES *Readable)
{
    static const WCHAR EnvKey[] = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";
    WCHAR WinDir[MAX_PATH], Dir[MAX_PATH], Plant[MAX_PATH], SystemDir[MAX_PATH], Control[2 * MAX_PATH];
    static WCHAR OldPath[8192], NewPath[8192 + MAX_PATH];
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo;
    DWORD Size = sizeof(OldPath) - sizeof(WCHAR), Type = REG_EXPAND_SZ, ExitCode = 0;
    PVOID Environment = NULL;
    HKEY hKey;

    if (!GetWindowsDirectoryW(WinDir, _countof(WinDir)) || !GetSystemDirectoryW(SystemDir, _countof(SystemDir)))
        return;
    StringCchPrintfW(Dir, _countof(Dir), L"%ls\\Temp\\LntPathPlant", WinDir);
    StringCchPrintfW(Plant, _countof(Plant), L"%ls\\lntplant.dll", Dir);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, EnvKey, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &hKey) != ERROR_SUCCESS)
    {
        skip("Cannot open the machine environment\n");
        return;
    }
    ZeroMemory(OldPath, sizeof(OldPath));
    if (RegQueryValueExW(hKey, L"Path", NULL, &Type, (LPBYTE)OldPath, &Size) != ERROR_SUCCESS ||
        (Type != REG_SZ && Type != REG_EXPAND_SZ) ||
        (!CreateDirectoryW(Dir, Readable) && GetLastError() != ERROR_ALREADY_EXISTS) ||
        !CopyFileW(PlantSource, Plant, FALSE))
    {
        skip("Cannot set up the machine PATH plant: %lu\n", GetLastError());
        RegCloseKey(hKey);
        return;
    }
    StringCchPrintfW(NewPath, _countof(NewPath), L"%ls;%ls", OldPath, Dir);
    if (RegSetValueExW(hKey, L"Path", 0, Type, (const BYTE *)NewPath, (DWORD)((wcslen(NewPath) + 1) * sizeof(WCHAR))) !=
        ERROR_SUCCESS)
    {
        skip("Cannot extend the machine PATH\n");
        goto Cleanup;
    }

    StringCchPrintfW(Control, _countof(Control), L"\"%ls\" probe", Listed);
    if (CreateEnvironmentBlock(&Environment, NULL, FALSE) &&
        CreateProcessW(Listed, Control, NULL, NULL, FALSE, CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, Environment,
                       SystemDir, &StartupInfo, &ProcessInfo))
    {
        WaitForSingleObject(ProcessInfo.hProcess, 30000);
        GetExitCodeProcess(ProcessInfo.hProcess, &ExitCode);
        CloseHandle(ProcessInfo.hThread);
        CloseHandle(ProcessInfo.hProcess);
    }
    if (Environment)
        DestroyEnvironmentBlock(Environment);
    if (!(ExitCode & 2))
        skip("Control run: the DLL on the machine PATH does not load (exit 0x%lx); the row is void\n", ExitCode);
    ExpectSilent(Lua, "auto", Listed, "User-writable directory on the machine PATH");

Cleanup:
    RegSetValueExW(hKey, L"Path", 0, Type, (const BYTE *)OldPath, (DWORD)((wcslen(OldPath) + 1) * sizeof(WCHAR)));
    RegCloseKey(hKey);
    DeleteFileW(Plant);
    RemoveDirectoryW(Dir);
}

/* autoElevate: a listed system component at policy 5 starts without a prompt. Every way of
 * naming or changing it that is not exactly the listed file, and policy 2, prompts. */
static
void
TestAutoElevation(HANDLE Lua)
{
    WCHAR Source[MAX_PATH], SystemDir[MAX_PATH], WinDir[MAX_PATH], Listed[MAX_PATH], Short[MAX_PATH];
    WCHAR PlantDir[MAX_PATH], Plant[MAX_PATH], PlantSource[MAX_PATH], Junction[MAX_PATH], Via[MAX_PATH];
    WCHAR MockRoot[MAX_PATH], MockDir[MAX_PATH], Mock[MAX_PATH], Control[2 * MAX_PATH];
    SECURITY_ATTRIBUTES Readable = { sizeof(Readable), NULL, FALSE };
    PSECURITY_DESCRIPTOR Loose = NULL;
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo;
    DWORD Previous = 0, PreviousPsd = 0, ExitCode = 0, Written, dwError, Ignored;
    BOOL HadValue = FALSE, HadPsd = FALSE, PolicySet = FALSE, PsdSet = FALSE, Mocked = FALSE, IgnoredHad;
    HANDLE hFile;
    HKEY hList, hEntry;
    PWSTR Slash;
    BYTE Byte = 0;
    static const TIL_ENTRY ProbeEntry = { L"%SystemRoot%\\System32\\" ELEV_AUTO_IMAGE, TIL_ROLE_AUTO_ELEVATE,
                                          TIL_ARGS_LISTED, L"probe\0", NULL, NULL, NULL };

    if (!GetModuleFileNameW(NULL, Source, _countof(Source)) || (Slash = wcsrchr(Source, L'\\')) == NULL ||
        !GetSystemDirectoryW(SystemDir, _countof(SystemDir)) || !GetWindowsDirectoryW(WinDir, _countof(WinDir)))
        return;
    StringCchCopyW(Slash + 1, _countof(Source) - (Slash + 1 - Source), L"appinfo_autoelev.exe");
    StringCchPrintfW(Listed, _countof(Listed), L"%ls\\%ls", SystemDir, ELEV_AUTO_IMAGE);
    StringCchPrintfW(PlantDir, _countof(PlantDir), L"%ls\\Temp\\LntPlant", WinDir);
    StringCchPrintfW(Plant, _countof(Plant), L"%ls\\lntplant.dll", PlantDir);
    StringCchPrintfW(PlantSource, _countof(PlantSource), L"%ls\\msimg32.dll", SystemDir);
    StringCchPrintfW(Junction, _countof(Junction), L"%ls\\Temp\\LntJunction", WinDir);
    StringCchPrintfW(Via, _countof(Via), L"%ls\\%ls", Junction, ELEV_AUTO_IMAGE);
    StringCchPrintfW(MockRoot, _countof(MockRoot), L"\\\\?\\%ls ", WinDir);
    StringCchPrintfW(MockDir, _countof(MockDir), L"%ls\\System32", MockRoot);
    StringCchPrintfW(Mock, _countof(Mock), L"%ls \\System32\\%ls", WinDir, ELEV_AUTO_IMAGE);

    if (!CopyFileW(Source, Listed, FALSE))
    {
        skip("Cannot install the autoElevate probe from %ls: %lu\n", Source, GetLastError());
        return;
    }
    /* The test stands in for the servicing path, which is the only writer of the list */
    dwError = TilWriteEntry(ELEV_AUTO_ENTRY, &ProbeEntry);
    ok(dwError == ERROR_SUCCESS, "Writing the trusted image entry failed: %lu\n", dwError);
    if (dwError != ERROR_SUCCESS)
        goto Cleanup;
    TestWriterRules(&ProbeEntry);

    /* A DLL the probe asks for, where a caller-chosen directory would find it */
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;OICI;GRGX;;;WD)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)",
                                                             SDDL_REVISION_1, &Readable.lpSecurityDescriptor, NULL) &&
        (CreateDirectoryW(PlantDir, &Readable) || GetLastError() == ERROR_ALREADY_EXISTS) &&
        CopyFileW(PlantSource, Plant, FALSE))
    {
        SetEnvironmentVariableW(L"LNT_PLANT_DIR", PlantDir);
        /* Control: started normally from there, the probe does load it */
        StringCchPrintfW(Control, _countof(Control), L"\"%ls\" probe", Listed);
        if (CreateProcessW(Listed, Control, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, PlantDir, &StartupInfo,
                           &ProcessInfo))
        {
            WaitForSingleObject(ProcessInfo.hProcess, 30000);
            GetExitCodeProcess(ProcessInfo.hProcess, &ExitCode);
            CloseHandle(ProcessInfo.hThread);
            CloseHandle(ProcessInfo.hProcess);
        }
        if (!(ExitCode & 2))
            skip("Control run: the planted DLL does not load from there either (exit 0x%lx); the plant check is void\n",
                 ExitCode);
    }
    else
    {
        skip("Cannot plant the DLL: %lu\n", GetLastError());
    }

    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 5, &Previous, &HadValue))
    {
        skip("Cannot set the consent policy\n");
        goto Cleanup;
    }
    PolicySet = TRUE;
    /* These rows are about which requests prompt, not where: keep the prompt findable here */
    PsdSet = SetPolicyDword(L"PromptOnSecureDesktop", 0, &PreviousPsd, &HadPsd);
    ok(PsdSet, "Cannot set PromptOnSecureDesktop\n");

    ExpectSilent(Lua, "auto", Listed, "Listed image, policy 5");
    TestMachinePathPlant(Lua, Listed, PlantSource, &Readable);
    ExpectPrompt(Lua, "autobad", Listed, "Disallowed argument");

    /* The bare-name hijack: the probe's own name planted in the caller's directory is found there
     * first, as CreateProcess would find it; outside the system directory it must prompt */
    StringCchPrintfW(Control, _countof(Control), L"%ls\\%ls", PlantDir, ELEV_AUTO_IMAGE);
    if (GetEnvironmentVariableW(L"LNT_PLANT_DIR", NULL, 0) != 0 && CopyFileW(Source, Control, FALSE))
    {
        ExpectPrompt(Lua, "auto", ELEV_AUTO_IMAGE, "Bare name planted in the caller's directory");
        DeleteFileW(Control);
    }
    else
        skip("Cannot plant the probe under its bare name: %lu\n", GetLastError());

    /* A caller directory named "x\semi;y" is one directory: split as a search list it would reach "x\semi",
     * and the image planted only there would be found */
    if (GetEnvironmentVariableW(L"LNT_PLANT_DIR", NULL, 0) != 0)
    {
        WCHAR Sibling[MAX_PATH], SemiDir[MAX_PATH], SiblingImage[MAX_PATH];
        BOOL Prompted;
        DWORD ExitCode;

        StringCchPrintfW(Sibling, _countof(Sibling), L"%ls\\semi", PlantDir);
        StringCchPrintfW(SemiDir, _countof(SemiDir), L"%ls\\semi;y", PlantDir);
        StringCchPrintfW(SiblingImage, _countof(SiblingImage), L"%ls\\lntsemi.exe", Sibling);
        if ((CreateDirectoryW(Sibling, &Readable) || GetLastError() == ERROR_ALREADY_EXISTS) &&
            (CreateDirectoryW(SemiDir, &Readable) || GetLastError() == ERROR_ALREADY_EXISTS) &&
            CopyFileW(Source, SiblingImage, FALSE))
        {
            SetEnvironmentVariableW(L"LNT_PLANT_DIR", SemiDir);
            ExitCode = RunAutoChild(Lua, "auto", L"lntsemi.exe", &Prompted);
            ok(!Prompted && ExitCode == (ELEV_CHILD_UNEXPECTED | ERROR_FILE_NOT_FOUND),
               "Caller directory containing ';': prompted %d, exit 0x%lx; expected the bare name not found\n",
               Prompted, ExitCode);
            SetEnvironmentVariableW(L"LNT_PLANT_DIR", PlantDir);
            DeleteFileW(SiblingImage);
        }
        else
            skip("Cannot set up the ';' directory: %lu\n", GetLastError());
        RemoveDirectoryW(SemiDir);
        RemoveDirectoryW(Sibling);
    }

    if (GetShortPathNameW(Listed, Short, _countof(Short)) && _wcsicmp(Short, Listed) != 0)
        ExpectPrompt(Lua, "auto", Short, "8.3 alias");
    else
        skip("The volume has no 8.3 alias for the probe\n");

    if (CreateJunction(Junction, SystemDir))
    {
        ExpectPrompt(Lua, "auto", Via, "Through a junction");
        RemoveDirectoryW(Junction);
    }
    else
    {
        skip("Cannot create a junction: %lu\n", GetLastError());
    }

    /* A mock "Windows " directory with a byte-identical copy: same hash, not the listed path */
    if ((CreateDirectoryW(MockRoot, &Readable) || GetLastError() == ERROR_ALREADY_EXISTS) &&
        (CreateDirectoryW(MockDir, &Readable) || GetLastError() == ERROR_ALREADY_EXISTS))
    {
        StringCchPrintfW(Control, _countof(Control), L"%ls\\%ls", MockDir, ELEV_AUTO_IMAGE);
        Mocked = CopyFileW(Listed, Control, FALSE);
    }
    if (Mocked)
        ExpectPrompt(Lua, "auto", Mock, "Mock directory with a trailing space");
    else
        skip("Cannot create the trailing-space mock directory: %lu\n", GetLastError());

    /* An entry whose key others may write makes the whole list untrusted */
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, TIL_KEY L"\\" ELEV_AUTO_ENTRY, 0, WRITE_DAC, &hEntry) == ERROR_SUCCESS)
    {
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;CI;KA;;;SY)(A;CI;KA;;;BU)", SDDL_REVISION_1,
                                                                 &Loose, NULL) &&
            RegSetKeySecurity(hEntry, DACL_SECURITY_INFORMATION, Loose) == ERROR_SUCCESS)
        {
            ExpectPrompt(Lua, "auto", Listed, "Entry writable by Users");
        }
        else
        {
            skip("Cannot loosen the entry: %lu\n", GetLastError());
        }
        RegCloseKey(hEntry);
        LocalFree(Loose);
        ok(TilRemoveEntry(ELEV_AUTO_ENTRY, NULL) == ERROR_SUCCESS, "Removing the loosened entry failed\n");
        ExpectPrompt(Lua, "auto", Listed, "Not on the list");
        dwError = TilWriteEntry(ELEV_AUTO_ENTRY, &ProbeEntry);
        ok(dwError == ERROR_SUCCESS, "Rewriting the entry failed: %lu\n", dwError);
    }

    /* One byte more: the listed path, but not the listed content */
    hFile = CreateFileW(Listed, FILE_APPEND_DATA, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile != INVALID_HANDLE_VALUE && WriteFile(hFile, &Byte, 1, &Written, NULL))
    {
        CloseHandle(hFile);
        ExpectPrompt(Lua, "auto", Listed, "One byte changed");
    }
    else
    {
        if (hFile != INVALID_HANDLE_VALUE)
            CloseHandle(hFile);
        skip("Cannot change the probe: %lu\n", GetLastError());
    }
    ok(CopyFileW(Source, Listed, FALSE), "Restoring the probe failed: %lu\n", GetLastError());

    /* Only policy 5 approves silently: a listed image prompts under every other value */
    SetPolicyDword(L"ConsentPromptBehaviorAdmin", 4, &Ignored, &IgnoredHad);
    ExpectPrompt(Lua, "auto", Listed, "Listed image, policy 4");
    SetPolicyDword(L"ConsentPromptBehaviorAdmin", 3, &Ignored, &IgnoredHad);
    ExpectPrompt(Lua, "auto", Listed, "Listed image, policy 3 (credentials)");
    /* "Always notify": the worst place for a silent approval; its prompt is always on the secure desktop */
    SetPolicyDword(L"ConsentPromptBehaviorAdmin", 2, &Ignored, &IgnoredHad);
    ExpectSecurePrompt(Lua, "auto", Listed, "Listed image, policy 2");

    TestStandardUserAuto(Listed);

Cleanup:
    if (PsdSet)
        RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);
    if (PolicySet)
        RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
    SetEnvironmentVariableW(L"LNT_PLANT_DIR", NULL);
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, TIL_KEY, 0, KEY_READ, &hList) == ERROR_SUCCESS)
    {
        RegCloseKey(hList);
        TilRemoveEntry(ELEV_AUTO_ENTRY, NULL);
    }
    StringCchPrintfW(Control, _countof(Control), L"%ls\\%ls", MockDir, ELEV_AUTO_IMAGE);
    DeleteFileW(Control);
    RemoveDirectoryW(MockDir);
    RemoveDirectoryW(MockRoot);
    RemoveDirectoryW(Junction);
    DeleteFileW(Plant);
    RemoveDirectoryW(PlantDir);
    DeleteFileW(Listed);
    LocalFree(Readable.lpSecurityDescriptor);
}

/* ConsentPromptBehaviorAdmin as Windows reads it: 1 and 3 ask the split admin for its own
 * password, 2, 4, 5 and an unknown value ask for consent; the broker shows both prompts. With
 * PromptOnSecureDesktop off, 1 and 2 still prompt on the secure desktop; the others on the
 * caller's. Every prompt is refused here, which gives ERROR_CANCELLED. */
static
void
TestAdminPolicyValues(HANDLE Lua)
{
    enum { CallerDesktop, SecureDesktop };
    static const struct { DWORD Value; int Expect; } Rows[] =
    {
        { 1, SecureDesktop }, { 2, SecureDesktop }, { 3, CallerDesktop }, { 4, CallerDesktop }, { 5, CallerDesktop },
        { 9, CallerDesktop }
    };
    DWORD Previous = 0, PreviousSecure = 0, Ignored, ExitCode, Tick, i;
    BOOL HadValue = FALSE, HadSecure = FALSE, Ret, Seen, Ended;
    HANDLE hChild;
    HWND hwndPrompt;

    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 5, &Previous, &HadValue))
    {
        skip("Cannot set the consent policy\n");
        return;
    }
    if (!SetPolicyDword(L"PromptOnSecureDesktop", 0, &PreviousSecure, &HadSecure))
    {
        skip("Cannot set the secure-desktop policy\n");
        RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
        return;
    }
    for (i = 0; i < _countof(Rows); i++)
    {
        BOOL Unused;

        SetPolicyDword(L"ConsentPromptBehaviorAdmin", Rows[i].Value, &Ignored, &Unused);
        hwndPrompt = NULL;
        Seen = FALSE;
        Ended = TRUE;
        Ret = StartChildAsync(Lua, "call", NULL, NULL, &hChild);
        ok(Ret, "Policy %lu: starting the child failed: %lu\n", Rows[i].Value, GetLastError());
        if (!Ret)
            continue;
        for (Tick = 0; Tick < 300 && !Seen; Tick++)
        {
            if (Rows[i].Expect == SecureDesktop)
                Seen = InputDesktopIsSecure();
            else
                Seen = (hwndPrompt = FindWindowW(NULL, ELEV_CONSENT_TITLE)) != NULL;
            if (!Seen)
            {
                if (WaitForSingleObject(hChild, 0) == WAIT_OBJECT_0)
                    break;
                Sleep(100);
            }
        }
        if (Rows[i].Expect == SecureDesktop)
        {
            /* Give consent.exe time to start on the held desktop, then refuse through it */
            for (Tick = 0, Ended = FALSE; Seen && Tick < 100 && !(Ended = EndConsentProcess()); Tick++)
                Sleep(100);
        }
        else if (hwndPrompt != NULL)
        {
            ok(!InputDesktopIsSecure(), "Policy %lu: the caller-desktop prompt switched desktops\n", Rows[i].Value);
            PostMessageW(hwndPrompt, WM_CLOSE, 0, 0);
        }
        WaitChild(hChild, 30000, &ExitCode);
        ok(Seen && Ended && ExitCode == ERROR_CANCELLED, "Policy %lu: %s prompt seen %d, consent.exe ended %d, error %lu\n", Rows[i].Value,
           Rows[i].Expect == SecureDesktop ? "secure-desktop" : "caller-desktop", Seen, Ended, ExitCode);
    }
    RestorePolicyDword(L"PromptOnSecureDesktop", PreviousSecure, HadSecure);
    RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);
}

/* SeTcb + a local user: a real pair (LUA token of one logon linked to the full token of
 * another), policy 0 so no dialog is needed, and the elevated start itself. */
/* LNT_ELEVATION_ONLY=inbox: only the in-box rows after the paired-caller setup (a short VM leg) */
static
BOOL
InboxOnly(void)
{
    WCHAR Value[16];
    DWORD Length = GetEnvironmentVariableW(L"LNT_ELEVATION_ONLY", Value, _countof(Value));

    return Length > 0 && Length < _countof(Value) && !_wcsicmp(Value, L"inbox");
}

/* The in-box row OrosiUpdateSvc writes from til-inbox.inf (uac/til-audit/msconfig-console.md) */
#define ELEV_INBOX_JOURNAL L"Orosi\\Servicing\\journal\\til-operations.jsonl"

static
BOOL
InboxJournalHas(PCSTR Id, PCSTR Phase)
{
    WCHAR Path[MAX_PATH];
    CHAR IdText[96], PhaseText[64], *Data, *Line, *Next;
    HANDLE hFile;
    DWORD Size, Read;
    BOOL Found = FALSE;

    if (!GetSystemWindowsDirectoryW(Path, _countof(Path)) || wcslen(Path) < 3)
        return FALSE;
    Path[3] = UNICODE_NULL;
    StringCchCatW(Path, _countof(Path), ELEV_INBOX_JOURNAL);
    hFile = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return FALSE;
    Size = GetFileSize(hFile, NULL);
    Data = (Size != INVALID_FILE_SIZE && Size < 4 * 1024 * 1024) ? HeapAlloc(GetProcessHeap(), 0, Size + 1) : NULL;
    if (Data != NULL && ReadFile(hFile, Data, Size, &Read, NULL))
    {
        Data[Read] = '\0';
        StringCchPrintfA(IdText, _countof(IdText), "\"id\":\"%s\"", Id);
        StringCchPrintfA(PhaseText, _countof(PhaseText), "\"phase\":\"%s\"", Phase);
        for (Line = Data; Line != NULL && !Found; Line = Next)
        {
            Next = strchr(Line, '\n');
            if (Next != NULL)
                *Next++ = '\0';
            Found = strstr(Line, "\"verb\":\"inbox\"") && strstr(Line, IdText) && strstr(Line, PhaseText);
        }
    }
    if (Data != NULL)
        HeapFree(GetProcessHeap(), 0, Data);
    CloseHandle(hFile);
    return Found;
}

/* Stop and start OrosiUpdateSvc so it applies til-inbox.inf again */
static
BOOL
RestartUpdateService(VOID)
{
    SC_HANDLE hManager, hService;
    SERVICE_STATUS Status;
    DWORD Tick;
    BOOL Running = FALSE;

    hManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hManager == NULL)
        return FALSE;
    hService = OpenServiceW(hManager, L"OrosiUpdateSvc", SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (hService != NULL)
    {
        ControlService(hService, SERVICE_CONTROL_STOP, &Status);
        for (Tick = 0; Tick < 100 && QueryServiceStatus(hService, &Status) && Status.dwCurrentState != SERVICE_STOPPED; Tick++)
            Sleep(100);
        if (StartServiceW(hService, 0, NULL))
        {
            for (Tick = 0; Tick < 100 && QueryServiceStatus(hService, &Status) && Status.dwCurrentState != SERVICE_RUNNING; Tick++)
                Sleep(100);
            Running = Status.dwCurrentState == SERVICE_RUNNING;
            Sleep(1000); /* the rows are applied right after SERVICE_RUNNING */
        }
        CloseServiceHandle(hService);
    }
    CloseServiceHandle(hManager);
    return Running;
}

static
void
TestInboxStandardUser(PCWSTR Image)
{
    USER_INFO_1 User = { 0 };
    HANDLE Token = NULL;
    DWORD ExitCode;
    BOOL Prompted;

    NetUserDel(NULL, ELEV_STANDARD_USER);
    User.usri1_name = ELEV_STANDARD_USER;
    User.usri1_password = ELEV_TEST_PASSWORD;
    User.usri1_priv = USER_PRIV_USER;
    User.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
    if (NetUserAdd(NULL, 1, (LPBYTE)&User, NULL) != NERR_Success)
    {
        skip("The msconfig standard-user row needs a local user\n");
        return;
    }
    if (LogonUserW(ELEV_STANDARD_USER, L".", ELEV_TEST_PASSWORD, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &Token))
    {
        ok(MoveTokenToOurSession(Token) && GrantConsoleDesktop(Token), "Granting the console desktop to the standard user failed: %lu\n", GetLastError());
        ExitCode = RunAutoChild(Token, "inbox", Image, &Prompted);
        ok(ExitCode == ERROR_ELEVATION_REQUIRED || (Prompted && ExitCode == ERROR_CANCELLED),
           "msconfig, standard user: prompted %d, exit 0x%lx; expected 740 or the closed credential prompt, never silent\n", Prompted, ExitCode);
        CloseHandle(Token);
    }
    else
    {
        skip("Cannot log the standard user on: %lu\n", GetLastError());
    }
    NetUserDel(NULL, ELEV_STANDARD_USER);
}

static
void
TestInboxMsconfig(HANDLE Lua)
{
    static const CHAR Tamper[] = "lnttamper = %SystemRoot%\\System32\\msconfig.exe,"
        "0000000000000000000000000000000000000000000000000000000000000000,1,0,uac/til-audit/msconfig-console.md\r\n";
    WCHAR Image[MAX_PATH], Inf[MAX_PATH], Copy[MAX_PATH];
    CHAR Hex[TIL_HASH_SIZE * 2 + 1], PathRows[1024];
    TIL_SNAPSHOT Snapshot;
    UINT i;
    DWORD Previous = 0, PreviousPsd = 0, PreviousUser = 0, Ignored, ExitCode, Size = 0, Written;
    BOOL HadValue = FALSE, HadPsd = FALSE, HadUser = FALSE, IgnoredHad, Prompted;
    HANDLE hFile;
    BYTE *Original = NULL;

    if (!GetSystemDirectoryW(Image, _countof(Image)) || !GetSystemWindowsDirectoryW(Inf, _countof(Inf)))
        return;
    StringCchCatW(Image, _countof(Image), L"\\msconfig.exe");
    StringCchCatW(Inf, _countof(Inf), L"\\inf\\til-inbox.inf");

    ZeroMemory(&Snapshot, sizeof(Snapshot));
    ok(TilReadEntry(L"msconfig", &Snapshot) == ERROR_SUCCESS && Snapshot.Present && Snapshot.Roles == TIL_ROLE_AUTO_ELEVATE &&
       Snapshot.ArgumentRule == TIL_ARGS_NONE, "In-box msconfig entry: present %d, roles %lu, rule %lu; expected autoElevate, rule none\n",
       Snapshot.Present, Snapshot.Roles, Snapshot.ArgumentRule);
    ok(InboxJournalHas("msconfig", "written") || InboxJournalHas("msconfig", "present"),
       "The service journal has no inbox row for msconfig\n");
    for (i = 0; i < TIL_HASH_SIZE; i++)
        StringCchPrintfA(Hex + 2 * i, 3, "%02x", Snapshot.Sha256[i]);
    /* Path rows: the real msconfig hash, but a copy outside System32 or a ".." path; both refused before the write */
    if (GetSystemWindowsDirectoryW(Copy, _countof(Copy)) < 3)
        Copy[0] = 0;
    Copy[2] = 0; /* the system drive root, writable by users */
    StringCchCatW(Copy, _countof(Copy), L"\\lntpath.exe");
    CopyFileW(Image, Copy, FALSE);
    StringCchPrintfA(PathRows, _countof(PathRows),
        "lntpath = %ls,%s,1,0,uac/til-audit/msconfig-console.md\r\n"
        "lntdots = %%SystemRoot%%\\System32\\..\\System32\\msconfig.exe,%s,1,0,uac/til-audit/msconfig-console.md\r\n",
        Copy, Hex, Hex);

    /* The prompt rows look for the consent window on this desktop, as the other autoElevate rows do */
    if (!SetPolicyDword(L"PromptOnSecureDesktop", 0, &PreviousPsd, &HadPsd))
    {
        skip("Cannot set PromptOnSecureDesktop\n");
        return;
    }
    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 5, &Previous, &HadValue))
    {
        skip("Cannot set ConsentPromptBehaviorAdmin\n");
        RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);
        return;
    }
    ExitCode = RunAutoChild(Lua, "inbox", Image, &Prompted);
    ok(!Prompted && ExitCode == 0, "msconfig, split admin, policy 5: prompted %d, exit 0x%lx; expected a silent elevated start\n", Prompted, ExitCode);
    ExpectPrompt(Lua, "inboxarg", Image, "msconfig with an argument (rule none), policy 5");
    if (SetPolicyDword(L"ConsentPromptBehaviorAdmin", 2, &Ignored, &IgnoredHad))
        ExpectSecurePrompt(Lua, "inbox", Image, "msconfig, policy 2 (always the secure desktop)");
    else
        skip("Cannot set ConsentPromptBehaviorAdmin 2\n");
    RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);

    /* 3: the standard user gets the credential prompt, as on Windows */
    if (SetPolicyDword(L"ConsentPromptBehaviorUser", 3, &PreviousUser, &HadUser))
    {
        TestInboxStandardUser(Image);
        RestorePolicyDword(L"ConsentPromptBehaviorUser", PreviousUser, HadUser);
    }
    else
        skip("Cannot set ConsentPromptBehaviorUser\n");
    RestorePolicyDword(L"PromptOnSecureDesktop", PreviousPsd, HadPsd);

    /* Tamper row: a row whose hash does not match the installed file gets no entry and is journaled */
    hFile = CreateFileW(Inf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile != INVALID_HANDLE_VALUE)
    {
        Size = GetFileSize(hFile, NULL);
        Original = (Size != INVALID_FILE_SIZE && Size < 65536) ? HeapAlloc(GetProcessHeap(), 0, Size) : NULL;
        if (Original != NULL && !ReadFile(hFile, Original, Size, &Written, NULL))
        {
            HeapFree(GetProcessHeap(), 0, Original);
            Original = NULL;
        }
        CloseHandle(hFile);
    }
    if (Original == NULL)
    {
        skip("Cannot read %ls\n", Inf);
        return;
    }
    hFile = CreateFileW(Inf, FILE_APPEND_DATA, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile != INVALID_HANDLE_VALUE && WriteFile(hFile, Tamper, sizeof(Tamper) - 1, &Written, NULL) &&
        WriteFile(hFile, PathRows, (DWORD)strlen(PathRows), &Written, NULL))
    {
        CloseHandle(hFile);
        ok(RestartUpdateService(), "OrosiUpdateSvc did not restart\n");
        ZeroMemory(&Snapshot, sizeof(Snapshot));
        TilReadEntry(L"lnttamper", &Snapshot);
        ok(!Snapshot.Present, "A tampered in-box row (hash mismatch) produced an entry\n");
        ok(InboxJournalHas("lnttamper", "hash-mismatch"), "The tampered row is not journaled as hash-mismatch\n");
        ZeroMemory(&Snapshot, sizeof(Snapshot));
        TilReadEntry(L"lntpath", &Snapshot);
        ok(!Snapshot.Present, "A row outside System32 with a matching hash produced an entry\n");
        ok(InboxJournalHas("lntpath", "path-refused"), "The row outside System32 is not journaled as path-refused\n");
        ZeroMemory(&Snapshot, sizeof(Snapshot));
        TilReadEntry(L"lntdots", &Snapshot);
        ok(!Snapshot.Present && InboxJournalHas("lntdots", "path-refused"), "The \"..\" row: present %d; expected no entry, journaled path-refused\n", Snapshot.Present);
    }
    else
    {
        if (hFile != INVALID_HANDLE_VALUE)
            CloseHandle(hFile);
        skip("Cannot append to %ls: %lu\n", Inf, GetLastError());
    }
    hFile = CreateFileW(Inf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    ok(hFile != INVALID_HANDLE_VALUE && WriteFile(hFile, Original, Size, &Written, NULL) && Written == Size, "Restoring %ls failed\n", Inf);
    if (hFile != INVALID_HANDLE_VALUE)
        CloseHandle(hFile);
    HeapFree(GetProcessHeap(), 0, Original);
    RestartUpdateService();
}

static
void
TestPairedCaller(void)
{
    USER_INFO_1 User = { 0 };
    LOCALGROUP_MEMBERS_INFO_3 Member;
    NET_API_STATUS NetStatus;
    HANDLE T1 = NULL, T2 = NULL, Lua2 = NULL, Imp = NULL;
    TOKEN_LINKED_TOKEN Link;
    PROFILEINFOW Profile = { sizeof(Profile) };
    BYTE UserBuffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    PWSTR SidString = NULL;
    DWORD ExitCode, Previous = 0, Value, Length;
    BOOL HadValue = FALSE, Ret, Refused = FALSE;

    NetUserDel(NULL, ELEV_TEST_USER);
    User.usri1_name = ELEV_TEST_USER;
    User.usri1_password = ELEV_TEST_PASSWORD;
    User.usri1_priv = USER_PRIV_USER;
    User.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
    if (NetUserAdd(NULL, 1, (LPBYTE)&User, NULL) != NERR_Success)
    {
        skip("The paired-caller checks need a local user\n");
        return;
    }
    /* The elevated side must really be an administrator */
    Member.lgrmi3_domainandname = ELEV_TEST_USER;
    NetStatus = NetLocalGroupAddMembers(NULL, L"Administrators", 3, (LPBYTE)&Member, 1);
    if (NetStatus != NERR_Success)
    {
        skip("Cannot make the test user an administrator: %lu\n", NetStatus);
        goto Cleanup;
    }

    Ret = LogonUserW(ELEV_TEST_USER, L".", ELEV_TEST_PASSWORD, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &T1) &&
          LogonUserW(ELEV_TEST_USER, L".", ELEV_TEST_PASSWORD, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &T2);
    ok(Ret, "Logging the test user on failed: %lu\n", GetLastError());
    if (!Ret)
        goto Cleanup;
    if (GetTokenDword(T2, TokenElevationType, &Value) && Value == TokenElevationTypeLimited)
    {
        /* EnableLUA=1: the logon already came as a pair; its limited side is the caller */
        trace("The logon is split already; using the pair LSA built\n");
        Lua2 = T2;
        T2 = NULL;
    }
    else
    {
        /* The broker refuses a pair it could not have seen made: UAC off at boot */
        Refused = !UacOnThisBoot();
        Ret = CreateRestrictedToken(T2, LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &Lua2);
        ok(Ret, "CreateRestrictedToken(LUA_TOKEN) failed: %lu\n", GetLastError());
        if (!Ret)
            goto Cleanup;
        Link.LinkedToken = T1;
        Ret = SetTokenInformation(Lua2, TokenLinkedToken, &Link, sizeof(Link));
        ok(Ret, "Linking the pair failed: %lu\n", GetLastError());
        if (!Ret)
            goto Cleanup;
    }

    Ret = MoveTokenToOurSession(T1) && MoveTokenToOurSession(Lua2) && GrantConsoleDesktop(T1) &&
          GrantConsoleDesktop(Lua2);
    ok(Ret, "Granting the console desktop to the test logons failed: %lu\n", GetLastError());
    if (!Ret)
        goto Cleanup;

    /* Winlogon loads an interactive logon's profile; the elevated start's environment reads it */
    if (GetTokenInformation(T1, TokenUser, UserBuffer, sizeof(UserBuffer), &Length))
        ConvertSidToStringSidW(((PTOKEN_USER)UserBuffer)->User.Sid, &SidString);
    Profile.lpUserName = (LPWSTR)ELEV_TEST_USER;
    Profile.dwFlags = PI_NOUI;
    Ret = LoadUserProfileW(T1, &Profile);
    ok(Ret, "Loading the test user's profile failed: %lu\n", GetLastError());
    if (!Ret)
        goto Cleanup;

    if (!SetPolicyDword(L"ConsentPromptBehaviorAdmin", 0, &Previous, &HadValue))
    {
        skip("Cannot set the lab consent policy\n");
        goto Cleanup;
    }

    /* The limited side gets its program started with the elevated token */
    Ret = StartChild(Lua2, "elev", NULL, &ExitCode);
    ok(Ret, "Starting the limited child failed: %lu\n", GetLastError());
    if (Refused)
        ok(Ret && ExitCode == (ELEV_CHILD_UNEXPECTED | ERROR_ACCESS_DENIED),
           "UAC off at boot, caller-built pair: 0x%lx; expected the broker's refusal (access denied)\n", ExitCode);
    else
        ok(Ret && ExitCode == 0, "Elevated start failures: 0x%lx (1 no handle, 2 thread handle, 4 WriteProcessMemory allowed, "
           "8 not elevated, 10 token not readable, 20 no exit, 40 caller environment visible, 80 subst image accepted, "
           "100 control run blind to the variable, 10000000+err broker error)\n", ExitCode);

    /* A thread impersonating the other logon of the same user is refused */
    if (DuplicateTokenEx(T1, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &Imp))
    {
        Ret = StartChild(Lua2, "imp", Imp, &ExitCode);
        ok(Ret && (ExitCode == ERROR_ACCESS_DENIED || ExitCode == ELEV_CHILD_PIPE_DENIED),
           "Impersonating caller: ret %d, error %lu\n", Ret, ExitCode);
    }

    /* The shell starts the stopped service for a limited caller (no RPC trigger fires yet) */
    if (!LimitedMayStartAppInfo(Lua2))
    {
        skip("The service DACL does not let this limited caller start the service (no Interactive SID?)\n");
    }
    else if (StopAppInfo())
    {
        Ret = StartChild(Lua2, "shex", NULL, &ExitCode);
        ok(Ret && ExitCode == (Refused ? (ELEV_CHILD_UNEXPECTED | ERROR_ACCESS_DENIED) : 0),
           "runas with the service stopped: ret %d, 0x%lx\n", Ret, ExitCode);
        ok(QueryAppInfoState() == SERVICE_RUNNING, "The service was not started on demand\n");
        StartAppInfo();
    }
    else
    {
        skip("Cannot stop the Application Information service\n");
    }

    RestorePolicyDword(L"ConsentPromptBehaviorAdmin", Previous, HadValue);

    if (Refused)
    {
        skip("UAC was off at boot: the prompt rows need a split the broker accepts\n");
        goto Cleanup;
    }
    if (!InboxOnly())
    {
        TestOpenPrompt(Lua2);
        TestAdminPolicyValues(Lua2);
        TestAutoElevation(Lua2);
    }
    TestInboxMsconfig(Lua2);
    if (!InboxOnly())
    {
        TestUiAccess(Lua2);
        TestPlantedConsentPath(Lua2);
        TestForcedSecureDesktop(Lua2);
    }

Cleanup:
    UndoConsoleDesktopGrants(0);
    if (Profile.hProfile) UnloadUserProfile(T1, Profile.hProfile);
    if (Imp) CloseHandle(Imp);
    if (Lua2) CloseHandle(Lua2);
    if (T2) CloseHandle(T2);
    if (T1) CloseHandle(T1);
    NetUserDel(NULL, ELEV_TEST_USER);
    /* The suite creates ELEV_TEST_USER itself, so any profile of it is ours to delete */
    if (SidString)
    {
        DeleteProfileW(SidString, NULL, NULL);
        LocalFree(SidString);
    }
}

/* The registration Windows 11 26100 ships, apart from what LiberNT has no counterpart for
 * (ProfSvc, service SIDs, Windows' own interface triggers) */
static
void
TestRegistration(void)
{
    static const PCWSTR Privileges[] =
    {
        L"SeAssignPrimaryTokenPrivilege", L"SeIncreaseQuotaPrivilege", L"SeTcbPrivilege", L"SeBackupPrivilege",
        L"SeRestorePrivilege", L"SeDebugPrivilege", L"SeAuditPrivilege", L"SeChangeNotifyPrivilege",
        L"SeImpersonatePrivilege", L"SeCreatePermanentPrivilege", L"SeLoadDriverPrivilege", L"SeSystemEnvironmentPrivilege"
    };
    static const GUID RpcInterfaceEvent = { 0xbc90d167, 0x9470, 0x4139, { 0xa9, 0xba, 0xbe, 0x0b, 0xbb, 0xf5, 0xb7, 0x4d } };
    static const WCHAR Win11Dacl[] = L"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
                                     L"(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CR;;;AU)";
    /* The SCM interface takes at most 8 KB per query (RPC_X_BAD_STUB_DATA above that) */
    static BYTE Buffer[8192];
    LPQUERY_SERVICE_CONFIGW Config = (LPQUERY_SERVICE_CONFIGW)Buffer;
    LPSERVICE_REQUIRED_PRIVILEGES_INFOW Required = (LPSERVICE_REQUIRED_PRIVILEGES_INFOW)Buffer;
    PSERVICE_TRIGGER_INFO Triggers = (PSERVICE_TRIGGER_INFO)Buffer;
    PSECURITY_DESCRIPTOR Expected = NULL;
    LPWSTR Have = NULL, Want = NULL;
    SC_HANDLE hManager, hService;
    DWORD Needed, Count, i, j;
    BOOL Found;
    PCWSTR Item;

    hManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    hService = hManager ? OpenServiceW(hManager, L"Appinfo", SERVICE_QUERY_CONFIG | READ_CONTROL) : NULL;
    if (hService == NULL)
    {
        skip("Cannot open the Application Information service: %lu\n", GetLastError());
        if (hManager)
            CloseServiceHandle(hManager);
        return;
    }

    ok(QueryServiceConfigW(hService, Config, sizeof(Buffer), &Needed), "QueryServiceConfig failed: %lu\n", GetLastError());
    ok(Config->dwServiceType == SERVICE_WIN32_SHARE_PROCESS, "Type 0x%lx\n", Config->dwServiceType);
    ok(Config->dwStartType == SERVICE_DEMAND_START, "Start %lu, expected demand start\n", Config->dwStartType);
    ok(Config->dwErrorControl == SERVICE_ERROR_NORMAL, "ErrorControl %lu\n", Config->dwErrorControl);
    ok(Config->lpServiceStartName && !_wcsicmp(Config->lpServiceStartName, L"LocalSystem"), "Account %s\n",
       wine_dbgstr_w(Config->lpServiceStartName));
    /* Orosi hosts Appinfo in its own svchost group; Windows 11 shares netsvcs and isolates by service SID. */
    ok(Config->lpBinaryPathName && wcsstr(Config->lpBinaryPathName, L"svchost.exe -k appinfo") != NULL, "Image %s\n",
       wine_dbgstr_w(Config->lpBinaryPathName));

    ZeroMemory(Buffer, sizeof(Buffer));
    ok(QueryServiceConfig2W(hService, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, Buffer, sizeof(Buffer), &Needed),
       "Querying the privileges failed: %lu\n", GetLastError());
    for (Count = 0, Item = Required->pmszRequiredPrivileges; Item && *Item; Item += wcslen(Item) + 1)
        Count++;
    ok(Count == _countof(Privileges), "%lu required privileges, expected %u\n", Count, (unsigned)_countof(Privileges));
    for (i = 0; i < _countof(Privileges); i++)
    {
        for (Found = FALSE, Item = Required->pmszRequiredPrivileges; !Found && Item && *Item; Item += wcslen(Item) + 1)
            Found = !_wcsicmp(Item, Privileges[i]);
        ok(Found, "%ls is not required\n", Privileges[i]);
    }

    /* The group hosts Appinfo alone, so the hosting process is Appinfo's own */
    {
        static const WCHAR Expected[] = L"Appinfo\0";
        HKEY hGroups;
        LONG Error;
        DWORD Type = 0, Size = sizeof(Buffer);

        ZeroMemory(Buffer, sizeof(Buffer));
        Error = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SvcHost", 0, KEY_QUERY_VALUE, &hGroups);
        ok(Error == ERROR_SUCCESS, "Cannot open the svchost group list: %lu\n", Error);
        if (Error == ERROR_SUCCESS)
        {
            Error = RegQueryValueExW(hGroups, L"appinfo", NULL, &Type, Buffer, &Size);
            ok(Error == ERROR_SUCCESS, "No appinfo group: %lu\n", Error);
            ok(Type == REG_MULTI_SZ, "appinfo group type %lu\n", Type);
            ok(Size == sizeof(Expected) && !memcmp(Buffer, Expected, sizeof(Expected)), "appinfo group is %s, expected Appinfo alone\n",
               wine_dbgstr_w((PCWSTR)Buffer));
            RegCloseKey(hGroups);
        }
    }

    /* Started over RPC by its own interface, as Windows' Appinfo is by its interfaces */
    ZeroMemory(Buffer, sizeof(Buffer));
    ok(QueryServiceConfig2W(hService, SERVICE_CONFIG_TRIGGER_INFO, Buffer, sizeof(Buffer), &Needed),
       "Querying the triggers failed: %lu\n", GetLastError());
    for (Found = FALSE, i = 0; !Found && i < Triggers->cTriggers; i++)
    {
        PSERVICE_TRIGGER Trigger = &Triggers->pTriggers[i];

        if (Trigger->dwTriggerType != SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT ||
            Trigger->dwAction != SERVICE_TRIGGER_ACTION_SERVICE_START || Trigger->pTriggerSubtype == NULL ||
            !IsEqualGUID(Trigger->pTriggerSubtype, &RpcInterfaceEvent))
            continue;
        for (j = 0; !Found && j < Trigger->cDataItems; j++)
        {
            Found = Trigger->pDataItems[j].dwDataType == SERVICE_TRIGGER_DATA_TYPE_STRING &&
                    !_wcsicmp((PCWSTR)Trigger->pDataItems[j].pData, L"0550d6dd-304e-4d7f-9076-70a5e3d5b2f2");
        }
    }
    ok(Found, "No RPC interface start trigger for IAppInfo among %lu triggers\n", Triggers->cTriggers);

    /* The Windows service DACL, rendered by the same converter on both sides */
    ZeroMemory(Buffer, sizeof(Buffer));
    if (QueryServiceObjectSecurity(hService, DACL_SECURITY_INFORMATION, Buffer, sizeof(Buffer), &Needed) &&
        ConvertSecurityDescriptorToStringSecurityDescriptorW(Buffer, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &Have, NULL) &&
        ConvertStringSecurityDescriptorToSecurityDescriptorW(Win11Dacl, SDDL_REVISION_1, &Expected, NULL) &&
        ConvertSecurityDescriptorToStringSecurityDescriptorW(Expected, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &Want, NULL))
    {
        ok(!wcscmp(Have, Want), "Service DACL %ls, expected %ls\n", Have, Want);
    }
    else
    {
        ok(FALSE, "Reading the service DACL failed: %lu\n", GetLastError());
    }
    LocalFree(Have);
    LocalFree(Want);
    LocalFree(Expected);

    CloseServiceHandle(hService);
    CloseServiceHandle(hManager);
}

/* The secondary logon service no longer has the elevation procedure (number 1) */
static
void
TestSeclogonProcGone(void)
{
    static const RPC_CLIENT_INTERFACE Seclogon =
    {
        sizeof(RPC_CLIENT_INTERFACE),
        {{0x12b81e99, 0xf207, 0x4a4c, {0x85, 0xd3, 0x77, 0xb4, 0x2f, 0x76, 0xfd, 0x14}}, {1, 0}},
        {{0x8a885d04, 0x1ceb, 0x11c9, {0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}}, {2, 0}},
        NULL, 0, NULL, 0, NULL, 0
    };
    RPC_WSTR StringBinding = NULL;
    RPC_BINDING_HANDLE hBinding = NULL;
    RPC_MESSAGE Message;
    RPC_STATUS Status;

    if (RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"seclogon", NULL, &StringBinding) != RPC_S_OK)
        return;
    Status = RpcBindingFromStringBindingW(StringBinding, &hBinding);
    RpcStringFreeW(&StringBinding);
    if (Status != RPC_S_OK)
        return;

    ZeroMemory(&Message, sizeof(Message));
    Message.Handle = hBinding;
    Message.DataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;
    Message.RpcInterfaceInformation = (PVOID)&Seclogon;
    Message.ProcNum = 1;
    Message.BufferLength = 16;
    Status = I_RpcGetBuffer(&Message);
    if (Status == RPC_S_OK)
    {
        ZeroMemory(Message.Buffer, 16);
        Status = I_RpcSendReceive(&Message);
        I_RpcFreeBuffer(&Message);
    }
    if (Status == RPC_S_SERVER_UNAVAILABLE)
        skip("The secondary logon service is not running\n");
    else
        ok(Status == RPC_S_PROCNUM_OUT_OF_RANGE, "seclogon procedure 1 returned %ld\n", Status);
    RpcBindingFree(&hBinding);
}

START_TEST(Elevation)
{
    char **Argv;
    int Argc = winetest_get_mainargs(&Argv);
    APPINFO_LAUNCH_RESPONSE Response;
    TOKEN_PRIVILEGES Enable;
    SID_IDENTIFIER_AUTHORITY WorldAuthority = { SECURITY_WORLD_SID_AUTHORITY };
    SID_IDENTIFIER_AUTHORITY NtAuthority = { SECURITY_NT_AUTHORITY };
    SID_AND_ATTRIBUTES Restricting[6] = { { NULL, 0 } };
    PSID InteractiveSid = NULL;
    PSID UsersSid = NULL;
    BYTE UserBuffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE], GroupBuffer[4096];
    DWORD RestrictingCount = 0, Length, i;
    HANDLE Process = NULL, Low = NULL, Restricted = NULL;
    DWORD dwError, Value, ExitCode;
    WCHAR OwnDir[MAX_PATH] = L"", SavedDir[MAX_PATH];
    BOOL Ret, Limited, Prompting;

    if (Argc >= 5 && !strcmp(Argv[2], "child"))
    {
        WCHAR Extra[MAX_PATH] = L"";

        if (Argc >= 6)
            MultiByteToWideChar(CP_ACP, 0, Argv[5], -1, Extra, _countof(Extra));
        ExitProcess(RunChild(Argv[3], (HANDLE)(ULONG_PTR)strtoull(Argv[4], NULL, 16), Extra));
    }

    if (RerunInConsoleSession(&ExitCode))
    {
        ok(ExitCode == 0, "The console-session run reports %lu failures\n", ExitCode);
        return;
    }
    AttachToConsoleDesktop();

    TestSeclogonProcGone();
    TestRegistration();

    /* Demand-started: the children below may not start it themselves */
    if (!StartAppInfo())
    {
        skip("The Application Information service cannot be started (%lu)\n", GetLastError());
        return;
    }

    ok(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &Process), "OpenProcessToken failed: %lu\n", GetLastError());
    if (!Process)
        return;
    Limited = GetTokenDword(Process, TokenElevationType, &Value) && Value == TokenElevationTypeLimited;
    /* A standard user is prompted for credentials as a limited caller is for consent */
    Prompting = Limited || (GetTokenDword(Process, TokenElevation, &Value) && Value == 0);

    /* Our own call, made from our own directory, which has no cmd.exe: a bare name is searched
     * as CreateProcess does, not only there. A limited or standard runner would get a real
     * prompt, so it names an image that does not exist instead. */
    Length = GetModuleFileNameW(NULL, OwnDir, _countof(OwnDir));
    if (Length != 0 && Length < _countof(OwnDir) && wcsrchr(OwnDir, L'\\'))
        *wcsrchr(OwnDir, L'\\') = UNICODE_NULL;
    if (!GetCurrentDirectoryW(_countof(SavedDir), SavedDir))
        SavedDir[0] = UNICODE_NULL;
    SetCurrentDirectoryW(OwnDir);
    dwError = CallBroker(Prompting ? L"lnt-no-such-image.exe" : L"cmd.exe /c exit 0", NULL, &Response);
    if (SavedDir[0])
        SetCurrentDirectoryW(SavedDir);
    if (dwError == ERROR_SERVICE_NOT_ACTIVE)
    {
        skip("The Application Information service does not answer\n");
        return;
    }
    if (Response.hProcess != 0)
        CloseHandle((HANDLE)(ULONG_PTR)Response.hProcess);
    if (Prompting)
        ok(dwError == ERROR_FILE_NOT_FOUND, "Missing image from a limited or standard caller: got %lu\n", dwError);
    else
        ok(dwError == ERROR_ELEVATION_REQUIRED || dwError == ERROR_ACCESS_DENIED,
           "Unpaired caller: expected ERROR_ELEVATION_REQUIRED, got %lu\n", dwError);

    /* Low integrity and restricted callers never reach a prompt. A Low caller may already be
     * refused at the pipe (mandatory policy); the child then reports where it was stopped. */
    Low = MakeLowToken(Process);
    if (Low)
    {
        Ret = StartChild(Low, "call", NULL, &ExitCode);
        ok(Ret && (ExitCode == ERROR_ACCESS_DENIED || ExitCode == ELEV_CHILD_PIPE_DENIED),
           "Low caller: ret %d, error %lu\n", Ret, ExitCode);
        trace("Low caller refused %s\n", ExitCode == ELEV_CHILD_PIPE_DENIED ? "at the pipe" : "by the broker");
        /* The NLS tables come from the kernel, whatever the caller's token may open */
        Ret = StartChild(Low, "nls", NULL, &ExitCode);
        ok(Ret && ExitCode == 0, "NLS under a Low token: ret %d, code %lx\n", Ret, ExitCode);
        CloseHandle(Low);
    }
    else
        skip("Cannot build a Low token: %lu\n", GetLastError());
    /* A restricted token has restricting SIDs; WRITE_RESTRICTED alone is not one. Users is among
     * them because System32 component files grant BU, not Everyone or Interactive, as on Win11. */
    if (GetTokenInformation(Process, TokenUser, UserBuffer, sizeof(UserBuffer), &Length))
        Restricting[RestrictingCount++].Sid = ((PTOKEN_USER)UserBuffer)->User.Sid;
    if (GetTokenInformation(Process, TokenGroups, GroupBuffer, sizeof(GroupBuffer), &Length))
    {
        PTOKEN_GROUPS Groups = (PTOKEN_GROUPS)GroupBuffer;
        for (i = 0; i < Groups->GroupCount; i++)
        {
            if ((Groups->Groups[i].Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID && RestrictingCount < 3)
                Restricting[RestrictingCount++].Sid = Groups->Groups[i].Sid;
        }
    }
    if (AllocateAndInitializeSid(&NtAuthority, 1, SECURITY_INTERACTIVE_RID, 0, 0, 0, 0, 0, 0, 0, &InteractiveSid))
        Restricting[RestrictingCount++].Sid = InteractiveSid;
    if (AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &UsersSid))
        Restricting[RestrictingCount++].Sid = UsersSid;
    if (AllocateAndInitializeSid(&WorldAuthority, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &Restricting[RestrictingCount].Sid))
    {
        RestrictingCount++;
        if (CreateRestrictedToken(Process, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, RestrictingCount, Restricting, &Restricted))
        {
            Ret = StartChild(Restricted, "call", NULL, &ExitCode);
            ok(Ret && ExitCode == ERROR_ACCESS_DENIED, "Restricted caller: ret %d, error %lu\n", Ret, ExitCode);
            Ret = StartChild(Restricted, "nls", NULL, &ExitCode);
            ok(Ret && ExitCode == 0, "NLS under a restricted token: ret %d, code %lx\n", Ret, ExitCode);
            CloseHandle(Restricted);
        }
        FreeSid(Restricting[RestrictingCount - 1].Sid);
    }
    if (InteractiveSid)
        FreeSid(InteractiveSid);
    if (UsersSid)
        FreeSid(UsersSid);

    /* The elevated start itself needs SeTcbPrivilege and a local user */
    Enable.PrivilegeCount = 1;
    Enable.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    LookupPrivilegeValueW(NULL, L"SeTcbPrivilege", &Enable.Privileges[0].Luid);
    AdjustTokenPrivileges(Process, FALSE, &Enable, 0, NULL, NULL);
    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED)
        skip("SeTcbPrivilege is not held; the paired-caller checks need to run as SYSTEM\n");
    else
        TestPairedCaller();

    CloseHandle(Process);
}

