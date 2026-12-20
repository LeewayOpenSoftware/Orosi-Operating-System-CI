/*
 * PROJECT:     LiberNT shell32
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Asks the Application Information service to start a program elevated
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <winuser.h>
#include <winsvc.h>
#include <rpc.h>
#include "appinfo_c.h"

/* A 32-bit caller talks to the 64-bit service: the handle fields must not change size with the caller.
 * Handles widen with sign extension (the HandleToLong convention), so pseudo values keep their meaning. */
C_ASSERT(sizeof(((APPINFO_LAUNCH_REQUEST *)0)->hwndOwner) == 8);
C_ASSERT(sizeof(((APPINFO_LAUNCH_RESPONSE *)0)->hProcess) == 8);
C_ASSERT(sizeof(((APPINFO_CLASS_REQUEST *)0)->hwndOwner) == 8);

void __RPC_FAR * __RPC_USER midl_user_allocate(SIZE_T len)
{
    return HeapAlloc(GetProcessHeap(), 0, len);
}

void __RPC_USER midl_user_free(void __RPC_FAR * ptr)
{
    HeapFree(GetProcessHeap(), 0, ptr);
}

/* rpcrt4 compares the owner of the pipe with this Sid, so a user's program that took the endpoint is refused */
static const SID LocalSystemSid = { SID_REVISION, 1, {SECURITY_NT_AUTHORITY}, { SECURITY_LOCAL_SYSTEM_RID } };

/* Private rpcrt4 export: the pipe's server must be this process, checked on every new connection */
typedef RPC_STATUS (WINAPI *FN_I_RpcBindingSetExpectedServerPID)(RPC_BINDING_HANDLE, ULONG);

#define APPINFO_START_WAIT_MS 5000

/* The service is demand-started: the SCM does not fire RPC triggers yet, so the client starts it */
static
DWORD
GetAppInfoProcessId(
    _In_ BOOL bStart,
    _Out_ PDWORD pdwProcessId)
{
    SC_HANDLE hManager, hService;
    SERVICE_STATUS_PROCESS Status;
    DWORD dwError = ERROR_SUCCESS, dwSize, dwWaited = 0;

    *pdwProcessId = 0;
    hManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (hManager == NULL)
        return ERROR_SERVICE_NOT_ACTIVE;
    hService = OpenServiceW(hManager, L"Appinfo", SERVICE_QUERY_STATUS | (bStart ? SERVICE_START : 0));
    if (hService == NULL && bStart)
        hService = OpenServiceW(hManager, L"Appinfo", SERVICE_QUERY_STATUS);
    if (hService == NULL)
    {
        CloseServiceHandle(hManager);
        return ERROR_SERVICE_NOT_ACTIVE;
    }

    for (;;)
    {
        if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, (LPBYTE)&Status, sizeof(Status), &dwSize))
        {
            dwError = ERROR_SERVICE_NOT_ACTIVE;
            break;
        }
        if (Status.dwCurrentState == SERVICE_RUNNING && Status.dwProcessId != 0)
        {
            *pdwProcessId = Status.dwProcessId;
            break;
        }
        if (Status.dwCurrentState == SERVICE_STOPPED)
        {
            if (!bStart || (!StartServiceW(hService, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING))
            {
                dwError = ERROR_SERVICE_NOT_ACTIVE;
                break;
            }
            bStart = FALSE;
        }
        else if (Status.dwCurrentState != SERVICE_START_PENDING)
        {
            dwError = ERROR_SERVICE_NOT_ACTIVE;
            break;
        }
        if (dwWaited >= APPINFO_START_WAIT_MS)
        {
            dwError = ERROR_SERVICE_NOT_ACTIVE;
            break;
        }
        Sleep(100);
        dwWaited += 100;
    }

    CloseServiceHandle(hService);
    CloseServiceHandle(hManager);
    return dwError;
}

/* ERROR_ELEVATION_REQUIRED: no elevation path for this caller (standard user, credential
 * policy, LUA off); ERROR_CANCELLED: the user said no; ERROR_SERVICE_NOT_ACTIVE: no service;
 * ERROR_ACCESS_DENIED: the endpoint is not served by the Application Information service. */
DWORD
SHELL_ElevateProcess(
    _In_opt_ HWND hwnd,
    _In_opt_ LPCWSTR ApplicationName,
    _In_opt_ LPCWSTR CommandLine,
    _In_opt_ LPCWSTR CurrentDirectory,
    _In_ DWORD CreationFlags,
    _In_opt_ const STARTUPINFOW *pStartupInfo,
    _Out_ PROCESS_INFORMATION *pProcessInfo)
{
    APPINFO_LAUNCH_REQUEST Request = { 0 };
    APPINFO_LAUNCH_RESPONSE Response = { 0 };
    RPC_SECURITY_QOS_V3_W Qos = { RPC_C_SECURITY_QOS_VERSION_3, RPC_C_QOS_CAPABILITIES_DEFAULT, RPC_C_QOS_IDENTITY_DYNAMIC,
                                  RPC_C_IMP_LEVEL_IMPERSONATE, 0, { NULL }, (PSID)&LocalSystemSid };
    FN_I_RpcBindingSetExpectedServerPID pSetExpectedServerPID;
    RPC_WSTR StringBinding = NULL;
    handle_t hBinding = NULL;
    DWORD dwError, dwServerPid, dwAfterPid;

    ZeroMemory(pProcessInfo, sizeof(*pProcessInfo));

    pSetExpectedServerPID = (FN_I_RpcBindingSetExpectedServerPID)
        GetProcAddress(GetModuleHandleW(L"rpcrt4.dll"), "I_RpcBindingSetExpectedServerPID");
    if (pSetExpectedServerPID == NULL)
        return ERROR_SERVICE_NOT_ACTIVE;

    dwError = GetAppInfoProcessId(TRUE, &dwServerPid);
    if (dwError != ERROR_SUCCESS)
        return dwError;

    Request.ApplicationName = (WCHAR *)ApplicationName;
    Request.CommandLine = (WCHAR *)CommandLine;
    Request.CurrentDirectory = (WCHAR *)CurrentDirectory;
    if (pStartupInfo != NULL && pStartupInfo->lpDesktop != NULL && pStartupInfo->lpDesktop[0] != UNICODE_NULL)
        Request.Desktop = pStartupInfo->lpDesktop;
    Request.dwDesktopInherited = (Request.Desktop == NULL);
    Request.dwCreationFlags = CreationFlags;
    Request.dwShowCmd = (pStartupInfo != NULL && (pStartupInfo->dwFlags & STARTF_USESHOWWINDOW))
                        ? pStartupInfo->wShowWindow : SW_SHOWNORMAL;
    Request.hwndOwner = (ULONG64)(LONG64)(LONG_PTR)hwnd;

    if (RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"appinfo",
                                 NULL, &StringBinding) != RPC_S_OK)
    {
        return ERROR_SERVICE_NOT_ACTIVE;
    }
    if (RpcBindingFromStringBindingW(StringBinding, &hBinding) != RPC_S_OK)
    {
        RpcStringFreeW(&StringBinding);
        return ERROR_SERVICE_NOT_ACTIVE;
    }
    RpcStringFreeW(&StringBinding);

    dwError = RpcBindingSetAuthInfoExW(hBinding, NULL, RPC_C_AUTHN_LEVEL_NONE, RPC_C_AUTHN_WINNT,
                                       NULL, 0, (RPC_SECURITY_QOS *)&Qos);
    if (dwError == RPC_S_OK)
        dwError = pSetExpectedServerPID(hBinding, dwServerPid);
    if (dwError != RPC_S_OK)
    {
        RpcBindingFree(&hBinding);
        return dwError;
    }

    RpcTryExcept
    {
        RAiLaunchAdminProcess(hBinding, &Request, &Response);
        dwError = Response.dwError;
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwError = RpcExceptionCode();
    }
    RpcEndExcept;

    RpcBindingFree(&hBinding);

    /* An answer is trusted only if the same service process is still the one running */
    if (dwError == ERROR_SUCCESS &&
        (GetAppInfoProcessId(FALSE, &dwAfterPid) != ERROR_SUCCESS || dwAfterPid != dwServerPid))
    {
        if (Response.hProcess)
            CloseHandle((HANDLE)(ULONG_PTR)Response.hProcess);
        if (Response.hThread)
            CloseHandle((HANDLE)(ULONG_PTR)Response.hThread);
        dwError = ERROR_ACCESS_DENIED;
    }

    if (dwError == ERROR_SUCCESS)
    {
        pProcessInfo->hProcess = (HANDLE)(ULONG_PTR)Response.hProcess;
        pProcessInfo->hThread = (HANDLE)(ULONG_PTR)Response.hThread;
        pProcessInfo->dwProcessId = Response.dwProcessId;
        pProcessInfo->dwThreadId = Response.dwThreadId;
    }
    else if (dwError == RPC_S_SERVER_UNAVAILABLE || dwError == EPT_S_NOT_REGISTERED ||
             dwError == RPC_S_PROCNUM_OUT_OF_RANGE || dwError == RPC_S_UNKNOWN_IF ||
             dwError == RPC_S_CALL_FAILED || dwError == RPC_S_CALL_FAILED_DNE)
    {
        dwError = ERROR_SERVICE_NOT_ACTIVE;
    }
    return dwError;
}
