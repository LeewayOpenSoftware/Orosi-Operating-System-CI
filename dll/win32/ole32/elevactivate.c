/*
 * PROJECT:     LiberNT OLE32
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Elevated activation of a class through the Application Information service
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

#include <stdarg.h>

#define COBJMACROS
#include "windef.h"
#include "winbase.h"
#include "winsvc.h"
#include "rpc.h"
#include "wine/debug.h"
#include "ole2.h"
#include "appinfo_c.h"
#include "moniker.h"

WINE_DEFAULT_DEBUG_CHANNEL(ole);

/* combase: the class object of an activation AppInfo started; it never starts a server itself */
HRESULT WINAPI LnCoGetElevatedClassObject(REFCLSID rclsid, REFIID riid, void **obj);

/* rpcrt4 compares the owner of the pipe with this Sid, so a user's program that took the endpoint is refused */
static const SID LocalSystemSid = { SID_REVISION, 1, {SECURITY_NT_AUTHORITY}, { SECURITY_LOCAL_SYSTEM_RID } };

/* Private rpcrt4 export: the pipe's server must be this process, checked on every new connection */
typedef RPC_STATUS (WINAPI *FN_I_RpcBindingSetExpectedServerPID)(RPC_BINDING_HANDLE, ULONG);

#define APPINFO_START_WAIT_MS 5000

/* The service is demand-started: the SCM fires no RPC triggers yet, so the client starts it */
static DWORD get_appinfo_pid(BOOL start, DWORD *pid)
{
    SC_HANDLE manager, service;
    SERVICE_STATUS_PROCESS status;
    DWORD error = ERROR_SUCCESS, size, waited = 0;

    *pid = 0;
    if (!(manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT)))
        return ERROR_SERVICE_NOT_ACTIVE;
    service = OpenServiceW(manager, L"Appinfo", SERVICE_QUERY_STATUS | (start ? SERVICE_START : 0));
    if (!service && start)
        service = OpenServiceW(manager, L"Appinfo", SERVICE_QUERY_STATUS);
    if (!service)
    {
        CloseServiceHandle(manager);
        return ERROR_SERVICE_NOT_ACTIVE;
    }
    for (;;)
    {
        if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE *)&status, sizeof(status), &size))
        {
            error = ERROR_SERVICE_NOT_ACTIVE;
            break;
        }
        if (status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId)
        {
            *pid = status.dwProcessId;
            break;
        }
        if (status.dwCurrentState == SERVICE_STOPPED && start)
        {
            if (!StartServiceW(service, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
            {
                error = ERROR_SERVICE_NOT_ACTIVE;
                break;
            }
            start = FALSE;
        }
        else if (status.dwCurrentState != SERVICE_START_PENDING || waited >= APPINFO_START_WAIT_MS)
        {
            error = ERROR_SERVICE_NOT_ACTIVE;
            break;
        }
        Sleep(100);
        waited += 100;
    }
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return error;
}

/* Asks AppInfo to start the class's server elevated, then takes the class from RpcSs: only this
 * process can, once. AppInfo not answering is 0x80070425, as Windows 11 returns it. */
HRESULT ElevationMoniker_ActivateElevated(REFCLSID clsid, BOOL highest, DWORD clsctx, HWND hwnd,
                                          REFIID riid, void **obj)
{
    APPINFO_CLASS_REQUEST request;
    APPINFO_CLASS_RESPONSE response;
    RPC_SECURITY_QOS_V3_W qos = { RPC_C_SECURITY_QOS_VERSION_3, RPC_C_QOS_CAPABILITIES_DEFAULT,
                                  RPC_C_QOS_IDENTITY_DYNAMIC, RPC_C_IMP_LEVEL_IMPERSONATE, 0, { NULL },
                                  (PSID)&LocalSystemSid };
    FN_I_RpcBindingSetExpectedServerPID set_expected_pid;
    RPC_WSTR string_binding = NULL;
    handle_t binding = NULL;
    IClassFactory *factory;
    DWORD error, server_pid, after_pid;
    HRESULT hr;

    *obj = NULL;
    set_expected_pid = (FN_I_RpcBindingSetExpectedServerPID)
        GetProcAddress(GetModuleHandleW(L"rpcrt4.dll"), "I_RpcBindingSetExpectedServerPID");
    if (!set_expected_pid || get_appinfo_pid(TRUE, &server_pid))
        return HRESULT_FROM_WIN32(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);

    memset(&request, 0, sizeof(request));
    memset(&response, 0, sizeof(response));
    request.Clsid = *clsid;
    request.Level = highest ? APPINFO_LEVEL_HIGHEST : APPINFO_LEVEL_ADMINISTRATOR;
    request.ClsCtx = clsctx;
    request.hwndOwner = (ULONG64)(LONG64)(LONG_PTR)hwnd;
    request.Desktop = NULL;

    if (RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"appinfo", NULL, &string_binding) !=
        RPC_S_OK)
        return HRESULT_FROM_WIN32(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    error = RpcBindingFromStringBindingW(string_binding, &binding);
    RpcStringFreeW(&string_binding);
    if (error != RPC_S_OK)
        return HRESULT_FROM_WIN32(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    error = RpcBindingSetAuthInfoExW(binding, NULL, RPC_C_AUTHN_LEVEL_NONE, RPC_C_AUTHN_WINNT, NULL, 0,
                                     (RPC_SECURITY_QOS *)&qos);
    if (error == RPC_S_OK)
        error = set_expected_pid(binding, server_pid);
    if (error != RPC_S_OK)
    {
        RpcBindingFree(&binding);
        return HRESULT_FROM_WIN32(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    }

    RpcTryExcept
    {
        RAiActivateElevatedClass(binding, &request, &response);
        hr = response.hr;
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        hr = HRESULT_FROM_WIN32(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    }
    RpcEndExcept;
    RpcBindingFree(&binding);
    if (FAILED(hr))
        return hr;

    /* An answer is trusted only if the same service process is still the one running */
    if (get_appinfo_pid(FALSE, &after_pid) || after_pid != server_pid)
        return E_ACCESSDENIED;

    hr = LnCoGetElevatedClassObject(clsid, &IID_IClassFactory, (void **)&factory);
    if (FAILED(hr))
    {
        WARN("the elevated server %lu of %s did not hand over its class: 0x%08lx\n", response.dwServerPid,
             debugstr_guid(clsid), hr);
        return CO_E_SERVER_EXEC_FAILURE;
    }
    hr = IClassFactory_CreateInstance(factory, NULL, riid, obj);
    IClassFactory_Release(factory);
    return hr;
}
