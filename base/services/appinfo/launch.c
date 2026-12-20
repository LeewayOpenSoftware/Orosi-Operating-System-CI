/*
 * PROJECT:     LiberNT Application Information Service
 * LICENSE:     GPL-2.0+ (https://spdx.org/licenses/GPL-2.0+)
 * PURPOSE:     Starts a program with the caller's linked (full) token after consent
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */

/* INCLUDES *****************************************************************/

#include "precomp.h"

#include <appinfo_s.h>
#include <wlsecdesk_c.h>
#include <svcdesk.h>
#include <winbase_undoc.h>
#include <ndk/setypes.h>
#include <irpcss_c.h>
#include <til.h>
#include <softpub.h>
#include <mssip.h>

WINE_DEFAULT_DEBUG_CHANNEL(appinfo);

/* RPC **********************************************************************/

void __RPC_FAR * __RPC_USER midl_user_allocate(SIZE_T len)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len);
}


void __RPC_USER midl_user_free(void __RPC_FAR * ptr)
{
    HeapFree(GetProcessHeap(), 0, ptr);
}


DWORD
StartRpcServer(VOID)
{
    NTSTATUS Status;
    RPC_STATUS RpcStatus;

    Status = lpServiceGlobals->StartRpcServer(L"appinfo", IAppInfo_v1_0_s_ifspec);
    TRACE("StartRpcServer returned 0x%08lx\n", Status);
    if (!NT_SUCCESS(Status))
        return RtlNtStatusToDosError(Status);

    /* Local RPC only: the caller is identified by the process id the transport gives */
    RpcStatus = RpcServerUseProtseqEpW((RPC_WSTR)L"ncalrpc", RPC_C_PROTSEQ_MAX_REQS_DEFAULT, (RPC_WSTR)L"appinfo", NULL);
    if (RpcStatus != RPC_S_OK && RpcStatus != RPC_S_DUPLICATE_ENDPOINT)
    {
        ERR("ncalrpc:appinfo failed with %ld; the endpoint may be held by another process\n", RpcStatus);
        lpServiceGlobals->StopRpcServer(IAppInfo_v1_0_s_ifspec);
        return RpcStatus;
    }

    return ERROR_SUCCESS;
}


DWORD
StopRpcServer(VOID)
{
    NTSTATUS Status;

    Status = lpServiceGlobals->StopRpcServer(IAppInfo_v1_0_s_ifspec);
    TRACE("StopRpcServer returned 0x%08lx\n", Status);

    return RtlNtStatusToDosError(Status);
}

/* LAUNCH *******************************************************************/

#define APPINFO_UAC_POLICY_KEY L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
#define APPINFO_ELEVATED_PROCESS_ACCESS (SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)
#define APPINFO_ALLOWED_CREATION_FLAGS (CREATE_NEW_CONSOLE | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | \
                                     DETACHED_PROCESS | CREATE_DEFAULT_ERROR_MODE | CREATE_BREAKAWAY_FROM_JOB)
/* The caller does not choose job breakaway for a child it gets without a prompt */
#define APPINFO_AUTO_APPROVED_CREATION_FLAGS (APPINFO_ALLOWED_CREATION_FLAGS & ~CREATE_BREAKAWAY_FROM_JOB)

#ifndef TokenElevationTypeDefault
#define TokenElevationTypeDefault 1
#endif
#ifndef TokenElevationTypeLimited
#define TokenElevationTypeLimited 3
#endif

typedef struct _PENDING_PROMPT
{
    LIST_ENTRY ListEntry;
    LUID LogonId;
    HANDLE IdleEvent;   /* manual-reset, set while no prompt is outstanding for the logon */
    BOOL Outstanding;
    ULONG Waiters;      /* parked behind the outstanding prompt; pins the slot while nonzero */
} PENDING_PROMPT, *PPENDING_PROMPT;

static LIST_ENTRY PendingPromptList = { &PendingPromptList, &PendingPromptList };
static INIT_ONCE PendingPromptInit = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION PendingPromptLock;

static
BOOL
CALLBACK
InitPendingPromptLock(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context)
{
    InitializeCriticalSection(&PendingPromptLock);
    return TRUE;
}

/* The winlogon of the caller's session holds the secure desktop around the prompt. The answer
 * of Begin is never trusted alone: consent.exe is started on WinSta0\Winlogon by that fixed
 * name, and the binding asks for identification only. Any failure refuses the request. */
#define SECL_SECURE_DESKTOP L"WinSta0\\Winlogon"

static
DWORD
SecureDesktopBegin(
    _In_ DWORD SessionId,
    _In_ DWORD TimeoutMs,
    _Out_ handle_t *phBinding)
{
    RPC_SECURITY_QOS Qos = { RPC_C_SECURITY_QOS_VERSION, RPC_C_QOS_CAPABILITIES_DEFAULT,
                             RPC_C_QOS_IDENTITY_STATIC, RPC_C_IMP_LEVEL_IDENTIFY };
    WCHAR Endpoint[64];
    RPC_WSTR StringBinding = NULL;
    handle_t hBinding = NULL;
    DWORD dwError;

    *phBinding = NULL;
    StringCchPrintfW(Endpoint, _countof(Endpoint), L"wlsecdesk-%lu", SessionId);
    if (RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)Endpoint, NULL, &StringBinding) != RPC_S_OK)
        return ERROR_ACCESS_DENIED;
    if (RpcBindingFromStringBindingW(StringBinding, &hBinding) != RPC_S_OK)
    {
        RpcStringFreeW(&StringBinding);
        return ERROR_ACCESS_DENIED;
    }
    RpcStringFreeW(&StringBinding);
    /* Identification only: whatever answers must not get to act as the service; in our
     * runtime this call is what opens the pipe with SECURITY_IDENTIFICATION, so without
     * it there is no prompt */
    if (RpcBindingSetAuthInfoExW(hBinding, NULL, RPC_C_AUTHN_LEVEL_CONNECT, RPC_C_AUTHN_WINNT, NULL, 0, &Qos) != RPC_S_OK)
    {
        ERR("The secure-desktop binding cannot be set to identification level\n");
        RpcBindingFree(&hBinding);
        return ERROR_ACCESS_DENIED;
    }

    RpcTryExcept
    {
        dwError = WlSecureDesktopBegin(hBinding, TimeoutMs);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwError = RpcExceptionCode();
    }
    RpcEndExcept;

    if (dwError != ERROR_SUCCESS)
    {
        RpcBindingFree(&hBinding);
        return dwError;
    }
    *phBinding = hBinding;
    return ERROR_SUCCESS;
}

static
DWORD
SecureDesktopEnd(
    _In_ handle_t hBinding)
{
    DWORD dwError;

    RpcTryExcept
    {
        dwError = WlSecureDesktopEnd(hBinding);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwError = RpcExceptionCode();
    }
    RpcEndExcept;
    if (dwError != ERROR_SUCCESS)
        ERR("The secure desktop could not be released: Error %lu\n", dwError);
    RpcBindingFree(&hBinding);
    return dwError;
}

/* One prompt per logon session at a time; *Busy tells "one is open" apart from a slot that
 * could not be created */
static
PPENDING_PROMPT
BeginPrompt(
    _In_ PLUID LogonId,
    _Out_ PBOOL Busy)
{
    PLIST_ENTRY Entry;
    PPENDING_PROMPT Prompt;

    *Busy = FALSE;
    InitOnceExecuteOnce(&PendingPromptInit, InitPendingPromptLock, NULL, NULL);
    EnterCriticalSection(&PendingPromptLock);
    for (Entry = PendingPromptList.Flink; Entry != &PendingPromptList; Entry = Entry->Flink)
    {
        Prompt = CONTAINING_RECORD(Entry, PENDING_PROMPT, ListEntry);
        if (RtlEqualLuid(&Prompt->LogonId, LogonId))
        {
            if (Prompt->Outstanding)
            {
                *Busy = TRUE;
                LeaveCriticalSection(&PendingPromptLock);
                return NULL;
            }
            Prompt->Outstanding = TRUE;
            ResetEvent(Prompt->IdleEvent);
            LeaveCriticalSection(&PendingPromptLock);
            return Prompt;
        }
    }
    Prompt = HeapAlloc(GetProcessHeap(), 0, sizeof(*Prompt));
    if (Prompt != NULL)
    {
        Prompt->LogonId = *LogonId;
        Prompt->Waiters = 0;
        Prompt->IdleEvent = CreateEventW(NULL, TRUE, TRUE, NULL);
        if (Prompt->IdleEvent == NULL)
        {
            HeapFree(GetProcessHeap(), 0, Prompt);
            Prompt = NULL;
        }
        else
        {
            Prompt->Outstanding = TRUE;
            ResetEvent(Prompt->IdleEvent);
            InsertTailList(&PendingPromptList, &Prompt->ListEntry);
        }
    }
    LeaveCriticalSection(&PendingPromptLock);
    return Prompt;
}

/* The caller holds PendingPromptLock; the slot goes away once no prompt is outstanding and no
 * waiter is parked, so idle logons do not accumulate slots */
static
VOID
FreePromptSlotIfIdle(
    _In_ PPENDING_PROMPT Prompt)
{
    if (!Prompt->Outstanding && Prompt->Waiters == 0)
    {
        RemoveEntryList(&Prompt->ListEntry);
        CloseHandle(Prompt->IdleEvent);
        HeapFree(GetProcessHeap(), 0, Prompt);
    }
}

/* A request that queued behind an open consent outlives its caller when the caller dies
 * while parked, and raising a prompt for a requester that no longer exists would let a
 * user approve a launch nobody asked for. The held caller handle makes the check immune
 * to pid reuse. */
static
BOOL
CallerGone(
    _In_ HANDLE CallerProcess)
{
    /* Only a timeout proves the caller alive: a signaled handle means it exited,
     * and a failed wait (say, a handle without SYNCHRONIZE) must not read as
     * alive - refuse rather than raise a prompt for a requester we cannot vouch for */
    return WaitForSingleObject(CallerProcess, 0) != WAIT_TIMEOUT;
}

/* A second request while a consent is open queues behind it (Win11 serializes consent), it is
 * not refused. The outstanding prompt always ends within the consent timeout, so the wait is
 * bounded; on expiry the caller fails busy as before. The Waiters count pins the slot while a
 * waiter is parked, and caps how many RPC threads one logon can park on the broker. */
static
DWORD
WaitPromptEnd(
    _In_ PLUID LogonId,
    _In_ DWORD TimeoutMs)
{
    PLIST_ENTRY Entry;
    PPENDING_PROMPT Prompt = NULL;
    DWORD Wait;

    EnterCriticalSection(&PendingPromptLock);
    for (Entry = PendingPromptList.Flink; Entry != &PendingPromptList; Entry = Entry->Flink)
    {
        Prompt = CONTAINING_RECORD(Entry, PENDING_PROMPT, ListEntry);
        if (RtlEqualLuid(&Prompt->LogonId, LogonId))
        {
            if (Prompt->Waiters >= 4)
            {
                LeaveCriticalSection(&PendingPromptLock);
                return ERROR_BUSY;
            }
            Prompt->Waiters++;
            break;
        }
        Prompt = NULL;
    }
    LeaveCriticalSection(&PendingPromptLock);

    if (Prompt == NULL)
        return ERROR_SUCCESS;

    Wait = WaitForSingleObject(Prompt->IdleEvent, TimeoutMs);

    EnterCriticalSection(&PendingPromptLock);
    Prompt->Waiters--;
    FreePromptSlotIfIdle(Prompt);
    LeaveCriticalSection(&PendingPromptLock);

    return Wait == WAIT_OBJECT_0 ? ERROR_SUCCESS : ERROR_BUSY;
}

static
VOID
EndPrompt(
    _In_ PPENDING_PROMPT Prompt)
{
    EnterCriticalSection(&PendingPromptLock);
    Prompt->Outstanding = FALSE;
    SetEvent(Prompt->IdleEvent);
    FreePromptSlotIfIdle(Prompt);
    LeaveCriticalSection(&PendingPromptLock);
}

static
DWORD
ReadPolicyDword(
    _In_ PCWSTR ValueName,
    _In_ DWORD Default)
{
    HKEY hKey;
    DWORD Value, Size = sizeof(Value), Type;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, APPINFO_UAC_POLICY_KEY, 0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS)
        return Default;
    if (RegQueryValueExW(hKey, ValueName, NULL, &Type, (LPBYTE)&Value, &Size) != ERROR_SUCCESS ||
        Type != REG_DWORD || Size != sizeof(Value))
    {
        Value = Default;
    }
    RegCloseKey(hKey);
    return Value;
}

/* Whether UAC was on when this boot started (smss records EnableLUABoot); without the record,
 * the live policy. Only a REG_DWORD 0 is off, as for the LSA. */
static
BOOL
UacOnThisBoot(VOID)
{
    HKEY hKey;
    DWORD Value, Size = sizeof(Value), Type;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0,
                      KEY_QUERY_VALUE, &hKey) == ERROR_SUCCESS)
    {
        LONG Status = RegQueryValueExW(hKey, L"EnableLUABoot", NULL, &Type, (LPBYTE)&Value, &Size);

        RegCloseKey(hKey);
        if (Status == ERROR_SUCCESS && Type == REG_DWORD && Size == sizeof(Value))
            return Value != 0;
    }
    return ReadPolicyDword(L"EnableLUA", 1) != 0;
}

/* ConsentPromptBehaviorAdmin as Windows reads it: 0 elevates without asking, 1 and 3 ask for
 * credentials, 2, 4 and 5 ask for consent; 1 and 2 always use the secure desktop. An unknown
 * value asks for consent. */
APPINFO_ADMIN_PROMPT
AppInfoAdminPrompt(
    _Out_opt_ PBOOL ForceSecureDesktop)
{
    DWORD Policy = ReadPolicyDword(L"ConsentPromptBehaviorAdmin", 5);

    if (ForceSecureDesktop != NULL)
        *ForceSecureDesktop = (Policy == 1 || Policy == 2);
    switch (Policy)
    {
        case 0:
            return AppInfoPromptNone;
        case 1:
        case 3:
            return AppInfoPromptCredentials;
        case 5:
            return AppInfoPromptConsentOrAuto;
        default:
            return AppInfoPromptConsent;
    }
}

static
BOOL
GetTokenDword(
    _In_ HANDLE hToken,
    _In_ TOKEN_INFORMATION_CLASS Class,
    _Out_ PDWORD Value)
{
    DWORD Length;

    *Value = 0;
    return GetTokenInformation(hToken, Class, Value, sizeof(*Value), &Length);
}

static
BOOL
GetTokenLogonId(
    _In_ HANDLE hToken,
    _Out_ PLUID LogonId)
{
    TOKEN_STATISTICS Statistics;
    DWORD Length;

    if (!GetTokenInformation(hToken, TokenStatistics, &Statistics, sizeof(Statistics), &Length))
        return FALSE;
    *LogonId = Statistics.AuthenticationId;
    return TRUE;
}

static
DWORD
GetTokenIntegrityRid(
    _In_ HANDLE hToken)
{
    BYTE Buffer[sizeof(TOKEN_MANDATORY_LABEL) + SECURITY_MAX_SID_SIZE];
    PTOKEN_MANDATORY_LABEL Label = (PTOKEN_MANDATORY_LABEL)Buffer;
    DWORD Length;

    if (!GetTokenInformation(hToken, TokenIntegrityLevel, Label, sizeof(Buffer), &Length))
        return 0;
    return *GetSidSubAuthority(Label->Label.Sid, *GetSidSubAuthorityCount(Label->Label.Sid) - 1);
}

static
BOOL
SameTokenUser(
    _In_ HANDLE hToken1,
    _In_ HANDLE hToken2)
{
    BYTE Buffer1[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE], Buffer2[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD Length;

    if (!GetTokenInformation(hToken1, TokenUser, Buffer1, sizeof(Buffer1), &Length) ||
        !GetTokenInformation(hToken2, TokenUser, Buffer2, sizeof(Buffer2), &Length))
    {
        return FALSE;
    }
    return EqualSid(((PTOKEN_USER)Buffer1)->User.Sid, ((PTOKEN_USER)Buffer2)->User.Sid);
}

/* The table of callers the broker serves: an interactive logon, Medium or above, not
 * sandboxed or restricted. Each call decides what a split, standard or elevated caller gets. */
static
DWORD
CheckElevationCallerToken(
    _In_ HANDLE hToken)
{
    LUID LogonId;
    DWORD Value;

    if (IsServiceAccountToken(hToken))
        return ERROR_ACCESS_DENIED;
    if (!GetTokenLogonId(hToken, &LogonId) || (LogonId.HighPart == 0 && LogonId.LowPart <= 999))
        return ERROR_ACCESS_DENIED;
    if (GetTokenIntegrityRid(hToken) < SECURITY_MANDATORY_MEDIUM_RID)
        return ERROR_ACCESS_DENIED;
    /* A sandbox question the kernel cannot answer is a refusal, not a pass */
    if (!GetTokenDword(hToken, TokenIsAppContainer, &Value) || Value != 0)
        return ERROR_ACCESS_DENIED;
    SetLastError(ERROR_SUCCESS);
    if (IsTokenRestricted(hToken) || GetLastError() != ERROR_SUCCESS)
        return ERROR_ACCESS_DENIED;
    if (!GetTokenDword(hToken, TokenSandBoxInert, &Value) || Value != 0)
        return ERROR_ACCESS_DENIED;
    return ERROR_SUCCESS;
}

/* The caller is the local process behind the pipe: its primary token decides, and the
 * thread that called must belong to the same logon and user at impersonation level. */
static
DWORD
OpenElevationCaller(
    _In_ handle_t hBinding,
    _Out_ PHANDLE phProcess,
    _Out_ PHANDLE phToken,
    _Out_ PLUID LogonId,
    _Out_ PDWORD pdwSessionId,
    _Out_ PDWORD pdwProcessId)
{
    HANDLE hProcess = NULL, hToken = NULL, hThreadToken = NULL;
    ULONG ClientPid;
    LUID ThreadLogonId;
    DWORD Level, Length, dwError = ERROR_ACCESS_DENIED;

    *phProcess = NULL;
    *phToken = NULL;

    if (I_RpcBindingInqLocalClientPID(hBinding, &ClientPid) != RPC_S_OK)
        return ERROR_ACCESS_DENIED;

    /* SYNCHRONIZE is what lets CallerGone wait on this handle later; without it
     * every wait fails and the dead-caller checks cannot work */
    hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_DUP_HANDLE | SYNCHRONIZE, FALSE, ClientPid);
    if (hProcess == NULL)
        return ERROR_ACCESS_DENIED;

    if (!OpenProcessToken(hProcess, TOKEN_QUERY | TOKEN_DUPLICATE, &hToken))
        goto done;

    dwError = CheckElevationCallerToken(hToken);
    if (dwError != ERROR_SUCCESS)
        goto done;

    dwError = ERROR_ACCESS_DENIED;
    if (!GetTokenLogonId(hToken, LogonId) ||
        !GetTokenInformation(hToken, TokenSessionId, pdwSessionId, sizeof(*pdwSessionId), &Length))
    {
        goto done;
    }

    if (RpcImpersonateClient(hBinding) != RPC_S_OK)
        goto done;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &hThreadToken) &&
        GetTokenInformation(hThreadToken, TokenImpersonationLevel, &Level, sizeof(Level), &Length) &&
        Level >= SecurityImpersonation &&
        CheckElevationCallerToken(hThreadToken) == ERROR_SUCCESS &&
        GetTokenLogonId(hThreadToken, &ThreadLogonId) &&
        RtlEqualLuid(&ThreadLogonId, LogonId) &&
        SameTokenUser(hThreadToken, hToken))
    {
        dwError = ERROR_SUCCESS;
    }
    RpcRevertToSelf();

done:
    if (hThreadToken != NULL)
        CloseHandle(hThreadToken);
    if (dwError == ERROR_SUCCESS)
    {
        *phProcess = hProcess;
        *phToken = hToken;
        *pdwProcessId = ClientPid;
    }
    else
    {
        if (hToken != NULL)
            CloseHandle(hToken);
        CloseHandle(hProcess);
    }
    return dwError;
}

/* The image is resolved and opened once, as the caller, with no write or delete sharing;
 * the final path of that handle is what is shown and what runs. User-defined drive
 * letters (subst, network) are refused. A program on a USB stick or a CD/DVD elevates
 * as on Windows, and the prompt names that origin. */
static
DWORD
OpenElevationImage(
    _In_ handle_t hBinding,
    _In_opt_ PCWSTR ApplicationName,
    _In_opt_ PCWSTR CommandLine,
    _In_opt_ PCWSTR CurrentDirectory,
    _Out_ PHANDLE phFile,
    _Out_writes_(MAX_PATH) PWSTR SearchedPath,
    _Out_writes_(FinalPathChars) PWSTR FinalPath,
    _In_ DWORD FinalPathChars)
{
    WCHAR Candidate[MAX_PATH], Found[MAX_PATH], Drive[3] = L"?:", Target[MAX_PATH];
    WCHAR SearchList[4 * MAX_PATH + 16];
    HANDLE hFile = INVALID_HANDLE_VALUE;
    DWORD dwError = ERROR_SUCCESS, Length;
    PCWSTR Source, End;

    *phFile = NULL;
    SearchedPath[0] = UNICODE_NULL;
    FinalPath[0] = UNICODE_NULL;

    if (ApplicationName != NULL && ApplicationName[0] != UNICODE_NULL)
    {
        if (FAILED(StringCchCopyW(Candidate, _countof(Candidate), ApplicationName)))
            return ERROR_FILENAME_EXCED_RANGE;
    }
    else if (CommandLine != NULL && CommandLine[0] != UNICODE_NULL)
    {
        Source = CommandLine;
        while (*Source == L' ' || *Source == L'\t')
            Source++;
        if (*Source == L'"')
        {
            Source++;
            End = wcschr(Source, L'"');
        }
        else
        {
            End = Source;
            while (*End != UNICODE_NULL && *End != L' ' && *End != L'\t')
                End++;
        }
        if (End == NULL || End == Source || (SIZE_T)(End - Source) >= _countof(Candidate))
            return ERROR_INVALID_PARAMETER;
        CopyMemory(Candidate, Source, (End - Source) * sizeof(WCHAR));
        Candidate[End - Source] = UNICODE_NULL;
    }
    else
    {
        return ERROR_INVALID_PARAMETER;
    }

    /* As CreateProcess searches a bare name: the caller's directory, then System32, System and
     * Windows. Not the caller's PATH, which the caller sets for a process that runs elevated.
     * A directory with ';' in its name cannot be one list entry, so it is not searched. */
    SearchList[0] = UNICODE_NULL;
    if (CurrentDirectory != NULL && CurrentDirectory[0] != UNICODE_NULL && wcschr(CurrentDirectory, L';') == NULL &&
        (FAILED(StringCchCopyW(SearchList, _countof(SearchList), CurrentDirectory)) ||
         FAILED(StringCchCatW(SearchList, _countof(SearchList), L";"))))
    {
        return ERROR_FILENAME_EXCED_RANGE;
    }
    Length = GetSystemDirectoryW(Found, _countof(Found));
    if (Length == 0 || Length >= _countof(Found) ||
        FAILED(StringCchCatW(SearchList, _countof(SearchList), Found)))
    {
        return ERROR_BAD_PATHNAME;
    }
    Length = GetWindowsDirectoryW(Found, _countof(Found));
    if (Length == 0 || Length >= _countof(Found) ||
        FAILED(StringCchCatW(SearchList, _countof(SearchList), L";")) ||
        FAILED(StringCchCatW(SearchList, _countof(SearchList), Found)) ||
        FAILED(StringCchCatW(SearchList, _countof(SearchList), L"\\System;")) ||
        FAILED(StringCchCatW(SearchList, _countof(SearchList), Found)))
    {
        return ERROR_BAD_PATHNAME;
    }

    if (RpcImpersonateClient(hBinding) != RPC_S_OK)
        return ERROR_ACCESS_DENIED;

    if (!SearchPathW(SearchList, Candidate, L".exe", _countof(Found), Found, NULL))
    {
        dwError = GetLastError();
    }
    else
    {
        hFile = CreateFileW(Found, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE)
            dwError = GetLastError();
    }
    RpcRevertToSelf();

    if (dwError != ERROR_SUCCESS)
        return dwError;

    Length = GetFinalPathNameByHandleW(hFile, FinalPath, FinalPathChars, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (Length == 0 || Length >= FinalPathChars)
    {
        dwError = ERROR_BAD_PATHNAME;
        goto fail;
    }
    if (wcsncmp(FinalPath, L"\\\\?\\", 4) == 0)
        MoveMemory(FinalPath, FinalPath + 4, (Length - 4 + 1) * sizeof(WCHAR));

    /* Only a path on a fixed, system-defined drive letter is run elevated */
    if (FinalPath[1] != L':' || FinalPath[2] != L'\\')
    {
        dwError = ERROR_BAD_PATHNAME;
        goto fail;
    }
    Drive[0] = FinalPath[0];
    if (QueryDosDeviceW(Drive, Target, _countof(Target)) == 0 ||
        wcsncmp(Target, L"\\??\\", 4) == 0 ||
        wcsstr(Target, L"LanmanRedirector") != NULL ||
        wcsstr(Target, L"\\Device\\Mup") != NULL)
    {
        dwError = ERROR_BAD_PATHNAME;
        goto fail;
    }
    Target[0] = FinalPath[0];
    Target[1] = L':';
    Target[2] = L'\\';
    Target[3] = UNICODE_NULL;
    switch (GetDriveTypeW(Target))
    {
        case DRIVE_FIXED:
        case DRIVE_REMOVABLE:
        case DRIVE_CDROM:
            break;
        default:
            dwError = ERROR_BAD_PATHNAME;
            goto fail;
    }

    StringCchCopyW(SearchedPath, MAX_PATH, Found);
    *phFile = hFile;
    return ERROR_SUCCESS;

fail:
    CloseHandle(hFile);
    FinalPath[0] = UNICODE_NULL;
    return dwError;
}

/* consent.exe runs as SYSTEM in the caller's session on the caller's desktop and
 * answers with its exit code. A prompt nobody answers ends as a refusal. */
#define CONSENT_TIMEOUT_MS  (2 * 60 * 1000)
static
DWORD
AskConsent(
    _In_ DWORD SessionId,
    _In_ PCWSTR DesktopPath,
    _In_ PCWSTR FinalPath,
    _In_ PCWSTR CommandLine,
    _In_opt_ PCWSTR DisplayName,
    _In_opt_ PCWSTR IconReference,
    _In_ DWORD_PTR hwndOwner,
    _Out_ PBOOL Allowed)
{
    HANDLE hSelf = NULL, hSystem = NULL;
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo = { 0 };
    WCHAR Exe[MAX_PATH];
    PWSTR Cmd = NULL;
    SIZE_T CmdChars;
    DWORD ExitCode = IDNO, dwError = ERROR_SUCCESS;

    *Allowed = FALSE;

    if (!GetSystemDirectoryW(Exe, _countof(Exe)) ||
        FAILED(StringCchCatW(Exe, _countof(Exe), L"\\consent.exe")))
    {
        return ERROR_BAD_PATHNAME;
    }

    CmdChars = wcslen(Exe) + wcslen(FinalPath) + (CommandLine ? wcslen(CommandLine) : 0) +
               (DisplayName ? wcslen(DisplayName) : 0) + (IconReference ? wcslen(IconReference) : 0) + 64;
    Cmd = HeapAlloc(GetProcessHeap(), 0, CmdChars * sizeof(WCHAR));
    if (Cmd == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;
    /* /n "<name>" and /i "<icon>" are the COM class's LocalizedString and icon, both read
     * from HKLM by this service; neither is caller text */
    StringCchPrintfW(Cmd, CmdChars, L"\"%ls\"", Exe);
    if (DisplayName != NULL)
        StringCchPrintfW(Cmd + wcslen(Cmd), CmdChars - wcslen(Cmd), L" /n \"%ls\"", DisplayName);
    if (IconReference != NULL)
        StringCchPrintfW(Cmd + wcslen(Cmd), CmdChars - wcslen(Cmd), L" /i \"%ls\"", IconReference);
    StringCchPrintfW(Cmd + wcslen(Cmd), CmdChars - wcslen(Cmd), L" %Ix \"%ls\" %ls", hwndOwner,
                     FinalPath, CommandLine ? CommandLine : L"");

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hSelf) ||
        !DuplicateTokenEx(hSelf, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &hSystem) ||
        !SetTokenInformation(hSystem, TokenSessionId, &SessionId, sizeof(SessionId)))
    {
        dwError = GetLastError();
        goto done;
    }

    StartupInfo.lpDesktop = (LPWSTR)DesktopPath;
    if (!CreateProcessAsUserW(hSystem, Exe, Cmd, NULL, NULL, FALSE, CREATE_UNICODE_ENVIRONMENT,
                              NULL, NULL, &StartupInfo, &ProcessInfo))
    {
        dwError = GetLastError();
        goto done;
    }
    if (WaitForSingleObject(ProcessInfo.hProcess, CONSENT_TIMEOUT_MS) != WAIT_OBJECT_0)
    {
        TerminateProcess(ProcessInfo.hProcess, IDNO);
        WaitForSingleObject(ProcessInfo.hProcess, 5000);
    }
    else if (GetExitCodeProcess(ProcessInfo.hProcess, &ExitCode))
    {
        *Allowed = (ExitCode == IDYES);
    }
    CloseHandle(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hProcess);

done:
    if (hSystem != NULL)
        CloseHandle(hSystem);
    if (hSelf != NULL)
        CloseHandle(hSelf);
    HeapFree(GetProcessHeap(), 0, Cmd);
    return dwError;
}

/* CREDENTIAL MODE *********************************************************/

/* The wire shared with consent.exe: it writes one record, the broker answers one verdict. */
#define CONSENT_RECORD_VERSION      1
#define CONSENT_VERDICT_OK          0
#define CONSENT_VERDICT_WRONG       1
#define CONSENT_VERDICT_NOT_ADMIN   2
#define CONSENT_VERDICT_REFUSED     3
#define CONSENT_VERDICT_RESTRICTED  4
#define CONSENT_VERDICT_LOCKED      5
#define CONSENT_WRONG_DELAY_MS   1000

typedef struct _CONSENT_CREDENTIAL_RECORD
{
    DWORD Size;
    DWORD Version;
    WCHAR User[256];
    WCHAR Domain[256];
    WCHAR Password[256];
} CONSENT_CREDENTIAL_RECORD;

static INIT_ONCE InheritInit = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION InheritLock;

static
BOOL
CALLBACK
InitInheritLock(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context)
{
    InitializeCriticalSection(&InheritLock);
    return TRUE;
}

/* The local Administrators alias is enabled in the token (a limited token carries it
 * deny-only, so this is FALSE for the limited half of a split administrator). */
static
BOOL
TokenIsAdministrator(
    _In_ HANDLE hToken)
{
    SID_IDENTIFIER_AUTHORITY Nt = { SECURITY_NT_AUTHORITY };
    PSID Admins = NULL;
    HANDLE hImpersonation = NULL;
    BOOL IsMember = FALSE;

    /* CheckTokenMembership runs an access check, which needs an impersonation token; the
     * callers hold primary tokens. Deny-only membership (a filtered token) stays FALSE. */
    if (!DuplicateTokenEx(hToken, TOKEN_QUERY, NULL, SecurityIdentification, TokenImpersonation, &hImpersonation))
        return FALSE;
    if (AllocateAndInitializeSid(&Nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &Admins))
    {
        if (!CheckTokenMembership(hImpersonation, Admins, &IsMember))
            IsMember = FALSE;
        FreeSid(Admins);
    }
    CloseHandle(hImpersonation);
    return IsMember;
}

/* The logon's account is the one the caller holds (admin 1/3 verifies the caller's own password) */
static
BOOL
LogonTokenIsUser(
    _In_ HANDLE hToken,
    _In_opt_ PSID Sid)
{
    BYTE Buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD Length;

    if (Sid == NULL)
        return FALSE;
    if (!GetTokenInformation(hToken, TokenUser, Buffer, sizeof(Buffer), &Length))
        return FALSE;
    return EqualSid(((PTOKEN_USER)Buffer)->User.Sid, Sid);
}

static
BOOL
GetTokenUserAndDomain(
    _In_ HANDLE hToken,
    _Out_writes_(UserChars) PWSTR User,
    _In_ DWORD UserChars,
    _Out_writes_(DomainChars) PWSTR Domain,
    _In_ DWORD DomainChars)
{
    BYTE Buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD Length = 0, cu = UserChars, cd = DomainChars;
    SID_NAME_USE Use;

    if (!GetTokenInformation(hToken, TokenUser, Buffer, sizeof(Buffer), &Length))
        return FALSE;
    return LookupAccountSidW(NULL, ((PTOKEN_USER)Buffer)->User.Sid, User, &cu, Domain, &cd, &Use);
}

/* An owner window is honoured only when it belongs to the caller's process */
static
DWORD_PTR
AllowedOwner(
    _In_ DWORD_PTR hwndOwner,
    _In_ DWORD CallerPid)
{
    DWORD OwnerPid = 0;

    if (hwndOwner != 0 && IsWindow((HWND)hwndOwner) &&
        GetWindowThreadProcessId((HWND)hwndOwner, &OwnerPid) && OwnerPid == CallerPid)
    {
        return hwndOwner;
    }
    return 0;
}

/* The primary token a typed account's new process runs with: the linked (full) token when
 * the logon split, the token itself otherwise; NULL when that token is not an administrator. */
static
HANDLE
ProcessTokenFromLogon(
    _In_ HANDLE hLogon)
{
    TOKEN_LINKED_TOKEN Linked = { NULL };
    HANDLE hUse = NULL;
    DWORD Type = 0, Length;

    if (GetTokenInformation(hLogon, TokenElevationType, &Type, sizeof(Type), &Length) &&
        Type == TokenElevationTypeLimited &&
        GetTokenInformation(hLogon, TokenLinkedToken, &Linked, sizeof(Linked), &Length) &&
        Linked.LinkedToken != NULL)
    {
        hUse = Linked.LinkedToken;
    }
    else if (!DuplicateTokenEx(hLogon, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &hUse))
    {
        hUse = NULL;
    }
    if (hUse != NULL && !TokenIsAdministrator(hUse))
    {
        CloseHandle(hUse);
        hUse = NULL;
    }
    return hUse;
}

typedef struct _CRED_WORKER
{
    HANDLE RecordPipe;  /* the broker reads */
    HANDLE VerdictPipe; /* the broker writes */
    BOOL VerifyOnly;    /* admin 1/3: only confirm the password, the caller's linked token is used */
    PSID VerifySid;     /* in VerifyOnly, the account the password must belong to: VerifySidBuf or NULL */
    BYTE VerifySidBuf[SECURITY_MAX_SID_SIZE];
    BOOL Allowed;
    HANDLE Token;       /* the process token for the standard-user case (NULL when VerifyOnly) */
} CRED_WORKER, *PCRED_WORKER;

/* One try per record consent sends: the broker runs LogonUser, zeroes the record, answers a
 * verdict, and stops on the first success or when consent closes the pipe (Cancel). */
static
DWORD
WINAPI
CredWorker(
    _In_ LPVOID Param)
{
    PCRED_WORKER Worker = (PCRED_WORKER)Param;
    CONSENT_CREDENTIAL_RECORD Record;
    HANDLE hLogon, hUse;
    DWORD Read = 0, Written = 0, Verdict;

    for (;;)
    {
        if (!ReadFile(Worker->RecordPipe, &Record, sizeof(Record), &Read, NULL) || Read != sizeof(Record))
        {
            SecureZeroMemory(&Record, sizeof(Record));
            break;
        }
        if (Record.Size != sizeof(Record) || Record.Version != CONSENT_RECORD_VERSION)
        {
            SecureZeroMemory(&Record, sizeof(Record));
            break;
        }
        /* never trust the length of input from a pipe: force the terminators */
        Record.User[_countof(Record.User) - 1] = UNICODE_NULL;
        Record.Domain[_countof(Record.Domain) - 1] = UNICODE_NULL;
        Record.Password[_countof(Record.Password) - 1] = UNICODE_NULL;

        hLogon = NULL;
        hUse = NULL;
        Verdict = CONSENT_VERDICT_WRONG;
        if (LogonUserW(Record.User,
                       Record.Domain[0] ? Record.Domain : NULL,
                       Record.Password,
                       LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &hLogon))
        {
            if (Worker->VerifyOnly)
            {
                /* the password must be the caller's own account, not any valid account */
                Verdict = LogonTokenIsUser(hLogon, Worker->VerifySid) ?
                          CONSENT_VERDICT_OK : CONSENT_VERDICT_WRONG;
            }
            else
            {
                hUse = ProcessTokenFromLogon(hLogon);
                if (hUse != NULL)
                {
                    Worker->Token = hUse;
                    Verdict = CONSENT_VERDICT_OK;
                }
                else
                {
                    Verdict = CONSENT_VERDICT_NOT_ADMIN;
                }
            }
            CloseHandle(hLogon);
        }
        else
        {
            DWORD LogonError = GetLastError();
            Verdict = (LogonError == ERROR_ACCOUNT_LOCKED_OUT) ? CONSENT_VERDICT_LOCKED :
                      (LogonError == ERROR_ACCOUNT_RESTRICTION) ? CONSENT_VERDICT_RESTRICTED :
                      CONSENT_VERDICT_WRONG;
        }

        SecureZeroMemory(&Record, sizeof(Record));
        /* record success before telling consent: the start depends on the broker's own
         * LogonUser, so a verdict write cut off at the deadline still leaves a correct answer */
        if (Verdict == CONSENT_VERDICT_OK)
            Worker->Allowed = TRUE;
        else
            /* With no give-up cap, throttle guessing; the 2-minute consent deadline still
             * bounds the whole session, and account lockout applies to the logon as well */
            Sleep(CONSENT_WRONG_DELAY_MS);

        if (!WriteFile(Worker->VerdictPipe, &Verdict, sizeof(Verdict), &Written, NULL) ||
            Written != sizeof(Verdict))
        {
            break;
        }
        if (Verdict == CONSENT_VERDICT_OK)
            break;
    }
    SecureZeroMemory(&Record, sizeof(Record));
    return 0;
}

/* consent.exe in credential mode, with one record pipe and one verdict pipe inherited and
 * nothing else of the broker's. The broker serves the records on a worker thread while it
 * waits the same two minutes for consent; the verified token (standard-user case) comes back. */
static
DWORD
AskCredentials(
    _In_ DWORD SessionId,
    _In_ PCWSTR DesktopPath,
    _In_ PCWSTR FinalPath,
    _In_opt_ PCWSTR CommandLine,
    _In_opt_ PCWSTR DisplayName,
    _In_opt_ PCWSTR IconReference,
    _In_ DWORD_PTR hwndOwner,
    _In_opt_ PCWSTR FixedAccount,
    _In_ BOOL VerifyOnly,
    _In_opt_ PSID VerifySid,
    _Out_ PBOOL Allowed,
    _Out_ PHANDLE phToken)
{
    HANDLE hSelf = NULL, hSystem = NULL, hThread = NULL;
    HANDLE RecordRead = NULL, RecordWrite = NULL, VerdictRead = NULL, VerdictWrite = NULL;
    SECURITY_ATTRIBUTES Sa = { sizeof(Sa), NULL, FALSE };
    STARTUPINFOEXW Si;
    PROCESS_INFORMATION Pi = { 0 };
    PCRED_WORKER Worker = NULL;
    SIZE_T AttrSize = 0;
    HANDLE InheritList[2];
    WCHAR Exe[MAX_PATH];
    PWSTR Cmd = NULL;
    SIZE_T CmdChars;
    BOOL LockHeld = FALSE, Created = FALSE, Abandoned = FALSE;
    DWORD dwError = ERROR_SUCCESS;

    *Allowed = FALSE;
    *phToken = NULL;
    ZeroMemory(&Si, sizeof(Si));
    Si.StartupInfo.cb = sizeof(Si);

    if (!GetSystemDirectoryW(Exe, _countof(Exe)) ||
        FAILED(StringCchCatW(Exe, _countof(Exe), L"\\consent.exe")))
    {
        return ERROR_BAD_PATHNAME;
    }

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hSelf) ||
        !DuplicateTokenEx(hSelf, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &hSystem) ||
        !SetTokenInformation(hSystem, TokenSessionId, &SessionId, sizeof(SessionId)))
    {
        dwError = GetLastError();
        goto done;
    }

    InitOnceExecuteOnce(&InheritInit, InitInheritLock, NULL, NULL);
    EnterCriticalSection(&InheritLock);
    LockHeld = TRUE;

    /* record: consent writes, broker reads; verdict: broker writes, consent reads */
    if (!CreatePipe(&RecordRead, &RecordWrite, &Sa, 0) ||
        !CreatePipe(&VerdictRead, &VerdictWrite, &Sa, 0))
    {
        dwError = GetLastError();
        goto done;
    }

    CmdChars = wcslen(Exe) + wcslen(FinalPath) + (FixedAccount ? wcslen(FixedAccount) : 0) +
               (CommandLine ? wcslen(CommandLine) : 0) + (DisplayName ? wcslen(DisplayName) : 0) +
               (IconReference ? wcslen(IconReference) : 0) + 128;
    Cmd = HeapAlloc(GetProcessHeap(), 0, CmdChars * sizeof(WCHAR));
    if (Cmd == NULL)
    {
        dwError = ERROR_NOT_ENOUGH_MEMORY;
        goto done;
    }
    /* /n and /i come before /c, as for AskConsent: a COM class's HKLM name and icon */
    StringCchPrintfW(Cmd, CmdChars, L"\"%ls\"", Exe);
    if (DisplayName != NULL)
        StringCchPrintfW(Cmd + wcslen(Cmd), CmdChars - wcslen(Cmd), L" /n \"%ls\"", DisplayName);
    if (IconReference != NULL)
        StringCchPrintfW(Cmd + wcslen(Cmd), CmdChars - wcslen(Cmd), L" /i \"%ls\"", IconReference);
    StringCchPrintfW(Cmd + wcslen(Cmd), CmdChars - wcslen(Cmd), L" /c \"%ls\" %Ix %Ix %Ix \"%ls\" %ls",
                     FixedAccount ? FixedAccount : L"",
                     (ULONG_PTR)RecordWrite, (ULONG_PTR)VerdictRead, hwndOwner,
                     FinalPath, CommandLine ? CommandLine : L"");

    InitializeProcThreadAttributeList(NULL, 1, 0, &AttrSize);
    Si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, AttrSize);
    if (Si.lpAttributeList == NULL)
    {
        dwError = ERROR_NOT_ENOUGH_MEMORY;
        goto done;
    }
    if (!InitializeProcThreadAttributeList(Si.lpAttributeList, 1, 0, &AttrSize))
    {
        dwError = GetLastError();
        HeapFree(GetProcessHeap(), 0, Si.lpAttributeList);
        Si.lpAttributeList = NULL;
        goto done;
    }
    InheritList[0] = RecordWrite;
    InheritList[1] = VerdictRead;
    if (!UpdateProcThreadAttribute(Si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   InheritList, sizeof(InheritList), NULL, NULL))
    {
        dwError = GetLastError();
        goto done;
    }

    /* the broker's own ends are never inheritable; only consent's two ends are made so, here
     * under the lock right before the create, so the window a foreign netsvcs launch could
     * inherit them in is as small as possible (the bounded join below covers the rest) */
    if (!SetHandleInformation(RecordWrite, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) ||
        !SetHandleInformation(VerdictRead, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
    {
        dwError = GetLastError();
        goto done;
    }

    Si.StartupInfo.lpDesktop = (LPWSTR)DesktopPath;
    if (!CreateProcessAsUserW(hSystem, Exe, Cmd, NULL, NULL, TRUE,
                              CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                              NULL, NULL, &Si.StartupInfo, &Pi))
    {
        dwError = GetLastError();
        goto done;
    }
    Created = TRUE;

    /* the broker keeps only its own ends from here */
    CloseHandle(RecordWrite); RecordWrite = NULL;
    CloseHandle(VerdictRead); VerdictRead = NULL;
    LeaveCriticalSection(&InheritLock);
    LockHeld = FALSE;

    Worker = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Worker));
    if (Worker == NULL)
    {
        dwError = ERROR_NOT_ENOUGH_MEMORY;
        TerminateProcess(Pi.hProcess, IDNO);
    }
    else
    {
        Worker->RecordPipe = RecordRead;
        Worker->VerdictPipe = VerdictWrite;
        Worker->VerifyOnly = VerifyOnly;
        /* copy the caller SID into the worker so it owns what it compares; a worker abandoned
         * on the bounded-join path must never read the handler's returned stack frame */
        if (VerifySid != NULL && IsValidSid(VerifySid) &&
            CopySid(sizeof(Worker->VerifySidBuf), Worker->VerifySidBuf, VerifySid))
        {
            Worker->VerifySid = (PSID)Worker->VerifySidBuf;
        }
        hThread = CreateThread(NULL, 0, CredWorker, Worker, 0, NULL);
        if (hThread == NULL)
        {
            dwError = GetLastError();
            TerminateProcess(Pi.hProcess, IDNO);
        }
    }

    if (WaitForSingleObject(Pi.hProcess, CONSENT_TIMEOUT_MS) != WAIT_OBJECT_0)
    {
        TerminateProcess(Pi.hProcess, IDNO);
        WaitForSingleObject(Pi.hProcess, 5000);
    }

    /* consent has gone; unblock the worker's own pipe I/O and join it under a bound. A write
     * end inherited by another service could outlive consent, so the read never ends on its
     * own: cancelling the worker's synchronous I/O does. If even that does not free it, the
     * elevation is refused and the worker, its struct and its pipe ends are abandoned (never
     * touched again), which is safe because nothing waits on them. */
    if (hThread != NULL)
    {
        CancelSynchronousIo(hThread);
        if (WaitForSingleObject(hThread, 10000) == WAIT_OBJECT_0)
        {
            if (dwError == ERROR_SUCCESS)
            {
                *Allowed = Worker->Allowed;
                *phToken = Worker->Token;
            }
            else if (Worker->Token != NULL)
            {
                CloseHandle(Worker->Token);
            }
            CloseHandle(hThread);
            HeapFree(GetProcessHeap(), 0, Worker);
            Worker = NULL;
        }
        else
        {
            CloseHandle(hThread);
            Abandoned = TRUE;
        }
    }

done:
    if (Created)
    {
        CloseHandle(Pi.hThread);
        CloseHandle(Pi.hProcess);
    }
    if (Si.lpAttributeList != NULL)
    {
        DeleteProcThreadAttributeList(Si.lpAttributeList);
        HeapFree(GetProcessHeap(), 0, Si.lpAttributeList);
    }
    if (!Abandoned)
    {
        if (RecordRead != NULL) CloseHandle(RecordRead);
        if (VerdictWrite != NULL) CloseHandle(VerdictWrite);
        if (Worker != NULL) HeapFree(GetProcessHeap(), 0, Worker);
    }
    if (RecordWrite != NULL) CloseHandle(RecordWrite);
    if (VerdictRead != NULL) CloseHandle(VerdictRead);
    if (LockHeld) LeaveCriticalSection(&InheritLock);
    if (Cmd != NULL) HeapFree(GetProcessHeap(), 0, Cmd);
    if (hSystem != NULL) CloseHandle(hSystem);
    if (hSelf != NULL) CloseHandle(hSelf);
    return dwError;
}

typedef struct _PROFILE_WATCH
{
    HANDLE Process;
    HANDLE Token;
    HANDLE Profile;
} PROFILE_WATCH, *PPROFILE_WATCH;

static
DWORD
WINAPI
ProfileWatchThread(
    _In_ LPVOID Param)
{
    PPROFILE_WATCH Watch = (PPROFILE_WATCH)Param;

    WaitForSingleObject(Watch->Process, INFINITE);
    UnloadUserProfile(Watch->Token, Watch->Profile);
    CloseHandle(Watch->Token);
    CloseHandle(Watch->Process);
    HeapFree(GetProcessHeap(), 0, Watch);
    return 0;
}

/* Unload the standard user's borrowed profile and drop its token when the process exits. On
 * success the watcher owns the token; on failure the caller keeps it and cleans up inline. */
static
BOOL
WatchProfileUnload(
    _In_ HANDLE hToken,
    _In_ HANDLE hProfile,
    _In_ HANDLE hProcess)
{
    PPROFILE_WATCH Watch;
    HANDLE hThread, hDupProcess = NULL;

    if (!DuplicateHandle(GetCurrentProcess(), hProcess, GetCurrentProcess(), &hDupProcess,
                         SYNCHRONIZE, FALSE, 0))
    {
        return FALSE;
    }
    Watch = HeapAlloc(GetProcessHeap(), 0, sizeof(*Watch));
    if (Watch == NULL)
    {
        CloseHandle(hDupProcess);
        return FALSE;
    }
    Watch->Process = hDupProcess;
    Watch->Token = hToken;
    Watch->Profile = hProfile;
    hThread = CreateThread(NULL, 0, ProfileWatchThread, Watch, 0, NULL);
    if (hThread == NULL)
    {
        CloseHandle(hDupProcess);
        HeapFree(GetProcessHeap(), 0, Watch);
        return FALSE;
    }
    CloseHandle(hThread);
    return TRUE;
}

/* Give an object the security the token carries by default (its user as owner, the token's
 * default DACL), the way CreateProcessAsUserW does, instead of this SYSTEM service's own. */
static
VOID
ApplyUserSecurity(_In_ HANDLE Object, _In_ HANDLE Token)
{
    BYTE OwnerBuf[256], GroupBuf[256];
    PTOKEN_OWNER Owner = (PTOKEN_OWNER)OwnerBuf;
    PTOKEN_PRIMARY_GROUP Group = (PTOKEN_PRIMARY_GROUP)GroupBuf;
    PTOKEN_DEFAULT_DACL Dacl;
    SECURITY_DESCRIPTOR Sd;
    DWORD Len = 0;

    GetTokenInformation(Token, TokenDefaultDacl, NULL, 0, &Len);
    if (Len != 0 && (Dacl = (PTOKEN_DEFAULT_DACL)HeapAlloc(GetProcessHeap(), 0, Len)) != NULL)
    {
        /* Set the DACL on its own, so a refused owner cannot drop it with the same call */
        if (GetTokenInformation(Token, TokenDefaultDacl, Dacl, Len, &Len) &&
            InitializeSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION))
        {
            SetSecurityDescriptorDacl(&Sd, TRUE, Dacl->DefaultDacl, FALSE);
            if (!SetKernelObjectSecurity(Object, DACL_SECURITY_INFORMATION, &Sd))
                WARN("could not set the elevated object's DACL: %lu\n", GetLastError());
        }
        HeapFree(GetProcessHeap(), 0, Dacl);
    }
    if (GetTokenInformation(Token, TokenOwner, Owner, sizeof(OwnerBuf), &Len) &&
        GetTokenInformation(Token, TokenPrimaryGroup, Group, sizeof(GroupBuf), &Len) &&
        InitializeSecurityDescriptor(&Sd, SECURITY_DESCRIPTOR_REVISION))
    {
        SetSecurityDescriptorOwner(&Sd, Owner->Owner, FALSE);
        SetSecurityDescriptorGroup(&Sd, Group->PrimaryGroup, FALSE);
        if (!SetKernelObjectSecurity(Object, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION, &Sd))
            WARN("could not set the elevated object's owner: %lu\n", GetLastError());
    }
}

/* Launch a verified image handle as the elevated user: enable the primary-token privilege
 * (as CreateProcessAsUserW would) around the direct call, then give the suspended process and
 * thread the user's own default security before the caller resumes it. */
static
BOOL
LaunchHeldImageAsUser(
    _In_ HANDLE hImage,
    _In_ HANDLE Token,
    _In_ PCWSTR Path,
    _In_ PWSTR CommandLine,
    _In_ DWORD CreationFlags,
    _In_opt_ LPVOID Environment,
    _In_opt_ PCWSTR CurrentDirectory,
    _In_ LPSTARTUPINFOW StartupInfo,
    _Out_ LPPROCESS_INFORMATION ProcessInfo)
{
    BOOLEAN Impersonating = NT_SUCCESS(RtlImpersonateSelf(SecurityImpersonation));
    BOOL Launched;
    DWORD LastError;

    if (Impersonating)
    {
        BOOLEAN OldState;
        RtlAdjustPrivilege(SE_ASSIGNPRIMARYTOKEN_PRIVILEGE, TRUE, TRUE, &OldState);
    }
    Launched = BaseCreateProcessFromImageHandleW(hImage, Token, Path, CommandLine, NULL, NULL, FALSE,
                                                 CreationFlags, Environment, CurrentDirectory,
                                                 StartupInfo, ProcessInfo);
    /* capture the failure before RevertToSelf, which would overwrite the last error */
    LastError = Launched ? ERROR_SUCCESS : GetLastError();
    if (Impersonating)
        RevertToSelf();
    if (!Launched)
    {
        SetLastError(LastError);
        return FALSE;
    }
    /* The elevated process and thread belong to the user, not to this service */
    ApplyUserSecurity(ProcessInfo->hProcess, Token);
    ApplyUserSecurity(ProcessInfo->hThread, Token);
    return TRUE;
}

/* The process is created suspended and started only if its image is the very file the broker
 * opened and consent verified: a parent directory swapped for a junction between the open and
 * the create would otherwise run a different binary under the verified prompt. */
static
BOOL
StartedImageIsHeld(
    _In_ HANDLE hProcess,
    _In_ HANDLE hHeld)
{
    WCHAR Path[MAX_PATH];
    DWORD Chars = _countof(Path);
    HANDLE hStarted;
    BY_HANDLE_FILE_INFORMATION Started, Held;
    BOOL Same = FALSE;

    if (!GetFileInformationByHandle(hHeld, &Held))
        return FALSE;
    if (!QueryFullProcessImageNameW(hProcess, 0, Path, &Chars))
        return FALSE;
    hStarted = CreateFileW(Path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hStarted == INVALID_HANDLE_VALUE)
        return FALSE;
    if (GetFileInformationByHandle(hStarted, &Started))
    {
        Same = (Started.dwVolumeSerialNumber == Held.dwVolumeSerialNumber &&
                Started.nFileIndexHigh == Held.nFileIndexHigh &&
                Started.nFileIndexLow == Held.nFileIndexLow);
    }
    CloseHandle(hStarted);
    return Same;
}

/* uiAccess: the image's own manifest, through the loader's parser; the file is held open
 * without write or delete sharing, so this path still names the content that was checked.
 * Only asInvoker carries the grant; a uiAccess image that asks for an administrator goes
 * through the normal consent path. */

/* A validly Authenticode-signed image chains to a trusted root, checked on the held handle
 * (never re-opened by name). Only ERROR_SUCCESS is trusted; a stub or any error counts as
 * untrusted, so a broken WinVerifyTrust fails closed. The chain alone is not enough: wintrust
 * skips the image-hash check for a signature that is not Authenticode indirect data, so the
 * decoded signature must be PE-image indirect data, or a stapled catalog signature would pass
 * with nothing binding it to this image's bytes. */
static
BOOL
WinVerifyTrustOk(
    _In_ HANDLE hImage)
{
    WINTRUST_FILE_INFO FileInfo;
    WINTRUST_DATA TrustData;
    CRYPT_PROVIDER_DATA *ProviderData;
    GUID Action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    BOOL Trusted = FALSE;

    ZeroMemory(&FileInfo, sizeof(FileInfo));
    FileInfo.cbStruct = sizeof(FileInfo);
    FileInfo.hFile = hImage;
    ZeroMemory(&TrustData, sizeof(TrustData));
    TrustData.cbStruct = sizeof(TrustData);
    TrustData.dwUIChoice = WTD_UI_NONE;
    TrustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    TrustData.dwUnionChoice = WTD_CHOICE_FILE;
    TrustData.pFile = &FileInfo;
    TrustData.dwStateAction = WTD_STATEACTION_VERIFY;
    if (WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &Action, &TrustData) == ERROR_SUCCESS)
    {
        ProviderData = WTHelperProvDataFromStateData(TrustData.hWVTStateData);
        if (ProviderData != NULL && ProviderData->hMsg != NULL && ProviderData->pPDSip != NULL &&
            ProviderData->pPDSip->psIndirectData != NULL)
        {
            char ContentType[sizeof(SPC_INDIRECT_DATA_OBJID)];
            DWORD ContentTypeSize = sizeof(ContentType);

            /* psIndirectData is untyped: read it as SIP_INDIRECT_DATA only once the inner content
             * is known to be indirect data (a stapled catalog decodes to a CTL_INFO instead), then
             * require the indirect data to describe a PE image, the test the verifier hashes on. */
            if (CryptMsgGetParam(ProviderData->hMsg, CMSG_INNER_CONTENT_TYPE_PARAM, 0,
                                 ContentType, &ContentTypeSize) &&
                !strcmp(ContentType, SPC_INDIRECT_DATA_OBJID) &&
                ProviderData->pPDSip->psIndirectData->Data.pszObjId != NULL &&
                !strcmp(ProviderData->pPDSip->psIndirectData->Data.pszObjId, SPC_PE_IMAGE_DATA_OBJID))
            {
                Trusted = TRUE;
            }
        }
    }
    TrustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &Action, &TrustData);
    return Trusted;
}

/* The uiAccess trust question is only "is this image trusted": listed by content hash on the
 * held handle (the argument rule governs auto-elevation only), or validly Authenticode-signed. */
static
BOOL
UiAccessImageTrusted(
    _In_ HANDLE hImage,
    _In_ PCWSTR FinalPath)
{
    BOOL Listed = FALSE;

    if (TilCheckImage(hImage, FinalPath, NULL, TIL_ROLE_UI_ACCESS, &Listed) == ERROR_SUCCESS && Listed)
        return TRUE;
    return WinVerifyTrustOk(hImage);
}

static
BOOL
ImageRequestsUiAccess(
    _In_ PCWSTR FinalPath)
{
    ACTCTXW ActCtx = { sizeof(ActCtx) };
    ACTIVATION_CONTEXT_RUN_LEVEL_INFORMATION RunLevel;
    HANDLE hActCtx;
    BOOL UiAccess = FALSE;

    ActCtx.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
    ActCtx.lpSource = FinalPath;
    ActCtx.lpResourceName = MAKEINTRESOURCEW(1);
    hActCtx = CreateActCtxW(&ActCtx);
    if (hActCtx == INVALID_HANDLE_VALUE)
        return FALSE;
    /* The uiAccess attribute rides the run-level information, not the
     * applicationSettings entities QueryActCtxSettingsW reads */
    if (QueryActCtxW(0, hActCtx, NULL, RunlevelInformationInActivationContext,
                     &RunLevel, sizeof(RunLevel), NULL) &&
        RunLevel.RunLevel == ACTCTX_RUN_LEVEL_AS_INVOKER &&
        RunLevel.UiAccess != 0)
    {
        UiAccess = TRUE;
    }
    ReleaseActCtx(hActCtx);
    return UiAccess;
}

/* The grant of a validated image: TokenUIAccess plus a stepped integrity label on the caller's
 * token (Win11 measured: a split admin's uiAccess token is Limited + 0x3000, a standard user's
 * is Default + 0x2010). The broker's SeTcbPrivilege allows both; no privilege or group is added. */
static
BOOL
GrantUiAccess(
    _In_ HANDLE hToken,
    _In_ DWORD IntegrityRid)
{
    SID_IDENTIFIER_AUTHORITY MandatoryAuthority = SECURITY_MANDATORY_LABEL_AUTHORITY;
    TOKEN_MANDATORY_LABEL Label;
    PSID HighSid;
    ULONG Value = 1;
    BOOL Ok;

    if (!SetTokenInformation(hToken, TokenUIAccess, &Value, sizeof(Value)))
        return FALSE;

    if (!AllocateAndInitializeSid(&MandatoryAuthority, 1, IntegrityRid,
                                  0, 0, 0, 0, 0, 0, 0, &HighSid))
    {
        return FALSE;
    }
    Label.Label.Sid = HighSid;
    Label.Label.Attributes = 0;
    Ok = SetTokenInformation(hToken, TokenIntegrityLevel, &Label,
                             (DWORD)(sizeof(Label) + GetLengthSid(HighSid)));
    FreeSid(HighSid);
    return Ok;
}

/* The token of a uiAccess launch: a duplicate of the caller's own token. The grant needs the
 * image in a secure location; a split admin's filtered half gets High, a standard user (a
 * non-elevated Default token) gets 0x2010, and an unreadable elevation answer grants nothing.
 * The grant is all or nothing: a token that could not be marked runs unmarked, never refused. */
static
DWORD
PrepareUiAccessToken(
    _In_ HANDLE hCallerToken,
    _In_ PCWSTR FinalPath,
    _Out_ PHANDLE phLaunchToken,
    _Out_ PBOOL pGranted)
{
    HANDLE hLaunchToken;
    DWORD Value, Elevated, SecurePaths, GrantRid = 0;

    *phLaunchToken = NULL;
    *pGranted = FALSE;

    SecurePaths = ReadPolicyDword(L"EnableSecureUIAPaths", 1);
    if ((SecurePaths == 0 || TilIsAdminOnlyLocation(FinalPath)) &&
        GetTokenDword(hCallerToken, TokenElevationType, &Value))
    {
        if (Value == TokenElevationTypeLimited)
        {
            GrantRid = SECURITY_MANDATORY_HIGH_RID;
        }
        else if (Value == TokenElevationTypeDefault)
        {
            /* A standard user is a non-elevated Default token; a full admin is Default but
             * elevated, and starts the image itself. */
            Elevated = 1;
            if (GetTokenDword(hCallerToken, TokenElevation, &Elevated) && Elevated == 0)
                GrantRid = 0x2010;
        }
    }

    if (!DuplicateTokenEx(hCallerToken, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation,
                          TokenPrimary, &hLaunchToken))
    {
        return GetLastError();
    }

    if (GrantRid != 0)
    {
        if (GrantUiAccess(hLaunchToken, GrantRid))
        {
            *pGranted = TRUE;
            if (SecurePaths == 0)
                WARN("Granting uiAccess to %S while EnableSecureUIAPaths is off\n", FinalPath);
        }
        else
        {
            /* The grant is all or nothing: a token that could not be marked runs unmarked */
            CloseHandle(hLaunchToken);
            if (!DuplicateTokenEx(hCallerToken, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation,
                                  TokenPrimary, &hLaunchToken))
            {
                return GetLastError();
            }
        }
    }

    *phLaunchToken = hLaunchToken;
    return ERROR_SUCCESS;
}

void
__stdcall
RAiLaunchAdminProcess(
    handle_t hBinding,
    APPINFO_LAUNCH_REQUEST *pRequest,
    APPINFO_LAUNCH_RESPONSE *pResponse)
{
    HANDLE hCallerProcess = NULL, hCallerToken = NULL, hImage = NULL;
    TOKEN_LINKED_TOKEN Linked = { NULL };
    PPENDING_PROMPT Prompt = NULL;
    PDESKTOP_GRANT Grant = NULL;
    PVOID Environment = NULL;
    PROFILEINFOW Profile = { sizeof(Profile) };
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo = { 0 };
    WCHAR SearchedPath[MAX_PATH], FinalPath[MAX_PATH], SystemDir[MAX_PATH];
    PWSTR CommandLine = NULL;
    PCWSTR Desktop, ConsentDesktop, CurrentDirectory = NULL, FixedAccount = NULL;
    LUID LogonId;
    APPINFO_ADMIN_PROMPT Policy = AppInfoPromptConsent;
    DWORD SessionId = 0, CallerPid = 0, Length, dwError, Type = 0, UserPolicy;
    DWORD_PTR hwndOwner = 0;
    HANDLE ProcessToken = NULL, VerifiedToken = NULL, UiAccessToken = NULL, hCallerHandle = NULL;
    BOOL ForceSecureDesktop = FALSE;
    handle_t hSecureDesktop = NULL;
    PSID CallerSid = NULL;
    BYTE CallerUserBuf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    WCHAR Account[256] = L"", User[256], Domain[256], ProfileUser[256], ProfileDomain[256];
    BOOL Allowed = FALSE, AutoApproved = FALSE, Credentials = FALSE, VerifyOnly = FALSE;
    BOOL StandardUser = FALSE, ProfileLoaded = FALSE, UiAccess = FALSE;

    TRACE("RAiLaunchAdminProcess(%p %p %p)\n", hBinding, pRequest, pResponse);

    ZeroMemory(pResponse, sizeof(*pResponse));

    dwError = OpenElevationCaller(hBinding, &hCallerProcess, &hCallerToken, &LogonId, &SessionId, &CallerPid);
    if (dwError != ERROR_SUCCESS)
        goto done;

    Desktop = (pRequest->Desktop && pRequest->Desktop[0]) ? pRequest->Desktop : L"WinSta0\\Default";
    if (wcslen(Desktop) >= MAX_PATH)
    {
        dwError = ERROR_INVALID_PARAMETER;
        goto done;
    }
    dwError = CheckClientDesktopPath(hBinding, Desktop, SessionId);
    if (dwError != ERROR_SUCCESS)
    {
        dwError = ERROR_ACCESS_DENIED;
        goto done;
    }

    dwError = OpenElevationImage(hBinding, pRequest->ApplicationName, pRequest->CommandLine,
                                 pRequest->CurrentDirectory, &hImage, SearchedPath, FinalPath, _countof(FinalPath));
    if (dwError != ERROR_SUCCESS)
        goto done;

    /* The caller's token and the policy decide the prompt and the token, never anything the
     * caller sent. An enabled administrator is already elevated: not the broker's business. A
     * split administrator uses ConsentPromptBehaviorAdmin and its own linked token. A standard
     * user uses ConsentPromptBehaviorUser and the token of an administrator's new logon. */
    if (TokenIsAdministrator(hCallerToken) ||
        !GetTokenInformation(hCallerToken, TokenElevationType, &Type, sizeof(Type), &Length) ||
        Type == TokenElevationTypeFull)
    {
        dwError = ERROR_ELEVATION_REQUIRED;
        goto done;
    }
    /* A Default token marked elevated (the LSA elevated-logon mark) without being an
     * administrator is not the broker's business either; an unreadable elevation answer
     * refuses, never falls through to a prompt. */
    if (Type == TokenElevationTypeDefault)
    {
        DWORD Elevated = 1;

        if (!GetTokenDword(hCallerToken, TokenElevation, &Elevated) || Elevated != 0)
        {
            dwError = ERROR_ELEVATION_REQUIRED;
            goto done;
        }
    }

    /* A uiAccess (asInvoker) image never prompts: it is validated and launched here. Trust is
     * decided first - an untrusted image is refused (ERROR_CANCELLED), never started without
     * the grant; a trusted one is granted in a secure location and started without the grant
     * outside one, as Win11 does. A granted launch gets the same hygiene as an auto-approved
     * one: nothing the caller chose but the arguments reaches the elevated process. */
    if (ImageRequestsUiAccess(FinalPath))
    {
        if (!UiAccessImageTrusted(hImage, FinalPath))
        {
            dwError = ERROR_CANCELLED;
            goto done;
        }
        dwError = PrepareUiAccessToken(hCallerToken, FinalPath, &UiAccessToken, &UiAccess);
        if (dwError != ERROR_SUCCESS)
            goto done;
        ProcessToken = UiAccessToken;
        AutoApproved = UiAccess;
        Policy = AppInfoPromptNone;
    }
    else if (GetTokenInformation(hCallerToken, TokenElevationType, &Type, sizeof(Type), &Length) &&
        Type == TokenElevationTypeLimited &&
        GetTokenInformation(hCallerToken, TokenLinkedToken, &Linked, sizeof(Linked), &Length) &&
        Linked.LinkedToken != NULL)
    {
        /* With UAC off at boot the LSA split no logon, so the pair was built by its caller: refused */
        if (!UacOnThisBoot())
        {
            dwError = ERROR_ACCESS_DENIED;
            goto done;
        }
        ProcessToken = Linked.LinkedToken;
        Policy = AppInfoAdminPrompt(&ForceSecureDesktop);

        /* The credential modes run here, against the caller's own account: a plain appinfo client
         * answers ERROR_ELEVATION_REQUIRED, but the broker can verify the password and elevate. */
        if (Policy == AppInfoPromptCredentials)
        {
            Credentials = TRUE;
            VerifyOnly = TRUE;
            if (GetTokenInformation(hCallerToken, TokenUser, CallerUserBuf, sizeof(CallerUserBuf), &Length))
                CallerSid = ((PTOKEN_USER)CallerUserBuf)->User.Sid;
            if (GetTokenUserAndDomain(hCallerToken, User, _countof(User), Domain, _countof(Domain)))
                StringCchPrintfW(Account, _countof(Account), L"%ls\\%ls", Domain, User);
            FixedAccount = Account;
        }
        /* Policy 5 is "consent for non-Windows binaries": a listed system component needs none */
        else if (Policy == AppInfoPromptConsentOrAuto)
        {
            AutoApproved = IsAutoApprovedImage(hImage, SearchedPath, FinalPath, pRequest->CommandLine);
        }
    }
    else
    {
        UserPolicy = ReadPolicyDword(L"ConsentPromptBehaviorUser", 3);
        if (UserPolicy != 1 && UserPolicy != 3)
        {
            /* user 0 and any unknown value refuse the standard user at once, with the error Windows gives */
            dwError = ERROR_ACCESS_DISABLED_BY_POLICY;
            goto done;
        }
        Credentials = TRUE;
        StandardUser = TRUE;
        /* 1 is "credentials on the secure desktop", forced as admin policies 1 and 2 are */
        ForceSecureDesktop = (UserPolicy == 1);
    }

    if (StandardUser || (Policy != AppInfoPromptNone && !AutoApproved))
    {
        {
            BOOL Busy;
            ULONGLONG Now, Deadline = GetTickCount64() + CONSENT_TIMEOUT_MS + 30000;

            for (;;)
            {
                Prompt = BeginPrompt(&LogonId, &Busy);
                if (Prompt != NULL)
                    break;
                if (!Busy)
                {
                    dwError = ERROR_NOT_ENOUGH_MEMORY;
                    goto done;
                }
                Now = GetTickCount64();
                if (Now >= Deadline)
                {
                    dwError = ERROR_BUSY;
                    goto done;
                }
                dwError = WaitPromptEnd(&LogonId, (DWORD)(Deadline - Now));
                if (dwError != ERROR_SUCCESS)
                    goto done;
                /* a requester that died while queued gets no prompt */
                if (CallerGone(hCallerProcess))
                {
                    dwError = ERROR_CANCELLED;
                    goto done;
                }
            }
        }

        /* The policy is the broker's to read; both prompts go to the secure desktop when it says
         * so, and a secure desktop that cannot be held refuses the request (no quieter prompt
         * instead). An absent value means on, as on Windows. Policies 1 and 2 force the secure
         * desktop whatever PromptOnSecureDesktop says, as Win11 does. */
        ConsentDesktop = Desktop;
        if (ForceSecureDesktop || ReadPolicyDword(L"PromptOnSecureDesktop", 1) != 0)
        {
            dwError = SecureDesktopBegin(SessionId, CONSENT_TIMEOUT_MS, &hSecureDesktop);
            if (dwError != ERROR_SUCCESS)
            {
                ERR("The secure desktop of session %lu could not be held: Error %lu\n", SessionId, dwError);
                dwError = ERROR_ACCESS_DENIED;
                goto done;
            }
            ConsentDesktop = SECL_SECURE_DESKTOP;
        }
        /* The caller's window can own the prompt only on the caller's desktop; on the
         * secure desktop the prompt owns itself */
        if (ConsentDesktop == Desktop)
            hwndOwner = AllowedOwner((DWORD_PTR)pRequest->hwndOwner, CallerPid);

        if (Credentials)
        {
            dwError = AskCredentials(SessionId, ConsentDesktop, FinalPath, pRequest->CommandLine, NULL, NULL,
                                     hwndOwner, FixedAccount, VerifyOnly, CallerSid, &Allowed, &VerifiedToken);
        }
        else
        {
            dwError = AskConsent(SessionId, ConsentDesktop, FinalPath, pRequest->CommandLine, NULL, NULL, hwndOwner,
                                 &Allowed);
        }
        /* consent.exe is gone here on every path (the prompt call waits for it or ends it).
         * The End is synchronous: nothing launches on a desktop that is not really back */
        if (hSecureDesktop != NULL)
        {
            DWORD EndError = SecureDesktopEnd(hSecureDesktop);
            hSecureDesktop = NULL;
            if (EndError != ERROR_SUCCESS && dwError == ERROR_SUCCESS)
                dwError = ERROR_ACCESS_DENIED;
        }
        if (dwError != ERROR_SUCCESS)
            goto done;
        if (!Allowed || (StandardUser && VerifiedToken == NULL))
        {
            dwError = ERROR_CANCELLED;
            goto done;
        }
        if (StandardUser)
            ProcessToken = VerifiedToken;
    }

    /* The caller may have died during its own prompt: nothing launches for a
     * requester that is gone */
    if (CallerGone(hCallerProcess))
    {
        dwError = ERROR_CANCELLED;
        goto done;
    }

    if (!SetTokenInformation(ProcessToken, TokenSessionId, &SessionId, sizeof(SessionId)))
    {
        dwError = GetLastError();
        goto done;
    }

    /* A standard user's new logon loads the administrator's profile, unloaded when the
     * process exits (as the secondary-logon service does for runas) */
    if (StandardUser &&
        GetTokenUserAndDomain(ProcessToken, ProfileUser, _countof(ProfileUser), ProfileDomain, _countof(ProfileDomain)))
    {
        Profile.lpUserName = ProfileUser;
        if (LoadUserProfileW(ProcessToken, &Profile))
            ProfileLoaded = TRUE;
        else
            ERR("LoadUserProfile failed with %lu; the elevated process runs without the administrator profile\n", GetLastError());
    }

    if (pRequest->dwDesktopInherited && !CallerIsServiceAccount(hBinding))
    {
        Grant = GrantDesktopAccess(hBinding, ProcessToken, Desktop, SessionId, &dwError);
        if (Grant == NULL)
        {
            ERR("Granting access to %S failed with error %lu; the elevated process is not created\n", Desktop, dwError);
            goto done;
        }
    }

    if (AutoApproved)
    {
        /* Nothing the caller chose but the listed arguments: its argv[0], directory and
         * variables stay out, so the DLL search sees only administrator-owned directories */
        PCWSTR Arguments = GetCommandArguments(pRequest->CommandLine);

        dwError = CreateSanitizedEnvironment(ProcessToken, &Environment);
        if (dwError != ERROR_SUCCESS)
            goto done;
        Length = (DWORD)(wcslen(FinalPath) + wcslen(Arguments) + 4);
        CommandLine = HeapAlloc(GetProcessHeap(), 0, Length * sizeof(WCHAR));
        if (CommandLine == NULL)
        {
            dwError = ERROR_NOT_ENOUGH_MEMORY;
            goto done;
        }
        StringCchPrintfW(CommandLine, Length, Arguments[0] ? L"\"%ls\" %ls" : L"\"%ls\"", FinalPath, Arguments);
        if (!GetSystemDirectoryW(SystemDir, _countof(SystemDir)))
        {
            dwError = GetLastError();
            goto done;
        }
        CurrentDirectory = SystemDir;
    }
    else if (!CreateEnvironmentBlock(&Environment, ProcessToken, FALSE))
    {
        dwError = GetLastError();
        goto done;
    }
    else
    {
        CurrentDirectory = pRequest->CurrentDirectory;
    }

    if (!AutoApproved && pRequest->CommandLine != NULL)
    {
        Length = (DWORD)wcslen(pRequest->CommandLine) + 1;
        CommandLine = HeapAlloc(GetProcessHeap(), 0, Length * sizeof(WCHAR));
        if (CommandLine == NULL)
        {
            dwError = ERROR_NOT_ENOUGH_MEMORY;
            goto done;
        }
        CopyMemory(CommandLine, pRequest->CommandLine, Length * sizeof(WCHAR));
    }

    StartupInfo.lpDesktop = (LPWSTR)Desktop;
    StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
    StartupInfo.wShowWindow = (WORD)pRequest->dwShowCmd;
    /* Launch the already-opened, verified file itself rather than re-opening FinalPath by
     * name, which closes the gap between the check and the map. */
    if (!LaunchHeldImageAsUser(hImage,
                               ProcessToken,
                               FinalPath,
                               CommandLine,
                               (pRequest->dwCreationFlags & (AutoApproved ? APPINFO_AUTO_APPROVED_CREATION_FLAGS
                                                                          : APPINFO_ALLOWED_CREATION_FLAGS)) |
                                   CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                               Environment,
                               CurrentDirectory,
                               &StartupInfo,
                               &ProcessInfo))
    {
        dwError = GetLastError();
        WARN("BaseCreateProcessFromImageHandleW(elevated) failed with Error %lu\n", dwError);
        goto done;
    }

    /* Started by path and resumed only once it is the file that was verified (and, for a
     * listed component, the file that was hashed) */
    if (!StartedImageIsHeld(ProcessInfo.hProcess, hImage) ||
        (AutoApproved && !ProcessRunsImage(ProcessInfo.hProcess, hImage)))
    {
        ERR("The process started for %S does not run the verified file; it is ended\n", FinalPath);
        TerminateProcess(ProcessInfo.hProcess, (UINT)ERROR_ACCESS_DENIED);
        CloseHandle(ProcessInfo.hThread);
        CloseHandle(ProcessInfo.hProcess);
        dwError = ERROR_ACCESS_DENIED;
        goto done;
    }

    if (Grant && WatchDesktopGrant(Grant, ProcessInfo.hProcess))
        Grant = NULL;

    if (StandardUser && ProfileLoaded &&
        WatchProfileUnload(VerifiedToken, Profile.hProfile, ProcessInfo.hProcess))
    {
        VerifiedToken = NULL;
        ProfileLoaded = FALSE;
    }

    /* The caller may wait for and query the process, nothing more */
    if (DuplicateHandle(GetCurrentProcess(), ProcessInfo.hProcess, hCallerProcess,
                        &hCallerHandle, APPINFO_ELEVATED_PROCESS_ACCESS, FALSE, 0))
    {
        pResponse->hProcess = (ULONG64)(ULONG_PTR)hCallerHandle;
    }
    else
    {
        pResponse->hProcess = 0;
    }
    pResponse->hThread = 0;
    pResponse->dwProcessId = ProcessInfo.dwProcessId;
    pResponse->dwThreadId = ProcessInfo.dwThreadId;
    ResumeThread(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hProcess);

done:
    if (hSecureDesktop != NULL)
        SecureDesktopEnd(hSecureDesktop);
    if (dwError != ERROR_SUCCESS)
        ERR("Elevation request of process %lu (session %lu, policy %d) ends with Error %lu\n", CallerPid, SessionId, (int)Policy, dwError);
    if (hImage != NULL)
        CloseHandle(hImage);
    if (CommandLine != NULL)
        HeapFree(GetProcessHeap(), 0, CommandLine);
    if (Environment != NULL && AutoApproved)
        HeapFree(GetProcessHeap(), 0, Environment);
    else if (Environment != NULL)
        DestroyEnvironmentBlock(Environment);
    if (Grant != NULL)
        ReleaseDesktopGrant(Grant);
    if (Prompt != NULL)
        EndPrompt(Prompt);
    if (ProfileLoaded)
        UnloadUserProfile(VerifiedToken, Profile.hProfile);
    if (VerifiedToken != NULL)
        CloseHandle(VerifiedToken);
    if (UiAccessToken != NULL)
        CloseHandle(UiAccessToken);
    if (Linked.LinkedToken != NULL)
        CloseHandle(Linked.LinkedToken);
    if (hCallerToken != NULL)
        CloseHandle(hCallerToken);
    if (hCallerProcess != NULL)
        CloseHandle(hCallerProcess);
    pResponse->dwError = dwError;
}

/* ELEVATED COM ACTIVATION ****************************************************/

#define CO_E_ELEVATION_DISABLED_ ((HRESULT)0x80080017L)

/* A file that is about to run elevated: opened as the service with no write or delete sharing,
 * held until the process exists, and only from a fixed drive and a directory only administrators
 * can change. Otherwise a user who can write the file would swap it after consent. */
static
DWORD
OpenElevatedRunFile(
    _In_ PCWSTR Path,
    _Out_ PHANDLE phFile,
    _Out_writes_(MAX_PATH) PWSTR FinalPath)
{
    WCHAR Root[4] = L"?:\\";
    HANDLE hFile;
    DWORD Length;

    *phFile = NULL;
    FinalPath[0] = UNICODE_NULL;
    hFile = CreateFileW(Path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE)
        return GetLastError();
    Length = GetFinalPathNameByHandleW(hFile, FinalPath, MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (Length == 0 || Length >= MAX_PATH)
        goto refuse;
    if (wcsncmp(FinalPath, L"\\\\?\\", 4) == 0)
        MoveMemory(FinalPath, FinalPath + 4, (Length - 4 + 1) * sizeof(WCHAR));
    if (FinalPath[1] != L':' || FinalPath[2] != L'\\')
        goto refuse;
    Root[0] = FinalPath[0];
    if (GetDriveTypeW(Root) != DRIVE_FIXED || !TilIsAdminOnlyLocation(FinalPath))
        goto refuse;
    *phFile = hFile;
    return ERROR_SUCCESS;

refuse:
    ERR("%S is not in an administrator-only location on a fixed drive; it is not run elevated\n", Path);
    CloseHandle(hFile);
    FinalPath[0] = UNICODE_NULL;
    return ERROR_ACCESS_DENIED;
}

static
handle_t
BindRpcSs(VOID)
{
    RPC_WSTR StringBinding;
    handle_t hBinding = NULL;

    if (RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"irpcss", NULL, &StringBinding) ==
        RPC_S_OK)
    {
        if (RpcBindingFromStringBindingW(StringBinding, &hBinding) != RPC_S_OK)
            hBinding = NULL;
        RpcStringFreeW(&StringBinding);
    }
    return hBinding;
}

static
HRESULT
MintElevatedTicket(
    _In_ const GUID *Clsid,
    _In_ DWORD CallerPid,
    _In_ DWORD ServerPid)
{
    handle_t hRpcSs = BindRpcSs();
    HRESULT hr;

    if (hRpcSs == NULL)
        return HRESULT_FROM_WIN32(ERROR_SERVICE_NOT_ACTIVE);
    RpcTryExcept
    {
        hr = irpcss_elevated_ticket(hRpcSs, Clsid, CallerPid, ServerPid);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        hr = HRESULT_FROM_WIN32(RpcExceptionCode());
    }
    RpcEndExcept;
    RpcBindingFree(&hRpcSs);
    return hr;
}

typedef struct _ELEVATED_SERVER_WATCH
{
    GUID Clsid;
    DWORD ServerPid;
    HANDLE hProcess;
    HANDLE hServerFile;     /* held until the caller has the class or the window is over */
    HANDLE hDllFile;
} ELEVATED_SERVER_WATCH, *PELEVATED_SERVER_WATCH;

/* A server whose class nobody fetched in the window is ended: an elevated process must not
 * outlive the activation it was started for */
static
DWORD
WINAPI
WatchElevatedServer(
    _In_ PVOID Context)
{
    PELEVATED_SERVER_WATCH Watch = Context;
    handle_t hRpcSs = BindRpcSs();
    HRESULT hr = E_ABORT;
    DWORD Waited;

    for (Waited = 0; Waited <= 2 * 30000; Waited += 250)
    {
        if (WaitForSingleObject(Watch->hProcess, 250) == WAIT_OBJECT_0)
            break;
        if (hRpcSs == NULL)
            continue;
        RpcTryExcept
        {
            hr = irpcss_elevated_ticket_state(hRpcSs, &Watch->Clsid, Watch->ServerPid);
        }
        RpcExcept(EXCEPTION_EXECUTE_HANDLER)
        {
            hr = E_ABORT;
        }
        RpcEndExcept;
        if (hr != S_FALSE)
            break;
    }
    if (hr != S_OK && WaitForSingleObject(Watch->hProcess, 0) == WAIT_TIMEOUT)
    {
        WARN("The elevated server %lu was not fetched by its caller; it is ended\n", Watch->ServerPid);
        TerminateProcess(Watch->hProcess, ERROR_TIMEOUT);
    }
    if (hRpcSs != NULL)
        RpcBindingFree(&hRpcSs);
    CloseHandle(Watch->hProcess);
    CloseHandle(Watch->hServerFile);
    if (Watch->hDllFile != NULL)
        CloseHandle(Watch->hDllFile);
    HeapFree(GetProcessHeap(), 0, Watch);
    return 0;
}

static
VOID
FormatClassText(
    _In_ const GUID *Clsid,
    _Out_writes_(39) PWSTR Text)
{
    StringCchPrintfW(Text, 39, L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", Clsid->Data1, Clsid->Data2,
                     Clsid->Data3, Clsid->Data4[0], Clsid->Data4[1], Clsid->Data4[2], Clsid->Data4[3],
                     Clsid->Data4[4], Clsid->Data4[5], Clsid->Data4[6], Clsid->Data4[7]);
}

/* The class's registered icon is parsed by consent as SYSTEM; only pass it on when its file sits
 * in an administrator-only location on a fixed drive, exactly as the server image must. */
static
BOOL
IconReferenceIsAdminSafe(PCWSTR Reference)
{
    WCHAR Path[MAX_PATH], Root[4] = L"?:\\";
    PWSTR Comma;

    if (FAILED(StringCchCopyW(Path, _countof(Path), Reference)))
        return FALSE;
    Comma = wcsrchr(Path, L',');
    if (Comma != NULL)
        *Comma = UNICODE_NULL;
    if (Path[0] == UNICODE_NULL || Path[1] != L':' || Path[2] != L'\\')
        return FALSE;
    Root[0] = Path[0];
    return GetDriveTypeW(Root) == DRIVE_FIXED && TilIsAdminOnlyLocation(Path);
}

/* The Elevation: moniker of a split administrator, or of a standard user asking for Administrator.
 * The class, its server and the name the prompt shows come from HKLM; the server starts with the
 * full token and its class goes to this caller, once. Order: caller, policy, registration, the
 * held file that runs, the COM approval list on that file, the prompt, launch, ticket. Each
 * refusal is final. */
void
__stdcall
RAiActivateElevatedClass(
    handle_t hBinding,
    APPINFO_CLASS_REQUEST *pRequest,
    APPINFO_CLASS_RESPONSE *pResponse)
{
    HANDLE hCallerProcess = NULL, hCallerToken = NULL, hServerFile = NULL, hDllFile = NULL;
    HANDLE ProcessToken = NULL, VerifiedToken = NULL;
    TOKEN_LINKED_TOKEN Linked = { NULL };
    PPENDING_PROMPT Prompt = NULL;
    PELEVATED_SERVER_WATCH Watch = NULL;
    PDESKTOP_GRANT Grant = NULL;
    PVOID Environment = NULL;
    PROFILEINFOW Profile = { sizeof(Profile) };
    STARTUPINFOW StartupInfo = { sizeof(StartupInfo) };
    PROCESS_INFORMATION ProcessInfo = { 0 };
    ELEVATED_CLASS Class;
    WCHAR ServerFinal[MAX_PATH], DllFinal[MAX_PATH], SystemDir[MAX_PATH], ClassText[39];
    WCHAR Account[256] = L"", User[256], Domain[256], ProfileUser[256], ProfileDomain[256];
    BYTE CallerUserBuf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    PSID CallerSid = NULL;
    PWSTR CommandLine = NULL;
    PCWSTR Desktop, ConsentDesktop, FixedAccount = NULL;
    LUID LogonId;
    DWORD SessionId = 0, CallerPid = 0, Length, dwError, Type = 0, UserPolicy;
    DWORD_PTR hwndOwner = 0;
    APPINFO_ADMIN_PROMPT Prompted = AppInfoPromptConsent;
    BOOL Allowed = FALSE, AutoApproved = FALSE, ForceSecureDesktop = FALSE;
    BOOL Credentials = FALSE, VerifyOnly = FALSE, StandardUser = FALSE, ProfileLoaded = FALSE;
    handle_t hSecureDesktop = NULL;
    HRESULT hr = E_INVALIDARG;

    TRACE("RAiActivateElevatedClass(%p %p %p)\n", hBinding, pRequest, pResponse);

    ZeroMemory(pResponse, sizeof(*pResponse));
    if ((pRequest->Level != APPINFO_LEVEL_ADMINISTRATOR && pRequest->Level != APPINFO_LEVEL_HIGHEST) ||
        !(pRequest->ClsCtx & CLSCTX_LOCAL_SERVER) ||
        (pRequest->ClsCtx & ~(CLSCTX_LOCAL_SERVER | CLSCTX_ACTIVATE_32_BIT_SERVER | CLSCTX_ACTIVATE_64_BIT_SERVER)))
    {
        goto done;
    }

    dwError = OpenElevationCaller(hBinding, &hCallerProcess, &hCallerToken, &LogonId, &SessionId, &CallerPid);
    if (dwError != ERROR_SUCCESS)
    {
        hr = HRESULT_FROM_WIN32(dwError);
        goto done;
    }

    if (!UacOnThisBoot())
    {
        hr = E_UNEXPECTED;
        goto done;
    }
    /* An enabled administrator activates as itself; ole32 does not come here for one */
    if (TokenIsAdministrator(hCallerToken) ||
        (GetTokenInformation(hCallerToken, TokenElevationType, &Type, sizeof(Type), &Length) &&
         Type == TokenElevationTypeFull))
    {
        hr = HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED);
        goto done;
    }
    /* As for RAiLaunchAdminProcess: a split administrator uses ConsentPromptBehaviorAdmin and its
     * linked token, and the credential modes verify its own password. A standard user asking for
     * Administrator uses ConsentPromptBehaviorUser and the token of an administrator's new logon;
     * Highest for a standard user activates as the caller and never comes here. */
    if (Type == TokenElevationTypeLimited &&
        GetTokenInformation(hCallerToken, TokenLinkedToken, &Linked, sizeof(Linked), &Length) &&
        Linked.LinkedToken != NULL)
    {
        ProcessToken = Linked.LinkedToken;
        Prompted = AppInfoAdminPrompt(&ForceSecureDesktop);
        if (Prompted == AppInfoPromptCredentials)
        {
            Credentials = TRUE;
            VerifyOnly = TRUE;
            if (GetTokenInformation(hCallerToken, TokenUser, CallerUserBuf, sizeof(CallerUserBuf), &Length))
                CallerSid = ((PTOKEN_USER)CallerUserBuf)->User.Sid;
            if (GetTokenUserAndDomain(hCallerToken, User, _countof(User), Domain, _countof(Domain)))
                StringCchPrintfW(Account, _countof(Account), L"%ls\\%ls", Domain, User);
            FixedAccount = Account;
        }
    }
    else if (Type == TokenElevationTypeDefault && pRequest->Level == APPINFO_LEVEL_ADMINISTRATOR)
    {
        UserPolicy = ReadPolicyDword(L"ConsentPromptBehaviorUser", 3);
        if (UserPolicy != 1 && UserPolicy != 3)
        {
            /* the same refusal as the runas path, as an HRESULT */
            hr = HRESULT_FROM_WIN32(ERROR_ACCESS_DISABLED_BY_POLICY);
            goto done;
        }
        Credentials = TRUE;
        StandardUser = TRUE;
        /* 1 is "credentials on the secure desktop", forced as admin policies 1 and 2 are */
        ForceSecureDesktop = (UserPolicy == 1);
    }
    else
    {
        hr = HRESULT_FROM_WIN32(ERROR_ELEVATION_REQUIRED);
        goto done;
    }
    Desktop = (pRequest->Desktop && pRequest->Desktop[0]) ? pRequest->Desktop : L"WinSta0\\Default";
    if (wcslen(Desktop) >= MAX_PATH || CheckClientDesktopPath(hBinding, Desktop, SessionId) != ERROR_SUCCESS)
    {
        hr = E_ACCESSDENIED;
        goto done;
    }

    hr = ResolveElevatedClass(&pRequest->Clsid, pRequest->ClsCtx, &Class);
    if (FAILED(hr))
        goto done;

    /* What runs is what is checked, shown and held: the exe, or for a surrogate the DLL too */
    dwError = OpenElevatedRunFile(Class.ServerPath, &hServerFile, ServerFinal);
    if (dwError == ERROR_SUCCESS && Class.Surrogate)
        dwError = OpenElevatedRunFile(Class.DllPath, &hDllFile, DllFinal);
    if (dwError != ERROR_SUCCESS)
    {
        hr = (dwError == ERROR_ACCESS_DENIED) ? CO_E_ELEVATION_DISABLED_ : HRESULT_FROM_WIN32(dwError);
        goto done;
    }

    /* Consent-or-auto lets a listed class through without a prompt; the list ships empty and
     * refuses the denylisted classes itself */
    if (!Credentials && Prompted == AppInfoPromptConsentOrAuto)
    {
        BOOL Approved = FALSE;

        FormatClassText(&pRequest->Clsid, ClassText);
        if (TilCheckComApproval(ClassText, Class.Surrogate ? hDllFile : hServerFile,
                                Class.Surrogate ? DllFinal : ServerFinal, Class.Arguments, &Approved) ==
            ERROR_SUCCESS)
        {
            AutoApproved = Approved;
        }
    }

    if (StandardUser || (Prompted != AppInfoPromptNone && !AutoApproved))
    {
        DWORD OwnerPid = 0;
        PCWSTR Icon = (Class.IconReference[0] && IconReferenceIsAdminSafe(Class.IconReference)) ? Class.IconReference
                                                                                               : NULL;

        {
            BOOL Busy;
            ULONGLONG Now, Deadline = GetTickCount64() + CONSENT_TIMEOUT_MS + 30000;

            for (;;)
            {
                Prompt = BeginPrompt(&LogonId, &Busy);
                if (Prompt != NULL)
                    break;
                if (!Busy)
                {
                    hr = HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
                    goto done;
                }
                Now = GetTickCount64();
                if (Now >= Deadline)
                {
                    hr = HRESULT_FROM_WIN32(ERROR_BUSY);
                    goto done;
                }
                dwError = WaitPromptEnd(&LogonId, (DWORD)(Deadline - Now));
                if (dwError != ERROR_SUCCESS)
                {
                    hr = HRESULT_FROM_WIN32(dwError);
                    goto done;
                }
                /* a requester that died while queued gets no prompt */
                if (CallerGone(hCallerProcess))
                {
                    hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
                    goto done;
                }
            }
        }
        ConsentDesktop = Desktop;
        /* policies 1 and 2 use the secure desktop whatever PromptOnSecureDesktop says */
        if (ForceSecureDesktop || ReadPolicyDword(L"PromptOnSecureDesktop", 1) != 0)
        {
            dwError = SecureDesktopBegin(SessionId, CONSENT_TIMEOUT_MS, &hSecureDesktop);
            if (dwError != ERROR_SUCCESS)
            {
                ERR("The secure desktop of session %lu could not be held: Error %lu\n", SessionId, dwError);
                hr = E_ACCESSDENIED;
                goto done;
            }
            ConsentDesktop = SECL_SECURE_DESKTOP;
        }
        if (ConsentDesktop == Desktop &&
            pRequest->hwndOwner != 0 && IsWindow((HWND)(DWORD_PTR)pRequest->hwndOwner) &&
            GetWindowThreadProcessId((HWND)(DWORD_PTR)pRequest->hwndOwner, &OwnerPid) && OwnerPid == CallerPid)
        {
            hwndOwner = (DWORD_PTR)pRequest->hwndOwner;
        }
        if (Credentials)
        {
            dwError = AskCredentials(SessionId, ConsentDesktop, Class.Surrogate ? DllFinal : ServerFinal, L"",
                                     Class.DisplayName, Icon, hwndOwner, FixedAccount, VerifyOnly, CallerSid,
                                     &Allowed, &VerifiedToken);
        }
        else
        {
            dwError = AskConsent(SessionId, ConsentDesktop, Class.Surrogate ? DllFinal : ServerFinal, L"",
                                 Class.DisplayName, Icon, hwndOwner, &Allowed);
        }
        /* The End is synchronous: nothing launches on a desktop that is not really back */
        if (hSecureDesktop != NULL)
        {
            DWORD EndError = SecureDesktopEnd(hSecureDesktop);
            hSecureDesktop = NULL;
            if (EndError != ERROR_SUCCESS && dwError == ERROR_SUCCESS)
                dwError = ERROR_ACCESS_DENIED;
        }
        if (dwError != ERROR_SUCCESS)
        {
            hr = HRESULT_FROM_WIN32(dwError);
            goto done;
        }
        if (!Allowed || (StandardUser && VerifiedToken == NULL))
        {
            hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            goto done;
        }
        if (StandardUser)
            ProcessToken = VerifiedToken;
    }

    /* The launch: the full token in the caller's session and desktop, the system's environment
     * and directory, the command line rebuilt from the registration */
    /* The caller may have died during its own prompt: nothing launches for a
     * requester that is gone */
    if (CallerGone(hCallerProcess))
    {
        hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
        goto done;
    }

    if (!SetTokenInformation(ProcessToken, TokenSessionId, &SessionId, sizeof(SessionId)) ||
        !GetSystemDirectoryW(SystemDir, _countof(SystemDir)))
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
        goto done;
    }
    /* A standard user's server runs in the administrator's profile until it exits */
    if (StandardUser &&
        GetTokenUserAndDomain(ProcessToken, ProfileUser, _countof(ProfileUser), ProfileDomain, _countof(ProfileDomain)))
    {
        Profile.lpUserName = ProfileUser;
        if (LoadUserProfileW(ProcessToken, &Profile))
            ProfileLoaded = TRUE;
        else
            ERR("LoadUserProfile failed with %lu; the elevated server runs without the administrator profile\n", GetLastError());
    }
    /* The server's windows live on the caller's desktop, as for RAiLaunchAdminProcess */
    if (!CallerIsServiceAccount(hBinding))
    {
        Grant = GrantDesktopAccess(hBinding, ProcessToken, Desktop, SessionId, &dwError);
        if (Grant == NULL)
        {
            ERR("Granting access to %S failed with error %lu; the elevated server is not started\n", Desktop, dwError);
            hr = HRESULT_FROM_WIN32(dwError);
            goto done;
        }
    }
    dwError = CreateSanitizedEnvironment(ProcessToken, &Environment);
    if (dwError != ERROR_SUCCESS)
    {
        hr = HRESULT_FROM_WIN32(dwError);
        goto done;
    }
    hr = BuildElevatedServerCommand(&pRequest->Clsid, &Class, ServerFinal, &CommandLine);
    if (FAILED(hr))
        goto done;

    StartupInfo.lpDesktop = (LPWSTR)Desktop;
    /* The held, checked file itself, not the path again; suspended until RpcSs holds the
     * ticket, so the server cannot register before it */
    if (!LaunchHeldImageAsUser(hServerFile, ProcessToken, ServerFinal, CommandLine,
                               CREATE_UNICODE_ENVIRONMENT | CREATE_DEFAULT_ERROR_MODE | CREATE_SUSPENDED,
                               Environment, SystemDir, &StartupInfo, &ProcessInfo))
    {
        hr = HRESULT_FROM_WIN32(GetLastError());
        WARN("BaseCreateProcessFromImageHandleW(elevated server) failed with 0x%08lx\n", hr);
        goto done;
    }
    if (!ProcessRunsImage(ProcessInfo.hProcess, hServerFile))
    {
        ERR("The elevated server does not run the file that was checked\n");
        hr = E_ACCESSDENIED;
        goto kill;
    }
    hr = MintElevatedTicket(&pRequest->Clsid, CallerPid, ProcessInfo.dwProcessId);
    if (FAILED(hr))
        goto kill;
    if (Grant && WatchDesktopGrant(Grant, ProcessInfo.hProcess))
        Grant = NULL;
    if (ProfileLoaded && WatchProfileUnload(VerifiedToken, Profile.hProfile, ProcessInfo.hProcess))
    {
        VerifiedToken = NULL;
        ProfileLoaded = FALSE;
    }

    Watch = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Watch));
    if (Watch == NULL ||
        !DuplicateHandle(GetCurrentProcess(), ProcessInfo.hProcess, GetCurrentProcess(), &Watch->hProcess,
                         SYNCHRONIZE | PROCESS_TERMINATE, FALSE, 0))
    {
        hr = E_OUTOFMEMORY;
        goto kill;
    }
    Watch->Clsid = pRequest->Clsid;
    Watch->ServerPid = ProcessInfo.dwProcessId;
    Watch->hServerFile = hServerFile;
    Watch->hDllFile = hDllFile;
    if (!QueueUserWorkItem(WatchElevatedServer, Watch, WT_EXECUTELONGFUNCTION))
    {
        CloseHandle(Watch->hProcess);
        hr = HRESULT_FROM_WIN32(GetLastError());
        goto kill;
    }
    hServerFile = hDllFile = NULL;     /* the watch holds them now */
    Watch = NULL;

    ResumeThread(ProcessInfo.hThread);
    pResponse->dwServerPid = ProcessInfo.dwProcessId;
    hr = S_OK;
    goto close;

kill:
    TerminateProcess(ProcessInfo.hProcess, ERROR_ACCESS_DENIED);
close:
    CloseHandle(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hProcess);

done:
    pResponse->hr = hr;
    if (Watch != NULL)
        HeapFree(GetProcessHeap(), 0, Watch);
    if (CommandLine != NULL)
        HeapFree(GetProcessHeap(), 0, CommandLine);
    if (Environment != NULL)
        HeapFree(GetProcessHeap(), 0, Environment);     /* CreateSanitizedEnvironment's block */
    if (hSecureDesktop != NULL)
        SecureDesktopEnd(hSecureDesktop);
    if (Prompt != NULL)
        EndPrompt(Prompt);
    if (Grant != NULL)
        ReleaseDesktopGrant(Grant);
    if (hDllFile != NULL)
        CloseHandle(hDllFile);
    if (hServerFile != NULL)
        CloseHandle(hServerFile);
    if (ProfileLoaded)
        UnloadUserProfile(VerifiedToken, Profile.hProfile);
    if (VerifiedToken != NULL)
        CloseHandle(VerifiedToken);
    if (Linked.LinkedToken != NULL)
        CloseHandle(Linked.LinkedToken);
    if (hCallerToken != NULL)
        CloseHandle(hCallerToken);
    if (hCallerProcess != NULL)
        CloseHandle(hCallerProcess);
}
