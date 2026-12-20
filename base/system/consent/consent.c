/*
 * PROJECT:     LiberNT Consent UI
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Asks the user whether an administrative program may run
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 *
 * Started by the elevation broker as SYSTEM in the user's session, on the user's
 * desktop. Command lines:
 *   consent.exe <caller hwnd in hex> "<final path>" <command line>
 *       the consent prompt (Yes / No); the exit code is IDYES or IDNO
 *   consent.exe /c "<account or empty>" <record pipe in hex> <verdict pipe in hex> <caller hwnd> "<final path>" <command line>
 *       the credential prompt: an administrator's name and password, typed here and sent to the
 *       broker over the inherited record pipe; the broker alone runs the logon and answers on the
 *       verdict pipe, as many times as it allows. IDYES only after the broker's "ok".
 *
 * The prompt names the program, its publisher (the signer of an Authenticode signature
 * the system trusts, else Unknown with a warning band), where the file came from, and on
 * request its location, the full command line and the signer's certificate.
 */

#include <windef.h>
#include <winbase.h>
#include <wingdi.h>
#include <winuser.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <prsht.h>
#include <cryptuiapi.h>
#include <lm.h>
#include <wchar.h>
#include <stdlib.h>
#include <strsafe.h>
#include "resource.h"

/* Longer command lines are cut for display; the length is shown so a cut is visible */
#define CONSENT_MAX_COMMAND 160

#ifndef OIC_SHIELD
#define OIC_SHIELD 32518
#endif

/* Window heights in dialog units, details hidden and shown */
#define CONSENT_HEIGHT_PLAIN       120
#define CONSENT_HEIGHT_DETAILS     214
#define CREDENTIAL_HEIGHT_PLAIN    172
#define CREDENTIAL_HEIGHT_DETAILS  266

/* The record consent writes and the verdicts the broker answers; both sides keep these */
#define CONSENT_RECORD_VERSION 1
typedef struct _CONSENT_CREDENTIAL_RECORD
{
    DWORD Size;
    DWORD Version;
    WCHAR User[256];
    WCHAR Domain[256];
    WCHAR Password[256];
} CONSENT_CREDENTIAL_RECORD, *PCONSENT_CREDENTIAL_RECORD;

#define CONSENT_VERDICT_OK          0
#define CONSENT_VERDICT_WRONG       1
#define CONSENT_VERDICT_NOT_ADMIN   2
#define CONSENT_VERDICT_REFUSED     3
#define CONSENT_VERDICT_RESTRICTED  4
#define CONSENT_VERDICT_LOCKED      5

typedef struct _CONSENT_ARGS
{
    HWND hwndCaller;
    PCWSTR ImagePath;
    PCWSTR CommandLine;
    PCWSTR DisplayName;             /* a COM class's LocalizedString (/n), or NULL */
    PCWSTR IconReference;           /* a COM class's registered icon (/i), or NULL */
    BOOL Credentials;               /* the credential prompt */
    PCWSTR Account;                 /* the account the broker fixed, or empty */
    HANDLE RecordPipe;              /* consent writes */
    HANDLE VerdictPipe;             /* consent reads */
} CONSENT_ARGS, *PCONSENT_ARGS;

typedef struct _CONSENT_STATE
{
    PCONSENT_ARGS Args;
    BOOL Verified;                  /* a signature the system trusts */
    WCHAR Publisher[256];           /* the signer's name when Verified */
    PCCERT_CONTEXT SignerCert;      /* for the certificate dialog, when Verified */
    WCHAR Origin[300];
    BOOL DetailsShown;
    HBRUSH BannerBrush;
    COLORREF BannerText;
    HICON OwnedIcon;                /* a class icon we loaded and must free */
} CONSENT_STATE, *PCONSENT_STATE;

/* One line, single blanks, no control characters, cut with its length when long */
static
void
FormatCommandLine(PCWSTR CommandLine, PWSTR Display, size_t DisplayChars)
{
    size_t Length = 0, Total = wcslen(CommandLine), Pos;
    BOOL Blank = TRUE;

    for (Pos = 0; Pos < Total && Length + 1 < DisplayChars; Pos++)
    {
        WCHAR c = CommandLine[Pos];
        if (c <= L' ' || c == 0x7F)
        {
            if (!Blank)
                Display[Length++] = L' ';
            Blank = TRUE;
            continue;
        }
        Display[Length++] = c;
        Blank = FALSE;
        if (Length >= CONSENT_MAX_COMMAND)
            break;
    }
    while (Length > 0 && Display[Length - 1] == L' ')
        Length--;
    Display[Length] = UNICODE_NULL;
    if (Pos < Total)
    {
        StringCchCatW(Display, DisplayChars, L"\x2026");
        StringCchPrintfW(Display + wcslen(Display), DisplayChars - wcslen(Display),
                         L" (%Iu characters)", Total);
    }
}

/* The caller's window only says where the prompt goes; it never owns the prompt */
static
void
PlaceNearCaller(HWND hwnd, HWND hwndCaller)
{
    RECT Caller, Self, Work;
    int x, y;

    if (hwndCaller == NULL || !IsWindow(hwndCaller) || !GetWindowRect(hwndCaller, &Caller) ||
        !GetWindowRect(hwnd, &Self) || !SystemParametersInfoW(SPI_GETWORKAREA, 0, &Work, 0))
    {
        return;
    }
    x = (Caller.left + Caller.right - (Self.right - Self.left)) / 2;
    y = (Caller.top + Caller.bottom - (Self.bottom - Self.top)) / 2;
    x = max(Work.left, min(x, Work.right - (Self.right - Self.left)));
    y = max(Work.top, min(y, Work.bottom - (Self.bottom - Self.top)));
    SetWindowPos(hwnd, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

/* The signer of an Authenticode signature the system trusts; FALSE for no signature, an
   untrusted chain or any failure, which the prompt all shows as Unknown. The file is the
   final path the broker opened without write sharing, so it cannot change under the check. */
static
BOOL
GetTrustedPublisher(PCWSTR Path, PWSTR Name, size_t NameChars, PCCERT_CONTEXT *SignerCert)
{
    GUID Action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO FileInfo;
    WINTRUST_DATA Data;
    CRYPT_PROVIDER_DATA *ProviderData;
    CRYPT_PROVIDER_SGNR *Signer;
    CRYPT_PROVIDER_CERT *Cert;
    BOOL Result = FALSE;

    *SignerCert = NULL;
    Name[0] = UNICODE_NULL;

    ZeroMemory(&FileInfo, sizeof(FileInfo));
    FileInfo.cbStruct = sizeof(FileInfo);
    FileInfo.pcwszFilePath = Path;

    ZeroMemory(&Data, sizeof(Data));
    Data.cbStruct = sizeof(Data);
    Data.dwUIChoice = WTD_UI_NONE;
    Data.fdwRevocationChecks = WTD_REVOKE_NONE;
    Data.dwUnionChoice = WTD_CHOICE_FILE;
    Data.pFile = &FileInfo;
    Data.dwStateAction = WTD_STATEACTION_VERIFY;
    Data.dwProvFlags = WTD_SAFER_FLAG;

    if (WinVerifyTrust(INVALID_HANDLE_VALUE, &Action, &Data) == ERROR_SUCCESS)
    {
        ProviderData = WTHelperProvDataFromStateData(Data.hWVTStateData);
        Signer = ProviderData ? WTHelperGetProvSignerFromChain(ProviderData, 0, FALSE, 0) : NULL;
        Cert = Signer ? WTHelperGetProvCertFromChain(Signer, 0) : NULL;
        if (Cert && Cert->pCert &&
            CertGetNameStringW(Cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, Name, (DWORD)NameChars) > 1)
        {
            *SignerCert = CertDuplicateCertificateContext(Cert->pCert);
            Result = TRUE;
        }
    }
    Data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(INVALID_HANDLE_VALUE, &Action, &Data);
    return Result;
}

/* Where the file came from, by the zone the downloader recorded in the Zone.Identifier stream.
   Only the zone category is shown: the stream is written by whoever made the file, so its
   other fields (the host, the referrer) are that party's text and have no place in the prompt. */
static
void
GetFileOrigin(PCWSTR Path, PWSTR Origin, size_t OriginChars)
{
    WCHAR StreamPath[MAX_PATH + 32];
    HANDLE File;
    CHAR Buffer[1024];
    DWORD Read = 0;
    PCSTR Line, Zone = NULL, Next;
    int ZoneId = -1;

    StringCchCopyW(Origin, OriginChars, L"Hard drive on this computer");
    if (Path[0] == L'\\' && Path[1] == L'\\')
        StringCchCopyW(Origin, OriginChars, L"Network location");
    else if (Path[0] != UNICODE_NULL && Path[1] == L':' && Path[2] == L'\\')
    {
        WCHAR Root[4] = { Path[0], L':', L'\\', UNICODE_NULL };

        switch (GetDriveTypeW(Root))
        {
            case DRIVE_REMOVABLE:
                StringCchCopyW(Origin, OriginChars, L"Removable media on this computer");
                break;
            case DRIVE_CDROM:
                StringCchCopyW(Origin, OriginChars, L"CD/DVD drive");
                break;
            default:
                break;
        }
    }

    if (FAILED(StringCchPrintfW(StreamPath, _countof(StreamPath), L"%s:Zone.Identifier", Path)))
        return;
    File = CreateFileW(StreamPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return;
    if (!ReadFile(File, Buffer, sizeof(Buffer) - 1, &Read, NULL))
        Read = 0;
    CloseHandle(File);
    Buffer[Read] = '\0';

    for (Line = Buffer; *Line; Line = Next)
    {
        Next = strchr(Line, '\n');
        Next = Next ? Next + 1 : Line + strlen(Line);
        if (_strnicmp(Line, "ZoneId=", 7) == 0)
            Zone = Line + 7;
    }
    if (Zone)
        ZoneId = atoi(Zone);
    switch (ZoneId)
    {
        case 1:
            StringCchCopyW(Origin, OriginChars, L"Local network");
            break;
        case 2:
            StringCchCopyW(Origin, OriginChars, L"Trusted site");
            break;
        case 3:
        case 4:
            StringCchCopyW(Origin, OriginChars, L"Downloaded from the Internet");
            break;
        default:
            break;
    }
}

/* The window grows or shrinks to the given height in dialog units; the frame stays */
static
void
SetDialogHeight(HWND hwnd, int DialogUnits)
{
    RECT Units = { 0, 0, 0, DialogUnits }, Window, Client;
    int Frame;

    MapDialogRect(hwnd, &Units);
    if (!GetWindowRect(hwnd, &Window) || !GetClientRect(hwnd, &Client))
        return;
    Frame = (Window.bottom - Window.top) - (Client.bottom - Client.top);
    SetWindowPos(hwnd, NULL, 0, 0, Window.right - Window.left, Units.bottom + Frame,
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

static
void
ShowDetails(HWND hwnd, PCONSENT_STATE State, BOOL Show)
{
    static const int Controls[] = { IDC_LOCATION_LABEL, IDC_LOCATION, IDC_COMMAND_LABEL, IDC_COMMAND };
    size_t i;
    int Plain = State->Args->Credentials ? CREDENTIAL_HEIGHT_PLAIN : CONSENT_HEIGHT_PLAIN;
    int Details = State->Args->Credentials ? CREDENTIAL_HEIGHT_DETAILS : CONSENT_HEIGHT_DETAILS;

    State->DetailsShown = Show;
    SetDialogHeight(hwnd, Show ? Details : Plain);
    for (i = 0; i < _countof(Controls); i++)
        ShowWindow(GetDlgItem(hwnd, Controls[i]), Show ? SW_SHOW : SW_HIDE);
    ShowWindow(GetDlgItem(hwnd, IDC_CERT), (Show && State->Verified) ? SW_SHOW : SW_HIDE);
    SetDlgItemTextW(hwnd, IDC_DETAILS, Show ? L"Hide &details" : L"Show more &details");
}

static
void
ShowCertificate(HWND hwnd, PCONSENT_STATE State)
{
    CRYPTUI_VIEWCERTIFICATE_STRUCTW View;

    if (State->SignerCert == NULL)
        return;
    ZeroMemory(&View, sizeof(View));
    View.dwSize = sizeof(View);
    View.hwndParent = hwnd;
    View.dwFlags = CRYPTUI_DISABLE_EDITPROPERTIES | CRYPTUI_DISABLE_ADDTOSTORE;
    View.pCertContext = State->SignerCert;
    CryptUIDlgViewCertificateW(&View, NULL);
}

/* The enabled user accounts of the local Administrators group, by SID (level 2), as the
   choices of the credential prompt; the broker still decides whom it accepts */
static
void
FillAdministrators(HWND Combo)
{
    PLOCALGROUP_MEMBERS_INFO_2 Members = NULL;
    DWORD Read = 0, Total = 0, i;

    if (NetLocalGroupGetMembers(NULL, L"Administrators", 2, (LPBYTE *)&Members, MAX_PREFERRED_LENGTH,
                                &Read, &Total, NULL) != NERR_Success || Members == NULL)
    {
        return;
    }
    for (i = 0; i < Read; i++)
    {
        PCWSTR Name;
        PUSER_INFO_1 User = NULL;
        BOOL Enabled = TRUE;

        if (Members[i].lgrmi2_sidusage != SidTypeUser || Members[i].lgrmi2_domainandname == NULL)
            continue;
        Name = wcschr(Members[i].lgrmi2_domainandname, L'\\');
        Name = Name ? Name + 1 : Members[i].lgrmi2_domainandname;
        if (NetUserGetInfo(NULL, Name, 1, (LPBYTE *)&User) == NERR_Success && User != NULL)
        {
            Enabled = !(User->usri1_flags & UF_ACCOUNTDISABLE);
            NetApiBufferFree(User);
        }
        if (Enabled && SendMessageW(Combo, CB_FINDSTRINGEXACT, (WPARAM)-1, (LPARAM)Name) == CB_ERR)
            SendMessageW(Combo, CB_ADDSTRING, 0, (LPARAM)Name);
    }
    NetApiBufferFree(Members);
}

/* Writes the typed credentials to the broker and reads its verdict; the record and the typed
   password leave memory before this returns, whatever the verdict */
static
DWORD
SendCredentials(HWND hwnd, PCONSENT_ARGS Args)
{
    CONSENT_CREDENTIAL_RECORD Record;
    WCHAR Account[512];
    PCWSTR Separator;
    DWORD Written = 0, Read = 0, Verdict = CONSENT_VERDICT_REFUSED;

    ZeroMemory(&Record, sizeof(Record));
    Record.Size = sizeof(Record);
    Record.Version = CONSENT_RECORD_VERSION;

    GetDlgItemTextW(hwnd, IDC_USER, Account, _countof(Account));
    Separator = wcschr(Account, L'\\');
    if (Separator)
    {
        StringCchCopyNW(Record.Domain, _countof(Record.Domain), Account, Separator - Account);
        StringCchCopyW(Record.User, _countof(Record.User), Separator + 1);
    }
    else if ((Separator = wcschr(Account, L'@')) != NULL)
    {
        StringCchCopyW(Record.User, _countof(Record.User), Account);
    }
    else
    {
        StringCchCopyW(Record.Domain, _countof(Record.Domain), L".");
        StringCchCopyW(Record.User, _countof(Record.User), Account);
    }
    GetDlgItemTextW(hwnd, IDC_PASSWORD, Record.Password, _countof(Record.Password));
    SetDlgItemTextW(hwnd, IDC_PASSWORD, L"");

    if (WriteFile(Args->RecordPipe, &Record, sizeof(Record), &Written, NULL) && Written == sizeof(Record))
    {
        if (!ReadFile(Args->VerdictPipe, &Verdict, sizeof(Verdict), &Read, NULL) || Read != sizeof(Verdict))
            Verdict = CONSENT_VERDICT_REFUSED;
    }
    SecureZeroMemory(&Record, sizeof(Record));
    SecureZeroMemory(Account, sizeof(Account));
    return Verdict;
}

/* Load the elevated class's own icon from its registered reference, as data only
 * (no code from the referenced module runs); the shield is the fallback. */
static
HICON
LoadClassIcon(PCWSTR Reference)
{
    WCHAR Path[MAX_PATH];
    HICON hIcon = NULL;
    PWSTR Comma;
    int Index = 0;

    if (FAILED(StringCchCopyW(Path, _countof(Path), Reference)))
        return NULL;
    Comma = wcsrchr(Path, L',');
    if (Comma != NULL)
    {
        Index = _wtoi(Comma + 1);
        *Comma = UNICODE_NULL;
    }
    if (Path[0] == UNICODE_NULL)
        return NULL;
    if (PrivateExtractIconsW(Path, Index, 32, 32, &hIcon, NULL, 1, LR_DEFAULTCOLOR) == 0)
        return NULL;
    return hIcon;
}

static
INT_PTR
CALLBACK
ConsentDlgProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
    PCONSENT_STATE State = (PCONSENT_STATE)GetWindowLongPtrW(hwnd, DWLP_USER);

    switch (uMsg)
    {
        case WM_INITDIALOG:
        {
            HICON hIcon = LoadImageW(NULL, MAKEINTRESOURCEW(OIC_SHIELD), IMAGE_ICON, 32, 32, LR_SHARED);
            WCHAR Display[CONSENT_MAX_COMMAND + 48], Line[300];
            PCWSTR FileName;

            State = (PCONSENT_STATE)lParam;
            SetWindowLongPtrW(hwnd, DWLP_USER, (LONG_PTR)State);

            /* a verified publisher gets the plain band, an unknown one the warning band */
            State->BannerBrush = CreateSolidBrush(State->Verified ? RGB(31, 78, 159) : RGB(244, 196, 48));
            State->BannerText = State->Verified ? RGB(255, 255, 255) : RGB(0, 0, 0);

            if (State->Args->IconReference && State->Args->IconReference[0])
                State->OwnedIcon = LoadClassIcon(State->Args->IconReference);
            if (State->OwnedIcon)
                SendDlgItemMessageW(hwnd, IDC_SHIELD, STM_SETICON, (WPARAM)State->OwnedIcon, 0);
            else if (hIcon)
                SendDlgItemMessageW(hwnd, IDC_SHIELD, STM_SETICON, (WPARAM)hIcon, 0);
            FileName = wcsrchr(State->Args->ImagePath, L'\\');
            FileName = FileName ? FileName + 1 : State->Args->ImagePath;
            /* the program row names the class for a COM elevation; the location row shows its server */
            SetDlgItemTextW(hwnd, IDC_IMAGE, State->Args->DisplayName ? State->Args->DisplayName : FileName);
            if (State->Verified)
            {
                StringCchPrintfW(Line, _countof(Line), L"Verified publisher: %s", State->Publisher);
                SetDlgItemTextW(hwnd, IDC_HEADER_SUB, Line);
                SetDlgItemTextW(hwnd, IDC_PUBLISHER, State->Publisher);
            }
            else
            {
                SetDlgItemTextW(hwnd, IDC_HEADER_SUB, L"Publisher: Unknown");
                SetDlgItemTextW(hwnd, IDC_PUBLISHER, L"Unknown");
            }
            SetDlgItemTextW(hwnd, IDC_ORIGIN, State->Origin);
            SetDlgItemTextW(hwnd, IDC_LOCATION, State->Args->ImagePath);
            FormatCommandLine(State->Args->CommandLine, Display, _countof(Display));
            SetDlgItemTextW(hwnd, IDC_COMMAND, State->Args->CommandLine[0] ? State->Args->CommandLine : Display);

            if (State->Args->Credentials)
            {
                HWND Combo = GetDlgItem(hwnd, IDC_USER);
                SendDlgItemMessageW(hwnd, IDC_PASSWORD, EM_LIMITTEXT, 255, 0);
                SendMessageW(Combo, CB_LIMITTEXT, 511, 0);
                if (State->Args->Account[0])
                {
                    /* the broker fixed the account: only the password is asked */
                    SendMessageW(Combo, CB_ADDSTRING, 0, (LPARAM)State->Args->Account);
                    SendMessageW(Combo, CB_SETCURSEL, 0, 0);
                    EnableWindow(Combo, FALSE);
                }
                else
                {
                    FillAdministrators(Combo);
                    if (SendMessageW(Combo, CB_GETCOUNT, 0, 0) > 0)
                        SendMessageW(Combo, CB_SETCURSEL, 0, 0);
                }
            }

            ShowDetails(hwnd, State, FALSE);
            PlaceNearCaller(hwnd, State->Args->hwndCaller);
            SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
            SetForegroundWindow(hwnd);
            if (State->Args->Credentials)
            {
                SetFocus(GetDlgItem(hwnd, State->Args->Account[0] ? IDC_PASSWORD : IDC_USER));
                return FALSE;
            }
            return TRUE;
        }

        case WM_CTLCOLORSTATIC:
        {
            int Id = GetDlgCtrlID((HWND)lParam);
            if (State && (Id == IDC_BANNER || Id == IDC_HEADER || Id == IDC_HEADER_SUB || Id == IDC_SHIELD))
            {
                SetBkMode((HDC)wParam, TRANSPARENT);
                SetTextColor((HDC)wParam, State->BannerText);
                return (INT_PTR)State->BannerBrush;
            }
            break;
        }

        case WM_COMMAND:
            switch (LOWORD(wParam))
            {
                case IDYES:
                    if (State->Args->Credentials)
                    {
                        DWORD Verdict = SendCredentials(hwnd, State->Args);
                        switch (Verdict)
                        {
                            case CONSENT_VERDICT_OK:
                                EndDialog(hwnd, IDYES);
                                break;
                            case CONSENT_VERDICT_WRONG:
                                SetDlgItemTextW(hwnd, IDC_STATUS, L"The user name or password is incorrect. Try again.");
                                SetFocus(GetDlgItem(hwnd, IDC_PASSWORD));
                                break;
                            case CONSENT_VERDICT_NOT_ADMIN:
                                SetDlgItemTextW(hwnd, IDC_STATUS, L"This account cannot approve the request. Use an administrator account.");
                                SetFocus(GetDlgItem(hwnd, IsWindowEnabled(GetDlgItem(hwnd, IDC_USER)) ? IDC_USER : IDC_PASSWORD));
                                break;
                            case CONSENT_VERDICT_RESTRICTED:
                                SetDlgItemTextW(hwnd, IDC_STATUS, L"Account restrictions are preventing this user from signing in.");
                                SetFocus(GetDlgItem(hwnd, IDC_PASSWORD));
                                break;
                            case CONSENT_VERDICT_LOCKED:
                                SetDlgItemTextW(hwnd, IDC_STATUS, L"The referenced account is currently locked out and may not be logged on to.");
                                SetFocus(GetDlgItem(hwnd, IDC_PASSWORD));
                                break;
                            default:
                                EndDialog(hwnd, IDNO);
                                break;
                        }
                        return TRUE;
                    }
                    EndDialog(hwnd, IDYES);
                    return TRUE;
                case IDNO:
                case IDCANCEL:
                    EndDialog(hwnd, IDNO);
                    return TRUE;
                case IDC_DETAILS:
                    ShowDetails(hwnd, State, !State->DetailsShown);
                    return TRUE;
                case IDC_CERT:
                    ShowCertificate(hwnd, State);
                    return TRUE;
            }
            break;

        case WM_CLOSE:
            EndDialog(hwnd, IDNO);
            return TRUE;

        case WM_DESTROY:
            if (State && State->BannerBrush)
            {
                DeleteObject(State->BannerBrush);
                State->BannerBrush = NULL;
            }
            if (State && State->OwnedIcon)
            {
                DestroyIcon(State->OwnedIcon);
                State->OwnedIcon = NULL;
            }
            if (State && State->Args->Credentials)
                SetDlgItemTextW(hwnd, IDC_PASSWORD, L"");
            break;
    }
    return FALSE;
}

/* Skips one argument (quoted or bare) and the blanks after it */
static
PWSTR
SkipArgument(PWSTR p)
{
    if (*p == L'"')
    {
        p++;
        while (*p && *p != L'"')
            p++;
        if (*p == L'"')
            p++;
    }
    else
    {
        while (*p && *p != L' ' && *p != L'\t')
            p++;
    }
    while (*p == L' ' || *p == L'\t')
        p++;
    return p;
}

/* Cuts a quoted argument out of the command line in place; NULL when it is not quoted */
static
PWSTR
TakeQuoted(PWSTR *Cursor)
{
    PWSTR p = *Cursor, q;

    if (*p != L'"')
        return NULL;
    q = wcschr(p + 1, L'"');
    if (q == NULL)
        return NULL;
    *q = UNICODE_NULL;
    *Cursor = q + 1;
    while (**Cursor == L' ' || **Cursor == L'\t')
        (*Cursor)++;
    return p + 1;
}

int
WINAPI
wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nShowCmd)
{
    CONSENT_ARGS Args = { NULL, L"", L"", NULL, NULL, FALSE, L"", NULL, NULL };
    CONSENT_STATE State;
    PWSTR p = GetCommandLineW(), q, Quoted;
    INT_PTR Answer;

    p = SkipArgument(p);
    if (*p == UNICODE_NULL)
        return IDNO;

    /* /n "<name>" ...: the name of an elevated COM class, which AppInfo read from HKLM */
    if ((p[0] == L'/' || p[0] == L'-') && (p[1] == L'n' || p[1] == L'N') && (p[2] == L' ' || p[2] == L'\t'))
    {
        p = SkipArgument(p);
        Quoted = TakeQuoted(&p);
        if (Quoted == NULL || Quoted[0] == UNICODE_NULL)
            return IDNO;
        Args.DisplayName = Quoted;
    }

    /* /i "<icon reference>": the class's registered icon, shown in place of the shield */
    if ((p[0] == L'/' || p[0] == L'-') && (p[1] == L'i' || p[1] == L'I') && (p[2] == L' ' || p[2] == L'\t'))
    {
        p = SkipArgument(p);
        Quoted = TakeQuoted(&p);
        if (Quoted == NULL)
            return IDNO;
        Args.IconReference = Quoted;
    }

    /* /c "<account>" <record pipe> <verdict pipe> ... : the credential prompt */
    if ((p[0] == L'/' || p[0] == L'-') && (p[1] == L'c' || p[1] == L'C') && (p[2] == L' ' || p[2] == L'\t'))
    {
        p = SkipArgument(p);
        Quoted = TakeQuoted(&p);
        if (Quoted == NULL)
            return IDNO;
        Args.Account = Quoted;
        Args.RecordPipe = (HANDLE)(ULONG_PTR)wcstoull(p, &q, 16);
        p = SkipArgument(p);
        Args.VerdictPipe = (HANDLE)(ULONG_PTR)wcstoull(p, &q, 16);
        p = SkipArgument(p);
        if (Args.RecordPipe == NULL || Args.VerdictPipe == NULL || *p == UNICODE_NULL)
            return IDNO;
        Args.Credentials = TRUE;
    }

    /* <caller hwnd> "<path>" <command line> */
    Args.hwndCaller = (HWND)(ULONG_PTR)wcstoull(p, &q, 16);
    p = SkipArgument(p);
    Quoted = TakeQuoted(&p);
    if (Quoted == NULL)
        return IDNO;
    Args.ImagePath = Quoted;
    Args.CommandLine = p;
    if (Args.hwndCaller != NULL && !IsWindow(Args.hwndCaller))
        Args.hwndCaller = NULL;

    ZeroMemory(&State, sizeof(State));
    State.Args = &Args;
    State.Verified = GetTrustedPublisher(Args.ImagePath, State.Publisher, _countof(State.Publisher), &State.SignerCert);
    GetFileOrigin(Args.ImagePath, State.Origin, _countof(State.Origin));

    /* No owner: an owned dialog can be reached through its owner's thread, this one cannot */
    Answer = DialogBoxParamW(hInstance,
                             MAKEINTRESOURCEW(Args.Credentials ? IDD_CONSENT_CREDENTIALS : IDD_CONSENT),
                             NULL, ConsentDlgProc, (LPARAM)&State);
    if (State.SignerCert)
        CertFreeCertificateContext(State.SignerCert);
    if (Args.RecordPipe)
        CloseHandle(Args.RecordPipe);
    if (Args.VerdictPipe)
        CloseHandle(Args.VerdictPipe);
    return (Answer == IDYES) ? IDYES : IDNO;
}
