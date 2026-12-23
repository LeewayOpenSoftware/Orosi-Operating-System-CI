/*
 * PROJECT:     Orosi Windows Installer
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Elevates the execute sequence of a per-machine install, as Windows does
 * COPYRIGHT:   Copyright 2026 Leeway Open Software
 */


#include <stdarg.h>

#define COBJMACROS

#include "windef.h"
#include "winbase.h"
#include "winerror.h"
#include "winreg.h"
#include "winuser.h"
#include "shellapi.h"
#include "sddl.h"
#include "wine/debug.h"
#include "msi.h"
#include "msidefs.h"
#include "msipriv.h"
#include "resource.h"

WINE_DEFAULT_DEBUG_CHANNEL(msi);

static BOOL uac_is_on(void)
{
    HKEY key;
    DWORD lua = 1, size = sizeof(lua);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                      0, KEY_QUERY_VALUE, &key))
        return TRUE;
    if (RegQueryValueExW(key, L"EnableLUA", NULL, NULL, (BYTE *)&lua, &size))
        lua = 1;
    RegCloseKey(key);
    return lua != 0;
}

static BOOL process_is_administrator(void)
{
    SID_IDENTIFIER_AUTHORITY nt = { SECURITY_NT_AUTHORITY };
    TOKEN_ELEVATION_TYPE type = TokenElevationTypeDefault;
    PSID admins = NULL;
    HANDLE token;
    DWORD size;
    BOOL member = FALSE;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return TRUE;
    if (!GetTokenInformation(token, TokenElevationType, &type, sizeof(type), &size))
        type = TokenElevationTypeDefault;
    CloseHandle(token);
    if (type == TokenElevationTypeLimited)
        return FALSE;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &admins))
    {
        if (!CheckTokenMembership(NULL, admins, &member))
            member = FALSE;
        FreeSid(admins);
    }
    return member;
}

BOOL msi_execute_needs_elevation(MSIPACKAGE *package)
{
    if ((package->ui_level & INSTALLUILEVEL_MASK) == INSTALLUILEVEL_NONE)
        return FALSE;
    if (!msi_get_property_int(package->db, L"ALLUSERS", 0))
        return FALSE;
    /* without UAC, "run as" keeps the user's token */
    return uac_is_on() && !process_is_administrator();
}

BOOL msi_discard_empty_change(MSIPACKAGE *package)
{
    MSIFEATURE *feature;
    MSICOMPONENT *comp;
    WCHAR *reinstall = msi_dup_property(package->db, L"REINSTALL");
    BOOL repair = reinstall && *reinstall;

    free(reinstall);
    if (repair || package->Context != MSIINSTALLCONTEXT_MACHINE || process_is_administrator())
        return FALSE;

    LIST_FOR_EACH_ENTRY(feature, &package->features, MSIFEATURE, entry)
    {
        if (feature->ActionRequest != INSTALLSTATE_UNKNOWN && feature->ActionRequest != feature->Installed)
            return FALSE;
    }
    LIST_FOR_EACH_ENTRY(feature, &package->features, MSIFEATURE, entry)
        feature->Action = feature->ActionRequest = INSTALLSTATE_UNKNOWN;
    LIST_FOR_EACH_ENTRY(comp, &package->components, MSICOMPONENT, entry)
        comp->Action = comp->ActionRequest = INSTALLSTATE_UNKNOWN;
    return TRUE;
}

UINT msi_check_machine_rights(MSIPACKAGE *package, int error)
{
    MSIRECORD *record;

    if (package->Context != MSIINSTALLCONTEXT_MACHINE || process_is_administrator())
        return ERROR_SUCCESS;
    if ((record = MSI_CreateRecord(1)))
    {
        MSI_RecordSetInteger(record, 1, error);
        MSI_ProcessMessage(package, INSTALLMESSAGE_ERROR | MB_OK, record);
        msiobj_release(&record->hdr);
    }
    return ERROR_INSTALL_FAILURE;
}

struct command
{
    WCHAR *text;
    SIZE_T len;
    SIZE_T size;
    BOOL failed;
};

static void command_append(struct command *cmd, const WCHAR *str)
{
    SIZE_T add = lstrlenW(str);
    WCHAR *grown;

    if (cmd->failed)
        return;
    if (cmd->len + add + 1 > cmd->size)
    {
        SIZE_T size = max(cmd->size * 2, cmd->len + add + 256);
        if (!(grown = realloc(cmd->text, size * sizeof(WCHAR))))
        {
            cmd->failed = TRUE;
            return;
        }
        cmd->text = grown;
        cmd->size = size;
    }
    memcpy(cmd->text + cmd->len, str, (add + 1) * sizeof(WCHAR));
    cmd->len += add;
}

static BOOL property_is_passed(const WCHAR *name, BOOL costed)
{
    static const WCHAR *const skipped[] =
    {
        L"ACTION", L"EXECUTEACTION", L"PATCH", L"SOURCEDIR", L"ORIGINALDATABASE",
    };
    static const WCHAR *const settled[] =
    {
        L"ADDLOCAL", L"ADDSOURCE", L"ADDDEFAULT", L"ADVERTISE", L"REMOVE", L"COMPADDLOCAL",
        L"COMPADDSOURCE", L"COMPADDDEFAULT", L"FILEADDLOCAL", L"FILEADDSOURCE", L"FILEADDDEFAULT",
    };
    const WCHAR *p;
    UINT i;

    if (!name[0])
        return FALSE;
    for (p = name; *p; p++)
    {
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '_'))
            return FALSE;
    }
    for (i = 0; i < ARRAY_SIZE(skipped); i++)
    {
        if (!wcscmp(name, skipped[i]))
            return FALSE;
    }
    for (i = 0; costed && i < ARRAY_SIZE(settled); i++)
    {
        if (!wcscmp(name, settled[i]))
            return FALSE;
    }
    return TRUE;
}

struct property_walk
{
    MSIPACKAGE *package;
    struct command *cmd;
    BOOL costed;
};

/* the elevated run reads the package's own defaults itself */
static UINT append_property(MSIRECORD *record, void *param)
{
    struct property_walk *walk = param;
    struct command *cmd = walk->cmd;
    const WCHAR *name = MSI_RecordGetString(record, 1);
    const WCHAR *value = MSI_RecordGetString(record, 2);
    MSIRECORD *row;
    BOOL same = FALSE;

    if (!name || !value || !property_is_passed(name, walk->costed) || wcschr(value, '"'))
        return ERROR_SUCCESS;
    row = MSI_QueryGetRecord(walk->package->db, L"SELECT `Value` FROM `Property` WHERE `Property` = '%s'", name);
    if (row)
    {
        const WCHAR *stored = MSI_RecordGetString(row, 1);
        same = stored && !wcscmp(stored, value);
        msiobj_release(&row->hdr);
    }
    if (same)
        return ERROR_SUCCESS;
    command_append(cmd, L" ");
    command_append(cmd, name);
    command_append(cmd, L"=\"");
    command_append(cmd, value);
    command_append(cmd, L"\"");
    return ERROR_SUCCESS;
}

static void append_feature_list(struct command *cmd, MSIPACKAGE *package, const WCHAR *property,
                                INSTALLSTATE state)
{
    MSIFEATURE *feature;
    BOOL first = TRUE;

    LIST_FOR_EACH_ENTRY(feature, &package->features, MSIFEATURE, entry)
    {
        BOOL installed = feature->Installed == INSTALLSTATE_LOCAL || feature->Installed == INSTALLSTATE_SOURCE ||
                         feature->Installed == INSTALLSTATE_ADVERTISED;

        if (feature->ActionRequest != state || (state == INSTALLSTATE_ABSENT && !installed))
            continue;
        if (wcschr(feature->Feature, '"') || wcschr(feature->Feature, ','))
            continue;
        command_append(cmd, first ? L" " : L",");
        if (first)
        {
            command_append(cmd, property);
            command_append(cmd, L"=\"");
        }
        command_append(cmd, feature->Feature);
        first = FALSE;
    }
    if (!first)
        command_append(cmd, L"\"");
}

static void log_lua(MSIPACKAGE *package, const WCHAR *text, DWORD value)
{
    WCHAR line[128];
    MSIRECORD *record;

    swprintf(line, ARRAY_SIZE(line), L"MSI_LUA: %s %lu", text, value);
    if (!(record = MSI_CreateRecord(0)))
        return;
    MSI_RecordSetStringW(record, 0, line);
    MSI_ProcessMessage(package, INSTALLMESSAGE_INFO, record);
    msiobj_release(&record->hdr);
}

#define PIPE_PREFIX       L"\\\\.\\pipe\\MsiLua"
#define MAX_MESSAGE_CHARS 0x10000
#define MAX_FIELDS        32

struct message_header
{
    DWORD type;
    DWORD fields;
    DWORD chars;
};

struct message_field
{
    DWORD kind;
    INT value;    /* the number, or the characters of the string without its end */
};

struct message
{
    struct message_header header;
    struct message_field fields[MAX_FIELDS];
};

static BOOL message_is_passed(INSTALLMESSAGE type)
{
    switch (type & 0xff000000)
    {
    case INSTALLMESSAGE_FATALEXIT:
    case INSTALLMESSAGE_ERROR:
    case INSTALLMESSAGE_WARNING:
    case INSTALLMESSAGE_USER:
    case INSTALLMESSAGE_OUTOFDISKSPACE:
    case INSTALLMESSAGE_ACTIONSTART:
    case INSTALLMESSAGE_ACTIONDATA:
    case INSTALLMESSAGE_PROGRESS:
    case INSTALLMESSAGE_COMMONDATA:
        return TRUE;
    default:
        return FALSE;
    }
}

/* the wizard is not trusted: it only names the pipe, which must be a local one of this kind */
void msi_elevated_connect(MSIPACKAGE *package)
{
    WCHAR *name = msi_dup_property(package->db, L"MSILUAPIPE");

    if (!name)
        return;
    if ((package->ui_level & INSTALLUILEVEL_MASK) == INSTALLUILEVEL_NONE &&
        !wcsncmp(name, PIPE_PREFIX, ARRAY_SIZE(PIPE_PREFIX) - 1) && !wcschr(name + ARRAY_SIZE(PIPE_PREFIX) - 1, '\\'))
    {
        package->elevated_pipe = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                             SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (package->elevated_pipe == INVALID_HANDLE_VALUE)
            WARN("no connection to the wizard: %lu\n", GetLastError());
        else
            package->executing = 1;
    }
    free(name);
}

void msi_elevated_disconnect(MSIPACKAGE *package)
{
    if (package->elevated_pipe && package->elevated_pipe != INVALID_HANDLE_VALUE)
        CloseHandle(package->elevated_pipe);
    package->elevated_pipe = INVALID_HANDLE_VALUE;
}

static BOOL pipe_transfer(HANDLE pipe, void *data, DWORD size, BOOL write)
{
    BYTE *p = data;
    DWORD done;

    while (size)
    {
        if (!(write ? WriteFile(pipe, p, size, &done, NULL) : ReadFile(pipe, p, size, &done, NULL)) || !done)
            return FALSE;
        p += done;
        size -= done;
    }
    return TRUE;
}

INT msi_elevated_message(MSIPACKAGE *package, INSTALLMESSAGE type, MSIRECORD *record)
{
    struct message *msg;
    WCHAR *text;
    INT reply = 0;
    UINT i;

    if (!message_is_passed(type) || record->count >= MAX_FIELDS ||
        !(msg = calloc(1, sizeof(*msg) + MAX_MESSAGE_CHARS * sizeof(WCHAR))))
        return 0;
    text = (WCHAR *)(msg + 1);
    msg->header.type = type;
    msg->header.fields = record->count + 1;
    for (i = 0; i <= record->count; i++)
    {
        const WCHAR *str;
        DWORD len;

        msg->fields[i].kind = MSIFIELD_NULL;
        if (record->fields[i].type == MSIFIELD_INT)
        {
            msg->fields[i].kind = MSIFIELD_INT;
            msg->fields[i].value = record->fields[i].u.iVal;
        }
        else if (record->fields[i].type == MSIFIELD_WSTR && (str = MSI_RecordGetString(record, i)))
        {
            len = min(lstrlenW(str), MAX_MESSAGE_CHARS - msg->header.chars);
            memcpy(text + msg->header.chars, str, len * sizeof(WCHAR));
            msg->fields[i].kind = MSIFIELD_WSTR;
            msg->fields[i].value = len;
            msg->header.chars += len;
        }
    }
    if (!pipe_transfer(package->elevated_pipe, msg, sizeof(*msg) + msg->header.chars * sizeof(WCHAR), TRUE) ||
        !pipe_transfer(package->elevated_pipe, &reply, sizeof(reply), FALSE))
    {
        WARN("the wizard is gone: %lu\n", GetLastError());
        msi_elevated_disconnect(package);
        reply = 0;
    }
    free(msg);
    return reply;
}

static BOOL pump_until(HANDLE process, HANDLE event)
{
    HANDLE handles[2] = { process, event };
    DWORD count = event ? 2 : 1;

    for (;;)
    {
        DWORD r = MsgWaitForMultipleObjectsEx(count, handles, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        MSG msg;

        if (r != WAIT_OBJECT_0 + count)
            return r == WAIT_OBJECT_0 + 1;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        msi_dialog_check_messages(NULL);
    }
}

static BOOL pipe_receive(HANDLE pipe, OVERLAPPED *ov, HANDLE process, void *data, DWORD size)
{
    BYTE *p = data;
    DWORD done;

    while (size)
    {
        if (!ReadFile(pipe, p, size, NULL, ov))
        {
            if (GetLastError() != ERROR_IO_PENDING)
                return FALSE;
            if (!pump_until(process, ov->hEvent))
                CancelIo(pipe);
        }
        if (!GetOverlappedResult(pipe, ov, &done, TRUE) || !done)
            return FALSE;
        p += done;
        size -= done;
    }
    return TRUE;
}

static BOOL show_message(MSIPACKAGE *package, struct message *msg, const WCHAR *text, INT *reply)
{
    MSIRECORD *record;
    DWORD i, used = 0;

    if (!message_is_passed(msg->header.type) || !(record = MSI_CreateRecord(msg->header.fields - 1)))
        return FALSE;
    for (i = 0; i < msg->header.fields; i++)
    {
        struct message_field *field = &msg->fields[i];

        if (field->kind == MSIFIELD_INT)
            MSI_RecordSetInteger(record, i, field->value);
        else if (field->kind == MSIFIELD_WSTR)
        {
            WCHAR *str;

            if (field->value < 0 || field->value > msg->header.chars - used ||
                !(str = malloc((field->value + 1) * sizeof(WCHAR))))
                break;
            memcpy(str, text + used, field->value * sizeof(WCHAR));
            str[field->value] = 0;
            used += field->value;
            MSI_RecordSetStringW(record, i, str);
            free(str);
        }
    }
    *reply = i == msg->header.fields ? MSI_ProcessMessageVerbatim(package, msg->header.type, record) : 0;
    msiobj_release(&record->hdr);
    return i == msg->header.fields;
}

static HANDLE create_message_pipe(WCHAR *name, SIZE_T size)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa) };
    HANDLE pipe;
    GUID guid;
    WCHAR id[40];

    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(&guid, id, ARRAY_SIZE(id)) ||
        !ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)",
                                                              SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL))
        return INVALID_HANDLE_VALUE;
    swprintf(name, size, L"%s%s", PIPE_PREFIX, id);
    pipe = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                            1, 0x4000, 0x4000, 0, &sa);
    LocalFree(sa.lpSecurityDescriptor);
    return pipe;
}

static void serve_messages(MSIPACKAGE *package, HANDLE process, HANDLE pipe)
{
    OVERLAPPED ov = { 0 };
    struct message *msg = NULL;
    BOOL connected = FALSE;
    DWORD done;
    INT reply;

    if ((ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL)) && pipe != INVALID_HANDLE_VALUE &&
        (msg = malloc(sizeof(*msg) + MAX_MESSAGE_CHARS * sizeof(WCHAR))))
    {
        connected = ConnectNamedPipe(pipe, &ov) || GetLastError() == ERROR_PIPE_CONNECTED;
        if (!connected && GetLastError() == ERROR_IO_PENDING)
        {
            if (!pump_until(process, ov.hEvent))
                CancelIo(pipe);
            connected = GetOverlappedResult(pipe, &ov, &done, TRUE);
        }
    }
    while (connected && pipe_receive(pipe, &ov, process, msg, sizeof(*msg)))
    {
        if (msg->header.fields < 1 || msg->header.fields > MAX_FIELDS || msg->header.chars > MAX_MESSAGE_CHARS ||
            !pipe_receive(pipe, &ov, process, msg + 1, msg->header.chars * sizeof(WCHAR)) ||
            !show_message(package, msg, (WCHAR *)(msg + 1), &reply))
            break;
        if (!WriteFile(pipe, &reply, sizeof(reply), NULL, &ov) && GetLastError() != ERROR_IO_PENDING)
            break;
        if (!GetOverlappedResult(pipe, &ov, &done, TRUE))
            break;
    }
    if (pipe != INVALID_HANDLE_VALUE)
        CloseHandle(pipe);
    pump_until(process, NULL);
    free(msg);
    if (ov.hEvent)
        CloseHandle(ov.hEvent);
}

UINT msi_execute_elevated(MSIPACKAGE *package)
{
    SHELLEXECUTEINFOW info = { sizeof(info) };
    struct command cmd = { NULL, 0, 0, FALSE }, props = { NULL, 0, 0, FALSE };
    struct property_walk walk = { package, &props, FALSE };
    WCHAR exe[MAX_PATH], tmpdir[MAX_PATH], file[MAX_PATH], pipe_name[64], *database;
    HANDLE handle, pipe;
    DWORD written;
    MSIQUERY *view;
    DWORD code = ERROR_INSTALL_FAILURE;
    UINT len;

    database = msi_dup_property(package->db, L"OriginalDatabase");
    if (!database || wcschr(database, '"'))
    {
        free(database);
        log_lua(package, L"No package path to elevate", 0);
        return ERROR_INSTALL_FAILURE;
    }
    len = GetSystemDirectoryW(exe, ARRAY_SIZE(exe));
    if (!len || len >= ARRAY_SIZE(exe) - 13)
    {
        free(database);
        return ERROR_INSTALL_FAILURE;
    }
    lstrcatW(exe, L"\\msiexec.exe");

    /* AppInfo reads a package only from this fixed prefix */
    command_append(&cmd, L"/LuaExecute /i \"");
    command_append(&cmd, database);
    command_append(&cmd, L"\" /qn");
    free(database);
    walk.costed = msi_get_property_int(package->db, L"CostingComplete", 0) == 1;
    if (!MSI_OpenQuery(package->db, &view, L"SELECT * FROM `_Property`"))
    {
        MSI_IterateRecords(view, NULL, append_property, &walk);
        msiobj_release(&view->hdr);
    }
    if (walk.costed)
    {
        append_feature_list(&props, package, L"ADDLOCAL", INSTALLSTATE_LOCAL);
        append_feature_list(&props, package, L"ADDSOURCE", INSTALLSTATE_SOURCE);
        append_feature_list(&props, package, L"ADVERTISE", INSTALLSTATE_ADVERTISED);
        append_feature_list(&props, package, L"REMOVE", INSTALLSTATE_ABSENT);
    }
    pipe = create_message_pipe(pipe_name, ARRAY_SIZE(pipe_name));
    if (pipe != INVALID_HANDLE_VALUE)
    {
        command_append(&props, L" MSILUAPIPE=\"");
        command_append(&props, pipe_name);
        command_append(&props, L"\"");
    }
    command_append(&props, L"");

    file[0] = 0;
    if (!props.failed && GetTempPathW(ARRAY_SIZE(tmpdir), tmpdir) && GetTempFileNameW(tmpdir, L"msl", 0, file))
    {
        handle = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
        if (handle == INVALID_HANDLE_VALUE ||
            !WriteFile(handle, props.text, (DWORD)(props.len * sizeof(WCHAR)), &written, NULL))
            file[0] = 0;
        if (handle != INVALID_HANDLE_VALUE)
            CloseHandle(handle);
    }
    free(props.text);
    if (!file[0] || wcschr(file, '"'))
    {
        if (file[0])
            DeleteFileW(file);
        free(cmd.text);
        log_lua(package, L"The settled state could not be written", GetLastError());
        if (pipe != INVALID_HANDLE_VALUE)
            CloseHandle(pipe);
        return ERROR_INSTALL_FAILURE;
    }
    command_append(&cmd, L" MSILUAFILE=\"");
    command_append(&cmd, file);
    command_append(&cmd, L"\"");
    log_lua(package, L"Elevating the execute sequence, state length", (DWORD)props.len);
    if (cmd.failed)
    {
        DeleteFileW(file);
        free(cmd.text);
        if (pipe != INVALID_HANDLE_VALUE)
            CloseHandle(pipe);
        return ERROR_INSTALL_FAILURE;
    }

    TRACE("elevating the execute sequence: %s %s\n", debugstr_w(exe), debugstr_w(cmd.text));
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = L"runas";
    info.lpFile = exe;
    info.lpParameters = cmd.text;
    info.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&info))
    {
        DWORD error = GetLastError();
        free(cmd.text);
        DeleteFileW(file);
        WARN("elevation failed: %lu\n", error);
        log_lua(package, L"Elevation failed with error", error);
        if (pipe != INVALID_HANDLE_VALUE)
            CloseHandle(pipe);
        return error == ERROR_CANCELLED ? ERROR_INSTALL_USEREXIT : ERROR_INSTALL_FAILURE;
    }
    free(cmd.text);
    if (!info.hProcess)
    {
        DeleteFileW(file);
        if (pipe != INVALID_HANDLE_VALUE)
            CloseHandle(pipe);
        return ERROR_INSTALL_FAILURE;
    }
    serve_messages(package, info.hProcess, pipe);
    DeleteFileW(file);
    if (!GetExitCodeProcess(info.hProcess, &code))
        code = ERROR_INSTALL_FAILURE;
    CloseHandle(info.hProcess);
    TRACE("the elevated execute sequence ended with %lu\n", code);
    log_lua(package, L"The elevated execute sequence ended with", code);

    switch (code)
    {
        case ERROR_SUCCESS:
        case ERROR_SUCCESS_REBOOT_REQUIRED:
        case ERROR_SUCCESS_REBOOT_INITIATED:
            return ERROR_SUCCESS;
        case ERROR_INSTALL_USEREXIT:
            return ERROR_INSTALL_USEREXIT;
        default:
            return ERROR_INSTALL_FAILURE;
    }
}
