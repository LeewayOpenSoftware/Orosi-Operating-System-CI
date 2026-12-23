/*
 * PROJECT:     LiberNT NTFS library tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Refused commits during creates and deletes leave no stale or doubled index entries
 * COPYRIGHT:   Copyright 2026 Leeway Open Software <281492504+LeewayOpenSoftware@users.noreply.github.com>
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#include <ntfslib_new.h>
#include "ntfsformat.h"
#include "ntfs_linux.h"

#define HOST_STATUS_UNSUCCESSFUL ((NTSTATUS)0xC0000001)
#define REFUSED ((NTSTATUS)0xC000009A)
#define DIRECTORIES 8
#define FILES 150

#ifndef O_BINARY
#define O_BINARY 0
#endif

static unsigned Seed;
static unsigned RefuseOneIn;
static unsigned Refused;

static bool
Refuse()
{
    if (!RefuseOneIn || rand_r(&Seed) % RefuseOneIn)
        return false;
    Refused++;
    return true;
}

/* The linker sends the library's commits here: the data is written, the commit may be refused. */
extern "C"
{
NTSTATUS __real_NtfsCommitRangeContext(void*, ULONGLONG, ULONG);
NTSTATUS __real_NtfsFlushVolumeContext(void*);

NTSTATUS
__wrap_NtfsCommitRangeContext(void* Context, ULONGLONG Offset, ULONG Length)
{
    return Refuse() ? REFUSED : __real_NtfsCommitRangeContext(Context, Offset, Length);
}

NTSTATUS
__wrap_NtfsFlushVolumeContext(void* Context)
{
    return Refuse() ? REFUSED : __real_NtfsFlushVolumeContext(Context);
}
}

namespace
{

struct HostContext
{
    int Descriptor;
};

NTSTATUS
HostWrite(void* Context, ULONGLONG Offset, ULONG Length, const void* Buffer)
{
    HostContext* Host = static_cast<HostContext*>(Context);
    const unsigned char* Bytes = static_cast<const unsigned char*>(Buffer);
    ULONG Done = 0;

    while (Done < Length)
    {
        ssize_t Written = pwrite(Host->Descriptor,
                                 Bytes + Done,
                                 Length - Done,
                                 static_cast<off_t>(Offset + Done));
        if (Written <= 0)
        {
            perror("pwrite");
            return HOST_STATUS_UNSUCCESSFUL;
        }
        Done += static_cast<ULONG>(Written);
    }
    return STATUS_SUCCESS;
}

void*
HostAllocate(void* Context, ULONG Length)
{
    (void)Context;
    return malloc(Length);
}

void
HostFree(void* Context, void* Buffer)
{
    (void)Context;
    free(Buffer);
}

BOOLEAN
HostProgress(void* Context, ULONG Percent)
{
    (void)Context;
    (void)Percent;
    return TRUE;
}

bool
Check(bool Condition, const char* Message)
{
    if (!Condition)
        std::fprintf(stderr, "refused_commit: %s\n", Message);
    return Condition;
}

bool
FormatImage(const char* Path)
{
    const ULONG BytesPerSector = 512;
    const ULONGLONG SizeBytes = 64ULL * 1024 * 1024;
    HostContext Host;
    NtfsFormatParameters Parameters;
    WCHAR Label[] = { 'R', 'E', 'F', 0 };
    NTSTATUS Status;

    Host.Descriptor = open(Path, O_RDWR | O_CREAT | O_TRUNC | O_BINARY, 0644);
    if (Host.Descriptor < 0)
    {
        perror("open");
        return false;
    }
    if (ftruncate(Host.Descriptor, static_cast<off_t>(SizeBytes)) != 0)
    {
        perror("ftruncate");
        close(Host.Descriptor);
        return false;
    }

    std::memset(&Parameters, 0, sizeof(Parameters));
    Parameters.TotalSectors = SizeBytes / BytesPerSector;
    Parameters.BytesPerSector = BytesPerSector;
    Parameters.SectorsPerCluster = 8;
    Parameters.SectorsPerTrack = 63;
    Parameters.NumberOfHeads = 255;
    Parameters.MediaDescriptor = 0xF8;
    Parameters.CurrentTime = (static_cast<ULONGLONG>(time(nullptr)) + 11644473600ULL) * 10000000ULL;
    Parameters.VolumeLabel = Label;
    Parameters.QuickFormat = TRUE;
    Parameters.IoContext = &Host;
    Parameters.Write = HostWrite;
    Parameters.Allocate = HostAllocate;
    Parameters.Free = HostFree;
    Parameters.Progress = HostProgress;

    Status = NtfsVolumeFormat(&Parameters);
    fsync(Host.Descriptor);
    close(Host.Descriptor);
    return Check(NT_SUCCESS(Status), "NtfsVolumeFormat failed");
}

NTSTATUS
CreateName(PNtfsMasterFileTable Mft, const std::string& Name, bool IsDirectory)
{
    std::vector<WCHAR> Path(Name.begin(), Name.end());
    PNtfsFileRecord File = NULL;
    NTSTATUS Status;

    Path.push_back(0);
    Status = NtfsMasterFileTableCreateFile(Mft, Path.data(), static_cast<ULONG>(Name.size()),
                                           IsDirectory, 0, &File);
    if (File)
        NtfsFileRecordDestroy(File);
    return Status;
}

NTSTATUS
DeleteName(PNtfsMasterFileTable Mft, const std::string& Name)
{
    std::vector<WCHAR> Path(Name.begin(), Name.end());

    Path.push_back(0);
    return NtfsMasterFileTableDeleteFile(Mft, Path.data(), static_cast<ULONG>(Name.size()), FALSE);
}

std::string
FileName(int Directory, const char* Kind, int File)
{
    return "\\d" + std::to_string(Directory) + "\\" + Kind + std::to_string(File) + ".txt";
}

bool
Change(const char* Path)
{
    PNtfsVolume Volume = NULL;
    PNtfsMasterFileTable Mft;
    ULONG BytesPerSector = 0;
    bool Ok = false;

    if (!Check(NT_SUCCESS(NtfsDiskInitializeLinuxWritable(Path, &BytesPerSector)) &&
                   NT_SUCCESS(NtfsProbePartitionAndOpenVolume(BytesPerSector, &Volume)),
               "volume did not open"))
    {
        goto Out;
    }
    Mft = NtfsVolumeGetMft(Volume);
    for (int d = 0; d < DIRECTORIES; d++)
    {
        if (!Check(NT_SUCCESS(CreateName(Mft, "\\d" + std::to_string(d), true)), "directory not created"))
            goto Out;
        for (int f = 0; f < FILES; f++)
        {
            if (!Check(NT_SUCCESS(CreateName(Mft, FileName(d, "file-number-", f), false)), "file not created"))
                goto Out;
        }
    }

    /* A refused commit may leave a block allocated that nothing names; the check frees it. */
    NtfsSetShapeVerifyAfterMutation(FALSE);
    RefuseOneIn = 5;
    for (int d = 0; d < DIRECTORIES; d++)
    {
        for (int f = 0; f < FILES; f++)
        {
            if (f % 2 == 0)
                (void)CreateName(Mft, FileName(d, "another-new-file-", f), false);
            (void)DeleteName(Mft, FileName(d, "file-number-", f));
        }
    }
    RefuseOneIn = 0;
    std::printf("%u commits refused\n", Refused);
    Ok = Check(Refused != 0, "no commit was refused");

Out:
    if (Volume)
        NtfsVolumeDestroy(Volume);
    NtfsDiskCloseLinux();
    return Ok;
}

void
CountEvent(void* Context, NtfsCheckEvent Event, UINT64 Argument1, UINT64 Argument2)
{
    switch (Event)
    {
        case NtfsCheckIndexCorrupt:
        case NtfsCheckIndexBadEntry:
        case NtfsCheckIndexStaleEntry:
        case NtfsCheckNameNotIndexed:
        case NtfsCheckIndexDuplicateEntry:
        case NtfsCheckIndexTailTrimmed:
            std::fprintf(stderr, "event %d: 0x%llx 0x%llx\n", (int)Event,
                         (unsigned long long)Argument1, (unsigned long long)Argument2);
            ++*static_cast<unsigned*>(Context);
            break;
        default:
            break;
    }
}

bool
IndexesAreSound(const char* Path)
{
    PNtfsVolume Volume = NULL;
    NtfsCheckResult Result;
    ULONG BytesPerSector = 0;
    unsigned Damaged = 0;
    bool Ok;

    Ok = NT_SUCCESS(NtfsDiskInitializeLinux(Path, &BytesPerSector)) &&
         NT_SUCCESS(NtfsProbePartitionAndOpenVolume(BytesPerSector, &Volume)) &&
         NT_SUCCESS(NtfsVolumeCheck(Volume, FALSE, CountEvent, &Damaged, &Result));
    if (Volume)
        NtfsVolumeDestroy(Volume);
    NtfsDiskCloseLinux();
    return Check(Ok, "check failed") && Check(Damaged == 0, "stale, doubled or missing index entries");
}

} /* namespace */

int
main()
{
    const char* TempRoot = std::getenv("TMPDIR");
    std::string Template = std::string(TempRoot && *TempRoot ? TempRoot : "/tmp") +
                           "/ntfslib-refused-commit-XXXXXX";
    std::vector<char> PathBuffer(Template.begin(), Template.end());
    bool Ok = true;
    int Fd;

    PathBuffer.push_back(0);
    Fd = mkstemp(PathBuffer.data());
    if (Fd < 0)
    {
        perror("mkstemp");
        return 1;
    }
    close(Fd);

    for (unsigned Round = 1; Ok && Round <= 6; Round++)
    {
        Seed = Round;
        Refused = 0;
        Ok = FormatImage(PathBuffer.data()) && Change(PathBuffer.data()) && IndexesAreSound(PathBuffer.data());
    }
    unlink(PathBuffer.data());
    if (Ok)
        std::printf("refused_commit: passed\n");
    return Ok ? 0 : 1;
}
