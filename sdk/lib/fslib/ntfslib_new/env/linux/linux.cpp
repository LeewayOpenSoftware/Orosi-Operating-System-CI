/*
 * Native Linux environment glue for ntfslib_new.
 *
 * The first FUSE frontend is deliberately read-only. That makes image-backed
 * parser testing safe while allocation, journal replay, and sparse/compressed
 * write support are still incomplete in the shared core.
 */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#ifdef _WIN32
#include <stdio.h>
#else
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <ntfslib_new.h>
#include <ntfslib_new_internal.h>
#include "ntfs_linux.h"

#ifdef _WIN32
static FILE* NtfsImageFile = NULL;
#else
static int NtfsImageFd = -1;
#endif
static BOOLEAN NtfsImageWritable = FALSE;

BOOLEAN
NtfsIsNameInExpressionFallback(
    _In_ PUNICODE_STRING Expression,
    _In_ PUNICODE_STRING Name,
    _In_ BOOLEAN IgnoreCase,
    _In_opt_ PWCHAR UpcaseTable);

static NTSTATUS
NtfsDiskInitializeLinuxInternal(
    _In_ const char* Path,
    _Out_opt_ PULONG BytesPerSector,
    _In_ BOOLEAN Writable)
{
#ifdef _WIN32
    UCHAR BootSector[512];
    FILE* NewFile;
    ULONG SectorSize;

    if (!Path)
        return STATUS_INVALID_PARAMETER;

    NewFile = fopen(Path, Writable ? "r+b" : "rb");
    if (!NewFile)
    {
        if (errno == EACCES)
            return Writable
                ? STATUS_MEDIA_WRITE_PROTECTED
                : STATUS_ACCESS_DENIED;
        return STATUS_NOT_FOUND;
    }

    if (fread(BootSector, 1, sizeof(BootSector), NewFile) != sizeof(BootSector))
    {
        fclose(NewFile);
        return STATUS_END_OF_FILE;
    }

    SectorSize = (ULONG)BootSector[0x0b] |
                 ((ULONG)BootSector[0x0c] << 8);
    if (SectorSize != 512 && SectorSize != 4096)
    {
        fclose(NewFile);
        return STATUS_UNRECOGNIZED_VOLUME;
    }

    if (NtfsImageFile)
        fclose(NtfsImageFile);
    NtfsImageFile = NewFile;
    NtfsImageWritable = Writable;

    if (BytesPerSector)
        *BytesPerSector = SectorSize;
    return STATUS_SUCCESS;
#else
    UCHAR BootSector[512];
    ssize_t BytesRead;
    ULONG SectorSize;
    int NewFd;

    if (!Path)
        return STATUS_INVALID_PARAMETER;

    NewFd = open(Path,
                 (Writable ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (NewFd < 0)
    {
        if (errno == EACCES || errno == EROFS)
            return Writable
                ? STATUS_MEDIA_WRITE_PROTECTED
                : STATUS_ACCESS_DENIED;
        return STATUS_NOT_FOUND;
    }

    do
    {
        BytesRead = pread(NewFd, BootSector, sizeof(BootSector), 0);
    } while (BytesRead < 0 && errno == EINTR);

    if (BytesRead != (ssize_t)sizeof(BootSector))
    {
        close(NewFd);
        return STATUS_END_OF_FILE;
    }

    SectorSize = (ULONG)BootSector[0x0b] |
                 ((ULONG)BootSector[0x0c] << 8);
    if (SectorSize != 512 && SectorSize != 4096)
    {
        close(NewFd);
        return STATUS_UNRECOGNIZED_VOLUME;
    }

    if (NtfsImageFd >= 0)
        close(NtfsImageFd);
    NtfsImageFd = NewFd;
    NtfsImageWritable = Writable;

    if (BytesPerSector)
        *BytesPerSector = SectorSize;
    return STATUS_SUCCESS;
#endif
}

extern "C" NTSTATUS
NtfsDiskInitializeLinux(
    _In_ const char* Path,
    _Out_opt_ PULONG BytesPerSector)
{
    return NtfsDiskInitializeLinuxInternal(Path,
                                           BytesPerSector,
                                           FALSE);
}

extern "C" NTSTATUS
NtfsDiskInitializeLinuxWritable(
    _In_ const char* Path,
    _Out_opt_ PULONG BytesPerSector)
{
    return NtfsDiskInitializeLinuxInternal(Path,
                                           BytesPerSector,
                                           TRUE);
}

extern "C" void
NtfsDiskCloseLinux(void)
{
#ifdef _WIN32
    if (NtfsImageFile)
    {
        fclose(NtfsImageFile);
        NtfsImageFile = NULL;
    }
#else
    if (NtfsImageFd >= 0)
    {
        close(NtfsImageFd);
        NtfsImageFd = -1;
    }
#endif
    NtfsImageWritable = FALSE;
}

extern "C" void*
NtfsAllocatePoolWithTag(POOL_TYPE PoolType, size_t Size, ULONG Tag)
{
    UNREFERENCED_PARAMETER(PoolType);
    UNREFERENCED_PARAMETER(Tag);
    return malloc(Size ? Size : 1);
}

extern "C" void
NtfsFreePool(void* Object)
{
    free(Object);
}

extern "C" void
NtfsInitializeMutex(_Out_ PFAST_MUTEX Mutex)
{
    ExInitializeFastMutex(Mutex);
}

extern "C" void
NtfsAcquireMutex(_Inout_ PFAST_MUTEX Mutex)
{
    ExAcquireFastMutex(Mutex);
}

extern "C" void
NtfsReleaseMutex(_Inout_ PFAST_MUTEX Mutex)
{
    ExReleaseFastMutex(Mutex);
}

extern "C" NTSTATUS
NtfsQuerySystemTime(_Out_ PULONGLONG NtfsTime)
{
    static const LONGLONG UnixEpochInNtSeconds =
        INT64_C(11644473600);
    struct timespec Current;
    LONGLONG Seconds;

    if (!NtfsTime)
        return STATUS_INVALID_PARAMETER;
#ifdef _WIN32
    if (timespec_get(&Current, TIME_UTC) != TIME_UTC)
        return STATUS_INVALID_DEVICE_STATE;
#else
    if (clock_gettime(CLOCK_REALTIME, &Current) != 0)
        return STATUS_INVALID_DEVICE_STATE;
#endif
    if (Current.tv_nsec < 0 ||
        Current.tv_nsec >= INT64_C(1000000000))
    {
        return STATUS_INVALID_DEVICE_STATE;
    }

    Seconds = (LONGLONG)Current.tv_sec;
    if ((time_t)Seconds != Current.tv_sec ||
        Seconds < -UnixEpochInNtSeconds ||
        Seconds >
            INT64_MAX - UnixEpochInNtSeconds)
    {
        return STATUS_INVALID_DEVICE_STATE;
    }
    Seconds += UnixEpochInNtSeconds;
    if ((ULONGLONG)Seconds >
            (~(ULONGLONG)0) /
                UINT64_C(10000000))
    {
        return STATUS_INVALID_DEVICE_STATE;
    }

    *NtfsTime =
        (ULONGLONG)Seconds *
            UINT64_C(10000000) +
        (ULONGLONG)Current.tv_nsec / 100;
    return STATUS_SUCCESS;
}

extern "C" NTSTATUS
NtfsReadVolume(_In_ ULONGLONG Offset,
               _In_ ULONG Length,
               _Inout_ PUCHAR Buffer)
{
#ifdef _WIN32
    ULONG Completed = 0;

    if (!NtfsImageFile)
        return STATUS_INVALID_DEVICE_STATE;
    if (!Buffer && Length != 0)
        return STATUS_INVALID_PARAMETER;
    if (Offset > INT64_MAX ||
        Length > (ULONGLONG)INT64_MAX - Offset)
    {
        return STATUS_FILE_CORRUPT_ERROR;
    }

    if (_fseeki64(NtfsImageFile, (long long)Offset, SEEK_SET) != 0)
        return STATUS_INVALID_DEVICE_STATE;

    while (Completed < Length)
    {
        size_t Result = fread(Buffer + Completed,
                              1,
                              Length - Completed,
                              NtfsImageFile);
        if (Result > 0)
        {
            Completed += (ULONG)Result;
            continue;
        }
        if (feof(NtfsImageFile))
            return STATUS_END_OF_FILE;
        return STATUS_INVALID_DEVICE_STATE;
    }

    return STATUS_SUCCESS;
#else
    ULONG Completed = 0;

    if (NtfsImageFd < 0)
        return STATUS_INVALID_DEVICE_STATE;
    if (!Buffer && Length != 0)
        return STATUS_INVALID_PARAMETER;
    if (Offset > INT64_MAX ||
        Length > (ULONGLONG)INT64_MAX - Offset)
    {
        return STATUS_FILE_CORRUPT_ERROR;
    }

    while (Completed < Length)
    {
        ssize_t Result = pread(NtfsImageFd,
                               Buffer + Completed,
                               Length - Completed,
                               (off_t)(Offset + Completed));
        if (Result > 0)
        {
            Completed += (ULONG)Result;
            continue;
        }
        if (Result < 0 && errno == EINTR)
            continue;
        if (Result == 0)
            return STATUS_END_OF_FILE;
        return errno == EACCES ? STATUS_ACCESS_DENIED : STATUS_INVALID_DEVICE_STATE;
    }

    return STATUS_SUCCESS;
#endif
}

extern "C" NTSTATUS
NtfsWriteVolume(_In_ ULONGLONG Offset,
                _In_ ULONG Length,
                _Inout_ PUCHAR Buffer)
{
#ifdef _WIN32
    ULONG Completed = 0;

    if (!NtfsImageFile)
        return STATUS_INVALID_DEVICE_STATE;
    if (!NtfsImageWritable)
        return STATUS_MEDIA_WRITE_PROTECTED;
    if (!Buffer && Length != 0)
        return STATUS_INVALID_PARAMETER;
    if (Offset > INT64_MAX ||
        Length > (ULONGLONG)INT64_MAX - Offset)
    {
        return STATUS_FILE_TOO_LARGE;
    }

    if (_fseeki64(NtfsImageFile, (long long)Offset, SEEK_SET) != 0)
        return STATUS_INVALID_DEVICE_STATE;

    while (Completed < Length)
    {
        size_t Result = fwrite(Buffer + Completed,
                               1,
                               Length - Completed,
                               NtfsImageFile);
        if (Result > 0)
        {
            Completed += (ULONG)Result;
            continue;
        }
        if (errno == ENOSPC)
            return STATUS_DISK_FULL;
        return STATUS_INVALID_DEVICE_STATE;
    }

    return STATUS_SUCCESS;
#else
    ULONG Completed = 0;

    if (NtfsImageFd < 0)
        return STATUS_INVALID_DEVICE_STATE;
    if (!NtfsImageWritable)
        return STATUS_MEDIA_WRITE_PROTECTED;
    /* Crash tests: NTFSLIB_TEST_CUT_AFTER_WRITES=N ends the process before write N+1. */
    {
        static long Remaining = -2;

        if (Remaining == -2)
        {
            const char* Value = getenv("NTFSLIB_TEST_CUT_AFTER_WRITES");

            Remaining = Value ? atol(Value) : -1;
        }
        if (Remaining == 0)
            _exit(86);
        if (Remaining > 0)
            Remaining--;
    }
    if (!Buffer && Length != 0)
        return STATUS_INVALID_PARAMETER;
    if (Offset > INT64_MAX ||
        Length > (ULONGLONG)INT64_MAX - Offset)
    {
        return STATUS_FILE_TOO_LARGE;
    }

    while (Completed < Length)
    {
        ssize_t Result = pwrite(NtfsImageFd,
                                Buffer + Completed,
                                Length - Completed,
                                (off_t)(Offset + Completed));
        if (Result > 0)
        {
            Completed += (ULONG)Result;
            continue;
        }
        if (Result < 0 && errno == EINTR)
            continue;
        if (errno == EACCES || errno == EROFS)
            return STATUS_MEDIA_WRITE_PROTECTED;
        if (errno == ENOSPC)
            return STATUS_DISK_FULL;
        if (errno == EFBIG)
            return STATUS_FILE_TOO_LARGE;
        return STATUS_INVALID_DEVICE_STATE;
    }

    return STATUS_SUCCESS;
#endif
}

extern "C" NTSTATUS
NtfsCommitRangeContext(_In_opt_ void* Context,
                       _In_ ULONGLONG Offset,
                       _In_ ULONG Length)
{
    /* No write-back cache here: every write has already been issued. */
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Offset);
    UNREFERENCED_PARAMETER(Length);
    return STATUS_SUCCESS;
}

NTSTATUS
NtfsBarrierAfterContext(_In_opt_ void* Context,
                        _In_ ULONGLONG LaterOffset, _In_ ULONG LaterLength,
                        _In_ ULONGLONG EarlierOffset, _In_ ULONG EarlierLength)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(LaterOffset);
    UNREFERENCED_PARAMETER(LaterLength);
    UNREFERENCED_PARAMETER(EarlierOffset);
    UNREFERENCED_PARAMETER(EarlierLength);
    return STATUS_SUCCESS;
}

void
NtfsBarrierCancelContext(_In_opt_ void* Context,
                         _In_ ULONGLONG LaterOffset, _In_ ULONG LaterLength)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(LaterOffset);
    UNREFERENCED_PARAMETER(LaterLength);
}

BOOLEAN
NtfsWriteBarrierEnabledContext(_In_opt_ void* Context)
{
    UNREFERENCED_PARAMETER(Context);
    return FALSE;
}

#ifdef NTFS_J36_HOOK
void
NtfsJ36ArmFailBlockContext(_In_opt_ void* Context, _In_ ULONGLONG Offset)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Offset);
}

void
NtfsJ36ReadConfigContext(_In_opt_ void* Context, _Out_ long* RecordN, _Out_ long* BitmapN)
{
    UNREFERENCED_PARAMETER(Context);
    *RecordN = 0;
    *BitmapN = 0;
}
#endif
#ifdef NTFS_J31C_HOOK
void
NtfsJ31cReadControlContext(_In_opt_ void* Context,
                           _Out_ long* HaltRecord,
                           _Out_ long* EmulateBase)
{
    UNREFERENCED_PARAMETER(Context);
    *HaltRecord = 0;   /* the hook only arms in the kernel during live churn */
    *EmulateBase = 0;
}

void
NtfsJ31cResetNowContext(_In_opt_ void* Context)
{
    UNREFERENCED_PARAMETER(Context);
}
#endif


extern "C" NTSTATUS
NtfsFlushVolumeContext(_In_opt_ void* Context)
{
    UNREFERENCED_PARAMETER(Context);
#ifdef _WIN32
    if (!NtfsImageFile)
        return STATUS_INVALID_DEVICE_STATE;
    return fflush(NtfsImageFile) == 0 ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_STATE;
#else
    if (NtfsImageFd < 0)
        return STATUS_INVALID_DEVICE_STATE;
    return fsync(NtfsImageFd) == 0 ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_STATE;
#endif
}

extern "C" NTSTATUS
NtfsReadVolumeContext(_In_opt_ void* Context,
                      _In_ ULONG BytesPerSector,
                      _In_ ULONGLONG Offset,
                      _In_ ULONG Length,
                      _Inout_ PUCHAR Buffer)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(BytesPerSector);
    return NtfsReadVolume(Offset, Length, Buffer);
}

extern "C" NTSTATUS
NtfsWriteVolumeContext(_In_opt_ void* Context,
                       _In_ ULONG BytesPerSector,
                       _In_ ULONGLONG Offset,
                       _In_ ULONG Length,
                       _Inout_ PUCHAR Buffer)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(BytesPerSector);
    return NtfsWriteVolume(Offset, Length, Buffer);
}

/* Nothing is held back in this environment: write-through is the plain write. */
extern "C" NTSTATUS
NtfsWriteVolumeThroughContext(_In_opt_ void* Context,
                              _In_ ULONG BytesPerSector,
                              _In_ ULONGLONG Offset,
                              _In_ ULONG Length,
                              _Inout_ PUCHAR Buffer)
{
    return NtfsWriteVolumeContext(Context, BytesPerSector, Offset, Length, Buffer);
}

extern "C" NTSTATUS
NtfsFlushVolumeRangeContext(_In_opt_ void* Context,
                            _In_ ULONGLONG Offset,
                            _In_ ULONG Length)
{
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Offset);
    UNREFERENCED_PARAMETER(Length);
    return STATUS_SUCCESS;
}

extern "C" BOOLEAN
NtfsIsNameInExpression(_In_ PUNICODE_STRING Expression,
                       _In_ PUNICODE_STRING Name,
                       _In_ BOOLEAN IgnoreCase,
                       _In_opt_ PWCHAR UpcaseTable)
{
    return NtfsIsNameInExpressionFallback(Expression,
                                          Name,
                                          IgnoreCase,
                                          UpcaseTable);
}

extern "C" NTSTATUS
NtfsGenerate8dot3Name(_In_ PCUNICODE_STRING Name,
                      _Inout_ PGENERATE_NAME_CONTEXT Context,
                      _Inout_ PUNICODE_STRING ShortName)
{
    return NtfsGenerate8dot3NameFallback(Name, Context, ShortName);
}
